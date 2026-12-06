import json
import threading

import pytest

from aidfw.firewall import DEFAULT_POLICY, Firewall
from aidfw.policy import LOCAL_ENDPOINT, Refusal, digest
from aidfw.risk_controls import redact_sensitive
from aidfw.state import new_id, now_ms
from aidfw.web import server_for
from test_firewall import binding, capability, execute
from test_integration import api


OPERATOR = "identity_operator"


def policy(**extra):
    return {"owner": "catalogue_team", "purpose": "Read the catalogue status", "tier": "low",
            "runtime": {name + "_sha256": digest(name + "_version") for name in ("prompt", "model", "tools")},
            "audiences": ["execute", "delegate"], **extra}


def context(issued):
    identity = issued["identity"]
    return {name: identity[name] for name in ("workflow", "run", "agent", "instance", "session_id")} | {
        "runtime": identity["identity_policy"]["runtime"],
    }


def issue(firewall, grant, profile):
    result = firewall.mint(binding("catalogue"), "operator", grant, 240000, identity_policy=profile)
    assert result["status"] == "issued"
    return result


def approved_read(firewall, root, owner, target=LOCAL_ENDPOINT):
    pending = execute(firewall, root, owner, target)
    assert pending["status"] == "approval_required", pending
    assert firewall.decide_approval(pending["approval_id"], "approved", OPERATOR)["status"] == "approved"
    return execute(firewall, root, owner, target, approval_id=pending["approval_id"])


def test_runtime_change_audience_and_descendant_cannot_bypass_parent_limit(tmp_path):
    firewall = Firewall(tmp_path, DEFAULT_POLICY | {"require_identity_policy": True})
    grant = [capability(LOCAL_ENDPOINT)]
    assert firewall.mint(binding("catalogue"), "operator", grant, 60000)["code"] == "IDENTITY_POLICY_REQUIRED"
    root = issue(firewall, grant, policy(limits={"calls": 1, "window_ms": 60000}))
    owner = context(root)
    altered = owner | {"runtime": owner["runtime"] | {"prompt_sha256": digest("changed prompt")}}
    assert execute(firewall, root, altered, LOCAL_ENDPOINT)["code"] == "RUNTIME_CONTEXT_MISMATCH"
    assert execute(firewall, root, {key: value for key, value in owner.items() if key != "session_id"}, LOCAL_ENDPOINT)[
        "code"] == "SESSION_MISMATCH"
    other_runtime = owner["runtime"] | {"model_sha256": digest("child model")}
    child = firewall.delegate(root["token"], owner, new_id(), "reader", new_id(), "worker", grant,
                               120000, child_audiences=["execute"], child_runtime=other_runtime)
    assert child["status"] == "issued"
    child_owner = context(child)
    assert child_owner["runtime"] == other_runtime
    assert child["identity"]["identity_policy"]["owner"] == "catalogue_team"
    assert firewall.delegate(child["token"], child_owner, new_id(), "reader", new_id(), "worker", grant, 60000)[
        "code"] == "AUDIENCE_MISMATCH"
    assert approved_read(firewall, child, child_owner)["status"] == "allowed"
    blocked = execute(firewall, root, owner, LOCAL_ENDPOINT)
    assert blocked["code"] == "IDENTITY_LIMIT_EXCEEDED" and blocked["limit_type"] == "calls"


def test_batch_mutation_and_blast_radius_caps_use_actual_committed_operations(tmp_path):
    firewall = Firewall(tmp_path)
    alpha, beta = ("record:workspace/catalogue/" + item for item in ("alpha", "beta"))
    root = issue(firewall, [capability(alpha, "write"), capability(beta, "write")], policy(limits={"mutations": 2}))
    owner = context(root)
    actions = [{"target": target, "verb": "write", "params": {"text": "Updated " + target}} for target in (alpha, beta)]
    pending = firewall.batch(root["token"], owner, new_id(), actions, "Update the catalogue")
    assert pending["status"] == "approval_required"
    assert firewall.decide_approval(pending["approval_id"], "approved", OPERATOR)["status"] == "approved"
    assert firewall.batch(root["token"], owner, new_id(), actions, "Update the catalogue", pending["approval_id"])[
        "status"] == "allowed"
    refused = execute(firewall, root, owner, alpha, "write", {"text": "Third mutation"})
    assert refused["code"] == "IDENTITY_LIMIT_EXCEEDED" and refused["limit_type"] == "mutations"
    other = issue(firewall, [capability(alpha), capability(beta)], policy(limits={"targets": 1}))
    assert approved_read(firewall, other, context(other), alpha)["status"] == "allowed"
    denied = execute(firewall, other, context(other), beta)
    assert denied["code"] == "IDENTITY_LIMIT_EXCEEDED" and denied["limit_type"] == "targets"


def test_stop_signals_before_waiting_for_the_in_flight_database_transaction(tmp_path):
    firewall = Firewall(tmp_path)
    root = issue(firewall, [capability(LOCAL_ENDPOINT)], policy())
    outcome = []
    with firewall.state.transaction() as db:
        worker = threading.Thread(target=lambda: outcome.append(firewall.set_workspace_lockdown(True, OPERATOR, "Stop work")))
        worker.start()
        assert firewall.stop_requested.wait(timeout=5)
        assert not outcome
        with pytest.raises(Refusal, match="locked"):
            firewall.require_workspace_active(db)
    worker.join(timeout=10)
    assert outcome[0]["status"] == "changed"
    restarted = Firewall(tmp_path)
    assert execute(restarted, root, context(root), LOCAL_ENDPOINT)["code"] == "WORKSPACE_LOCKED"
    assert restarted.set_workspace_lockdown(False, OPERATOR, "Resume work")["status"] == "changed"
    assert approved_read(firewall, root, context(root))["status"] == "allowed"


def test_replay_is_read_only_and_strict_escalation_denies_unavailable_model(tmp_path):
    firewall = Firewall(tmp_path)
    root = issue(firewall, [capability(LOCAL_ENDPOINT)], policy())
    owner = context(root)
    assert approved_read(firewall, root, owner)["status"] == "allowed"
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        with firewall.state.transaction() as db:
            baseline = firewall.state.inspect_audit(db)["head"]
        replay = {"candidate": {"model_escalation": "deny"}, "limit": 10}
        assert api(server, "POST", "/api/policy/replay", root["token"], replay)[0] == 403
        status, payload, _ = api(server, "POST", "/api/policy/replay", secret, replay)
        report = json.loads(payload)
        assert status == 200 and report["changed"] >= 1
        assert all(item["candidate_requirement"] == "deny" and item["reason"] == "ASSESSMENT_UNAVAILABLE"
                   for item in report["results"])
        with firewall.state.transaction() as db:
            assert firewall.state.inspect_audit(db)["head"] == baseline
    finally:
        server.shutdown()
        worker.join()
        server.server_close()
    strict = Firewall(tmp_path, DEFAULT_POLICY | {"model_escalation": "deny"})
    assert execute(strict, root, owner, LOCAL_ENDPOINT)["code"] == "MODEL_ESCALATION_DENIED"
    assert redact_sensitive('password="sensitive value" and Bearer XyZ.123') == "password=[redacted] and Bearer [redacted]"


def test_cleanup_retires_expired_state_without_removing_signed_issuance(tmp_path, monkeypatch):
    firewall = Firewall(tmp_path)
    root = issue(firewall, [capability(LOCAL_ENDPOINT)], policy())
    assert execute(firewall, root, context(root), LOCAL_ENDPOINT)["status"] == "approval_required"
    monkeypatch.setattr("aidfw.firewall.now_ms", lambda: max(now_ms(), root["identity"]["exp"]))
    result = firewall.cleanup_identity_state(OPERATOR)
    assert result["removed_nonces"] == 1
    with firewall.state.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM identities").fetchone()[0] == 1
        assert db.execute("SELECT status FROM approvals").fetchone()[0] == "expired"
        assert firewall.state.inspect_audit(db)["valid"]
