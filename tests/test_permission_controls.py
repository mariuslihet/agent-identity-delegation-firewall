import json
import threading

from aidfw.firewall import Firewall
from aidfw.policy import LOCAL_ENDPOINT
from aidfw.state import new_id, now_ms
from aidfw.web import server_for
from test_firewall import binding, capability, execute, hop, mint
from test_integration import api, cli


class LowRiskAssessment:
    provenance = {"fixture": "aligned-low-risk"}

    def evaluate(self, _evidence):
        return {"status": "ok", "code": "OK", "risk": "low", "risk_score": 4,
                "alignment": "aligned", "confidence": 0.99, "rationale": "Deterministic test assessment.",
                "provenance": self.provenance}


def agent_call(server, issued, owner, target, verb="read", params=None, approval_id=None):
    body = {"binding": owner, "nonce": new_id(), "target": target, "verb": verb, "params": params or {},
            "intent": "Handle the reviewed catalogue entry"}
    if approval_id is not None:
        body["approval_id"] = approval_id
    status, payload, _ = api(server, "POST", "/api/agent/execute", issued["token"], body)
    return status, json.loads(payload)


def test_scoped_step_up_forces_real_gateway_approval_on_an_otherwise_allowed_read(tmp_path):
    firewall = Firewall(tmp_path, model=LowRiskAssessment())
    owner = binding("catalogue")
    target = "record:workspace/catalogue/item"
    neighbor = "record:workspace/catalogues/item"
    excluded = "record:workspace/catalogue/ungranted"
    grants = [capability(target), capability(neighbor), capability(target, "write")]
    root = mint(firewall, owner, *grants, capability(neighbor, "write"))
    worker_identity, worker_owner = hop(firewall, root["token"], owner, "clerk", *grants)
    server, secret = server_for(firewall)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        for item, text in ((target, "Reviewed edition"), (neighbor, "Neighboring edition")):
            assert agent_call(server, root, owner, item, "write", {"text": text})[0] == 200
        allowed, baseline = agent_call(server, worker_identity, worker_owner, target)
        assert allowed == 200 and baseline["tier"] == "low" and baseline["output"]["text"] == "Reviewed edition"
        request = {"target": "record:workspace/catalogue", "verb": "read", "subtree": True,
                   "role": "worker", "reason": "Require an operator review for catalogue reads"}
        assert api(server, "POST", "/api/permissions/step-up", root["token"], request)[0] == 403
        assert api(server, "GET", "/api/permission-controls", root["token"])[0] == 401
        assert json.loads(api(server, "POST", "/api/permissions/step-up", secret, request | {
            "target": "file:workspace/catalogue", "verb": "write",
        })[1])["code"] == "INVALID_STEP_UP_ACTION"
        status, response, _ = api(server, "POST", "/api/permissions/step-up", secret, request)
        rule = json.loads(response)
        assert status == 200 and rule["status"] == "enabled"
        assert agent_call(server, root, owner, target)[0] == 200
        assert agent_call(server, worker_identity, worker_owner, neighbor)[0] == 200
        assert agent_call(server, worker_identity, worker_owner, target, "write", {"text": "Updated edition"})[0] == 200
        status, denied = agent_call(server, worker_identity, worker_owner, excluded)
        assert status == 403 and denied["code"] == "OUT_OF_SCOPE"
        status, first = agent_call(server, worker_identity, worker_owner, target)
        assert status == 409 and first["status"] == "approval_required" and first["tier"] == "low"
        assert first["step_up_rules"] == [rule["control_id"]] and "output" not in first
        assert agent_call(server, worker_identity, worker_owner, target)[1]["approval_id"] == first["approval_id"]
        preview = {"workflow": owner["workflow"], "run": owner["run"], "identity_id": worker_identity["identity"]["id"],
                   "target": target, "verb": "read", "params": {}, "intent": "Handle the reviewed catalogue entry"}
        report = json.loads(api(server, "POST", "/api/policy/preview", secret, preview)[1])
        assert report["status"] == "approval_expected" and report["minimum_tier"] == "low"

        # A second matching rule changes only the relevant review context.
        overlay = cli(tmp_path, "step-up-rule", target, "--verb", "read", "--reason", "Independent exact-target review")
        assert overlay.returncode == 0
        additional = json.loads(overlay.stdout)
        operation = {"id": first["approval_id"], "decision": "approved"}
        assert json.loads(api(server, "POST", "/api/approval", secret, operation)[1])["code"] == "STEP_UP_REQUIRED"
        status, pending = agent_call(server, worker_identity, worker_owner, target)
        assert status == 409 and set(pending["step_up_rules"]) == {additional["control_id"], rule["control_id"]}
        assert json.loads(api(server, "POST", "/api/approval", secret, operation | {"id": pending["approval_id"]})[1])[
            "status"] == "approved"
        wrong_holder, mismatch = agent_call(server, root, owner, target, approval_id=pending["approval_id"])
        assert wrong_holder == 403 and mismatch["code"] == "STEP_UP_REQUIRED"
        status, result = agent_call(server, worker_identity, worker_owner, target, approval_id=pending["approval_id"])
        assert status == 200 and result["output"]["text"] == "Updated edition"
        assert agent_call(server, worker_identity, worker_owner, target, approval_id=pending["approval_id"])[1][
            "code"] == "APPROVAL_CONSUMED"
        release = {"control_type": "step_up_rule", "control_id": rule["control_id"], "reason": "Remove the subtree rule"}
        assert json.loads(api(server, "POST", "/api/permissions/release", secret, release)[1])["status"] == "released"
        again, next_review = agent_call(server, worker_identity, worker_owner, target)
        assert again == 409 and next_review["step_up_rules"] == [additional["control_id"]]
        with firewall.state.transaction() as db:
            assert firewall.state.inspect_audit(db)["valid"]
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_suspension_blocks_branch_execution_and_delegation_and_stales_its_approvals(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("publication")
    grant = capability(LOCAL_ENDPOINT)
    root = mint(firewall, owner, grant)
    branch, branch_owner = hop(firewall, root["token"], owner, "editor", grant)
    child, child_owner = hop(firewall, branch["token"], branch_owner, "reviewer", grant)
    sibling, sibling_owner = hop(firewall, root["token"], owner, "publisher", grant)
    previously_approved = execute(firewall, child, child_owner, LOCAL_ENDPOINT)["approval_id"]
    waiting = execute(firewall, branch, branch_owner, LOCAL_ENDPOINT)["approval_id"]
    sibling_pending = execute(firewall, sibling, sibling_owner, LOCAL_ENDPOINT)["approval_id"]
    assert firewall.decide_approval(previously_approved, "approved", "operator")["status"] == "approved"
    suspended = cli(tmp_path, "suspend-identity", branch["identity"]["id"], "--reason", "Review the editor branch")
    assert suspended.returncode == 0
    proof = json.loads(suspended.stdout)
    reopened = Firewall(tmp_path)
    server, secret = server_for(reopened)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        status, denied = agent_call(server, child, child_owner, LOCAL_ENDPOINT, approval_id=previously_approved)
        assert status == 403 and denied["code"] == "IDENTITY_SUSPENDED"
        assert denied["suspended_id"] == branch["identity"]["id"]
        delegation = {"binding": child_owner, "nonce": new_id(), "child_agent": "new_clerk", "child_instance": new_id(),
                      "role": "worker", "grant": [grant], "ttl_ms": 60000}
        status, denied, _ = api(server, "POST", "/api/agent/delegate", child["token"], delegation)
        assert status == 403 and json.loads(denied)["code"] == "IDENTITY_SUSPENDED"
        status, direct = agent_call(server, branch, branch_owner, LOCAL_ENDPOINT)
        assert status == 403 and direct["code"] == "IDENTITY_SUSPENDED"
        assert reopened.decide_approval(waiting, "approved", "operator")["code"] == "IDENTITY_SUSPENDED"
        assert reopened.decide_approval(sibling_pending, "approved", "operator")["status"] == "approved"
        assert execute(reopened, sibling, sibling_owner, LOCAL_ENDPOINT, approval_id=sibling_pending)["status"] == "allowed"
        review = json.loads(api(server, "GET", "/api/approvals?readiness=suspended", secret)[1])
        assert {item["id"] for item in review["approvals"]} == {previously_approved, waiting}
        context = f"workflow={owner['workflow']}&run={owner['run']}"
        report = json.loads(api(server, "GET", "/api/workflow?" + context, secret)[1])
        states = {item["id"]: item for item in report["identities"]}
        assert states[branch["identity"]["id"]]["suspended"]
        assert states[child["identity"]["id"]]["suspension_inherited"]
        assert not states[sibling["identity"]["id"]]["suspension_inherited"]
        release = {"control_type": "identity_suspension", "control_id": proof["control_id"], "reason": "Branch reviewed"}
        assert api(server, "POST", "/api/permissions/release", child["token"], release)[0] == 403
        assert json.loads(api(server, "POST", "/api/permissions/release", secret, release)[1])["status"] == "released"
        assert execute(reopened, child, child_owner, LOCAL_ENDPOINT, approval_id=previously_approved)["code"] == "STEP_UP_REQUIRED"
        assert reopened.decide_approval(waiting, "approved", "operator")["code"] == "STEP_UP_REQUIRED"
        fresh = execute(reopened, child, child_owner, LOCAL_ENDPOINT)
        assert fresh["status"] == "approval_required" and fresh["suspension_revision"] > 0
        assert reopened.decide_approval(fresh["approval_id"], "approved", "operator")["status"] == "approved"
        assert execute(reopened, child, child_owner, LOCAL_ENDPOINT, approval_id=fresh["approval_id"])["status"] == "allowed"
        with reopened.state.transaction() as db:
            assert db.execute("SELECT COUNT(*) FROM identities").fetchone()[0] == 4
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_timed_controls_expire_without_resurrecting_old_approvals(tmp_path, monkeypatch):
    firewall = Firewall(tmp_path, model=LowRiskAssessment())
    owner = binding("catalogue")
    root = mint(firewall, owner, capability(LOCAL_ENDPOINT), ttl_ms=240000)
    clock = now_ms()
    monkeypatch.setattr("aidfw.firewall.now_ms", lambda: clock)
    first = firewall.create_step_up_rule(LOCAL_ENDPOINT, "operator", "Temporary endpoint review", duration_minutes=1)
    before = execute(firewall, root, owner, LOCAL_ENDPOINT)
    assert before["status"] == "approval_required"
    assert firewall.decide_approval(before["approval_id"], "approved", "operator")["status"] == "approved"
    clock += 60000
    assert clock == first["expires"]
    assert execute(firewall, root, owner, LOCAL_ENDPOINT, approval_id=before["approval_id"])["code"] == "STEP_UP_REQUIRED"
    assert execute(firewall, root, owner, LOCAL_ENDPOINT)["status"] == "allowed"
    child, child_owner = hop(firewall, root["token"], owner, "editor", capability(LOCAL_ENDPOINT))
    child_hold = firewall.suspend_identity(child["identity"]["id"], "operator", "Temporary editor pause", duration_minutes=1)
    suspension = firewall.suspend_identity(root["identity"]["id"], "operator", "Review the whole branch")
    assert execute(firewall, root, owner, LOCAL_ENDPOINT)["code"] == "IDENTITY_SUSPENDED"
    assert firewall.release_permission_control("identity_suspension", suspension["control_id"],
                                               "operator", "Branch review complete")["status"] == "released"
    assert execute(firewall, root, owner, LOCAL_ENDPOINT)["status"] == "allowed"
    assert execute(firewall, child, child_owner, LOCAL_ENDPOINT)["suspension_id"] == child_hold["control_id"]
    clock += 60000
    assert clock == child_hold["expires"]
    assert execute(firewall, child, child_owner, LOCAL_ENDPOINT)["status"] == "allowed"


def test_step_up_cannot_turn_a_hard_denial_into_an_approval(tmp_path):
    firewall = Firewall(tmp_path, model=LowRiskAssessment())
    owner = binding("catalogue")
    target = "record:workspace/catalogue/item"
    root = mint(firewall, owner, capability(target, "write"))
    rule = firewall.create_step_up_rule(target, "operator", "Review all catalogue writes", verb="write")
    assert rule["status"] == "enabled"
    params = {"text": "Import a new record"}
    result = execute(firewall, root, owner, target, "write", params, untrusted=True)
    assert result["code"] == "UNTRUSTED_ACTION"
    assert execute(firewall, root, owner, target, "write", params)["code"] == "UNTRUSTED_ACTION"
    with firewall.state.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM approvals").fetchone()[0] == 0
