import copy
import json
import os
import sqlite3
import time

import pytest

from aidfw.firewall import DEFAULT_POLICY, Firewall
from aidfw.state import new_id


def capability(name, action="read", **constraints):
    return {"resource": name, "action": action, **constraints}


def binding(workflow, agent="bookkeeper"):
    return {"workflow": workflow, "run": new_id(), "instance": new_id(), "agent": agent}


def mint(firewall, context, *scopes, ttl_ms=60000):
    result = firewall.mint(context, "operator", list(scopes), ttl_ms)
    assert result["status"] == "issued", result
    return result


def hop(firewall, token, context, agent, *scopes, role="worker", untrusted=False):
    next_context = {**context, "agent": agent, "instance": new_id()}
    result = firewall.delegate(token, context, new_id(), agent, next_context["instance"],
                               role, list(scopes), 120000, untrusted)
    return result, next_context


def execute(firewall, issued, context, target, verb="read", params=None, **extra):
    return firewall.execute(issued["token"], context, extra.pop("nonce", new_id()), target, verb,
                            {} if params is None else params, "Inspect a scheduled local workflow operation", **extra)


def test_multihop_attenuation_depth_ttl_and_binding(tmp_path):
    policy = copy.deepcopy(DEFAULT_POLICY)
    policy["max_depth"] = 2
    firewall = Firewall(tmp_path, policy)
    root_context = binding("orchard")
    root = mint(firewall, root_context, capability("record:workspace/orchard", subtree=True, max_bytes=1800))
    child, child_context = hop(firewall, root["token"], root_context, "field_manager",
                               capability("record:workspace/orchard/west", subtree=True, max_bytes=900), role="coordinator")
    leaf, leaf_context = hop(firewall, child["token"], child_context, "picker",
                             capability("record:workspace/orchard/west/harvest", max_bytes=450))
    assert root["identity"]["exp"] == child["identity"]["exp"] == leaf["identity"]["exp"]
    assert child["diff"]["removed"][0]["resource"] == "record:workspace/orchard"
    assert leaf["identity"]["parent"] == child["identity"]["id"]
    assert len({node["identity"]["id"] for node in (root, child, leaf)}) == 3
    for grant in (
        capability("record:workspace/orchard/west/bins", "write", max_bytes=300),
        capability("record:workspace/orchard/western/bins", max_bytes=300),
        capability("record:workspace/orchard/west/tally", max_bytes=901),
    ):
        rejected, _ = hop(firewall, child["token"], child_context, "different_worker", grant)
        assert rejected["code"] == "SCOPE_WIDENING"
    denied, _ = hop(firewall, leaf["token"], leaf_context, "extra_hop", capability("record:workspace/orchard/west/harvest"))
    assert denied["code"] == "DEPTH_LIMIT"
    wrong = execute(firewall, leaf, {**leaf_context, "run": new_id()}, "record:workspace/orchard/west/harvest")
    assert wrong["code"] == "BINDING_MISMATCH"
    firewall.revoke(child["identity"]["id"])
    assert execute(firewall, leaf, leaf_context, "record:workspace/orchard/west/harvest")["code"] == "TOKEN_REVOKED"


def test_workflow_pair_guard_and_action_threshold(tmp_path):
    firewall = Firewall(tmp_path / "pair")
    ctx = binding("vault")
    root = mint(firewall, ctx, capability("record:workspace", subtree=True), capability("tool:sha256", "execute"))
    child, _ = hop(firewall, root["token"], ctx, "vault_reader", capability("record:workspace/secrets/archive"))
    assert child["code"] == "DANGEROUS_CAPABILITY_PAIR"
    with firewall.state.connection() as db:
        assert db.execute("SELECT COUNT(*) FROM identities").fetchone()[0] == 1
    policy = {**DEFAULT_POLICY, "max_workflow_actions": 1}
    narrow = Firewall(tmp_path / "threshold", policy)
    assert narrow.mint(binding("station"), "operator", [
        capability("record:workspace/weather"), capability("record:workspace/weather", "write"),
    ], 1000)["code"] == "ACCUMULATION_LIMIT"


def test_tainted_context_downgrades_and_survives_restart(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("review")
    reading = capability("record:workspace/campus/map")
    writing = capability("record:workspace/campus/map", "write")
    root = mint(firewall, ctx, reading, writing)
    child, _ = hop(firewall, root["token"], ctx, "reader", reading, writing, untrusted=True)
    assert child["identity"]["untrusted"]
    assert child["downgrade"]["removed"][0]["action"] == "write"
    restarted = Firewall(tmp_path)
    assert execute(restarted, root, ctx, "record:workspace/campus/map", "write",
                   {"text": "Path closed for repairs"})["code"] == "UNTRUSTED_ACTION"


def test_expiration_rotation_tamper_and_replay(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("conservatory")
    grant = capability("record:workspace/azaleas")
    short = mint(firewall, ctx, grant, ttl_ms=60)
    time.sleep(0.07)
    expired = execute(firewall, short, ctx, grant["resource"])
    assert expired["code"] == "TOKEN_EXPIRED"
    assert expired["evaluated_at"] >= expired["expires_at"]
    assert expired["ttl_ms"] == 60 and expired["clock_skew_ms"] == 0
    other = binding("greenhouse")
    active = mint(firewall, other, grant)
    key, payload, signature = active["token"].split(".")
    changed = ("A" if signature[0] != "A" else "B") + signature[1:]
    assert execute(firewall, {"token": ".".join((key, payload, changed))}, other, grant["resource"])["code"] == "INVALID_TOKEN"
    nonce = new_id()
    assert execute(firewall, active, other, "record:workspace/irises", nonce=nonce)["code"] == "OUT_OF_SCOPE"
    assert execute(firewall, active, other, grant["resource"], nonce=nonce)["code"] == "REPLAY"
    rotation = firewall.rotate(1500)
    assert execute(firewall, active, other, "record:workspace/irises")["code"] == "OUT_OF_SCOPE"
    time.sleep(max(0, rotation["retire_at"] / 1000 - time.time()) + 0.02)
    assert execute(firewall, active, other, grant["resource"])["code"] == "KEY_RETIRED"


def test_role_drift_and_portable_targets(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("harbor")
    root = mint(firewall, ctx, capability("file:workspace/quay", subtree=True))
    for target in ("file:workspace/quay/../berth", "file:workspace/quay/NUL.txt",
                   "file:workspace/quay/manifest.txt:alt", "file:workspace/quay/inventory. "):
        assert execute(firewall, root, ctx, target)["code"] == "INVALID_RESOURCE"
    policy = copy.deepcopy(DEFAULT_POLICY)
    policy["roles"]["operator"] = [capability("file:workspace/beacon")]
    assert execute(Firewall(tmp_path, policy), root, ctx, "file:workspace/quay/tide")["code"] == "AUTHORITY_DRIFT"


def test_approval_denial_expiry_and_step_up(tmp_path):
    policy = {**DEFAULT_POLICY, "approval_ttl_ms": 3000}
    firewall = Firewall(tmp_path, policy)
    ctx = binding("observatory")
    target = "record:workspace/calibration"
    root = mint(firewall, ctx, capability(target, "write"))
    setup = {"text": "East telescope alignment at dusk"}
    pending = execute(firewall, root, ctx, target, "write", setup)
    assert pending["status"] == "approval_required"
    assert pending["assessment"]["code"] == "MODEL_NOT_CONFIGURED"
    assert firewall.decide_approval(pending["approval_id"], "approved", "duty_officer")["status"] == "approved"
    reassess = execute(firewall, root, ctx, target, "write", {"text": "West telescope"}, approval_id=pending["approval_id"])
    assert reassess["code"] == "STEP_UP_REQUIRED"
    time.sleep(max(0, pending["expires"] / 1000 - time.time()) + 0.02)
    assert execute(firewall, root, ctx, target, "write", setup, approval_id=pending["approval_id"])["code"] == "APPROVAL_EXPIRED"
    next_request = execute(firewall, root, ctx, target, "write", {"text": "Clean eyepiece reference"})
    assert firewall.decide_approval(next_request["approval_id"], "denied", "shift_lead")["status"] == "denied"
    assert execute(firewall, root, ctx, target, "write", {"text": "Clean eyepiece reference"})["code"] == "APPROVAL_DENIED"
    with firewall.state.connection() as db:
        assert db.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 0


def test_approval_is_single_use_and_file_hardlinks_are_rejected(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("permitting")
    file_name, record_name = "file:workspace/inspection.txt", "record:workspace/permits"
    root = mint(firewall, ctx, capability(record_name, "write"), capability(file_name))
    value = {"text": "Bridge span inspection recorded"}
    pending = execute(firewall, root, ctx, record_name, "write", value)
    firewall.decide_approval(pending["approval_id"], "approved", "engineer")
    write = execute(firewall, root, ctx, record_name, "write", value, approval_id=pending["approval_id"])
    assert write["status"] == "allowed"
    assert execute(firewall, root, ctx, record_name, "write", value,
                   approval_id=pending["approval_id"])["code"] == "APPROVAL_CONSUMED"
    (firewall.state.files / "workspace").mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("Protected records", encoding="utf-8")
    os.link(outside, firewall.state.files / "workspace/inspection.txt")
    pending_read = execute(firewall, root, ctx, file_name)
    firewall.decide_approval(pending_read["approval_id"], "approved", "custodian")
    assert execute(firewall, root, ctx, file_name, approval_id=pending_read["approval_id"])["code"] == "FILE_UNAVAILABLE"
    assert outside.read_text(encoding="utf-8") == "Protected records"
    target = firewall.state.files / "workspace/inspection.txt"
    target.unlink()
    target.write_text("Inspection completed", encoding="utf-8")
    result = execute(firewall, root, ctx, file_name, approval_id=pending_read["approval_id"])
    assert result["output"] == {"text": "Inspection completed"}


@pytest.mark.parametrize("change,code", [
    ("replace_line", "JSONL_AUDIT_MISMATCH"), ("drop_tail", "AUDIT_ENTRY_MISSING"),
    ("sqlite_body", "SQLITE_AUDIT_MISMATCH"), ("sqlite_tail", "JSONL_EXTRA_ENTRY"),
])
def test_audit_tamper_detected(tmp_path, change, code):
    firewall = Firewall(tmp_path)
    mint(firewall, binding("inventory"), capability("record:workspace/bronze"))
    state = firewall.state
    with state.connection() as db:
        assert state.inspect_audit(db)["entries"] == 2
    if change == "replace_line":
        state.journal.write_bytes(state.journal.read_bytes().replace(b'"event":"mint"', b'"event":"move"'))
    elif change == "drop_tail":
        state.journal.write_bytes(state.journal.read_bytes().splitlines(keepends=True)[0])
    else:
        with sqlite3.connect(state.database) as db:
            if change == "sqlite_tail":
                db.execute("DELETE FROM audit WHERE seq=2")
            else:
                body = json.loads(db.execute("SELECT entry FROM audit WHERE seq=2").fetchone()[0])
                body["data"]["policy"] = "modified"
                db.execute("UPDATE audit SET entry=? WHERE seq=2", (json.dumps(body),))
    with state.connection() as db:
        assert state.inspect_audit(db)["code"] == code
    assert firewall.rotate(0)["code"] == code
