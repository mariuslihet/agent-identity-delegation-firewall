import copy
import hashlib
import json
import os
import sqlite3
import subprocess
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest

from aidfw.firewall import DEFAULT_POLICY, Firewall
from aidfw.inspection import signed_approval_history, workflow_report
from aidfw.policy import LOCAL_ENDPOINT, Scope, impact, scope_diff
from aidfw.state import new_id

from test_firewall import binding, capability, execute, hop, mint


def verify_approval(firewall, pending, operator="records_steward"):
    assert pending["status"] == "approval_required", pending
    result = firewall.decide_approval(pending["approval_id"], "approved", operator)
    assert result["status"] == "approved", result
    return pending["approval_id"]


def test_uuid_sessions_and_terminal_tool_ledger(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("freight")
    tool = capability("tool:sha256", "execute")
    root = mint(firewall, ctx, tool)
    child, child_context = hop(firewall, root["token"], ctx, "manifest_clerk", tool, role="operator")
    assert child["delegation"] == {
        "hop_id": child["attempt"], "parent_id": root["identity"]["id"], "child_id": child["identity"]["id"],
        "granted_scopes": child["identity"]["scopes"],
    }
    ids = {node["identity"][field] for node in (root, child) for field in ("id", "session_id")}
    assert len(ids) == 4 and all(uuid.UUID(value).version == 4 for value in ids)
    mismatch = execute(firewall, child, child_context | {"session_id": root["identity"]["session_id"]},
                       tool["resource"], "execute", {"text": "Inbound cabinet seal list"})
    assert mismatch["code"] == "SESSION_MISMATCH"
    payload = {"text": "Freight receipt F-943 for two steel cabinets"}
    active_context = child_context | {"session_id": child["identity"]["session_id"]}
    pending = execute(firewall, child, active_context, tool["resource"], "execute", payload)
    approval = verify_approval(firewall, pending, "freight_manager")
    result = execute(firewall, child, active_context, tool["resource"], "execute", payload, approval_id=approval)
    assert result["output"]["sha256"] == hashlib.sha256(payload["text"].encode()).hexdigest()
    assert result["tool_call"]["attempt_id"] == result["attempt"]
    with firewall.state.transaction() as db:
        ledger = workflow_report(db, ctx["workflow"], ctx["run"])
        assert ledger["tool_calls"] == [result["tool_call"]]
        assert ledger["identities"][1]["parent"] == root["identity"]["id"]
        trail = signed_approval_history(db, approval)
        assert [event["status"] for event in trail] == ["approval_required", "approved", "allowed"]


def test_local_endpoint_is_exact_and_bound_to_the_run(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("wetlands")
    expected = capability(LOCAL_ENDPOINT)
    root = mint(firewall, ctx, expected)
    assert firewall.mint(binding("quarry"), "operator", [capability(LOCAL_ENDPOINT, subtree=True)], 90000)["code"] == "INVALID_SCOPE"
    assert execute(firewall, root, ctx, "endpoint:local/workflow/other")["code"] == "UNKNOWN_TOOL_ACTION"
    assert execute(firewall, root, ctx, LOCAL_ENDPOINT, params={"run": "foreign"})["code"] == "INVALID_PARAMETERS"
    pending = execute(firewall, root, ctx, LOCAL_ENDPOINT, params={"max_bytes": 64})
    approval = verify_approval(firewall, pending)
    assert execute(firewall, root, ctx, LOCAL_ENDPOINT, params={"max_bytes": 64}, approval_id=approval)["code"] == "OUTPUT_LIMIT"
    pending = execute(firewall, root, ctx, LOCAL_ENDPOINT)
    approval = verify_approval(firewall, pending)
    result = execute(firewall, root, ctx, LOCAL_ENDPOINT, approval_id=approval)
    assert result["output"] == {"workflow": ctx["workflow"], "run": ctx["run"], "identities": 1, "capabilities": 1}


def test_exact_scope_diff_preserves_attenuation_details():
    broad = Scope("record:workspace/mill", "read", True, 900)
    exact = Scope("record:workspace/mill/gearbox", "read", False, 120)
    retained = Scope("record:workspace/mill/bearings", "write", False, 200)
    result = scope_diff([broad, retained], [retained, exact])
    assert result == {
        "added": [exact.json()], "removed": [broad.json()], "unchanged": [retained.json()],
        "narrowed": [{"parent": broad.json(), "child": exact.json()}],
    }


@pytest.mark.parametrize(("resource", "verb", "tier"), [
    ("file:workspace/blueprint", "read", "low"),
    ("record:workspace/boiler", "write", "medium"),
    ("record:workspace/restricted/roster", "read", "high"),
    ("tool:sha256", "execute", "high"),
    ("record:workspace/private/payroll", "write", "critical"),
    ("record:workspace/reservations", "delete", "critical"),
])
def test_deterministic_risk_ladder(resource, verb, tier):
    assert impact(resource, verb) == tier


def test_custom_capability_pair_cannot_accumulate_across_siblings(tmp_path):
    policy = copy.deepcopy(DEFAULT_POLICY)
    policy["blocked_combinations"] += [["local_endpoint_read", "sensitive_read"]]
    firewall = Firewall(tmp_path, policy)
    ctx = binding("waterworks")
    root = mint(firewall, ctx, capability(LOCAL_ENDPOINT), capability("record:workspace/waterworks", subtree=True))
    sibling, _ = hop(firewall, root["token"], ctx, "service_observer", capability(LOCAL_ENDPOINT))
    assert sibling["status"] == "issued"
    blocked, _ = hop(firewall, root["token"], ctx, "records_examiner", capability("record:workspace/waterworks/restricted/lab"))
    assert blocked["code"] == "DANGEROUS_CAPABILITY_PAIR"
    assert blocked["blocked_combinations"] == [["local_endpoint_read", "sensitive_read"]]


def test_capability_and_identity_limits_are_independent(tmp_path):
    cap_policy = {**DEFAULT_POLICY, "max_workflow_capabilities": 2}
    firewall = Firewall(tmp_path / "capabilities", cap_policy)
    ctx = binding("public_works")
    root = mint(firewall, ctx, capability("record:workspace/public_works", subtree=True))
    assert hop(firewall, root["token"], ctx, "surveyor", capability("record:workspace/public_works/culvert"))[0]["status"] == "issued"
    capped, _ = hop(firewall, root["token"], ctx, "draftsperson", capability("record:workspace/public_works/footbridge"))
    assert capped["code"] == "ACCUMULATION_LIMIT" and capped["capability_count"] == 3
    firewall = Firewall(tmp_path / "identities", {**DEFAULT_POLICY, "max_run_identities": 2})
    ctx = binding("maintainers")
    grant = capability("record:workspace/reservoir")
    root = mint(firewall, ctx, grant)
    assert hop(firewall, root["token"], ctx, "mechanic", grant)[0]["status"] == "issued"
    assert hop(firewall, root["token"], ctx, "inspector", grant)[0]["code"] == "IDENTITY_LIMIT"


def test_nonce_and_approval_are_single_use_across_real_concurrent_connections(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("invoice_intake")
    grant = capability("record:workspace/batch-042", "write")
    root = mint(firewall, ctx, grant)
    payload = {"text": "Invoice batch 042 reconciled against the paper ledger"}
    pending = execute(firewall, root, ctx, grant["resource"], "write", payload)
    approval = verify_approval(firewall, pending)
    start = threading.Barrier(2)
    nonce = new_id()

    def worker():
        start.wait(timeout=10)
        return execute(firewall, root, ctx, grant["resource"], "write", payload, approval_id=approval, nonce=nonce)

    with ThreadPoolExecutor(max_workers=2) as pool:
        tasks = [pool.submit(worker) for _ in range(2)]
        results = [task.result(timeout=30) for task in tasks]
    assert {result.get("code", result["status"]) for result in results} == {"allowed", "REPLAY"}
    assert execute(firewall, root, ctx, grant["resource"], "write", payload, approval_id=approval)["code"] == "APPROVAL_CONSUMED"
    with firewall.state.connection() as db:
        assert db.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM approval_history WHERE status='consumed'").fetchone()[0] == 1


def test_signed_history_prevents_replay_revocation_and_provenance_row_rollback(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("reading_room")
    target = "record:workspace/loans"
    root = mint(firewall, ctx, capability(target, "write"))
    nonce = new_id()
    assert execute(firewall, root, ctx, target, "write", {"text": "Returned atlases"},
                   nonce=nonce, untrusted=True)["code"] == "UNTRUSTED_ACTION"
    with sqlite3.connect(firewall.state.database) as db:
        db.execute("DELETE FROM nonces")
        db.execute("DELETE FROM metadata WHERE name LIKE 'untrusted:%'")
    assert execute(firewall, root, ctx, target, "write", {"text": "Returned atlases"}, nonce=nonce)["code"] == "REPLAY"
    assert execute(firewall, root, ctx, target, "write", {"text": "Restored folio checkout"})["code"] == "UNTRUSTED_ACTION"
    firewall.revoke(root["identity"]["id"])
    with sqlite3.connect(firewall.state.database) as db:
        db.execute("UPDATE identities SET revoked=NULL")
    assert execute(firewall, root, ctx, target, "write", {"text": "Rebound atlas scan"})["code"] == "TOKEN_REVOKED"


def test_unsigned_ancestor_edit_is_rejected(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("building_permits")
    grant = capability("record:workspace/council", subtree=True)
    root = mint(firewall, ctx, grant)
    child, child_ctx = hop(firewall, root["token"], ctx, "municipal_reader", capability("record:workspace/council/hearing"))
    changed = {**root["identity"], "agent": "unverified_officer"}
    from aidfw.policy import canonical

    with sqlite3.connect(firewall.state.database) as db:
        db.execute("UPDATE identities SET claims=? WHERE id=?", (canonical(changed), root["identity"]["id"]))
    assert execute(firewall, child, child_ctx, "record:workspace/council/hearing")["code"] == "IDENTITY_INTEGRITY"


def test_unsigned_sqlite_approval_cannot_authorize_write(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("equipment_service")
    target = "record:workspace/renewal"
    root = mint(firewall, ctx, capability(target, "write"))
    payload = {"text": "Pressure relief valve changed on the turbine feed"}
    pending = execute(firewall, root, ctx, target, "write", payload)
    with sqlite3.connect(firewall.state.database) as db:
        db.execute("UPDATE approvals SET status='approved',operator='unverified' WHERE id=?", (pending["approval_id"],))
    result = execute(firewall, root, ctx, target, "write", payload, approval_id=pending["approval_id"])
    assert result["code"] == "APPROVAL_INTEGRITY"
    with firewall.state.connection() as db:
        assert not db.execute("SELECT 1 FROM records").fetchone()


def test_older_valid_approval_signature_cannot_roll_back_consumption(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("document_returns")
    target = "record:workspace/checkin-desk"
    root = mint(firewall, ctx, capability(target, "write"))
    payload = {"text": "Registers returned to the municipal reference desk"}
    approval = verify_approval(firewall, execute(firewall, root, ctx, target, "write", payload))
    with firewall.state.connection() as db:
        row = dict(db.execute("SELECT * FROM approvals WHERE id=?", (approval,)).fetchone())
        proof = dict(db.execute("SELECT * FROM approval_proofs WHERE id=?", (approval,)).fetchone())
    assert execute(firewall, root, ctx, target, "write", payload, approval_id=approval)["status"] == "allowed"
    with sqlite3.connect(firewall.state.database) as db:
        db.execute("UPDATE approvals SET status=:status WHERE id=:id", row)
        db.execute("UPDATE approval_proofs SET key_id=:key_id, signature=:signature WHERE id=:id", proof)
    assert execute(firewall, root, ctx, target, "write", payload, approval_id=approval)["code"] == "APPROVAL_INTEGRITY"


def test_legacy_approval_uses_signed_audit_as_migration_evidence(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("timber_archive")
    target = "record:workspace/stairwell"
    root = mint(firewall, ctx, capability(target, "write"))
    payload = {"text": "Stair stringer replacement scheduled for bay four"}
    pending = execute(firewall, root, ctx, target, "write", payload)
    approved_id = verify_approval(firewall, pending)
    with sqlite3.connect(firewall.state.database) as db:
        db.execute("DELETE FROM approval_proofs WHERE id=?", (approved_id,))
    result = execute(firewall, root, ctx, target, "write", payload, approval_id=approved_id)
    assert result["status"] == "allowed", result


def test_approval_cannot_overwrite_a_record_revised_since_review(tmp_path):
    firewall = Firewall(tmp_path)
    target = "record:workspace/loading-bay"
    first, second = binding("yards"), binding("receiving")
    one = mint(firewall, first, capability(target, "write"))
    two = mint(firewall, second, capability(target, "write"))
    opening = {"text": "Bay cleared at 06:20"}
    override = {"text": "Bay closed for resurfacing"}
    a = verify_approval(firewall, execute(firewall, one, first, target, "write", opening), "yard_supervisor")
    b = verify_approval(firewall, execute(firewall, two, second, target, "write", override), "receiving_supervisor")
    assert execute(firewall, two, second, target, "write", override, approval_id=b)["status"] == "allowed"
    assert execute(firewall, one, first, target, "write", opening, approval_id=a)["code"] == "STEP_UP_REQUIRED"
    with firewall.state.connection() as db:
        assert db.execute("SELECT value FROM records WHERE resource=?", (target,)).fetchone()[0] == override["text"]


def test_real_critical_delete_preserves_the_record_until_authorized(tmp_path):
    firewall = Firewall(tmp_path)
    ctx = binding("tram_register")
    target = "record:workspace/decommissioned-car"
    root = mint(firewall, ctx, capability(target, "write"), capability(target, "delete"))
    payload = {"text": "Tram car 52 returned to the South Depot"}
    write = verify_approval(firewall, execute(firewall, root, ctx, target, "write", payload))
    assert execute(firewall, root, ctx, target, "write", payload, approval_id=write)["status"] == "allowed"
    removal = execute(firewall, root, ctx, target, "delete")
    assert removal["status"] == "approval_required" and removal["tier"] == "critical"
    with firewall.state.connection() as db:
        assert db.execute("SELECT value FROM records WHERE resource=?", (target,)).fetchone()[0] == payload["text"]
    approval = verify_approval(firewall, removal, "depot_supervisor")
    assert execute(firewall, root, ctx, target, "delete", approval_id=approval)["output"] == {"deleted": True}
    with firewall.state.connection() as db:
        assert db.execute("SELECT value FROM records WHERE resource=?", (target,)).fetchone() is None


def test_file_directory_reparse_point_cannot_escape_pinned_root(tmp_path):
    firewall = Firewall(tmp_path / "state")
    ctx = binding("survey_maps")
    outside = tmp_path / "building_drawings"
    outside.mkdir()
    (outside / "vault.txt").write_text("Exterior survey drawings for block G", encoding="utf-8")
    workspace = firewall.state.files / "workspace"
    workspace.mkdir()
    portal = workspace / "maps"
    if os.name == "nt":
        created = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(portal), str(outside)],
                                 capture_output=True, text=True, timeout=15)
        assert created.returncode == 0, created.stderr
    else:
        portal.symlink_to(outside, target_is_directory=True)
    target = "file:workspace/maps/vault.txt"
    root = mint(firewall, ctx, capability("file:workspace/maps", subtree=True))
    approval = verify_approval(firewall, execute(firewall, root, ctx, target), "survey_coordinator")
    result = execute(firewall, root, ctx, target, approval_id=approval)
    assert result["code"] == "FILE_UNAVAILABLE" and "output" not in result
    assert (outside / "vault.txt").read_text(encoding="utf-8") == "Exterior survey drawings for block G"


def test_checkpoint_and_partial_committed_export(tmp_path):
    firewall = Firewall(tmp_path)
    state = firewall.state
    with state.transaction(check_audit=False) as db:
        checkpoint = state.inspect_audit(db)
        state.append(db, "operator_observation", {"reason": "Park gate hinge inspection recorded"})
        encoded = db.execute("SELECT entry FROM audit WHERE seq=2").fetchone()[0].encode("ascii")
    with state.journal.open("ab") as stream:
        stream.write(encoded[:35])
    with state.transaction(check_audit=False) as db:
        assert state.inspect_audit(db)["code"] == "JSONL_AUDIT_MISMATCH"
    with state.transaction() as db:
        last_report = state.inspect_audit(db, anchor=checkpoint)
        assert last_report["entries"] == 2
        bad = {**checkpoint, "head": "f" * 64}
        assert state.inspect_audit(db, anchor=bad)["code"] == "AUDIT_CHECKPOINT_MISMATCH"
    assert json.loads(state.journal.read_bytes().splitlines()[-1])["event"] == "operator_observation"
    original_prefix = state.journal.read_bytes().splitlines(keepends=True)[0]
    with state.transaction(check_audit=False) as db:
        db.execute("DELETE FROM audit WHERE seq=2")
        db.execute("UPDATE metadata SET value='1' WHERE name='exported'")
    state.journal.write_bytes(original_prefix)
    with state.transaction(check_audit=False) as db:
        assert state.inspect_audit(db)["valid"]
        assert state.inspect_audit(db, anchor=last_report)["code"] == "AUDIT_CHECKPOINT_MISMATCH"
