import json
import threading
from concurrent.futures import ThreadPoolExecutor

from aidfw.firewall import Firewall
from aidfw.inspection import approval_page, workflow_report
from aidfw.records import current_record
from aidfw.state import new_id
from aidfw.web import server_for
from test_firewall import binding, capability, execute, mint
from test_integration import api, cli
from test_permission_controls import LowRiskAssessment
from test_record_recovery import issue_writer, write


ALPHA = "record:workspace/catalogue/alpha"
BETA = "record:workspace/catalogue/beta"
OPERATOR = "batch_reviewer"


def proposal():
    return [{"target": ALPHA, "verb": "write", "params": {"text": "Updated alpha"}},
            {"target": BETA, "verb": "write", "params": {"text": "Updated beta"}}]


def setup_batch(tmp_path, beta_verb="write"):
    firewall = Firewall(tmp_path)
    owner = binding("catalogue_batch")
    root = mint(firewall, owner, capability(ALPHA, "write"), capability(BETA, beta_verb), ttl_ms=240000)
    return firewall, owner, root


def batch(firewall, owner, root, actions, approval=None):
    return firewall.batch(root["token"], owner, new_id(), actions, "Set the catalogue records", approval)


def test_http_batch_binds_all_changes_consumes_once_and_accounts_for_each_call(tmp_path):
    firewall, owner, root = setup_batch(tmp_path, "delete")
    other_owner, editor = issue_writer(firewall, BETA)
    original = write(firewall, editor, other_owner, BETA, "Old beta")
    assert firewall.set_workflow_budget(owner["workflow"], owner["run"], 2, OPERATOR, "Limit the update to two records")[
        "status"] == "changed"
    actions = [proposal()[0], {"target": BETA, "verb": "delete", "params": {}}]
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        def call(items=actions, approval=None):
            body = {"binding": owner, "nonce": new_id(), "actions": items, "intent": "Set the catalogue records"}
            if approval:
                body["approval_id"] = approval
            status, payload, _ = api(server, "POST", "/api/agent/batch", root["token"], body)
            return status, json.loads(payload)

        assert call([actions[0], {"target": ALPHA.upper().replace("RECORD:", "record:"), "verb": "write",
                                  "params": {"text": "Repeated"}}])[1]["code"] == "BATCH_DUPLICATE_RESOURCE"
        status, pending = call()
        assert status == 409 and pending["status"] == "approval_required" and "changes" not in pending
        assert "Updated alpha" not in json.dumps(pending)
        approval = pending["approval_id"]
        assert call()[1]["approval_id"] == approval
        with firewall.state.transaction() as db:
            assert current_record(db, ALPHA)["revision"] == 0 and current_record(db, BETA)["revision"] == original
        reviewed = json.loads(api(server, "GET", "/api/approvals?kind=batch&readiness=ready", secret)[1])["approvals"]
        assert [row["id"] for row in reviewed] == [approval] and reviewed[0]["integrity"] == "verified"
        approval_request = {"id": approval, "decision": "approved"}
        assert api(server, "POST", "/api/approval", root["token"], approval_request)[0] == 403
        assert json.loads(api(server, "POST", "/api/approval", secret, approval_request)[1])["status"] == "approved"
        altered = [actions[0] | {"params": {"text": "Different alpha text"}}, actions[1]]
        assert call(altered, approval)[1]["code"] == "STEP_UP_REQUIRED"
        assert call(list(reversed(actions)), approval)[1]["code"] == "STEP_UP_REQUIRED"
        assert execute(firewall, root, owner, ALPHA, "write", actions[0]["params"], approval_id=approval)[
            "code"] == "STEP_UP_REQUIRED"

        start = threading.Barrier(2)

        def race():
            start.wait(timeout=10)
            return call(approval=approval)

        with ThreadPoolExecutor(max_workers=2) as workers:
            tasks = [workers.submit(race) for _ in range(2)]
            outcomes = dict(task.result(timeout=30) for task in tasks)
        assert sorted(outcomes) == [200, 403]
        assert outcomes[403]["code"] in {"APPROVAL_CONSUMED", "WORKFLOW_BUDGET_EXHAUSTED"}
        assert len(outcomes[200]["changes"]) == 2
        with firewall.state.transaction() as db:
            report = workflow_report(db, owner["workflow"], owner["run"])
            assert report["budget"] == {"limit": 2, "used": 2} and len(report["tool_calls"]) == 2
            assert current_record(db, ALPHA)["content"] == "Updated alpha" and current_record(db, BETA)["deleted"]
            used = approval_page(firewall, db, "consumed", 2**63 - 1, 10, kind="batch")["approvals"]
            assert used[0]["integrity"] == "verified"
        assert execute(firewall, root, owner, ALPHA, "write", {"text": "Third change"})[
            "code"] == "WORKFLOW_BUDGET_EXHAUSTED"
        assert "Updated alpha" not in firewall.state.journal.read_text(encoding="utf-8")
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_batch_rolls_back_first_write_and_keeps_approval_after_database_failure(tmp_path):
    firewall, owner, root = setup_batch(tmp_path)
    actions = proposal()
    approval = batch(firewall, owner, root, actions)["approval_id"]
    assert firewall.decide_approval(approval, "approved", OPERATOR)["status"] == "approved"
    with firewall.state.connection() as db:
        db.execute("""CREATE TRIGGER stop_batch BEFORE INSERT ON records
                      WHEN NEW.resource='record:workspace/catalogue/beta'
                      BEGIN SELECT RAISE(ABORT,'test second write failure'); END""")
    assert batch(firewall, owner, root, actions, approval)["code"] == "BATCH_WRITE_FAILED"
    with firewall.state.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM record_versions").fetchone()[0] == 0
        report = approval_page(firewall, db, "approved", 2**63 - 1, 10, kind="batch")
        assert report["approvals"][0]["id"] == approval and report["approvals"][0]["review_state"] == "ready"
    with firewall.state.connection() as db:
        db.execute("DROP TRIGGER stop_batch")
    recovered = batch(firewall, owner, root, actions, approval)
    assert recovered["status"] == "allowed" and len(recovered["changes"]) == 2
    assert batch(firewall, owner, root, actions, approval)["code"] == "APPROVAL_CONSUMED"
    with firewall.state.transaction() as db:
        assert firewall.state.inspect_audit(db)["valid"]


def test_stale_batch_review_and_mid_batch_checkpoints(tmp_path):
    firewall, owner, root = setup_batch(tmp_path)
    alpha_owner, alpha_editor = issue_writer(firewall, ALPHA)
    original_alpha = write(firewall, alpha_editor, alpha_owner, ALPHA, "Old alpha")
    editor_owner, editor = issue_writer(firewall, BETA)
    write(firewall, editor, editor_owner, BETA, "Old beta")
    pending = batch(firewall, owner, root, proposal())["approval_id"]
    newer = write(firewall, editor, editor_owner, BETA, "Concurrent beta")
    assert firewall.decide_approval(pending, "approved", OPERATOR)["code"] == "STEP_UP_REQUIRED"
    assert batch(firewall, owner, root, proposal(), pending)["code"] == "STEP_UP_REQUIRED"
    with firewall.state.transaction() as db:
        assert current_record(db, ALPHA)["revision"] == original_alpha and current_record(db, BETA)["revision"] == newer
    cli_plan = cli(tmp_path, "batch", "-", data={"token": root["token"], "binding": owner, "nonce": new_id(),
                   "actions": proposal(), "intent": "Set the catalogue records"})
    assert cli_plan.returncode == 3
    fresh = json.loads(cli_plan.stdout)["approval_id"]
    hold = firewall.create_resource_hold(BETA, "write", False, None, OPERATOR, "Hold the updated beta")
    assert firewall.decide_approval(fresh, "approved", OPERATOR)["code"] == "RESOURCE_HELD"
    firewall.release_resource_hold(hold["hold_id"], OPERATOR, "Beta reviewed")
    fresh = batch(firewall, owner, root, proposal())["approval_id"]
    restriction = firewall.restrict_identity(root["identity"]["id"], OPERATOR, "Review writes from the batch identity",
                                            target=BETA, verb="write", operation="execute")
    assert firewall.decide_approval(fresh, "approved", OPERATOR)["code"] == "PERMISSION_RESTRICTED"
    assert batch(firewall, owner, root, proposal())["code"] == "PERMISSION_RESTRICTED"
    assert firewall.release_permission_control("identity_restriction", restriction["control_id"], OPERATOR,
                                               "Batch identity reviewed")["status"] == "released"
    fresh = batch(firewall, owner, root, proposal())["approval_id"]
    assert firewall.decide_approval(fresh, "approved", OPERATOR)["status"] == "approved"
    result = batch(firewall, owner, root, proposal(), fresh)
    assert result["status"] == "allowed"
    mid = firewall.prepare_recovery(OPERATOR, "Review the state before the batch commit",
                                    checkpoint=result["changes"][0]["revision"], targets=[ALPHA, BETA])
    assert [item["source_revision"] for item in mid["items"]] == [original_alpha, newer]
    with firewall.state.transaction() as db:
        receipt = db.execute(
            "SELECT seq FROM audit WHERE json_extract(entry,'$.data.batch_id')=? "
            "AND json_extract(entry,'$.event')='batch'", (result["batch_id"],),
        ).fetchone()["seq"]
    committed = firewall.prepare_recovery(OPERATOR, "Review committed state", checkpoint=receipt, targets=[ALPHA, BETA])
    assert [item["source_revision"] for item in committed["items"]] == [change["revision"] for change in result["changes"]]


def test_one_unauthorized_item_prevents_staging_and_budget_is_checked_at_review(tmp_path):
    firewall, owner, root = setup_batch(tmp_path)
    firewall.model = LowRiskAssessment()
    actions = proposal()
    blocked = batch(firewall, owner, root, [actions[0], actions[1] | {"target": "record:workspace/outside"}])
    assert blocked["code"] == "OUT_OF_SCOPE"
    with firewall.state.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM approvals").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 0
    request = batch(firewall, owner, root, actions)
    assert request["status"] == "approval_required" and request["tier"] == "medium"
    pending = request["approval_id"]
    firewall.set_workflow_budget(owner["workflow"], owner["run"], 1, OPERATOR, "Reserve one call only")
    refused = firewall.decide_approval(pending, "approved", OPERATOR)
    assert refused["code"] == "WORKFLOW_BUDGET_EXHAUSTED" and refused["requested"] == 2
    assert batch(firewall, owner, root, actions)["code"] == "WORKFLOW_BUDGET_EXHAUSTED"
