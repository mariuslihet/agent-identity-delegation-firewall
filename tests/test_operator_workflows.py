import json
import threading

from aidfw.firewall import Firewall
from aidfw.inspection import approval_page
from aidfw.web import server_for
from test_firewall import binding, capability, execute, mint
from test_integration import api


OPERATOR = "queue_reviewer"
TARGET = "record:workspace/catalogue/item"


def pending_requests(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("catalogue")
    root = mint(firewall, owner, capability(TARGET, "write"), ttl_ms=240000)
    requests = [{"text": "Queue volume " + str(number)} for number in range(3)]
    approvals = [execute(firewall, root, owner, TARGET, "write", params)["approval_id"] for params in requests]
    return firewall, owner, root, requests, approvals


def test_operator_can_bulk_dismiss_only_selected_pending_requests(tmp_path):
    firewall, owner, root, requests, approvals = pending_requests(tmp_path)
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        path = "/api/approval/dismiss-bulk"
        request = {"approval_ids": approvals[:2], "reason": "Consolidate these duplicate jobs"}
        assert api(server, "POST", path, root["token"], request)[0] == 403
        assert api(server, "POST", path, root["token"], request | {"reason": "x" * 40000})[0] == 403
        duplicates = request | {"approval_ids": [approvals[0], approvals[0]]}
        assert json.loads(api(server, "POST", path, secret, duplicates)[1])["code"] == "INVALID_APPROVAL_SELECTION"
        status, payload, _ = api(server, "POST", path, secret, request)
        result = json.loads(payload)
        assert status == 200 and result["status"] == "dismissed" and result["approval_ids"] == approvals[:2]
        dismissed = json.loads(api(server, "GET", "/api/approvals?status=dismissed", secret)[1])["approvals"]
        assert {item["id"] for item in dismissed} == set(approvals[:2])
        assert all(item["integrity"] == "verified" and item["history"][-1]["group_id"] == result["group_id"]
                   and item["history"][-1]["reason"] == request["reason"] for item in dismissed)
        with firewall.state.transaction() as db:
            retained = approval_page(firewall, db, "pending", 2**63 - 1, 10)["approvals"]
            assert [item["id"] for item in retained] == [approvals[2]]
            receipt = db.execute(
                "SELECT entry FROM audit WHERE json_extract(entry,'$.event')='approval_bulk_dismissal' "
                "AND json_extract(entry,'$.data.group_id')=?", (result["group_id"],),
            ).fetchone()
            signed = json.loads(receipt["entry"])
            assert signed["signature"] and signed["data"]["approval_ids"] == approvals[:2]
            assert firewall.state.inspect_audit(db)["valid"]
        assert execute(firewall, root, owner, TARGET, "write", requests[0], approval_id=approvals[0])[
            "code"] == "APPROVAL_DISMISSED"
        assert execute(firewall, root, owner, TARGET, "write", requests[0])["status"] == "approval_required"
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_group_conflict_and_database_error_cannot_partially_dismiss_requests(tmp_path):
    firewall, _, _, _, approvals = pending_requests(tmp_path)
    assert firewall.decide_approval(approvals[1], "approved", OPERATOR)["status"] == "approved"
    conflict = firewall.dismiss_approvals(approvals[:2], OPERATOR, "Clean up the queue")
    assert conflict["code"] == "APPROVAL_NOT_PENDING" and conflict["blocked_approval_id"] == approvals[1]
    with firewall.state.connection() as db:
        db.execute("""CREATE TRIGGER stop_group BEFORE UPDATE OF status ON approvals
                      WHEN OLD.status='pending' AND NEW.status='dismissed' AND OLD.id=(
                          SELECT id FROM approvals ORDER BY rowid DESC LIMIT 1
                      )
                      BEGIN SELECT RAISE(ABORT,'test second dismissal failure'); END""")
    chosen = [approvals[0], approvals[2]]
    failed = firewall.dismiss_approvals(chosen, OPERATOR, "Clean up the queue")
    assert failed["code"] == "APPROVAL_GROUP_WRITE_FAILED"
    with firewall.state.transaction() as db:
        rows = approval_page(firewall, db, None, 2**63 - 1, 10)["approvals"]
        assert {row["id"]: row["status"] for row in rows} == dict(zip(approvals, ("pending", "approved", "pending")))
        assert all(row["integrity"] == "verified" for row in rows)
        assert db.execute("SELECT COUNT(*) FROM audit WHERE json_extract(entry,'$.event')='approval_dismissed'").fetchone()[0] == 0
    with firewall.state.connection() as db:
        db.execute("DROP TRIGGER stop_group")
    assert firewall.dismiss_approvals(chosen, OPERATOR, "Clean up the queue")["status"] == "dismissed"
