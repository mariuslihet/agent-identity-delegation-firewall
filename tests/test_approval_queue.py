import json
import threading
from concurrent.futures import ThreadPoolExecutor

from aidfw.firewall import DEFAULT_POLICY, Firewall
from aidfw.policy import LOCAL_ENDPOINT
from aidfw.state import new_id
from aidfw.web import server_for
from test_firewall import binding, capability, execute, hop, mint
from test_integration import api, cli


def test_queue_limits_preserve_deduplication_and_apply_at_both_scopes(tmp_path):
    firewall = Firewall(tmp_path, DEFAULT_POLICY | {
        "max_pending_approvals_per_identity": 1, "max_pending_approvals_per_run": 2,
    })
    owner = binding("archive")
    grant = capability("record:workspace/archive", subtree=True)
    root = mint(firewall, owner, grant)
    first, first_context = hop(firewall, root["token"], owner, "archivist", grant)
    second, second_context = hop(firewall, root["token"], owner, "cataloguer", grant)
    target = "record:workspace/archive/book"
    initial = execute(firewall, root, owner, target)
    assert initial["status"] == "approval_required"
    assert execute(firewall, root, owner, target)["approval_id"] == initial["approval_id"]
    blocked = execute(firewall, root, owner, "record:workspace/archive/other")
    assert blocked["code"] == "APPROVAL_QUEUE_LIMIT" and blocked["queue_scope"] == "identity"
    assert execute(firewall, first, first_context, target)["status"] == "approval_required"
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        body = {"binding": second_context, "nonce": new_id(), "target": target, "verb": "read",
                "params": {}, "intent": "Check the catalogue"}
        status, response, _ = api(server, "POST", "/api/agent/execute", second["token"], body)
        limited = json.loads(response)
        assert status == 429 and limited["queue_scope"] == "run" and limited["pending"] == limited["limit"] == 2
        dismissal = {"approval_id": initial["approval_id"], "reason": "Another operator is handling this request"}
        assert api(server, "POST", "/api/approval/dismiss", root["token"], dismissal)[0] == 403
        status, response, _ = api(server, "POST", "/api/approval/dismiss", secret, dismissal)
        assert status == 200 and json.loads(response)["status"] == "dismissed"
        assert execute(firewall, root, owner, target, approval_id=initial["approval_id"])["code"] == "APPROVAL_DISMISSED"
        listed = json.loads(api(server, "GET", "/api/approvals?status=dismissed", secret)[1])["approvals"]
        assert [row["integrity"] for row in listed] == ["verified"]
        assert listed[0]["history"][-1]["reason"] == dismissal["reason"]
        assert api(server, "POST", "/api/agent/execute", second["token"], body | {"nonce": new_id()})[0] == 409
        isolated = binding(owner["workflow"])
        isolated_root = mint(firewall, isolated, grant)
        assert execute(firewall, isolated_root, isolated, target)["status"] == "approval_required"
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_agent_can_cancel_only_its_own_pending_request_through_api_and_cli(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("catalogue")
    target = LOCAL_ENDPOINT
    grant = capability(target)
    root = mint(firewall, owner, grant)
    child, child_context = hop(firewall, root["token"], owner, "clerk", grant)
    pending = execute(firewall, root, owner, target)["approval_id"]
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        endpoint = "/api/agent/cancel-approval"
        reason = "The job no longer requires this record"
        body = {"approval_id": pending, "binding": child_context, "nonce": new_id(), "reason": reason}
        status, response, _ = api(server, "POST", endpoint, child["token"], body)
        assert status == 403 and json.loads(response)["code"] == "APPROVAL_NOT_CANCELLABLE"
        correct = body | {"binding": owner, "nonce": new_id()}
        status, response, _ = api(server, "POST", endpoint, root["token"], correct)
        result = json.loads(response)
        assert status == 200 and result["status"] == "cancelled" and result["identity_id"] == root["identity"]["id"]
        assert json.loads(api(server, "POST", endpoint, root["token"], correct)[1])["code"] == "REPLAY"
        assert execute(firewall, root, owner, target, approval_id=pending)["code"] == "APPROVAL_CANCELLED"
        report = json.loads(api(server, "GET", "/api/approvals?status=cancelled", secret)[1])["approvals"][0]
        assert report["integrity"] == "verified" and report["operator"] is None
        assert report["history"][-1]["identity_id"] == root["identity"]["id"] and report["history"][-1]["reason"] == reason
        fresh = execute(firewall, root, owner, target)["approval_id"]
        assert fresh != pending
        new_call = correct | {"approval_id": fresh, "nonce": new_id(), "token": root["token"]}
        cancelled = cli(tmp_path, "cancel-approval", "-", data=new_call)
        assert cancelled.returncode == 0 and json.loads(cancelled.stdout)["status"] == "cancelled"
        reopened = execute(firewall, root, owner, target)["approval_id"]
        assert firewall.decide_approval(reopened, "approved", "reviewer")["status"] == "approved"
        request = correct | {"approval_id": reopened, "nonce": new_id()}
        assert json.loads(api(server, "POST", endpoint, root["token"], request)[1])["code"] == "APPROVAL_NOT_CANCELLABLE"
        assert execute(firewall, root, owner, target, approval_id=reopened)["status"] == "allowed"
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_parallel_requests_cannot_overfill_pending_capacity(tmp_path):
    firewall = Firewall(tmp_path, DEFAULT_POLICY | {"max_pending_approvals_per_run": 1})
    owner = binding("intake")
    targets = ["record:workspace/intake/" + item for item in ("first", "second", "third")]
    root = mint(firewall, owner, capability("record:workspace/intake", subtree=True))
    with ThreadPoolExecutor(max_workers=3) as executor:
        results = list(executor.map(lambda target: execute(firewall, root, owner, target), targets))
    assert [item["status"] for item in results].count("approval_required") == 1
    assert [item.get("code") for item in results].count("APPROVAL_QUEUE_LIMIT") == 2
