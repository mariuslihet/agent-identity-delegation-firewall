import json
import threading

from aidfw.firewall import Firewall
from aidfw.inspection import approval_page
from aidfw.state import new_id, now_ms
from aidfw.web import server_for
from test_firewall import binding, capability, execute, mint
from test_integration import api, cli


def test_subtree_hold_is_action_scoped_and_invalidates_only_matching_approvals(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("catalogue")
    target = "record:workspace/catalogue/item"
    sibling = "record:workspace/catalogues/item"
    params = {"text": "Reviewed catalogue entry"}
    root = mint(firewall, owner, capability("record:workspace", "write", subtree=True), capability(target))
    approval = execute(firewall, root, owner, target, "write", params)["approval_id"]
    unaffected = execute(firewall, root, owner, sibling, "write", params)["approval_id"]
    assert firewall.decide_approval(approval, "approved", "reviewer")["status"] == "approved"
    placed = cli(tmp_path, "resource-hold", "record:workspace/Catalogue", "--verb", "write",
                 "--subtree", "--reason", "Verify imported catalogue records")
    assert placed.returncode == 0
    hold = json.loads(placed.stdout)
    assert hold["resource"] == "record:workspace/catalogue"
    reopened = Firewall(tmp_path)
    blocked = execute(reopened, root, owner, target, "write", params, approval_id=approval)
    assert blocked["code"] == "RESOURCE_HELD" and blocked["hold_id"] == hold["hold_id"]
    preview = reopened.preview(owner["workflow"], owner["run"], root["identity"]["id"], target,
                               "write", params, "Editorial review")
    assert preview["code"] == "RESOURCE_HELD"
    assert execute(reopened, root, owner, target)["status"] == "approval_required"
    assert reopened.decide_approval(unaffected, "approved", "reviewer")["status"] == "approved"
    assert execute(reopened, root, owner, sibling, "write", params, approval_id=unaffected)["status"] == "allowed"
    with reopened.state.transaction() as db:
        held = approval_page(reopened, db, None, 2**63 - 1, 10, readiness="held")["approvals"]
        assert [row["id"] for row in held] == [approval]
    listing = cli(tmp_path, "resource-holds")
    assert [item["hold_id"] for item in json.loads(listing.stdout)["active"]] == [hold["hold_id"]]
    release = cli(tmp_path, "release-resource-hold", hold["hold_id"], "--reason", "Catalogue records verified")
    assert release.returncode == 0 and json.loads(release.stdout)["status"] == "released"
    assert execute(reopened, root, owner, target, "write", params, approval_id=approval)["code"] == "STEP_UP_REQUIRED"
    fresh = execute(reopened, root, owner, target, "write", params)
    assert fresh["status"] == "approval_required" and fresh["approval_id"] != approval and fresh["resource_hold_revision"] > 0
    assert reopened.decide_approval(fresh["approval_id"], "approved", "reviewer")["status"] == "approved"
    assert execute(reopened, root, owner, target, "write", params, approval_id=fresh["approval_id"])["status"] == "allowed"


def test_overlapping_holds_expire_independently_and_routes_require_operator_access(tmp_path, monkeypatch):
    firewall = Firewall(tmp_path)
    owner = binding("catalogue")
    target = "record:workspace/catalogue/item"
    root = mint(firewall, owner, capability(target, subtree=True), ttl_ms=240000)
    waiting = execute(firewall, root, owner, target)["approval_id"]
    clock = now_ms()
    monkeypatch.setattr("aidfw.firewall.now_ms", lambda: clock)
    monkeypatch.setattr("aidfw.web.now_ms", lambda: clock)
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        endpoint = "/api/resource-hold"
        request = {"target": target, "verb": None, "subtree": False, "duration_minutes": 1, "reason": "Recheck the intake"}
        assert api(server, "POST", endpoint, root["token"], request)[0] == 403
        assert json.loads(api(server, "POST", endpoint, secret, request | {"duration_minutes": True})[1])["code"] == "INVALID_LIMIT"
        assert json.loads(api(server, "POST", endpoint, secret, request | {"target": "tool:sha256", "subtree": True})[1])["code"] == "INVALID_HOLD_SCOPE"
        status, payload, _ = api(server, "POST", endpoint, secret, request)
        timed = json.loads(payload)
        assert status == 200 and timed["status"] == "held" and timed["expires"] == clock + 60000
        assert json.loads(api(server, "POST", endpoint, secret, request)[1])["code"] == "RESOURCE_HOLD_EXISTS"
        outer = json.loads(api(server, "POST", endpoint, secret, request | {
            "target": "record:workspace/catalogue", "subtree": True, "duration_minutes": None
        })[1])
        assert outer["status"] == "held"
        assert firewall.decide_approval(waiting, "approved", "reviewer")["code"] == "RESOURCE_HELD"
        release = {"reason": "Inspection complete", "hold_id": outer["hold_id"]}
        assert api(server, "POST", endpoint + "/release", root["token"], release)[0] == 403
        assert json.loads(api(server, "POST", endpoint + "/release", secret, release)[1])["status"] == "released"
        action = {"binding": owner, "nonce": new_id(), "target": target, "verb": "read", "params": {}, "intent": "Read catalogue"}
        status, denied, _ = api(server, "POST", "/api/agent/execute", root["token"], action)
        assert status == 403 and json.loads(denied)["hold_id"] == timed["hold_id"]
        child = action | {"nonce": new_id(), "target": target + "/attachment"}
        status, payload, _ = api(server, "POST", "/api/agent/execute", root["token"], child)
        assert status == 409 and json.loads(payload)["status"] == "approval_required"
        clock += 60000
        assert json.loads(api(server, "GET", "/api/runtime", secret)[1])["resource_holds"] == []
        assert firewall.decide_approval(waiting, "approved", "reviewer")["code"] == "STEP_UP_REQUIRED"
        assert json.loads(api(server, "POST", endpoint + "/release", secret, release | {
            "hold_id": timed["hold_id"]
        })[1])["code"] == "RESOURCE_HOLD_INACTIVE"
        status, payload, _ = api(server, "POST", "/api/agent/execute", root["token"], action | {"nonce": new_id()})
        assert status == 409 and json.loads(payload)["status"] == "approval_required"
        with firewall.state.transaction() as db:
            assert firewall.state.inspect_audit(db)["valid"]
    finally:
        server.shutdown()
        worker.join()
        server.server_close()
