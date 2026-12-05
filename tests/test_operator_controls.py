import json
import threading
from concurrent.futures import ThreadPoolExecutor

from aidfw.firewall import Firewall
from aidfw.inspection import approval_page, workflow_report
from aidfw.web import server_for
from test_firewall import binding, capability, execute, hop, mint
from test_integration import api, cli


def test_lockdown_is_persistent_and_resume_invalidates_prior_approvals(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("publications")
    target = "record:workspace/publications/catalogue"
    grant = capability(target, "write")
    root = mint(firewall, owner, grant)
    params = {"text": "Release the catalogue"}
    approved_id = execute(firewall, root, owner, target, "write", params)["approval_id"]
    waiting_id = execute(firewall, root, owner, target, "write", {"text": "Release revised catalogue"})["approval_id"]
    assert firewall.decide_approval(approved_id, "approved", "reviewer")["status"] == "approved"
    result = cli(tmp_path, "workspace-lockdown", "lock", "--reason", "Review external intake")
    assert result.returncode == 0 and json.loads(result.stdout)["enabled"] is True
    reopened = Firewall(tmp_path)
    assert reopened.mint(binding("other"), "operator", [grant], 60000)["code"] == "WORKSPACE_LOCKED"
    assert hop(reopened, root["token"], owner, "editor", grant)[0]["code"] == "WORKSPACE_LOCKED"
    assert execute(reopened, root, owner, target, "write", params, approval_id=approved_id)["code"] == "WORKSPACE_LOCKED"
    assert reopened.decide_approval(waiting_id, "approved", "reviewer")["code"] == "WORKSPACE_LOCKED"
    with reopened.state.transaction() as db:
        rows = approval_page(reopened, db, None, 2**63 - 1, 10, readiness="locked")["approvals"]
        assert {row["id"] for row in rows} == {approved_id, waiting_id}
        assert db.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 0
    assert reopened.set_workspace_lockdown(False, "reviewer", "Intake review complete")["status"] == "changed"
    assert execute(reopened, root, owner, target, "write", params, approval_id=approved_id)["code"] == "STEP_UP_REQUIRED"
    assert reopened.decide_approval(waiting_id, "approved", "reviewer")["code"] == "STEP_UP_REQUIRED"
    fresh_id = execute(reopened, root, owner, target, "write", params)["approval_id"]
    assert fresh_id != approved_id
    assert reopened.decide_approval(fresh_id, "approved", "reviewer")["status"] == "approved"
    assert execute(reopened, root, owner, target, "write", params, approval_id=fresh_id)["status"] == "allowed"


def test_tool_budget_serializes_parallel_calls_and_preserves_usage(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("checks")
    target = "tool:sha256"
    root = mint(firewall, owner, capability(target, "execute"))
    budget = firewall.set_workflow_budget(owner["workflow"], owner["run"], 1, "reviewer", "One checksum per run")
    assert budget["used"] == 0
    requests = [{"text": "Shipment record " + str(number)} for number in range(2)]
    approvals = []
    for params in requests:
        result = execute(firewall, root, owner, target, "execute", params)
        assert result["status"] == "approval_required"
        selected = result["approval_id"]
        assert firewall.decide_approval(selected, "approved", "reviewer")["status"] == "approved"
        approvals.append(selected)

    def invoke(index):
        return execute(firewall, root, owner, target, "execute", requests[index], approval_id=approvals[index])

    with ThreadPoolExecutor(max_workers=2) as workers:
        outcomes = list(workers.map(invoke, range(2)))
    assert sorted(result["status"] for result in outcomes) == ["allowed", "denied"]
    denied = next(index for index, result in enumerate(outcomes) if result["status"] == "denied")
    assert outcomes[denied]["code"] == "WORKFLOW_BUDGET_EXHAUSTED"
    reopened = Firewall(tmp_path)
    preview = reopened.preview(owner["workflow"], owner["run"], root["identity"]["id"], target,
                               "execute", requests[denied], "Verify an archived checksum")
    assert preview["code"] == "WORKFLOW_BUDGET_EXHAUSTED"
    with reopened.state.transaction() as db:
        assert workflow_report(db, owner["workflow"], owner["run"])["budget"] == {"used": 1, "limit": 1}
        assert db.execute("SELECT status FROM approvals WHERE id=?", (approvals[denied],)).fetchone()[0] == "approved"
    other_owner = binding("checks")
    other = mint(reopened, other_owner, capability(target, "execute"))
    assert execute(reopened, other, other_owner, target, "execute", requests[denied])["status"] == "approval_required"
    result = cli(tmp_path, "workflow-budget", owner["workflow"], owner["run"], "--reason", "Remove trial limit")
    assert result.returncode == 0 and json.loads(result.stdout)["limit"] is None
    assert invoke(denied)["status"] == "allowed"
    with reopened.state.transaction() as db:
        assert workflow_report(db, owner["workflow"], owner["run"])["budget"] == {"used": 2, "limit": None}


def test_operator_routes_and_signed_approval_withdrawal(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("inventory")
    target, params = "record:workspace/inventory/desks", {"text": "Catalogue desks"}
    root = mint(firewall, owner, capability(target, "write"))
    initial = execute(firewall, root, owner, target, "write", params)["approval_id"]
    assert firewall.decide_approval(initial, "approved", "reviewer")["status"] == "approved"
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        withdraw = {"approval_id": initial, "reason": "Recheck the inventory total"}
        budget = {"workflow": owner["workflow"], "run": owner["run"], "limit": True, "reason": "Test input"}
        lockdown = {"enabled": "true", "reason": "Test input"}
        for endpoint, body in (("/api/approval/withdraw", withdraw), ("/api/workflow/budget", budget),
                               ("/api/workspace/lockdown", lockdown)):
            assert api(server, "POST", endpoint, root["token"], body)[0] == 403
        assert json.loads(api(server, "POST", "/api/workflow/budget", secret, budget)[1])["code"] == "INVALID_WORKFLOW_BUDGET"
        assert json.loads(api(server, "POST", "/api/workspace/lockdown", secret, lockdown)[1])["code"] == "INVALID_LOCKDOWN_STATE"
        status, body, _ = api(server, "POST", "/api/approval/withdraw", secret, withdraw)
        assert status == 200 and json.loads(body)["status"] == "withdrawn"
        assert json.loads(api(server, "POST", "/api/approval/withdraw", secret, withdraw)[1])["code"] == "APPROVAL_NOT_WITHDRAWABLE"
        rows = json.loads(api(server, "GET", "/api/approvals?status=withdrawn", secret)[1])["approvals"]
        assert len(rows) == 1 and rows[0]["integrity"] == "verified"
        assert rows[0]["history"][-1]["reason"] == withdraw["reason"]
        assert rows[0]["operator"] == firewall.state.local_operator()
        assert execute(firewall, root, owner, target, "write", params, approval_id=initial)["code"] == "APPROVAL_WITHDRAWN"
        fresh = execute(firewall, root, owner, target, "write", params)["approval_id"]
        assert fresh != initial
        assert firewall.withdraw_approval(fresh, "reviewer", "Still pending")["code"] == "APPROVAL_NOT_WITHDRAWABLE"
        assert firewall.decide_approval(fresh, "approved", "reviewer")["status"] == "approved"
        assert execute(firewall, root, owner, target, "write", params, approval_id=fresh)["status"] == "allowed"
        assert firewall.withdraw_approval(fresh, "reviewer", "Already consumed")["code"] == "APPROVAL_NOT_WITHDRAWABLE"
    finally:
        server.shutdown()
        worker.join()
        server.server_close()
