import json
import threading

from aidfw.firewall import Firewall
from aidfw.web import server_for
from test_firewall import binding, capability, hop, mint
from test_integration import api


def test_policy_preview_checks_real_lineage_without_side_effects(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("document_review")
    target = "record:workspace/catalogue"
    root = mint(firewall, owner, capability(target, "write", max_bytes=40))
    child, child_ctx = hop(firewall, root["token"], owner, "registrar", capability(target, "write", max_bytes=25))
    request = {
        "workflow": child_ctx["workflow"], "run": child_ctx["run"], "identity_id": child["identity"]["id"],
        "target": target, "verb": "write", "params": {"text": "Updated index"}, "intent": "Update the catalogue index",
    }
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        before = firewall.state.journal.read_bytes()
        tables = ("nonces", "approvals", "records", "assessments")
        with firewall.state.connection() as db:
            baseline = {table: db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in tables}
        assert api(server, "POST", "/api/policy/preview", child["token"], request)[0] == 403
        _, payload, _ = api(server, "POST", "/api/policy/preview", secret, request)
        allowed = json.loads(payload)
        assert allowed["status"] == "approval_expected" and allowed["minimum_tier"] == "high"
        assert allowed["rule_tier"] == "medium" and allowed["model_evidence"] == "fallback"
        assert [node["id"] for node in allowed["lineage"]] == [root["identity"]["id"], child["identity"]["id"]]
        assert json.loads(api(server, "POST", "/api/policy/preview", secret, request | {"untrusted": True})[1])["code"] == "UNTRUSTED_ACTION"
        over_limit = request | {"params": {"text": "This catalogue operation exceeds twenty-five bytes"}}
        assert json.loads(api(server, "POST", "/api/policy/preview", secret, over_limit)[1])["code"] == "OUT_OF_SCOPE"
        mismatch = request | {"identity_id": root["identity"]["id"], "run": "another_run"}
        assert json.loads(api(server, "POST", "/api/policy/preview", secret, mismatch)[1])["code"] == "IDENTITY_UNAVAILABLE"
        assert firewall.state.journal.read_bytes() == before
        with firewall.state.connection() as db:
            assert {table: db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in tables} == baseline
        firewall.set_workflow_state(owner["workflow"], owner["run"], "paused", "reviewer", "Check proposed write")
        assert json.loads(api(server, "POST", "/api/policy/preview", secret, request)[1])["code"] == "WORKFLOW_PAUSED"
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_workflow_comparison_reports_exact_capability_deltas(tmp_path):
    firewall = Firewall(tmp_path)
    left = binding("baseline")
    right = binding("candidate")
    common = capability("record:workspace/catalogue")
    old = capability("record:workspace/catalogue/drafts", "read", subtree=True)
    new = capability("record:workspace/catalogue/drafts/approved", "read", max_bytes=2048)
    root = mint(firewall, left, common, old)
    mint(firewall, right, common, new)
    firewall.set_workflow_state(right["workflow"], right["run"], "paused", "reviewer", "Verify narrowed access")
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        query = f"left_workflow={left['workflow']}&left_run={left['run']}&right_workflow={right['workflow']}&right_run={right['run']}"
        route = "/api/workflow/compare?" + query
        assert api(server, "GET", route, root["token"])[0] == 401
        status, payload, _ = api(server, "GET", route, secret)
        report = json.loads(payload)
        assert status == 200 and report["baseline"]["state"] == "active" and report["candidate"]["state"] == "paused"
        assert report["scope_delta"]["unchanged"] == 1
        assert report["scope_delta"]["removed"][0]["resource"] == old["resource"]
        assert report["scope_delta"]["added"][0]["max_bytes"] == 2048
        assert api(server, "GET", route.replace(right["workflow"], left["workflow"]).replace(right["run"], left["run"]), secret)[0] == 409
    finally:
        server.shutdown()
        worker.join()
        server.server_close()
