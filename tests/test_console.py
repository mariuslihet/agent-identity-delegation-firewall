import json
import threading

from aidfw.firewall import Firewall
from aidfw.policy import digest
from aidfw.state import now_ms
from aidfw.web import server_for
from test_firewall import binding, capability, execute, hop, mint
from test_integration import api, cli


def test_operator_link_persists_and_can_be_rotated_without_restart(tmp_path):
    firewall = Firewall(tmp_path)
    server, secret = server_for(firewall)
    firewall.state.dashboard_port(server.server_port)
    other, saved = server_for(Firewall(tmp_path))
    other.server_close()
    assert saved == secret
    separate, isolated = server_for(Firewall(tmp_path / "separate-workspace"))
    separate.server_close()
    assert isolated != secret
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        link = cli(tmp_path, "access-link")
        assert link.returncode == 0 and link.stdout.strip() == f"http://127.0.0.1:{server.server_port}/#{secret}"
        assert api(server, "GET", "/api/overview", secret)[0] == 200
        operator = firewall.state.local_operator()
        rotated = cli(tmp_path, "access-link", "--rotate")
        assert rotated.returncode == 0
        replacement = rotated.stdout.strip().split("#")[1]
        assert replacement != secret
        assert api(server, "GET", "/api/overview", secret)[0] == 401
        status, response, _ = api(server, "GET", "/api/overview", replacement)
        assert status == 200 and json.loads(response)["operator"]["id"] == operator
        assert replacement.encode() not in firewall.state.journal.read_bytes()
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_console_directory_filters_pagination_and_runtime_separation(tmp_path):
    firewall = Firewall(tmp_path)
    north = binding("NorthArchive")
    south = binding("SouthArchive")
    root = mint(firewall, north, capability("record:workspace/catalogue"))
    mint(firewall, south, capability("record:workspace/ledger"))
    firewall.set_workflow_state(north["workflow"], north["run"], "paused", "archivist", "Review intake")
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        status, payload, _ = api(server, "GET", "/api/workflows?state=paused&search=north", secret)
        result = json.loads(payload)
        assert status == 200 and [(row["workflow"], row["identities"]) for row in result["runs"]] == [("NorthArchive", 1)]
        _, payload, _ = api(server, "GET", "/api/workflows?limit=1", secret)
        first = json.loads(payload)
        _, payload, _ = api(server, "GET", f"/api/workflows?limit=1&before={first['next_before']}", secret)
        assert json.loads(payload)["runs"][0]["run"] == north["run"]
        assert api(server, "GET", "/api/runtime", root["token"])[0] == 401
        assert api(server, "POST", "/api/runtime/probe", root["token"], {})[0] == 403
        _, payload, _ = api(server, "GET", "/api/runtime", secret)
        runtime = json.loads(payload)
        assert runtime["model"] is None and runtime["keys"][0]["retire_at"] is None
        assert "public" not in runtime["keys"][0] and runtime["policy"]["roles"]["operator"]
        assert api(server, "POST", "/api/runtime/probe", secret, {"prompt": "unauthorized input"})[0] == 400
        _, payload, _ = api(server, "POST", "/api/runtime/probe", secret, {})
        assert json.loads(payload)["code"] == "MODEL_NOT_CONFIGURED"
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_console_revocation_requires_confirmation_and_preserves_audit_filters(tmp_path):
    firewall = Firewall(tmp_path)
    parent = binding("conservation")
    target = "record:workspace/catalogue"
    grant = capability(target)
    root = mint(firewall, parent, grant)
    child, child_binding = hop(firewall, root["token"], parent, "restorer", grant)
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        body = {"token_id": root["identity"]["id"], "operator": "desk_lead", "reason": "End conservation shift"}
        status, payload, _ = api(server, "POST", "/api/identity/revoke", secret, body | {"confirmation": "different"})
        assert status == 200 and json.loads(payload)["code"] == "REVOCATION_CONFIRMATION"
        confirmed = body | {"confirmation": body["token_id"]}
        assert api(server, "POST", "/api/identity/revoke", root["token"], confirmed)[0] == 403
        _, payload, _ = api(server, "POST", "/api/identity/revoke", secret, confirmed)
        assert json.loads(payload)["status"] == "revoked"
        assert execute(firewall, child, child_binding, target)["code"] == "TOKEN_REVOKED"
        status, payload, _ = api(server, "GET", "/api/audit?event=execute&status=denied&search=conservation", secret)
        selected = json.loads(payload)["events"]
        assert status == 200 and len(selected) == 1 and selected[0]["data"]["code"] == "TOKEN_REVOKED"
        _, payload, _ = api(server, "GET", "/api/audit?event=revoke&status=revoked", secret)
        revoked = json.loads(payload)["events"]
        assert revoked[0]["data"]["operator"] == body["operator"] and revoked[0]["data"]["reason"] == body["reason"]
        assert root["token"].encode() not in payload
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_console_assigns_a_stable_operator_and_applies_it_to_actions(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("street_register")
    resource = "record:workspace/mapping"
    root = mint(firewall, owner, capability(resource, "write"))
    pending = execute(firewall, root, owner, resource, "write", {"text": "Updated street map register"})
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        assert api(server, "GET", "/api/overview")[0] == 401
        _, payload, _ = api(server, "GET", "/api/overview", secret)
        operator = json.loads(payload)["operator"]["id"]
        assert operator.startswith("op-") and len(operator) == 19
        assert Firewall(tmp_path).state.local_operator() == operator
        assert json.loads(cli(tmp_path, "operator-id").stdout)["operator_id"] == operator
        _, payload, _ = api(server, "POST", "/api/approval", secret, {"id": pending["approval_id"], "decision": "approved"})
        approved = json.loads(payload)
        assert approved["status"] == "approved" and approved["operator"] == operator
        _, payload, _ = api(server, "POST", "/api/workflow/control", secret, {
            "workflow": owner["workflow"], "run": owner["run"], "state": "paused", "reason": "Verify mapping revision",
        })
        assert json.loads(payload)["operator"] == operator
        identity = root["identity"]["id"]
        _, payload, _ = api(server, "POST", "/api/identity/revoke", secret, {
            "token_id": identity, "confirmation": identity, "reason": "Return mapping access to the operator",
        })
        assert json.loads(payload)["operator"] == operator
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_workflow_notes_date_filters_and_signed_evidence(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("document_index")
    root = mint(firewall, owner, capability("record:workspace/index"))
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        workflow, run = owner["workflow"], owner["run"]
        note = {"workflow": workflow, "run": run, "note": "Cross-checked the handwritten accession cards"}
        query = "workflow=" + workflow + "&run=" + run
        evidence_route = "/api/workflow/evidence?" + query
        assert api(server, "GET", evidence_route, root["token"])[0] == 401
        assert api(server, "POST", "/api/workflow/note", root["token"], note)[0] == 403
        response, payload, _ = api(server, "POST", "/api/workflow/note", secret, note)
        assert response == 200 and json.loads(payload)["status"] == "recorded"
        _, payload, _ = api(server, "GET", "/api/workflow?" + query, secret)
        item = json.loads(payload)["notes"][0]
        assert item["note"] == note["note"] and item["operator"] == firewall.state.local_operator()
        at = item["at"]
        _, payload, _ = api(server, "GET", f"/api/audit?event=workflow_note&search=handwritten&since={at}&until={at + 1}", secret)
        assert [event["seq"] for event in json.loads(payload)["events"]] == [item["seq"]]
        _, payload, _ = api(server, "GET", f"/api/audit?event=workflow_note&until={at}", secret)
        assert not json.loads(payload)["events"]
        assert api(server, "GET", f"/api/audit?since={at}&until={at}", secret)[0] == 400
        response, payload, _ = api(server, "GET", evidence_route, secret)
        assert response == 200 and root["token"].encode() not in payload
        evidence_path = tmp_path / "evidence.json"
        evidence_path.write_bytes(payload)
        assert json.loads(payload)["payload"]["workflow"]["notes"] == [item]
        exported = cli(tmp_path, "workflow-evidence", workflow, run)
        assert exported.returncode == 0 and json.loads(exported.stdout)["payload"]["workflow"]["notes"] == [item]
        # A later key rotation extends the ledger while preserving verification of the signed export.
        firewall.rotate(0)
        good = cli(tmp_path, "evidence-verify", str(evidence_path))
        assert good.returncode == 0 and json.loads(good.stdout)["valid"]
        changed = json.loads(payload)
        changed["payload"]["workflow"]["notes"][0]["note"] = "Edited after export"
        evidence_path.write_text(json.dumps(changed), encoding="utf-8")
        bad = cli(tmp_path, "evidence-verify", str(evidence_path))
        assert bad.returncode == 2 and json.loads(bad.stdout)["code"] == "EVIDENCE_SIGNATURE_INVALID"
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_watchlist_and_approval_triage_filters(tmp_path):
    firewall = Firewall(tmp_path)
    subjects = {}
    for name in ("ready_run", "paused_run", "stale_run"):
        owner = binding(name)
        target = f"record:workspace/secrets/{name}"
        root = mint(firewall, owner, capability(target, "write"))
        approval = execute(firewall, root, owner, target, "write", {"text": "Independent review of " + name})
        assert approval["tier"] == "critical"
        subjects[name] = (owner, root, approval)
    for name in ("paused_run", "stale_run"):
        owner, _, _ = subjects[name]
        firewall.set_workflow_state(name, owner["run"], "paused", "reviewer", "Check the supporting record")
    owner, _, _ = subjects["stale_run"]
    firewall.set_workflow_state("stale_run", owner["run"], "active", "reviewer", "Require a new approval")
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        owner, root, _ = subjects["paused_run"]
        request = {"workflow": owner["workflow"], "run": owner["run"], "watched": True}
        assert api(server, "POST", "/api/workflow/watch", root["token"], request)[0] == 403
        _, payload, _ = api(server, "POST", "/api/workflow/watch", secret, request)
        assert json.loads(payload)["status"] == "changed"
        _, payload, _ = api(server, "POST", "/api/workflow/watch", secret, request)
        assert json.loads(payload)["status"] == "unchanged"
        report_url = f"/api/workflow?workflow={owner['workflow']}&run={owner['run']}"
        _, payload, _ = api(server, "GET", report_url, secret)
        assert json.loads(payload)["watched"] is True
        _, payload, _ = api(server, "GET", "/api/workflows?watched=1", secret)
        assert [item["run"] for item in json.loads(payload)["runs"]] == [owner["run"]]
        with Firewall(tmp_path).state.connection() as db:
            assert db.execute("SELECT COUNT(*) FROM workflow_watch").fetchone()[0] == 1
        for name, readiness in (("ready_run", "ready"), ("paused_run", "paused"), ("stale_run", "stale")):
            endpoint = f"/api/approvals?status=pending&tier=critical&readiness={readiness}&limit=1"
            status, payload, _ = api(server, "GET", endpoint, secret)
            page = json.loads(payload)
            assert status == 200 and page["next_before"] is None
            assert [item["id"] for item in page["approvals"]] == [subjects[name][2]["approval_id"]]
        _, payload, _ = api(server, "GET", "/api/approvals?workflow=stale_run&tier=high", secret)
        assert not json.loads(payload)["approvals"]
        _, payload, _ = api(server, "GET", "/api/approvals?workflow=stale_run&tier=critical", secret)
        assert json.loads(payload)["approvals"][0]["id"] == subjects["stale_run"][2]["approval_id"]
        _, payload, _ = api(server, "POST", "/api/workflow/watch", secret, request | {"watched": False})
        assert json.loads(payload)["watched"] is False
        _, payload, _ = api(server, "GET", "/api/workflows?watched=1", secret)
        assert not json.loads(payload)["runs"]
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_agent_search_deadline_operator_metrics_and_policy_export(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("document_review", agent="records_clerk")
    other = binding("inventory", agent="stock_clerk")
    target = "record:workspace/secrets/document_review"
    root = mint(firewall, owner, capability(target, "write"), ttl_ms=240000)
    mint(firewall, other, capability("record:workspace/inventory"))
    approval = execute(firewall, root, owner, target, "write", {"text": "Release the reviewed document"})
    assert approval["status"] == "approval_required"
    for operator in ("review_lead", "review_lead_backup"):
        firewall.add_workflow_note(owner["workflow"], owner["run"], operator, "Review complete")
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        def get(path):
            status, payload, _ = api(server, "GET", path, secret)
            assert status == 200
            return json.loads(payload)

        for search in ("RECORDS_CLERK", root["identity"]["id"]):
            assert [run["run"] for run in get(f"/api/workflows?search={search}")["runs"]] == [owner["run"]]
        assert not get("/api/approvals?due=1")["approvals"]
        due = get("/api/approvals?due=5&readiness=ready")["approvals"]
        assert [item["id"] for item in due] == [approval["approval_id"]]
        assert not get("/api/approvals?due=5&status=approved")["approvals"]
        assert api(server, "GET", "/api/approvals?due=2", secret)[0] == 400

        events = get("/api/audit?event=workflow_note&operator=review_lead&search=complete")["events"]
        assert [event["data"]["operator"] for event in events] == ["review_lead"]

        recent = get("/api/telemetry?window=24h")
        week = get("/api/telemetry?window=7d")
        all_time = get("/api/telemetry?window=all")
        assert all_time["since"] is None and 0 < week["since"] < recent["since"]
        assert recent["metrics"]["decisions"] == all_time["metrics"]["decisions"]
        assert sum(recent["metrics"]["decisions"].values()) == 1
        assert api(server, "GET", "/api/telemetry?window=yesterday", secret)[0] == 400
        for endpoint in ("/api/policy/export", "/api/telemetry"):
            assert api(server, "GET", endpoint, root["token"])[0] == 401
        export = get("/api/policy/export")
        assert export["policy_id"] == firewall.policy_id == digest(export["policy"])
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_scoped_audit_and_permalinks_isolate_same_name_runs(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("document_review")
    other = binding(owner["workflow"])
    target = "record:workspace/secrets/document_review"
    root = mint(firewall, owner, capability(target, "write"))
    mint(firewall, other, capability(target, "write"))
    approval = execute(firewall, root, owner, target, "write", {"text": "Release the reviewed document"})
    assert firewall.decide_approval(approval["approval_id"], "denied", "reviewer")["status"] == "denied"
    firewall.add_workflow_note(owner["workflow"], owner["run"], "reviewer", "First run")
    firewall.add_workflow_note(other["workflow"], other["run"], "reviewer", "Second run")
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        scope = f"/api/audit?workflow={owner['workflow']}&run={owner['run']}"
        status, payload, _ = api(server, "GET", scope + "&limit=1", secret)
        first = json.loads(payload)
        assert status == 200 and first["events"][0]["data"]["note"] == "First run"
        status, payload, _ = api(server, "GET", scope + f"&before={first['next_before']}", secret)
        rest = json.loads(payload)["events"]
        assert status == 200 and any(entry["event"] == "approval_decision" for entry in rest)
        assert not any(entry["data"].get("note") == "Second run" for entry in rest)
        sequence = first["events"][0]["seq"]
        endpoint = f"/api/audit/event?sequence={sequence}"
        assert api(server, "GET", endpoint, root["token"])[0] == 401
        status, payload, _ = api(server, "GET", endpoint, secret)
        assert status == 200 and json.loads(payload) == first["events"][0]
        assert api(server, "GET", "/api/audit/event?sequence=99999", secret)[0] == 404
        assert api(server, "GET", "/api/audit?workflow=document_review", secret)[0] == 409
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_verify_workflow_evidence_in_dashboard_api(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("publication")
    root = mint(firewall, owner, capability("record:workspace/publication"))
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        path = f"/api/workflow/evidence?workflow={owner['workflow']}&run={owner['run']}"
        status, payload, _ = api(server, "GET", path, secret)
        assert status == 200
        evidence = json.loads(payload)
        endpoint = "/api/workflow/evidence/verify"
        assert api(server, "POST", endpoint, root["token"], evidence)[0] == 403
        firewall.rotate(0)
        status, payload, _ = api(server, "POST", endpoint, secret, evidence)
        verified = json.loads(payload)
        assert status == 200 and verified["valid"] and verified["run"] == owner["run"]
        assert verified["entries"] == evidence["payload"]["checkpoint"]["entries"]
        evidence["payload"]["workflow"]["run"] = "altered"
        status, payload, _ = api(server, "POST", endpoint, secret, evidence)
        assert status == 200 and json.loads(payload) == {"valid": False, "code": "EVIDENCE_SIGNATURE_INVALID"}
        evidence["key_id"] = "unknown"
        assert json.loads(api(server, "POST", endpoint, secret, evidence)[1])["code"] == "EVIDENCE_KEY_UNKNOWN"
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_telemetry_comparison_counts_two_disjoint_periods(tmp_path, monkeypatch):
    day = 86400000
    clock = now_ms()
    with monkeypatch.context() as historical:
        historical.setattr("aidfw.state.now_ms", lambda: clock - day)
        historical.setattr("aidfw.firewall.now_ms", lambda: clock - day)
        firewall = Firewall(tmp_path)
        owner = binding("publication")
        target = "record:workspace/secrets/publication"
        root = mint(firewall, owner, capability(target, "write"))
        approval = execute(firewall, root, owner, target, "write", {"text": "Reviewed in the preceding period"})
        assert firewall.decide_approval(approval["approval_id"], "denied", "reviewer")["status"] == "denied"
    # Put the observation time one millisecond past the split so the old event falls in the preceding period.
    monkeypatch.setattr("aidfw.web.now_ms", lambda: clock + 1)
    owner = binding("publication")
    root = mint(firewall, owner, capability(target, "write"))
    assert execute(firewall, root, owner, target, "write", {"text": "Review in the current period"})["status"] == "approval_required"
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        path = "/api/telemetry?window=24h&compare=1"
        status, payload, _ = api(server, "GET", path, secret)
        report = json.loads(payload)
        assert status == 200 and report["previous"]["since"] == clock + 1 - 2 * day
        assert report["previous"]["until"] == report["since"] == clock + 1 - day
        for metrics in (report["metrics"], report["previous"]["metrics"]):
            assert metrics["depths"] == {"0": 1}
            assert sum(metrics["decisions"].values()) == 1
        assert not report["metrics"]["latencies"]
        assert report["previous"]["metrics"]["latencies"] == {"Under 5 s": 1}
        assert api(server, "GET", "/api/telemetry?window=all&compare=1", secret)[0] == 400
    finally:
        server.shutdown()
        worker.join()
        server.server_close()
