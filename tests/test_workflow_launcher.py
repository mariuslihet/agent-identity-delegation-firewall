import json
import threading
from concurrent.futures import ThreadPoolExecutor

from aidfw.firewall import Firewall
from aidfw.policy import LOCAL_ENDPOINT
from aidfw.state import new_id
from aidfw.web import server_for
from test_firewall import execute
from test_integration import api


OPERATOR = "workflow_owner"


def profile():
    return {"workflow": "catalogue", "agent": "reader", "role": "worker", "ttl_ms": 180000,
            "grant": [{"resource": LOCAL_ENDPOINT, "action": "read"}]}


def test_operator_launches_distinct_scoped_runs_from_a_saved_template(tmp_path):
    firewall = Firewall(tmp_path)
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        def send(path, body):
            status, payload, _ = api(server, "POST", path, secret, body)
            assert status == 200
            return json.loads(payload)

        assert api(server, "GET", "/api/workflow/templates")[0] == 401
        save = {"template_id": "catalogue-reader", "expected_revision": 0, "profile": profile()}
        signed = send("/api/workflow/templates/save", save)
        assert signed["status"] == "saved"
        listed = json.loads(api(server, "GET", "/api/workflow/templates", secret)[1])
        selected = listed["templates"][0]
        assert selected["template_id"] == save["template_id"] and selected["revision"] > 0
        body = {"template_id": selected["template_id"], "revision": selected["revision"], "request_id": new_id()}
        started = send("/api/workflow/start", body)
        second = send("/api/workflow/start", body | {"request_id": new_id()})
        assert started["status"] == second["status"] == "issued"
        assert started["identity"]["run"] != second["identity"]["run"]
        assert started["identity"]["instance"] != second["identity"]["instance"]
        assert started["token"] != second["token"]
        assert started["identity"]["role"] == "worker"
        assert started["identity"]["ttl_ms"] == 180000
        assert started["template_revision"] == selected["revision"]
        replay = send("/api/workflow/start", body)
        assert replay["code"] == "WORKFLOW_ALREADY_STARTED" and replay["run"] == started["identity"]["run"]
        assert "token" not in replay
        assert api(server, "POST", "/api/workflow/start", started["token"], body)[0] == 403
        assert api(server, "POST", "/api/workflow/templates/save", started["token"], save)[0] == 403
        binding = {key: started["identity"][key] for key in ("workflow", "run", "agent", "instance", "session_id")}
        outside = execute(firewall, started, binding, "record:workspace/catalogue/item", "write", {"text": "No authority"})
        assert outside["code"] == "OUT_OF_SCOPE"
        read = execute(firewall, started, binding, LOCAL_ENDPOINT)
        assert read["status"] == "approval_required"
        assert send("/api/approval", {"id": read["approval_id"], "decision": "approved"})["status"] == "approved"
        used = execute(firewall, started, binding, LOCAL_ENDPOINT, approval_id=read["approval_id"])
        assert used["status"] == "allowed" and used["output"]["run"] == binding["run"]
        journal = firewall.state.journal.read_text(encoding="utf-8")
        assert started["token"] not in journal and second["token"] not in journal
        with firewall.state.transaction() as db:
            assert db.execute("SELECT COUNT(*) FROM workflow").fetchone()[0] == 2
            assert firewall.state.inspect_audit(db)["valid"]
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_template_revision_lockdown_and_concurrent_launch_replay(tmp_path):
    firewall = Firewall(tmp_path)
    template = "catalogue-reader"
    initial = profile()
    assert firewall.save_workflow_template(template, 0, initial, OPERATOR)["status"] == "saved"
    from aidfw.templates import template_for

    with firewall.state.transaction() as db:
        first = template_for(db, template)["revision"]
    assert firewall.save_workflow_template(template, first, initial | {"agent": "new_reader"}, OPERATOR)["status"] == "saved"
    assert firewall.launch_workflow(new_id(), OPERATOR, template_id=template, revision=first)["code"] == "TEMPLATE_CHANGED"
    with firewall.state.transaction() as db:
        latest = template_for(db, template)["revision"]
    assert firewall.set_workspace_lockdown(True, OPERATOR, "Review issuance")["status"] == "changed"
    assert firewall.launch_workflow(new_id(), OPERATOR, template_id=template, revision=latest)["code"] == "WORKSPACE_LOCKED"
    assert firewall.set_workspace_lockdown(False, OPERATOR, "Issuance reviewed")["status"] == "changed"
    request_id = new_id()
    ready = threading.Barrier(2)

    def launch():
        ready.wait(timeout=10)
        return firewall.launch_workflow(request_id, OPERATOR, template_id=template, revision=latest)

    with ThreadPoolExecutor(max_workers=2) as workers:
        tasks = [workers.submit(launch) for _ in range(2)]
        results = [task.result(timeout=30) for task in tasks]
    assert sorted(result["status"] for result in results) == ["denied", "issued"]
    issued = next(result for result in results if result["status"] == "issued")
    assert issued["identity"]["agent"] == "new_reader"
    assert next(result for result in results if result["status"] == "denied")["code"] == "WORKFLOW_ALREADY_STARTED"
    assert firewall.archive_workflow_template(template, first, OPERATOR)["code"] == "TEMPLATE_CHANGED"
    assert firewall.archive_workflow_template(template, latest, OPERATOR)["status"] == "archived"
    with firewall.state.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM workflow").fetchone()[0] == 1
        archived = template_for(db, template)["revision"]
    assert firewall.launch_workflow(new_id(), OPERATOR, template_id=template, revision=archived)["code"] == "TEMPLATE_INACTIVE"
    ungranted = initial | {"grant": [{"resource": "tool:sha256", "action": "execute"}]}
    assert firewall.launch_workflow(new_id(), OPERATOR, profile=ungranted)["code"] == "AUTHORITY_DRIFT"
