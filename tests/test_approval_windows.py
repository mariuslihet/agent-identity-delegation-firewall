import json
import threading

from aidfw import firewall as gateway
from aidfw.firewall import Firewall
from aidfw.policy import LOCAL_ENDPOINT
from aidfw.state import new_id, now_ms
from aidfw.web import server_for
from test_delegation_approvals import delegate, request
from test_firewall import binding, capability, execute, mint
from test_integration import api


OPERATOR = "window_reviewer"


def test_scheduled_approval_and_private_status_work_through_http(tmp_path, monkeypatch):
    tick = [now_ms()]
    monkeypatch.setattr("aidfw.firewall.now_ms", lambda: tick[0])
    monkeypatch.setattr("aidfw.inspection.now_ms", lambda: tick[0])
    owner, stranger = binding("archive"), binding("other")
    firewall = Firewall(tmp_path)
    root = mint(firewall, owner, capability(LOCAL_ENDPOINT))
    outsider = mint(firewall, stranger, capability(LOCAL_ENDPOINT))
    approval = execute(firewall, root, owner, LOCAL_ENDPOINT)["approval_id"]
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        def poll(token, context, nonce=None):
            payload = {"approval_id": approval, "binding": context, "nonce": nonce or new_id()}
            return api(server, "POST", "/api/agent/approval-status", token, payload)[:2]

        assert json.loads(poll(root["token"], owner)[1])["approval_status"] == "pending"
        assert json.loads(poll(outsider["token"], stranger)[1])["code"] == "APPROVAL_NOT_FOUND"
        decision = {"id": approval, "decision": "approved", "delay_ms": 2000, "execution_window_ms": 3000}
        assert api(server, "POST", "/api/approval", root["token"], decision)[0] == 403
        assert json.loads(api(server, "POST", "/api/approval", secret, decision | {"delay_ms": True})[1])[
            "code"] == "INVALID_APPROVAL_WINDOW"
        response = json.loads(api(server, "POST", "/api/approval", secret, decision)[1])
        assert response["status"] == "approved"
        assert response["usable_from"] == tick[0] + 2000 and response["usable_until"] == tick[0] + 5000
        queued = json.loads(api(server, "GET", "/api/approvals?readiness=scheduled", secret)[1])
        assert queued["approvals"][0]["id"] == approval
        nonce = new_id()
        observed = json.loads(poll(root["token"], owner, nonce)[1])
        assert observed["usable_from"] == response["usable_from"] and observed["approval_status"] == "approved"
        assert json.loads(poll(root["token"], owner, nonce)[1])["code"] == "REPLAY"
        assert execute(firewall, root, owner, LOCAL_ENDPOINT, approval_id=approval)["code"] == "APPROVAL_NOT_YET_ACTIVE"
        tick[0] = response["usable_from"]
        restarted = Firewall(tmp_path)
        assert execute(restarted, root, owner, LOCAL_ENDPOINT, approval_id=approval)["status"] == "allowed"
        assert json.loads(poll(root["token"], owner)[1])["approval_status"] == "consumed"
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_expired_delegation_window_issues_no_child(tmp_path, monkeypatch):
    tick = [now_ms()]
    monkeypatch.setattr("aidfw.firewall.now_ms", lambda: tick[0])
    firewall = Firewall(tmp_path)
    owner = binding("archive")
    grant = [capability("record:workspace/catalogue", subtree=True)]
    root = mint(firewall, owner, *grant)
    assert firewall.create_step_up_rule("record:workspace/catalogue", OPERATOR, "Review inherited access",
                                       operation="delegate", subtree=True)["status"] == "enabled"
    proposed = request(owner, grant)
    approval = delegate(firewall, root, proposed)["approval_id"]
    decision = firewall.decide_approval(approval, "approved", OPERATOR, execution_window_ms=1000)
    tick[0] = decision["usable_until"]
    assert delegate(firewall, root, proposed, approval_id=approval)["code"] == "APPROVAL_EXPIRED"
    with firewall.state.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM identities").fetchone()[0] == 1
        assert db.execute("SELECT status FROM approvals").fetchone()[0] == "expired"
        assert firewall.state.inspect_audit(db)["valid"]


def test_batch_rolls_back_if_window_closes_during_writes(tmp_path, monkeypatch):
    tick = [now_ms()]
    monkeypatch.setattr("aidfw.firewall.now_ms", lambda: tick[0])
    firewall = Firewall(tmp_path)
    owner = binding("archive")
    targets = ["record:workspace/catalogue/one", "record:workspace/catalogue/two"]
    root = mint(firewall, owner, *(capability(target, "write") for target in targets))
    operations = [{"target": target, "verb": "write", "params": {"text": "Updated"}} for target in targets]

    def batch(approval_id=None):
        return firewall.batch(root["token"], owner, new_id(), operations, "Update catalogue", approval_id)

    approval = batch()["approval_id"]
    decision = firewall.decide_approval(approval, "approved", OPERATOR, execution_window_ms=1000)
    save_record = gateway.save_record

    def write_and_advance(*args):
        revision = save_record(*args)
        tick[0] = decision["usable_until"]
        return revision

    monkeypatch.setattr(gateway, "save_record", write_and_advance)
    assert batch(approval)["code"] == "APPROVAL_EXPIRED"
    with firewall.state.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM record_versions").fetchone()[0] == 0
    assert firewall.approval_status(root["token"], owner, new_id(), approval)["approval_status"] == "expired"
