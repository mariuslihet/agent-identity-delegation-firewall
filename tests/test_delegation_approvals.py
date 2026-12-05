import json
import threading
from concurrent.futures import ThreadPoolExecutor

from aidfw.firewall import DEFAULT_POLICY, Firewall
from aidfw.policy import LOCAL_ENDPOINT
from aidfw.state import new_id, now_ms
from aidfw.web import server_for
from test_firewall import binding, capability, execute, mint
from test_integration import api, cli


OPERATOR = "delegation_reviewer"
AREA = "record:workspace/catalogue"
EXACT = AREA + "/item"


def request(owner, grant):
    return {"binding": owner, "child_agent": "catalogue_reader", "child_instance": new_id(), "role": "worker",
            "grant": grant, "ttl_ms": 60000, "intent": "Delegate catalogue reads to the reader"}


def delegate(firewall, root, proposed, **changes):
    return firewall.delegate(root["token"], nonce=new_id(), **(proposed | changes))


def test_gateway_reviews_intersecting_scope_and_issues_exactly_one_child(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("catalogue")
    grant = [capability(AREA, subtree=True), capability(LOCAL_ENDPOINT)]
    root = mint(firewall, owner, *grant, ttl_ms=240000)
    proposed = request(owner, grant)

    # Rules saved by the earlier gateway did not carry an operation field.
    with firewall.state.transaction() as db:
        firewall.state.append(db, "step_up_rule", {
            "status": "enabled", "control_id": new_id(), "resource": EXACT, "action": "read",
            "subtree": False, "role": "worker", "expires": None, "operator": OPERATOR,
            "reason": "Review direct reads",
        })
    assert firewall.create_step_up_rule(EXACT, OPERATOR, "Review direct reads", verb="read", role="worker")[
        "code"] == "PERMISSION_CONTROL_EXISTS"
    assert delegate(firewall, root, proposed | {"child_instance": new_id()})["status"] == "issued"
    registered = cli(tmp_path, "step-up-rule", EXACT, "--operation", "delegate", "--verb", "read",
                     "--role", "worker", "--reason", "Review inherited access")
    assert registered.returncode == 0
    rule = json.loads(registered.stdout)
    assert rule["status"] == "enabled" and rule["operation"] == "delegate"
    baseline = delegate(firewall, root, proposed | {"role": "operator", "child_instance": new_id()})
    assert baseline["status"] == "issued"

    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        def call(**changes):
            payload = proposed | {"nonce": new_id()} | changes
            status, body, _ = api(server, "POST", "/api/agent/delegate", root["token"], payload)
            return status, json.loads(body)

        assert call(grant=[capability("record:workspace/outside")])[1]["code"] == "SCOPE_WIDENING"
        status, pending = call()
        assert status == 409 and pending["status"] == "approval_required"
        assert "token" not in pending and "identity" not in pending
        assert pending["step_up_rules"] == [rule["control_id"]]
        assert pending["delegation_request"]["child"]["instance"] == proposed["child_instance"]
        approval = pending["approval_id"]
        assert call(grant=list(reversed(grant)))[1]["approval_id"] == approval
        with firewall.state.transaction() as db:
            assert db.execute("SELECT COUNT(*) FROM identities").fetchone()[0] == 3
            assert db.execute("SELECT COUNT(*) FROM approvals WHERE status='pending'").fetchone()[0] == 1
        queue = "/api/approvals?kind=delegate"
        collected = json.loads(api(server, "GET", queue, secret)[1])["approvals"]
        assert [item["id"] for item in collected] == [approval] and collected[0]["integrity"] == "verified"
        assert json.loads(api(server, "GET", "/api/approvals?kind=execute", secret)[1])["approvals"] == []
        decision = {"id": approval, "decision": "approved"}
        assert api(server, "POST", "/api/approval", root["token"], decision)[0] == 403
        assert json.loads(api(server, "POST", "/api/approval", secret, decision)[1])["status"] == "approved"
        for change in (
            {"child_agent": "other_reader"}, {"child_instance": new_id()}, {"role": "operator"},
            {"ttl_ms": 65000}, {"grant": [capability(EXACT)]}, {"intent": "Use a different purpose"},
        ):
            status, denied = call(approval_id=approval, **change)
            assert status == 403 and denied["code"] == "STEP_UP_REQUIRED"
        assert execute(firewall, root, owner, LOCAL_ENDPOINT, approval_id=approval)["code"] == "STEP_UP_REQUIRED"
        start = threading.Barrier(2)

        def run():
            start.wait(timeout=10)
            return call(approval_id=approval)

        with ThreadPoolExecutor(max_workers=2) as workers:
            requests = [workers.submit(run) for _ in range(2)]
            outcomes = dict(future.result(timeout=30) for future in requests)
        assert sorted(outcomes) == [200, 403]
        issued = outcomes[200]
        assert issued["status"] == "issued" and outcomes[403]["code"] == "APPROVAL_CONSUMED"
        assert issued["identity"]["parent"] == root["identity"]["id"]
        assert issued["identity"]["instance"] == proposed["child_instance"]
        assert issued["identity"]["ttl_ms"] <= proposed["ttl_ms"]
        assert issued["identity"]["exp"] <= root["identity"]["exp"]
        assert issued["identity"]["role"] == "worker"
        child_context = proposed["binding"] | {"agent": proposed["child_agent"], "instance": proposed["child_instance"]}
        assert execute(firewall, issued, child_context, "record:workspace/outside")["code"] == "OUT_OF_SCOPE"
        consumed = json.loads(api(server, "GET", queue + "&status=consumed", secret)[1])["approvals"]
        assert consumed[0]["integrity"] == "verified" and consumed[0]["history"][-1]["event"] == "delegate"
        with firewall.state.transaction() as db:
            assert db.execute("SELECT COUNT(*) FROM identities").fetchone()[0] == 4
            assert firewall.state.inspect_audit(db)["valid"]
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_delegation_approval_lifecycle_respects_denial_withdrawal_and_rule_changes(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("catalogue")
    grant = [capability(EXACT)]
    root = mint(firewall, owner, *grant, ttl_ms=240000)
    rule = firewall.create_step_up_rule(AREA, OPERATOR, "Review descendant access", subtree=True, operation="delegate")
    assert rule["status"] == "enabled"
    proposed = request(owner, grant)
    pending = delegate(firewall, root, proposed)
    denied = firewall.decide_approval(pending["approval_id"], "denied", OPERATOR)
    assert denied["status"] == "denied"
    assert delegate(firewall, root, proposed)["code"] == "APPROVAL_DENIED"
    retry = proposed | {"child_instance": new_id()}
    item = delegate(firewall, root, retry)["approval_id"]
    assert firewall.decide_approval(item, "approved", OPERATOR)["status"] == "approved"
    assert firewall.withdraw_approval(item, OPERATOR, "Review changed")["status"] == "withdrawn"
    assert delegate(firewall, root, retry, approval_id=item)["code"] == "APPROVAL_WITHDRAWN"
    old = delegate(firewall, root, retry)["approval_id"]
    assert firewall.decide_approval(old, "approved", OPERATOR)["status"] == "approved"
    assert firewall.release_permission_control("step_up_rule", rule["control_id"], OPERATOR, "Remove the policy")[
        "status"] == "released"
    restarted = Firewall(tmp_path)
    assert delegate(restarted, root, retry, approval_id=old)["code"] == "STEP_UP_REQUIRED"
    assert delegate(restarted, root, retry)["status"] == "issued"


def test_expired_delegation_approval_cannot_issue_a_child(tmp_path, monkeypatch):
    firewall = Firewall(tmp_path, DEFAULT_POLICY | {"approval_ttl_ms": 1000})
    owner = binding("catalogue")
    grant = [capability(EXACT)]
    root = mint(firewall, owner, *grant, ttl_ms=240000)
    rule = firewall.create_step_up_rule(EXACT, OPERATOR, "Review this exact grant", operation="delegate")
    assert rule["status"] == "enabled"
    clock = now_ms()
    monkeypatch.setattr("aidfw.firewall.now_ms", lambda: clock)
    proposed = request(owner, grant)
    pending = delegate(firewall, root, proposed)
    assert pending["status"] == "approval_required"
    assert firewall.decide_approval(pending["approval_id"], "approved", OPERATOR)["status"] == "approved"
    clock += 1000
    assert clock == pending["expires"]
    assert delegate(firewall, root, proposed, approval_id=pending["approval_id"])["code"] == "APPROVAL_EXPIRED"
    with firewall.state.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM identities").fetchone()[0] == 1
    assert delegate(firewall, root, proposed)["approval_id"] != pending["approval_id"]


def test_parent_suspension_and_policy_changes_stale_delegation_reviews(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("catalogue")
    grant = [capability(EXACT)]
    root = mint(firewall, owner, *grant, ttl_ms=240000)
    firewall.create_step_up_rule(EXACT, OPERATOR, "Review this exact grant", operation="delegate")
    proposed = request(owner, grant)
    approval = delegate(firewall, root, proposed)["approval_id"]
    suspension = firewall.suspend_identity(root["identity"]["id"], OPERATOR, "Review parent identity")
    assert firewall.decide_approval(approval, "approved", OPERATOR)["code"] == "IDENTITY_SUSPENDED"
    assert firewall.release_permission_control("identity_suspension", suspension["control_id"], OPERATOR, "Review done")[
        "status"] == "released"
    assert firewall.decide_approval(approval, "approved", OPERATOR)["code"] == "STEP_UP_REQUIRED"
    fresh = delegate(firewall, root, proposed)["approval_id"]
    reconfigured = Firewall(tmp_path, DEFAULT_POLICY | {"max_depth": 3})
    assert reconfigured.decide_approval(fresh, "approved", OPERATOR)["code"] == "STEP_UP_REQUIRED"
    confirmed = delegate(reconfigured, root, proposed)["approval_id"]
    assert reconfigured.decide_approval(confirmed, "approved", OPERATOR)["status"] == "approved"
    assert reconfigured.revoke(root["identity"]["id"])["status"] == "revoked"
    assert delegate(reconfigured, root, proposed, approval_id=confirmed)["code"] == "TOKEN_REVOKED"
    with reconfigured.state.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM identities").fetchone()[0] == 1
