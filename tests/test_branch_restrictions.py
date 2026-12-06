import json
import threading

from aidfw.firewall import Firewall
from aidfw.policy import LOCAL_ENDPOINT
from aidfw.state import new_id, now_ms
from aidfw.web import server_for
from test_delegation_approvals import delegate, request
from test_firewall import binding, capability, execute, hop, mint
from test_integration import api, cli
from test_permission_controls import LowRiskAssessment, agent_call


OPERATOR = "branch_reviewer"
CATALOGUE = "record:workspace/catalogue"
PROTECTED = CATALOGUE + "/selected"
NEIGHBOR = CATALOGUE + "/neighbor"


def test_resource_restriction_follows_the_branch_and_blocks_wider_delegations(tmp_path):
    firewall = Firewall(tmp_path, model=LowRiskAssessment())
    owner = binding("catalogue")
    grant = [capability(CATALOGUE, subtree=True), capability(PROTECTED, "write")]
    root = mint(firewall, owner, *grant)
    branch, branch_owner = hop(firewall, root["token"], owner, "editor", *grant)
    child, child_owner = hop(firewall, branch["token"], branch_owner, "reader", *grant)
    sibling, sibling_owner = hop(firewall, root["token"], owner, "publisher", *grant)
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        for target in (PROTECTED, NEIGHBOR):
            with firewall.state.transaction() as db:
                db.execute("INSERT INTO records VALUES (?,?)", (target, "Initial record"))
        assert agent_call(server, child, child_owner, PROTECTED)[0] == 200
        restriction = {"identity_id": branch["identity"]["id"], "target": PROTECTED, "verb": "read",
                       "reason": "Remove read access to the selected record"}
        endpoint = "/api/permissions/restrict"
        assert api(server, "POST", endpoint, branch["token"], restriction)[0] == 403
        response = json.loads(api(server, "POST", endpoint, secret, restriction)[1])
        assert response["status"] == "enabled"
        assert agent_call(server, sibling, sibling_owner, PROTECTED)[0] == 200
        assert agent_call(server, child, child_owner, NEIGHBOR)[0] == 200
        assert agent_call(server, child, child_owner, PROTECTED, "write", {"text": "Updated by editor"})[0] == 200
        for issued, context in ((branch, branch_owner), (child, child_owner)):
            status, refused = agent_call(server, issued, context, PROTECTED)
            assert status == 403 and refused["code"] == "PERMISSION_RESTRICTED"
            assert refused["restriction_id"] == response["control_id"] and "output" not in refused
        preview = {"workflow": owner["workflow"], "run": owner["run"], "identity_id": child["identity"]["id"],
                   "target": PROTECTED, "verb": "read", "params": {}, "intent": "Read the selected record"}
        assert json.loads(api(server, "POST", "/api/policy/preview", secret, preview)[1])["code"] == "PERMISSION_RESTRICTED"
        grant_body = request(branch_owner, [capability(CATALOGUE, subtree=True)]) | {"nonce": new_id()}
        status, denied, _ = api(server, "POST", "/api/agent/delegate", branch["token"], grant_body)
        assert status == 403 and json.loads(denied)["code"] == "PERMISSION_RESTRICTED"
        narrow = grant_body | {"nonce": new_id(), "grant": [capability(NEIGHBOR)]}
        assert api(server, "POST", "/api/agent/delegate", branch["token"], narrow)[0] == 200
        active = json.loads(api(server, "GET", "/api/permission-controls", secret)[1])
        assert [item["control_id"] for item in active["identity_restrictions"]] == [response["control_id"]]
        with firewall.state.transaction() as db:
            assert db.execute("SELECT COUNT(*) FROM identities").fetchone()[0] == 5
            assert firewall.state.inspect_audit(db)["valid"]
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_delegation_freeze_survives_restart_and_leaves_existing_tool_approval_usable(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("catalogue")
    grant = capability(LOCAL_ENDPOINT)
    root = mint(firewall, owner, grant)
    branch, branch_owner = hop(firewall, root["token"], owner, "editor", grant)
    assert firewall.create_step_up_rule(LOCAL_ENDPOINT, OPERATOR, "Review inherited grants", operation="delegate")[
        "status"] == "enabled"
    proposed = request(branch_owner, [grant])
    waiting = delegate(firewall, branch, proposed)["approval_id"]
    approved_request = proposed | {"child_instance": new_id()}
    already_approved = delegate(firewall, branch, approved_request)
    assert firewall.decide_approval(already_approved["approval_id"], "approved", OPERATOR)["status"] == "approved"
    tool = execute(firewall, branch, branch_owner, LOCAL_ENDPOINT)["approval_id"]
    assert firewall.decide_approval(tool, "approved", OPERATOR)["status"] == "approved"
    freeze = cli(tmp_path, "freeze-delegation", branch["identity"]["id"], "--reason", "Review inherited access")
    assert freeze.returncode == 0
    control = json.loads(freeze.stdout)
    reopened = Firewall(tmp_path)
    assert reopened.decide_approval(waiting, "approved", OPERATOR)["code"] == "DELEGATION_FROZEN"
    assert execute(reopened, branch, branch_owner, LOCAL_ENDPOINT, approval_id=tool)["status"] == "allowed"
    assert delegate(reopened, branch, proposed)["code"] == "DELEGATION_FROZEN"
    assert delegate(reopened, branch, approved_request, approval_id=already_approved["approval_id"])[
        "code"] == "DELEGATION_FROZEN"
    release = cli(tmp_path, "release-permission-control", "identity_restriction", control["control_id"],
                  "--reason", "Inherited access reviewed")
    assert release.returncode == 0 and json.loads(release.stdout)["status"] == "released"
    assert reopened.decide_approval(waiting, "approved", OPERATOR)["code"] == "STEP_UP_REQUIRED"
    fresh = delegate(reopened, branch, proposed)["approval_id"]
    assert reopened.decide_approval(fresh, "approved", OPERATOR)["status"] == "approved"
    assert delegate(reopened, branch, proposed, approval_id=fresh)["status"] == "issued"


def test_execution_only_restriction_still_applies_to_a_new_descendant(tmp_path):
    firewall = Firewall(tmp_path, model=LowRiskAssessment())
    owner = binding("catalogue")
    grant = capability(LOCAL_ENDPOINT)
    root = mint(firewall, owner, grant, ttl_ms=240000)
    invalid = firewall.restrict_identity(root["identity"]["id"], OPERATOR, "Missing target")
    assert invalid["code"] == "INVALID_RESTRICTION"
    restriction = firewall.restrict_identity(root["identity"]["id"], OPERATOR, "Block endpoint reads",
                                            target=LOCAL_ENDPOINT, operation="execute")
    assert restriction["status"] == "enabled"
    child, context = hop(firewall, root["token"], owner, "reader", grant)
    assert child["status"] == "issued"
    assert execute(firewall, child, context, LOCAL_ENDPOINT)["restriction_id"] == restriction["control_id"]


def test_expiry_stales_only_matching_approvals(tmp_path, monkeypatch):
    firewall = Firewall(tmp_path)
    owner = binding("catalogue")
    root = mint(firewall, owner, capability(LOCAL_ENDPOINT), capability(PROTECTED), ttl_ms=240000)
    clock = now_ms()
    monkeypatch.setattr("aidfw.firewall.now_ms", lambda: clock)
    with firewall.state.transaction() as db:
        db.execute("INSERT INTO records VALUES (?,?)", (PROTECTED, "Reviewed edition"))
    affected = execute(firewall, root, owner, PROTECTED)["approval_id"]
    other = execute(firewall, root, owner, LOCAL_ENDPOINT)["approval_id"]
    assert firewall.decide_approval(affected, "approved", OPERATOR)["status"] == "approved"
    block = firewall.restrict_identity(root["identity"]["id"], OPERATOR, "Temporary read restriction",
                                      target=PROTECTED, verb="read", operation="execute", duration_minutes=1)
    assert execute(firewall, root, owner, PROTECTED, approval_id=affected)["code"] == "PERMISSION_RESTRICTED"
    clock = block["expires"]
    assert execute(firewall, root, owner, PROTECTED, approval_id=affected)["code"] == "STEP_UP_REQUIRED"
    assert firewall.decide_approval(other, "approved", OPERATOR)["status"] == "approved"
    assert execute(firewall, root, owner, LOCAL_ENDPOINT, approval_id=other)["status"] == "allowed"
