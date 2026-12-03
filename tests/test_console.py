import json
import threading

from aidfw.firewall import Firewall
from aidfw.web import server_for
from test_firewall import binding, capability, execute, hop, mint
from test_integration import api, cli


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
