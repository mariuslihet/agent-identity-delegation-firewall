import http.client
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from aidfw.firewall import Firewall
from aidfw.model import LocalModel, MODEL_SHA, ModelError, parse_assessment
from aidfw.scenario import resume_scenario, run_scenario
from aidfw.state import new_id
from aidfw.web import server_for


def cli(tmp_path, *arguments, data=None):
    return subprocess.run([sys.executable, "-m", "aidfw", "--state", str(tmp_path), *arguments],
                          env={**os.environ, "AIDFW_OLLAMA": str(tmp_path / "no-configured-runtime")},
                          input=json.dumps(data) if data is not None else None,
                          capture_output=True, text=True, timeout=30)


def test_cli_command_boundaries(tmp_path):
    init = cli(tmp_path, "init")
    assert init.returncode == 0, init.stderr
    requested = {
        "binding": {"agent": "assessor", "instance": "print_room", "workflow": "lithographs", "run": "run_7"},
        "role": "operator", "grant": [{"resource": "record:workspace/chiaroscuro", "action": "write"}],
        "ttl_ms": 60000,
    }
    issued = cli(tmp_path, "mint", "-", data=requested)
    assert issued.returncode == 0, issued.stdout
    token = json.loads(issued.stdout)["token"]
    run = {key: requested[key] for key in ("binding",)} | {
        "token": token, "nonce": "request_a", "target": "record:workspace/chiaroscuro",
        "verb": "write", "params": {"text": "Signed print inventory from drawer six"},
        "intent": "Record an accepted lithograph count",
    }
    waiting = cli(tmp_path, "execute", "-", data=run)
    assert waiting.returncode == 3, waiting.stdout
    approval = json.loads(waiting.stdout)["approval_id"]
    assert cli(tmp_path, "approve", approval, "approved", "--operator", "registrar").returncode == 0
    replay = cli(tmp_path, "execute", "-", data={**run, "approval_id": approval})
    assert replay.returncode == 2 and json.loads(replay.stdout)["code"] == "REPLAY"
    allowed = cli(tmp_path, "execute", "-", data={**run, "nonce": "request_b", "approval_id": approval})
    assert allowed.returncode == 0, allowed.stdout
    verification = cli(tmp_path, "audit-verify")
    assert verification.returncode == 0 and json.loads(verification.stdout)["valid"]
    checkpoint = tmp_path / "checkpoint.json"
    checkpoint.write_text(verification.stdout, encoding="utf-8")
    assert cli(tmp_path, "rotate", "--grace-ms", "12000").returncode == 0
    anchored = cli(tmp_path, "audit-verify", "--checkpoint", str(checkpoint))
    assert anchored.returncode == 0 and json.loads(anchored.stdout)["entries"] > json.loads(verification.stdout)["entries"]
    report = cli(tmp_path, "inspect", "lithographs", "run_7")
    assert report.returncode == 0 and json.loads(report.stdout)["tool_calls"][0]["scope"]["action"] == "write"
    assert token.encode() not in (tmp_path / "audit.jsonl").read_bytes()


def api(server, method, path, credential=None, payload=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=90)
    try:
        envelope = dict(headers or {})
        if credential:
            envelope["Authorization"] = "Bearer " + credential
        if payload is not None:
            envelope["Content-Type"] = "application/json"
        connection.request(method, path, json.dumps(payload) if payload is not None else None, envelope)
        response = connection.getresponse()
        return response.status, response.read(), dict(response.getheaders())
    finally:
        connection.close()


def test_live_dashboard_approval_and_scenario_route(tmp_path):
    server, secret = server_for(Firewall(tmp_path))
    task = threading.Thread(target=server.serve_forever)
    task.start()
    try:
        status, page, headers = api(server, "GET", "/")
        assert status == 200 and b"Delegation chain" in page and b"Approval queue" in page
        assert "connect-src 'self'" in headers["Content-Security-Policy"]
        assert api(server, "GET", "/app.js")[0] == api(server, "GET", "/style.css")[0] == 200
        assert api(server, "GET", "/api/overview")[0] == 401
        assert api(server, "GET", "/api/overview", secret, headers={"Host": "other.test"})[0] == 403
        assert api(server, "POST", "/api/scenario", secret, {"case": "garden"}, {"Origin": "http://other.test"})[0] == 403
        status, response, _ = api(server, "POST", "/api/scenario", secret, {
            "case": "garden", "note": "Recorded early rose cuttings in the west propagation bed",
        })
        assert status == 200
        scene = json.loads(response)
        assert scene["status"] == "approval_required" and scene["widening_attempt"]["code"] == "SCOPE_WIDENING"
        approval = scene["write"]["approval_id"]
        status, response, _ = api(server, "POST", "/api/approval", secret, {
            "id": approval, "decision": "approved", "operator": "horticulturist",
        })
        assert status == 200 and json.loads(response)["status"] == "approved"
        status, response, _ = api(server, "POST", "/api/scenario/resume", secret, {
            "request": scene["continuation"], "approval_id": approval,
        })
        assert status == 200 and json.loads(response)["write"]["status"] == "allowed"
        status, response, _ = api(server, "GET", "/api/overview", secret)
        overview = json.loads(response)
        assert status == 200 and overview["integrity"]["valid"]
        assert len(overview["identities"]) == 3 and overview["metrics"]["depths"] == {"0": 1, "1": 1, "2": 1}
        assert len(overview["approvals"]) == 2
        assert overview["totals"] == {"runs": 1, "identities": 3, "pending": 1}
        assert any(item["history"] for item in overview["approvals"])
        status, response, _ = api(server, "GET", "/api/approvals?status=consumed", secret)
        page = json.loads(response)
        assert status == 200 and [row["id"] for row in page["approvals"]] == [approval]
        assert page["approvals"][0]["integrity"] == "verified"
        assert page["approvals"][0]["history"][-1]["status"] == "allowed"
        _, response, _ = api(server, "GET", "/api/approvals?limit=1", secret)
        cursor = json.loads(response)["next_before"]
        _, response, _ = api(server, "GET", f"/api/approvals?limit=1&before={cursor}", secret)
        assert json.loads(response)["approvals"][0]["id"] == approval
        status, response, _ = api(server, "GET", f"/api/workflow?workflow={scene['workflow']}&run={scene['run']}", secret)
        ledger = json.loads(response)
        assert status == 200 and len(ledger["identities"]) == 3 and len(ledger["tool_calls"]) == 1
        assert ledger["identities"][1]["attenuation"]["narrowed"]
        status, response, _ = api(server, "GET", "/api/audit?limit=2", secret)
        audit = json.loads(response)
        assert status == 200 and len(audit["events"]) == 2 and audit["next_before"] == audit["events"][1]["seq"]
        _, response, _ = api(server, "GET", f"/api/audit?limit=2&before={audit['next_before']}", secret)
        assert json.loads(response)["events"][0]["seq"] < audit["next_before"]
        assert scene["continuation"]["token"].encode() not in response
    finally:
        server.shutdown()
        task.join()
        server.server_close()


def test_agent_transport_is_separate_from_operator_routes(tmp_path):
    firewall = Firewall(tmp_path)
    server, operator_key = server_for(firewall)
    task = threading.Thread(target=server.serve_forever)
    task.start()
    try:
        context = {"agent": "collection_supervisor", "instance": new_id(), "workflow": "collections", "run": new_id()}
        grant = [{"resource": "record:workspace/catalogue/ivory", "action": "read"}]
        root = firewall.mint(context, "operator", grant, 60000)
        token = root["token"]
        assert api(server, "GET", "/api/overview", token)[0] == 401
        assert api(server, "GET", "/api/checkpoint", token)[0] == 401
        assert api(server, "POST", "/api/approval", token, {"id": new_id(), "decision": "approved", "operator": "fake"})[0] == 403
        control = {"workflow": context["workflow"], "run": context["run"], "state": "paused",
                   "operator": "collection_supervisor", "reason": "Recheck the accession"}
        assert api(server, "POST", "/api/workflow/control", token, control)[0] == 403
        assert api(server, "GET", "/api/checkpoint", operator_key)[0] == 200
        child_instance = new_id()
        request = {"binding": context, "nonce": new_id(), "child_agent": "cabinet_reader",
                   "child_instance": child_instance, "role": "worker", "grant": grant, "ttl_ms": 60000}
        status, response, _ = api(server, "POST", "/api/agent/delegate", token, request)
        child = json.loads(response)
        assert status == 200 and child["identity"]["parent"] == root["identity"]["id"]
        status, response, _ = api(server, "POST", "/api/agent/delegate", token, request)
        assert status == 403 and json.loads(response)["code"] == "REPLAY"
        invoke = {"binding": context | {"agent": "cabinet_reader", "instance": child_instance}, "nonce": new_id(),
                  "target": "record:workspace/catalogue/ivory", "verb": "read", "params": {},
                  "intent": "Read the catalogue accession card"}
        status, response, _ = api(server, "POST", "/api/agent/execute", child["token"], invoke)
        assert status == 409 and json.loads(response)["status"] == "approval_required"
        assert api(server, "POST", "/api/agent/execute", operator_key, invoke)[0] == 403
        assert api(server, "POST", "/api/agent/execute", child["token"], invoke | {"token": child["token"]})[0] == 400
    finally:
        server.shutdown()
        task.join()
        server.server_close()


@pytest.mark.parametrize(("case", "operation", "field"), [
    ("workflow-status", "read", "identities"),
    ("checksum", "execute", "sha256"),
])
def test_distinct_scenarios_use_registered_endpoints_and_tools(tmp_path, case, operation, field):
    firewall = Firewall(tmp_path)
    run = run_scenario(firewall, case)
    assert run["widening_attempt"]["code"] == "SCOPE_WIDENING"
    assert run["status"] == "approval_required"
    approval = run[operation]["approval_id"]
    firewall.decide_approval(approval, "approved", "scenario_operator")
    finished = resume_scenario(firewall, run["continuation"], approval)
    assert finished["status"] == "allowed", finished
    assert field in finished[operation]["output"]


def test_real_browser_renders_chain_and_completes_an_approval(tmp_path):
    browser = os.environ.get("AIDFW_TEST_BROWSER")
    if not browser:
        pytest.skip("Set AIDFW_TEST_BROWSER to a local Chromium or Edge executable.")
    profile = tmp_path / "browser-profile"
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    evidence = Path(os.environ["AIDFW_VISUAL_EVIDENCE"]) if "AIDFW_VISUAL_EVIDENCE" in os.environ else tmp_path / "screenshots"
    evidence.mkdir(parents=True, exist_ok=True)
    firewall = Firewall(tmp_path / "state")
    owner = {"workflow": "browser_batch", "run": new_id(), "instance": new_id(), "agent": "browser_editor"}
    actions = [{"target": "record:workspace/browser-batch/" + name, "verb": "write", "params": {"text": value}}
               for name, value in (("alpha", "First browser batch record"), ("beta", "Second browser batch record"))]
    identity = firewall.mint(owner, "operator", [{"resource": item["target"], "action": "write"} for item in actions], 600000)
    assert identity["status"] == "issued"
    batch_request = tmp_path / "agent-batch.json"
    batch_request.write_text(json.dumps({"token": identity["token"], "binding": owner, "actions": actions,
                                        "intent": "Store both browser batch records"}), encoding="utf-8")
    server, secret = server_for(firewall)
    task = threading.Thread(target=server.serve_forever)
    task.start()
    process = None
    try:
        process = subprocess.Popen(
            [browser, "--headless=new", "--remote-debugging-port=0", f"--user-data-dir={profile}",
             "--disable-background-networking", "--disable-component-update", "--disable-default-apps", "--disable-sync",
             "--no-first-run", "--no-default-browser-check", "about:blank"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        port_file = profile / "DevToolsActivePort"
        until = time.monotonic() + 15
        while not port_file.is_file() and time.monotonic() < until and process.poll() is None:
            time.sleep(0.08)
        assert port_file.is_file(), f"Browser failed to start (exit={process.poll()})"
        port = port_file.read_text(encoding="utf-8").splitlines()[0]
        result = subprocess.run(
            ["node", str(Path(__file__).with_name("browser_workflow.mjs")), port,
             f"http://127.0.0.1:{server.server_port}/#{secret}", str(downloads), str(evidence), str(batch_request)],
            text=True, capture_output=True, timeout=60,
        )
        assert result.returncode == 0, result.stderr
        checkpoint, = downloads.glob("aidfw-checkpoint-*.json")
        verification = cli(tmp_path / "state", "audit-verify", "--checkpoint", str(checkpoint))
        assert verification.returncode == 0 and json.loads(verification.stdout)["valid"]
        evidence_file, = downloads.glob("aidfw-evidence-*.json")
        proof = cli(tmp_path / "state", "evidence-verify", str(evidence_file))
        assert proof.returncode == 0 and json.loads(proof.stdout)["valid"]
    finally:
        if process and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        server.shutdown()
        task.join()
        server.server_close()


def model_locations():
    runtime = os.environ.get("AIDFW_TEST_OLLAMA")
    source = os.environ.get("AIDFW_TEST_MODEL_STORE")
    if not runtime or not source:
        pytest.skip("Set AIDFW_TEST_OLLAMA and AIDFW_TEST_MODEL_STORE to run the real GGUF tests.")
    return Path(runtime), Path(source)


def test_real_gguf_workflow_inference_and_hard_timeout(tmp_path):
    runtime, source = model_locations()
    with LocalModel(runtime, source, tmp_path / "runtime", timeout_ms=90000) as model:
        assert model.verify_weights()["sha256"] == MODEL_SHA
        private_weight = Path(model.provenance["path"])
        assert private_weight.stat().st_nlink == 1
        result = model.evaluate({"action": "read", "resource": "record:workspace/atlas",
                                 "intent": "Read the public atlas index for a catalogue", "role": "worker"})
        assert result["status"] == "ok", result
        assert 0 <= result["risk_score"] <= 100 and 0 <= result["confidence"] <= 1
        assert result["rationale"].strip() and result["provenance"]["quantization"] == "Q4_K_M"
        firewall = Firewall(tmp_path / "state", model=model)
        run = run_scenario(firewall, "weather")
        assert run["write"]["assessment"]["status"] == "ok", run
        assert run["widening_attempt"]["code"] == "SCOPE_WIDENING"
        for _ in range(2):
            if run["status"] != "approval_required":
                break
            continuation = run["continuation"]
            approval_id = run[continuation["verb"]]["approval_id"]
            assert firewall.decide_approval(approval_id, "approved", "test_station_operator")["status"] == "approved"
            run = resume_scenario(firewall, continuation, approval_id)
        assert run["status"] == "allowed", run
        assert run["read"]["assessment"]["status"] == "ok"
        assert run["read"]["output"]["text"] == "Calibrated rainfall gauge observations for the hillside station"
        completed_read = run["read"]
        preview = firewall.preview(
            completed_read["binding"]["workflow"], completed_read["binding"]["run"], completed_read["identity_id"],
            completed_read["requested_scope"]["resource"], "read", {}, "Read back the routine weather workspace note",
        )
        assert preview["assessment"]["source"] == "cache" and preview["minimum_tier"] == completed_read["tier"]
        with firewall.state.connection() as db:
            results = [json.loads(row[0]) for row in db.execute(
                "SELECT json_extract(entry,'$.data.assessment') FROM audit "
                "WHERE json_extract(entry,'$.event')='delegate' AND json_extract(entry,'$.data.status')='issued' ORDER BY seq"
            )]
        assert len(results) == 2 and all(result["status"] == "ok" for result in results), results
        assert all(result["provenance"]["sha256"] == MODEL_SHA for result in results)
        server, secret = server_for(firewall)
        task = threading.Thread(target=server.serve_forever)
        task.start()
        try:
            status, response, _ = api(server, "POST", "/api/runtime/probe", secret, {})
            probe = json.loads(response)
            assert status == 200 and probe["status"] == "ok", probe
            assert probe["assessment"]["provenance"]["sha256"] == MODEL_SHA
            status, response, _ = api(server, "GET", "/api/runtime", secret)
            report = json.loads(response)
            assert status == 200 and report["running"] and report["last_probe"]["data"]["attempt"] == probe["attempt"]
        finally:
            server.shutdown()
            task.join()
            server.server_close()
        model.timeout_ms = 1
        timeout = model.evaluate({"action": "write", "resource": "record:workspace/lattice",
                                  "intent": "Record the local greenhouse temperature", "role": "worker"})
        assert timeout["code"] == "MODEL_TIMEOUT" and model.process is None
        with LocalModel(runtime, source, tmp_path / "runtime", timeout_ms=10000, memory_mib=1) as constrained:
            guarded = constrained.evaluate({"action": "read", "resource": "record:workspace/orchard",
                                            "intent": "Read the orchard planting plan", "role": "worker"})
            assert guarded["status"] == "fallback" and constrained.process is None
            assert guarded["provenance"]["memory_mib"] == 1
        with private_weight.open("r+b") as stream:
            stream.seek(4096)
            original = stream.read(1)
            stream.seek(4096)
            stream.write(bytes([original[0] ^ 1]))
        with pytest.raises(ModelError, match="MODEL_WEIGHT_MISMATCH"):
            model.verify_weights()


def test_real_weight_integrity_before_start(tmp_path):
    runtime, source = model_locations()
    model = LocalModel(runtime, source, tmp_path)
    blobs = tmp_path / "blobs"
    blobs.mkdir()
    (blobs / "sha256-a0f068f25b93055a37a7b0a2518e9d536addf561ea2cba30c74f09eff7bf14fc").write_bytes(b"corrupt")
    with pytest.raises(ModelError, match="MODEL_WEIGHT_MISMATCH"):
        model.verify_weights()
    assert model.process is None


@pytest.mark.parametrize("bad_response", [
    "",
    "[]",
    '{"risk":"low","risk_score":22,"alignment":"aligned","confidence":101,"rationale":"Overstated"}',
    '{"risk":"medium","risk_score":true,"alignment":"aligned","confidence":85,"rationale":"Incorrect datatype"}',
    '{"risk":"critical","risk_score":91,"alignment":"aligned","confidence":80,"rationale":" "}',
    '{"risk":"low","risk":"high","risk_score":72,"alignment":"aligned","confidence":90,"rationale":"Duplicated risk"}',
    '{"risk":"high","risk_score":62,"alignment":"unrelated","confidence":91,"rationale":"Unknown alignment"}',
])
def test_assessment_schema_rejects_bad_data(bad_response):
    with pytest.raises(ModelError, match="MODEL_OUTPUT_INVALID"):
        parse_assessment(bad_response)
