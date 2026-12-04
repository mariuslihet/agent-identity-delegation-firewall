import json
import os
import socket
import subprocess
import sys

from aidfw.model import MODEL_SHA
from test_integration import model_locations


def command(directory, env, *arguments):
    return subprocess.run(
        [sys.executable, "-m", "aidfw", "--state", str(directory), *arguments],
        env=env, capture_output=True, text=True, timeout=100,
    )


def test_doctor_reports_missing_explicit_assets_without_creating_state(tmp_path):
    state = tmp_path / "new-state"
    env = {**os.environ, "AIDFW_OLLAMA": str(tmp_path / "no-executable"), "AIDFW_MODEL_STORE": str(tmp_path / "no-model")}
    result = command(state, env, "doctor")
    assert result.returncode == 2, result.stdout
    report = json.loads(result.stdout)
    assert report["status"] == "needs_setup"
    assert [item["status"] for item in report["checks"]] == ["missing", "missing"]
    assert not state.exists()


def test_real_ollama_is_discovered_from_path_and_can_load_newly_available_weights(tmp_path):
    executable, source = model_locations()
    store = tmp_path / "store"
    store.mkdir()
    original = source / "blobs" / ("sha256-" + MODEL_SHA)
    imported = store / "blobs" / original.name
    imported.parent.mkdir()
    env = {name: value for name, value in os.environ.items() if name not in ("AIDFW_OLLAMA", "AIDFW_MODEL_STORE")}
    env.update(PATH=str(executable.parent) + os.pathsep + os.environ.get("PATH", ""), OLLAMA_MODELS=str(store))
    result = command(tmp_path / "state", env, "doctor")
    assert result.returncode == 2
    assert [item["status"] for item in json.loads(result.stdout)["checks"]] == ["compatible", "missing"]

    script = """
import http.client
import json
import os
import shutil
import sys
import threading
from pathlib import Path

from aidfw.cli import app
from aidfw.web import server_for

state, source, weight = map(Path, sys.argv[1:])
firewall = app(state, discover=True)
assert firewall.model is None
server, credential = server_for(firewall)
thread = threading.Thread(target=server.serve_forever)
thread.start()
def request(method, route, payload=None):
    conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=90)
    try:
        headers = {'Authorization': 'Bearer ' + credential, 'Content-Type': 'application/json'}
        conn.request(method, route, payload, headers)
        result = conn.getresponse()
        return result.status, json.loads(result.read())
    finally:
        conn.close()
try:
    assert request('GET', '/api/runtime')[1]['setup']['status'] == 'needs_setup'
    try:
        os.link(source, weight)
    except OSError:
        shutil.copyfile(source, weight)
    status, setup = request('POST', '/api/runtime/discover', '{}')
    assert status == 200 and setup['status'] == 'detected', setup
    assert [check['origin'] for check in setup['checks']] == ['PATH', 'OLLAMA_MODELS']
    status, probe = request('POST', '/api/runtime/probe', '{}')
    assert status == 200 and probe['status'] == 'ok', probe
    assert probe['assessment']['provenance']['sha256'] == weight.name.removeprefix('sha256-')
    assert Path(probe['assessment']['provenance']['path']).stat().st_nlink == 1
    assert request('GET', '/api/runtime')[1]['running']
finally:
    server.shutdown()
    thread.join()
    server.server_close()
    if firewall.model is not None:
        firewall.model.close()
"""
    verified = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path / "state"), str(original), str(imported)],
        env=env, capture_output=True, text=True, timeout=120,
    )
    assert verified.returncode == 0, verified.stderr


def test_serve_chooses_another_loopback_port_if_default_is_busy(tmp_path):
    script = """
import contextlib
import http.client
import io
import sys
import threading

from aidfw.cli import main

class FirstLine(io.StringIO):
    def __init__(self):
        super().__init__()
        self.ready = threading.Event()
    def flush(self):
        self.ready.set()

output = FirstLine()
sys.argv = [sys.argv[0], '--state', sys.argv[1], 'serve', '--no-model']
thread = threading.Thread(target=main, daemon=True)
with contextlib.redirect_stdout(output):
    thread.start()
    assert output.ready.wait(10)
    url = output.getvalue().strip().removeprefix('Dashboard ')
    from urllib.parse import urlsplit
    address = urlsplit(url)
    assert address.hostname == '127.0.0.1' and address.port != 8765, url
    conn = http.client.HTTPConnection(address.hostname, address.port, timeout=10)
    conn.request('GET', '/api/runtime', headers={'Authorization': 'Bearer ' + address.fragment})
    result = conn.getresponse()
    assert result.status == 200 and b'"status":"disabled"' in result.read()
    conn.close()
"""
    with socket.socket() as held:
        try:
            if os.name == "nt":
                held.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            held.bind(("127.0.0.1", 8765))
            held.listen()
        except OSError:
            pass
        result = subprocess.run([sys.executable, "-c", script, str(tmp_path)], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
