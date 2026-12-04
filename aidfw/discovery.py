import os
import re
import shutil
import subprocess
from pathlib import Path

from .model import ENGINE_VERSION, GGUF_NAME, MODEL_SHA, MODEL_SIZE, LocalModel


def located(candidates, *, directory=False):
    for path, origin in candidates:
        if not path:
            continue
        try:
            resolved = Path(path).expanduser().resolve(strict=True)
            matches = resolved.is_dir() if directory else resolved.is_file()
            if matches:
                yield resolved, origin
        except (OSError, RuntimeError):
            continue


def executable_candidates():
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA")
        installed = [(Path(local) / "Programs" / "Ollama" / "ollama.exe", "Windows installation")] if local else []
    else:
        installed = [(Path("/usr/local/bin/ollama"), "system installation"), (Path("/usr/bin/ollama"), "system installation")]
    on_path = shutil.which("ollama.exe" if os.name == "nt" else "ollama")
    if on_path and Path(on_path).absolute().parent == Path.cwd():
        on_path = None
    return [(on_path, "PATH"), *installed]


def store_candidates(directory):
    override = os.environ.get("OLLAMA_MODELS")
    if override:
        yield override, "OLLAMA_MODELS"
    else:
        yield Path.home() / ".ollama" / "models", "Ollama user model store"
        if os.name != "nt":
            yield Path("/usr/share/ollama/.ollama/models"), "Ollama service model store"
    yield directory / "models", "firewall model directory"


def pinned_weights_present(store):
    for candidate in (store / "blobs" / ("sha256-" + MODEL_SHA), store / GGUF_NAME):
        try:
            if candidate.is_file() and candidate.stat().st_size == MODEL_SIZE:
                return True
        except OSError:
            continue
    return False


def runtime_version(executable):
    environment = {name: value for name, value in os.environ.items() if not name.upper().startswith("OLLAMA_")}
    environment.update({"OLLAMA_HOST": "127.0.0.1:0", "OLLAMA_NO_CLOUD": "1"})
    try:
        result = subprocess.run(
            [str(executable), "--version"], env=environment, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, errors="replace", timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(r"\b(?:client version is|ollama version is)\s+(\d+\.\d+\.\d+(?:[-+][\w.-]+)?)",
                      result.stdout + "\n" + result.stderr, re.IGNORECASE)
    return match[1] if match else None


def detect_model(directory, settings=None, *, disabled=False):
    if disabled:
        return None, {"status": "disabled", "checks": []}
    settings = settings or {}
    executable_override = settings.get("executable") or os.environ.get("AIDFW_OLLAMA")
    store_override = settings.get("source_store") or os.environ.get("AIDFW_MODEL_STORE")
    executable_entries = [(executable_override, "configured path")] if executable_override else executable_candidates()
    store_entries = [(store_override, "configured path")] if store_override else store_candidates(directory)

    executable = None
    runtime = {"name": "Ollama runtime", "status": "missing", "required": ENGINE_VERSION}
    for path, origin in located(executable_entries):
        if os.name != "nt" and not os.access(path, os.X_OK):
            continue
        version = runtime_version(path)
        runtime = {"name": "Ollama runtime", "status": "compatible" if version == ENGINE_VERSION else "incompatible",
                   "required": ENGINE_VERSION, "version": version, "origin": origin, "path": str(path)}
        if version == ENGINE_VERSION:
            executable = path
            break
    if executable_override and runtime["status"] == "missing":
        runtime.update(origin="configured path", path=str(executable_override))

    store = None
    weights = {"name": "Pinned model files", "status": "missing", "required": GGUF_NAME}
    for path, origin in located(store_entries, directory=True):
        if path != (directory / "runtime").resolve() and pinned_weights_present(path):
            store = path
            weights.update(status="found", origin=origin, path=str(path))
            break
    if store_override and store is None:
        weights.update(origin="configured path", path=str(store_override))
    report = {"status": "detected" if executable and store else "needs_setup", "checks": [runtime, weights]}
    if executable is None or store is None:
        return None, report
    model = LocalModel(executable, store, directory / "runtime",
                       settings.get("timeout_ms", 60000), settings.get("memory_mib", 8192))
    return model, report
