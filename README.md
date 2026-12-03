# Agent Identity & Delegation Firewall

Offline authorization for local agents. Ed25519 identities bind an agent instance and session to a workflow and run. After deterministic scope checks, the firewall runs the pinned Qwen2.5 3B Instruct GGUF for delegation alignment and tool risk. Signed audit evidence records every granted hop and terminal tool call.

## Run on this Windows workspace

Open PowerShell in this project folder. This example uses the Python environment, Ollama 0.40.19 executable and model cache already on this computer. The project keeps its policy, keys, SQLite state and audit journal in its own state directory.

```powershell
$python = "../secure-genai-supply-chain/.venv/Scripts/python.exe"
$ollama = "../secure-genai-supply-chain/.local-ai/ollama/ollama.exe"
$models = "../secure-genai-supply-chain/.local-ai/ollama-models"
& $python -m aidfw --state .aidfw-live model-configure --ollama $ollama --store $models
& $python -m aidfw --state .aidfw-live model-check
& $python -m aidfw --state .aidfw-live serve
```

Open the full dashboard link printed by `serve`. The fragment authenticates the operator session. The local state assigns your operator ID automatically and shows it in **Approvals**. The dashboard uses it when you approve a request, change workflow state, or revoke an identity. The three catalogue and survey scenarios write and read back distinct records. **Workflow status** calls a workflow-bound local endpoint, and **Shipping manifest checksum** exercises a high-impact registered tool. **Untrusted field notes** shows a write permission removed at a trust boundary. **Dispatch replay check** shows a duplicate nonce being rejected. Review pending requests in **Approval queue**, then select **Resume approved action**.

The **Overview** shows seven-day policy activity, pending approvals, and recent runs. **Workflows** has a searchable directory with scoped approvals, delegation trees, pause and resume controls, and confirmed identity revocation. **Audit ledger** filters signed events by type, outcome, and workflow, target, attempt, or denial code. Export uses the currently loaded results. **Runtime & policy** shows role capabilities, local model configuration, and signing-key lifecycles. Its diagnostic runs a fixed prompt against the configured GGUF.

On another machine, point `model-configure` at a local Ollama 0.40.19 installation and a cache containing the pinned `qwen2.5-3b-instruct:latest` manifest and blobs. For an existing isolated Python 3.12 environment, install `cryptography` and optionally `pytest` from local wheels. The project performs no downloads. The runtime starts a private Ollama process on loopback with cloud access disabled, CPU inference, a 2,048-token context and a bounded response. Windows uses a Job Object for the managed process tree. Linux uses per-process address-space limits.

## CLI and operating boundaries

- `mint`, `delegate`, and `execute` accept a JSON file path or `-` for standard input. Their fields match the argument names in [the gateway](aidfw/firewall.py). Agent-facing operations should receive only the scoped token and their binding. Local operators own issuance, policy and the state directory.
- `scenario archive`, `scenario weather`, and `scenario garden` run from the terminal. Use `approve APPROVAL_ID approved` and call `scenario-resume` with a JSON object containing `request` from the scenario's `continuation` and the matching `approval_id`. Use `operator-id` to print the local ID. Keep token-bearing output private.
- `scenario workflow-status` and `scenario checksum` exercise the two registered callable targets. `inspect WORKFLOW RUN` returns the exact chain, attenuation, cumulative scopes, signed decisions and terminal tool calls.
- In **Delegation chain**, select a run and supply a reason to pause or resume it. The CLI equivalent is `workflow-state WORKFLOW RUN paused|active --reason REASON`. A pause blocks new work for that run. After resuming, issue a fresh request and approval.
- `audit-verify` reads SQLite and JSONL and returns the signed chain head or the first mismatch. Exit codes are **0** for success, **2** for denial or failure, and **3** for an action waiting for approval.
- To check a published audit prefix, use **Download audit checkpoint** or save the successful CLI JSON report to independently controlled storage. Pass it to `audit-verify --checkpoint FILE`. A valid chain can extend the checkpoint. A rolled-back or changed prefix fails verification.
- `rotate --grace-ms MILLISECONDS` rotates the signing key. `revoke ID` invalidates that identity and its descendants. The active role policy is defined in the state's `config.json`.
- `record:` targets operate on SQLite records with transactional writes and deletes. `file:` targets read regular UTF-8 files from the state's `files` directory. `tool:sha256` hashes a bounded text argument. `endpoint:local/workflow/status` returns status for the signed workflow and run. Use lowercase portable local paths.
- Local agent processes can call `POST /api/agent/delegate` or `POST /api/agent/execute` with their signed token in the Bearer header and the remaining CLI request fields in JSON. Those credentials authorize agent operations. The dashboard and approval routes use a separate operator credential. Agent responses use HTTP **200** for success, **403** for policy denial, and **409** for approval required.

The trust boundary is the application gateway. Agents must reach these tools through it. Trusted integrations mark incoming external content with `untrusted=true`, which persists on the identity and tightens subsequent calls and delegations. Keep agent processes away from the operator state directory and signing keys using OS account permissions. The audit verification checks consistency and signatures against the local key registry. Export the reported chain head to separately controlled storage when independent evidence against state rollback is required.

## Verification

```powershell
$env:AIDFW_TEST_OLLAMA = (Resolve-Path $ollama).Path
$env:AIDFW_TEST_MODEL_STORE = (Resolve-Path $models).Path
$env:AIDFW_TEST_BROWSER = "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
& $python -m pytest -q -p no:cacheprovider
```

The tests use separate temporary SQLite state and real processes. The Qwen cases exercise structured delegation and action inference, snapshot integrity, the deadline and the process-tree memory limit. The browser case uses Edge or Chromium and Node.js 22+ to complete a real approval through the dashboard. See the [50-feature verification map](VERIFICATION.md).
