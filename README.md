# Agent Identity & Delegation Firewall

Offline authorization for local agents. Ed25519 identities bind an agent instance and session to a workflow and run. After deterministic scope checks, the firewall runs the pinned Qwen2.5 3B Instruct GGUF for delegation alignment and tool risk. Signed audit evidence records every granted hop and terminal tool call.

## Setup

Use Python 3.12 or newer in a virtual environment of your choice. From the project directory, install the package with `python -m pip install .`. For an offline installation, supply a local wheel directory to pip with `--no-index --find-links`. Include the build dependencies and `cryptography` in that directory.

For AI inference, use a local Ollama 0.40.19 installation and a local model store with the pinned `qwen2.5-3b-instruct:latest` manifest and blobs. Set `AIDFW_OLLAMA` to your Ollama executable and `AIDFW_MODEL_STORE` to your model store directory in your shell. The firewall checks the pinned model files before loading them.

**PowerShell**

```powershell
python -m aidfw model-configure --ollama "$env:AIDFW_OLLAMA" --store "$env:AIDFW_MODEL_STORE"
python -m aidfw model-check
python -m aidfw serve
```

**Bash**

```bash
python -m aidfw model-configure --ollama "$AIDFW_OLLAMA" --store "$AIDFW_MODEL_STORE"
python -m aidfw model-check
python -m aidfw serve
```

The commands use the default local state directory. To use a state directory you choose, pass `--state` before the subcommand and use the same value for each command.

Open the full dashboard link printed by `serve`. The fragment authenticates the operator session. The local state assigns your operator ID automatically and shows it in **Approvals**. The dashboard uses it when you approve a request, change workflow state, or revoke an identity. The three catalogue and survey scenarios write and read back distinct records. **Workflow status** calls a workflow-bound local endpoint, and **Shipping manifest checksum** exercises a high-impact registered tool. **Untrusted field notes** shows a write permission removed at a trust boundary. **Dispatch replay check** shows a duplicate nonce being rejected. Review pending requests in **Approval queue**, then select **Resume approved action**.

The **Overview** shows seven-day policy activity, pending approvals, and recent runs. **Workflows** has a searchable directory with scoped approvals, delegation trees, pause and resume controls, and confirmed identity revocation. **Audit ledger** filters signed events by type, outcome, and workflow, target, attempt, or denial code. Export uses the currently loaded results. **Runtime & policy** shows role capabilities, local model configuration, and signing-key lifecycles. Its diagnostic runs a fixed prompt against the configured GGUF.

The installed firewall runs offline. It starts a private Ollama process on loopback with cloud access disabled, CPU inference, a 2,048-token context, and a bounded response. Windows uses a Job Object for the managed process tree. Linux uses per-process address-space limits.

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

Install the test extra with `python -m pip install ".[test]"`, using the same offline pip options if needed. From the project directory, run `python -m pytest -q -p no:cacheprovider`.

For the real Qwen tests, set `AIDFW_TEST_OLLAMA` and `AIDFW_TEST_MODEL_STORE` to the same values you used for setup. For the browser test, set `AIDFW_TEST_BROWSER` to your local Edge or Chromium executable and put Node.js 22 or newer on your shell’s executable search path. Tests that require an unconfigured runtime are skipped.

**PowerShell**

```powershell
$env:AIDFW_TEST_OLLAMA = $env:AIDFW_OLLAMA
$env:AIDFW_TEST_MODEL_STORE = $env:AIDFW_MODEL_STORE
python -m pytest -q -p no:cacheprovider
```

**Bash**

```bash
export AIDFW_TEST_OLLAMA="$AIDFW_OLLAMA"
export AIDFW_TEST_MODEL_STORE="$AIDFW_MODEL_STORE"
python -m pytest -q -p no:cacheprovider
```

The tests use separate temporary SQLite state and real processes. The Qwen cases exercise structured delegation and action inference, snapshot integrity, the deadline and the process-tree memory limit. The browser case uses Edge or Chromium and Node.js 22+ to complete a real approval through the dashboard. See the [50-feature verification map](VERIFICATION.md).
