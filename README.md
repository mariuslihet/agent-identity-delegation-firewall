# Agent Identity & Delegation Firewall

Offline authorization for local agents. Ed25519 identities bind an agent instance and session to a workflow and run. After deterministic scope checks, the firewall runs the pinned Qwen2.5 3B Instruct GGUF for delegation alignment and tool risk. Signed audit evidence records every granted hop and terminal tool call.

## Setup

Use Python 3.12 or newer in a virtual environment of your choice. From the project directory, install the package with `python -m pip install .`. For an offline installation, supply a local wheel directory to pip with `--no-index --find-links`. Include the build dependencies and `cryptography` in that directory.

Start the dashboard from PowerShell or Bash with one command.

```text
python -m aidfw serve --open
```

The firewall looks for Ollama 0.40.19 on your executable search path and in supported installation locations. It checks Ollama’s model stores for the pinned Qwen2.5 3B Instruct GGUF. A copy of the exact `qwen2.5-3b-instruct-q4_k_m.gguf` can also be placed in the `models` directory under the firewall state directory. The firewall verifies the model digest before loading it. If an asset is missing or incompatible, the dashboard opens in conservative approval mode.

- Use `python -m aidfw doctor` to see which local assets were found. In the dashboard, open **Runtime & policy** to see setup status, rescan after adding model files, or run a real inference diagnostic.
- For a custom installation, set `AIDFW_OLLAMA` and `AIDFW_MODEL_STORE`, or save explicit settings with `model-configure --ollama ... --store ...`. `serve --no-model` skips discovery. Omit `--open` to print the link without opening a browser.
- The first default dashboard port is 8765. Later starts reuse the workspace’s last port when available. If the automatic port is occupied, the server picks a free loopback port and prints its URL. Pass `--port` to select a port. Use `--state` before the subcommand to choose a different state directory.

Open the full dashboard link printed by `serve`. The access key persists with the local workspace, and the browser remembers it for that dashboard address. Run `python -m aidfw access-link` with the same state settings to recover the link. **Approvals → Sign out of this browser** clears its saved access. Run `access-link --rotate` to revoke the old key and print a replacement. The local operator ID is assigned automatically and stays the same when the key is replaced.

The three catalogue and survey scenarios write and read back distinct records. **Workflow status** calls a workflow-bound local endpoint, and **Shipping manifest checksum** exercises a high-impact registered tool. **Untrusted field notes** shows a write permission removed at a trust boundary. **Dispatch replay check** shows a duplicate nonce being rejected. Review pending requests in **Approval queue**, then select **Resume approved action**.

The **Overview** shows seven-day policy activity, pending approvals, and recent runs. **Workflows** has a searchable directory with scoped approvals, delegation trees, pause and resume controls, and confirmed identity revocation. **Audit ledger** filters signed events by type, outcome, and workflow, target, attempt, or denial code. Export uses the currently loaded results. **Runtime & policy** shows role capabilities, local model configuration, and signing-key lifecycles. Its diagnostic runs a fixed prompt against the configured GGUF.

The installed firewall runs offline. It starts a private Ollama process on loopback with cloud access disabled, CPU inference, a 2,048-token context, and a bounded response. Windows uses a Job Object for the managed process tree. Linux uses per-process address-space limits.

## CLI and operating boundaries

- `mint`, `delegate`, and `execute` accept a JSON file path or `-` for standard input. Their fields match the argument names in [the gateway](aidfw/firewall.py). Agent-facing operations should receive only the scoped token and their binding. Local operators own issuance, policy and the state directory.
- `scenario archive`, `scenario weather`, and `scenario garden` run from the terminal. Use `approve APPROVAL_ID approved` and call `scenario-resume` with a JSON object containing `request` from the scenario's `continuation` and the matching `approval_id`. Use `operator-id` to print the local ID. Keep token-bearing output private.
- `scenario workflow-status` and `scenario checksum` exercise the two registered callable targets. `inspect WORKFLOW RUN` returns the exact chain, attenuation, cumulative scopes, signed decisions and terminal tool calls.
- In **Delegation chain**, select a run and supply a reason to pause or resume it. The CLI equivalent is `workflow-state WORKFLOW RUN paused|active --reason REASON`. A pause blocks new work for that run. After resuming, issue a fresh request and approval.
- `audit-verify` reads SQLite and JSONL and returns the signed chain head or the first mismatch. Exit codes are **0** for success, **2** for denial or failure, and **3** for an action waiting for approval.
- To check a published audit prefix, use **Download audit checkpoint** or save the successful CLI JSON report to independently controlled storage. Pass it to `audit-verify --checkpoint FILE`. A valid chain can extend the checkpoint. A rolled-back or changed prefix fails verification.
- Add signed operator notes in **Workflows** and use **Download signed evidence** to save that run’s identities, effective authority, and recent decisions and notes. The CLI equivalent is `workflow-evidence WORKFLOW RUN`. Verify the downloaded report against the originating workspace with `evidence-verify FILE`. In **Audit ledger**, the From and Through date filters use the browser’s local calendar.
- In **Workflows**, search by workflow name, run ID, agent name, or identity ID. Select **Watch workflow** to add a run to the persistent watchlist, and use **Watched only** to show those runs. **Copy run link** opens a run directly in an authenticated dashboard tab.
- In **Approvals**, combine workflow, risk tier, readiness, and deadline filters to find requests that need attention. The deadline filter shows pending approvals that expire within the selected period. **Open workflow** links each verified request to its run.
- In **Audit ledger**, filter by exact operator ID alongside dates, event type, and search. In **Telemetry**, choose the last 24 hours, 7 days, 30 days, or all time.
- In **Runtime**, select **Download policy JSON** to export the active authorization rules and their policy fingerprint.
- Open **Identity lifecycle** in a workflow’s delegation chain to sort identities by expiry and filter by active, expiring, expired, or revoked state. The revocation view includes descendants whose authority was revoked through an ancestor.
- Use **Open run audit** to view signed events for one exact workflow run. Select an event’s sequence number for a direct link to its signed payload.
- For a bounded **Telemetry** period, select **Compare with preceding period** to see counts and changes against the previous window of equal length.
- Use **Verify workflow evidence** in **Runtime** to check an exported JSON file against the originating workspace’s signing keys and audit checkpoint. The file stays local and has a 16 MiB upload limit.
- Use **Workspace lockdown** in **Runtime** to suspend identity issuance, delegation, tool calls, and new approvals across the workspace. A lockdown takes effect when the signed change commits. Resuming leaves existing approvals stale, so agents must request fresh ones. The CLI equivalent is `workspace-lockdown lock|resume --reason REASON`.
- Use `suspend-identity ID --reason REASON` to pause an identity and its descendants. The gateway rejects tool calls and delegations from the suspended branch and blocks approval of its pending requests. Sibling branches continue under their own permissions. After release or expiry, the suspended branch needs fresh approval for actions that require it.
- Use `step-up-rule TARGET --reason REASON` to require operator approval for matching tool calls even when the risk assessment is low. Use `--verb` to select an action, `--role` to select the calling identity’s role, and `--subtree` for record or file descendants. The signed scope and all existing authorization checks still apply. Changes affect approvals for matching requests.
- Use `step-up-rule TARGET --operation delegate --reason REASON` to require approval before a matching permission is delegated. In this mode, `--role` selects the child role and `--verb` selects the capability action. A broader child scope matches a protected resource inside it. The operator API accepts `"operation": "delegate"` on the same step-up route.
- Review these requests in **Approvals** under **Delegations**. A pending request issues no child credential. After approval, repeat the same delegation with its `approval_id` and a fresh `nonce`. The review binds the original parent, child agent and instance, role, requested and granted scope, lifetime, and stated purpose. The gateway consumes it once when it issues the child token.
- Use `--minutes` on either command for an expiry of up to seven days. `permission-controls` lists the active controls. Use `release-permission-control identity_suspension|step_up_rule CONTROL_ID --reason REASON` to release one. Overlapping controls remain active independently. The operator API exposes the same functions at `GET /api/permission-controls` and `POST /api/permissions/suspend`, `/api/permissions/step-up`, and `/api/permissions/release`.
- Set a **Tool call budget** in a workflow’s run controls. It caps the total successful calls in that run, including calls made before the budget was set. Zero blocks tool calls, and a blank limit removes the cap. The CLI equivalent is `workflow-budget WORKFLOW RUN --limit LIMIT --reason REASON`. Omit `--limit` to remove it.
- Use **Withdraw approval** on an approved request before its tool call runs. The signed audit records the reason, the withdrawn approval can no longer be used, and the agent can submit a fresh request. The CLI equivalent is `withdraw-approval APPROVAL_ID --reason REASON`.
- Use **Dismiss request** on a pending approval to close it without blocking future submissions. The signed audit records the reason. The CLI equivalent is `dismiss-approval APPROVAL_ID --reason REASON`.
- Agents can cancel their own pending requests with `POST /api/agent/cancel-approval`. Supply the agent token in the Bearer header and send `binding`, a fresh `nonce`, `approval_id`, and `reason` as JSON. For `cancel-approval FILE` or `cancel-approval -` through the CLI, include `token` in the input JSON.
- The pending queue defaults to eight requests per identity and 32 per run. Set `max_pending_approvals_per_identity` and `max_pending_approvals_per_run` in the local policy to change those limits. Matching retries reuse the existing request. New requests at capacity return HTTP **429**.
- In **Records**, search local resources, including deleted records with saved history. Each successful write, delete, or restoration adds a version linked to its signed audit event. The ledger carries content fingerprints. Version text stays in the local database and the operator can open it in **Records**.
- Compare two saved revisions before restoring content. To restore, open a saved version, enter the complete resource name, and provide a reason. The gateway checks that the current revision still matches the one you reviewed and that no matching write hold is active. A successful restoration creates a new revision. Write and delete approvals become stale when the record revision changes, even if its contents later return to the same value.
- Upgrades preserve existing records. The next successful write or delete captures the old value as a baseline before applying the change. Earlier values from before version tracking are unavailable. Once version tracking starts, use the upgraded gateway for all record writes.
- The terminal equivalents are `records`, `record-history TARGET`, `record-version TARGET REVISION`, `record-compare TARGET LEFT RIGHT`, and `record-restore TARGET REVISION --expected-revision CURRENT --confirm TARGET --reason REASON`. Run these against the same workspace as the dashboard.
- In **Records**, open **Recovery plans** to stage up to 20 restorations. Enter explicit resource and revision pairs, or select a local audit checkpoint and resource names to find the newest signed version of each resource at that sequence. A source must contain saved text. Preparation leaves record contents intact and records the sources, reviewed current revisions, reason, and expiry.
- Validate the plan and enter its ID to apply it. One blocked record prevents the entire plan from applying. A successful application creates versions only where content changed and records a signed receipt. Reapplying the same plan returns the original results. Plans default to 30 minutes and can be cancelled before application.
- Use `prepare-recovery FILE` or `prepare-recovery -` with JSON containing `reason` and either `items` (an array of objects with `target` and `revision`) or `checkpoint` and `targets`. Set `duration_minutes` to choose another expiry between 1 and 120 minutes. Use `recovery-plans`, `recovery-plan PLAN_ID`, `apply-recovery PLAN_ID --confirm PLAN_ID`, and `cancel-recovery PLAN_ID --reason REASON` for the same operations through the CLI.
- Use **Resource holds** in **Runtime** to block an exact target or a record or file subtree. Apply the hold to a specific action or all actions and choose a duration of up to seven days, or leave it active until released. Overlapping holds remain independent. Any previously issued approval for a matching request becomes stale, so the agent must request a fresh approval after release or expiry. The terminal commands are `resource-hold TARGET --reason REASON`, `resource-holds`, and `release-resource-hold HOLD_ID --reason REASON`. Add `--verb`, `--subtree`, or `--minutes` to narrow the hold or set an expiry.
- **Policy lab** previews a proposed action against an issued identity, its signed lineage, and the workflow’s active policy. A preview uses a matching verified cached assessment when available. It leaves the workflow and approval queue untouched. **Compare workflow runs** shows exact effective capability changes, identity and role counts, and recent decisions.
- `rotate --grace-ms MILLISECONDS` rotates the signing key. `revoke ID` invalidates that identity and its descendants. The active role policy is defined in the state's `config.json`.
- `record:` targets operate on SQLite records with transactional writes and deletes. `file:` targets read regular UTF-8 files from the state's `files` directory. `tool:sha256` hashes a bounded text argument. `endpoint:local/workflow/status` returns status for the signed workflow and run. Use lowercase portable local paths.
- Local agent processes can call `POST /api/agent/delegate` or `POST /api/agent/execute` with their signed token in the Bearer header and the remaining CLI request fields in JSON. Those credentials authorize agent operations. The dashboard and approval routes use a separate operator credential. Agent responses use HTTP **200** for success, **403** for policy denial, and **409** for approval required.

The trust boundary is the application gateway. Agents must reach these tools through it. Trusted integrations mark incoming external content with `untrusted=true`, which persists on the identity and tightens subsequent calls and delegations. Keep agent processes away from the operator state directory and signing keys using OS account permissions. The audit verification checks consistency and signatures against the local key registry. Export the reported chain head to separately controlled storage when independent evidence against state rollback is required.

## Verification

Install the test extra with `python -m pip install ".[test]"`, using the same offline pip options if needed. From the project directory, run `python -m pytest -q -p no:cacheprovider`.

For the real Qwen tests, use `doctor` to find the executable and model store detected on your machine, then set `AIDFW_TEST_OLLAMA` and `AIDFW_TEST_MODEL_STORE` to those locations. For the browser test, set `AIDFW_TEST_BROWSER` to your local Edge or Chromium executable and put Node.js 22 or newer on your shell’s executable search path. Tests that require a runtime skip when its test variables are absent.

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
