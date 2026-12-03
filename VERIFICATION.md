# Feature verification

The test files linked below are runnable with pytest. Each model and browser case uses a private temporary state directory and the actual local runtime.

| # | Feature | Implementation and evidence |
|---:|---|---|
| 1 | Ephemeral minting | Signed issuance sets an exact validity interval and binding. [Multi-hop tests](tests/test_firewall.py) |
| 2 | Ed25519 keys | On-disk signing and public-key verification. [Token tamper tests](tests/test_firewall.py) |
| 3 | Strict expiration | Evaluation time, issue time, TTL, and zero skew are returned on expiry. [Expiration tests](tests/test_firewall.py) |
| 4 | Revocation | Revocation propagates to descendants and is checked against signed history. [Rollback tests](tests/test_policy_boundaries.py) |
| 5 | Replay protection | A per-token unique nonce and a signed receipt block retries and concurrent duplicates. [Concurrency tests](tests/test_policy_boundaries.py) |
| 6 | Key rotation | Retiring keys retain a bounded grace period. [Rotation tests](tests/test_firewall.py) |
| 7 | Task and session binding | The signed workflow, run, agent and instance are verified. Explicit session assertions must match. [Session tests](tests/test_policy_boundaries.py) |
| 8 | Resource pinning | Exact registered endpoints and tools, typed records, and contained file paths. [Pinning tests](tests/test_policy_boundaries.py) |
| 9 | Untrusted provenance | External ingress marks signed lineage history and tightens subsequent requests. [Provenance rollback tests](tests/test_policy_boundaries.py) |
| 10 | Unique IDs | UUIDv4 identifiers for sessions, credentials, delegation hops and tool attempts. [Ledger tests](tests/test_policy_boundaries.py) |
| 11 | Hierarchical scopes | Capability tuples carry action, target, subtree and byte constraints. [Scope tests](tests/test_firewall.py) |
| 12 | Monotonic attenuation | Every child grant must be covered by one parent grant. [Multi-hop tests](tests/test_firewall.py) |
| 13 | Depth cap | The configured depth is checked before issuance. [Depth tests](tests/test_firewall.py) |
| 14 | Action narrowing | A different verb requires its own signed capability. [Escalation tests](tests/test_firewall.py) |
| 15 | Path containment | Portable normalization, component boundaries and real file handle checks. [Path and file tests](tests/test_firewall.py) |
| 16 | TTL inheritance | Child expiry is limited to the remaining parent lease. [TTL tests](tests/test_firewall.py) |
| 17 | Delegation ledger | Signed operation history links the root, agents and terminal tool attempts. [Ledger tests](tests/test_policy_boundaries.py) |
| 18 | Scope diff | Exact additions, removals, retained scopes and parent-to-child narrowing. [Diff tests](tests/test_policy_boundaries.py) |
| 19 | Trust downgrade | Untrusted lineage admits bounded ordinary reads. [Trust tests](tests/test_firewall.py) |
| 20 | Deterministic policy | Stable rule decisions and authenticated model-result reuse for repeated evidence. [Impact and concurrency tests](tests/test_policy_boundaries.py) |
| 21 | Cumulative permissions | Workflow-wide aggregation covers grants and executed request constraints. [Ledger tests](tests/test_policy_boundaries.py) |
| 22 | Accumulation thresholds | Independent action, capability and identity limits. [Budget tests](tests/test_policy_boundaries.py) |
| 23 | Dangerous pairing guard | Configurable incompatible capability groups apply across siblings. [Pairing tests](tests/test_policy_boundaries.py) |
| 24 | Authority drift | Each ancestor is revalidated against active role profiles. [Drift tests](tests/test_firewall.py) |
| 25 | Local model classifier | Qwen assesses signed-role delegation and tool intent. [Real GGUF tests](tests/test_integration.py) |
| 26 | Output and confidence | Strict JSON field, range and alignment checks with a conservative fallback. [Parser tests](tests/test_integration.py) |
| 27 | Rules and model | Model evidence can require step-up beyond the deterministic rule tier. [GGUF workflow tests](tests/test_integration.py) |
| 28 | Weight integrity | Pinned manifest and SHA-256-verified independent runtime files. [Weight tests](tests/test_integration.py) |
| 29 | Timeout and resources | A hard deadline and process limits bound inference. [Runtime guard tests](tests/test_integration.py) |
| 30 | Model provenance | Each assessment records the file, digest, manifest, quantization and runtime version. [GGUF provenance tests](tests/test_integration.py) |
| 31 | Impact tiers | Low, medium, high and critical rules classify local resources and actions. [Impact tests](tests/test_policy_boundaries.py) |
| 32 | Approval gate | High-impact tools pause at the gateway until an explicit signed approval is present. [Tool gate tests](tests/test_policy_boundaries.py) |
| 33 | Approval snapshots | The request binds the agent, scope, lineage, risk, parameters and prior record digest. [Step-up tests](tests/test_policy_boundaries.py) |
| 34 | Approval lifecycle | Pending, approved, denied, expired and consumed decisions retain signed history. [Lifecycle tests](tests/test_firewall.py) |
| 35 | Step-up authorization | Changes to inputs, record version, policy or risk require matching new approval. [Step-up tests](tests/test_policy_boundaries.py) |
| 36 | Enforcement middleware | CLI, SDK and loopback agent routes converge on the firewall. [Transport tests](tests/test_integration.py) |
| 37 | Actionable refusals | Policy errors return a code, constraint and remediation. [Boundary tests](tests/test_policy_boundaries.py) |
| 38 | SQLite persistence | Identities, approvals, capabilities, tool state and signed audit entries survive restart. [Persistence tests](tests/test_firewall.py) |
| 39 | Hash-chained JSONL | A signed local chain mirrors transactional SQLite audit entries. [Tamper tests](tests/test_firewall.py) |
| 40 | Audit verification | Verification detects modified and missing entries and can pin a published checkpoint. [Checkpoint tests](tests/test_policy_boundaries.py) |
| 41 | Local dashboard | Loopback-only UI, local assets and same-origin API. [HTTP and browser tests](tests/test_integration.py) |
| 42 | Chain inspector | Live scopes, per-hop differences, inherited provenance and terminal decisions. [Browser workflow](tests/browser_workflow.mjs) |
| 43 | Approval queue | Status filters, exact context review and signed decision history. [Browser workflow](tests/browser_workflow.mjs) |
| 44 | Telemetry | Real counts, impact, model scores, inference duration, approval latency and depth. [Dashboard data tests](tests/test_integration.py) |
| 45 | Scenario runner | Seven scenarios use distinct record, endpoint and tool workloads on the same gateway. [Scenario tests](tests/test_integration.py) and [trust and replay tests](tests/test_workflow_control.py) |
| 46 | Multi-hop escalation tests | Widening, harmful combinations, depth, drift and rollback are exercised. [Multi-hop tests](tests/test_firewall.py) and [boundary tests](tests/test_policy_boundaries.py) |
| 47 | Real inference tests | Qwen runs against verified local GGUF weights, including timeout and integrity failures. [GGUF tests](tests/test_integration.py) |
| 48 | Approval lifecycle tests | Real SQLite decisions with expiry, resume, replay and record changes. [Lifecycle tests](tests/test_firewall.py) and [concurrency tests](tests/test_policy_boundaries.py) |
| 49 | Tamper and replay tests | Altered tokens, identity and approval rows, audit bytes and publication checkpoints. [Tamper tests](tests/test_firewall.py) and [boundary tests](tests/test_policy_boundaries.py) |
| 50 | CLI and dashboard tests | Subprocess exit codes, HTTP routes, and browser approval, workflow controls and checkpoint download. [Integration tests](tests/test_integration.py) |
