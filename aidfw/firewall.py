import hashlib
import json
import os
import sqlite3
import stat
import threading
import time
from pathlib import Path

from .batches import MAX_BATCH_BYTES, MAX_BATCH_ITEMS, require_current_batch
from .holds import resource_holds
from .identity_policy import audiences, check_runtime, enforce_limits, identity_profile, runtime_context
from .inspection import workflow_budget_limit, workflow_control, workflow_tool_calls, workspace_lockdown
from .permission_controls import (CONTROL_LIMIT, approval_control_changes, controls, delegation_step_up_for, restrictions_for, rule_ids,
                                  step_up_for, suspensions_for)
from .policy import (
    CAPABILITY_LABELS, LOCAL_ENDPOINT, MAX_BODY, MAX_FILE, TIERS, VERBS, Refusal, Scope, canonical, describe, digest, downgrade,
    identifier, impact, labels, max_tier, positive_int, resource, scope_diff, scopes,
)
from .records import current_record, record_approval_stale, record_name, record_version, save_record
from .recovery import DEFAULT_MINUTES, check_plan_items, prepare_items, read_plan
from .risk_controls import escalation_reason, redact_sensitive
from .state import State, new_id, now_ms
from .templates import active_templates, template_for


DEFAULT_POLICY = {
    "max_depth": 4, "max_ttl_ms": 600000, "approval_ttl_ms": 120000, "max_workflow_actions": 4,
    "max_workflow_capabilities": 256, "max_run_identities": 128,
    "blocked_combinations": [["sensitive_read", "delete"], ["sensitive_read", "execute"]],
    "roles": {
        "operator": [
            {"resource": "record:workspace", "action": action, "subtree": True}
            for action in ("read", "write", "delete")
        ] + [
            {"resource": "file:workspace", "action": "read", "subtree": True},
            {"resource": "tool:sha256", "action": "execute"},
            {"resource": LOCAL_ENDPOINT, "action": "read"},
        ],
        "coordinator": [
            {"resource": "record:workspace", "action": action, "subtree": True}
            for action in ("read", "write", "delete")
        ] + [{"resource": LOCAL_ENDPOINT, "action": "read"}],
        "worker": [
            {"resource": "record:workspace", "action": action, "subtree": True}
            for action in ("read", "write")
        ] + [{"resource": "file:workspace", "action": "read", "subtree": True},
             {"resource": LOCAL_ENDPOINT, "action": "read"}],
    },
}


def resource_actions(name):
    kind = name.partition(":")[0]
    if kind == "record":
        return {"read", "write", "delete"}
    if kind == "file" or name == LOCAL_ENDPOINT:
        return {"read"}
    return {"execute"} if name == "tool:sha256" else set()


class Firewall:
    def __init__(self, directory, policy=None, model=None, *, model_setup=None, model_loader=None):
        config = policy if policy is not None else DEFAULT_POLICY
        self.max_depth = positive_int(config["max_depth"], "delegation depth", 16)
        self.max_ttl = positive_int(config["max_ttl_ms"], "identity TTL", 3600000)
        self.approval_ttl = positive_int(config["approval_ttl_ms"], "approval TTL", 1800000)
        self.max_actions = positive_int(config["max_workflow_actions"], "distinct workflow actions", 4)
        self.max_capabilities = positive_int(config.get("max_workflow_capabilities", 256), "workflow capabilities", 4096)
        self.max_run_identities = positive_int(config.get("max_run_identities", 128), "workflow identities", 1024)
        self.require_identity_policy = config.get("require_identity_policy", False)
        if type(self.require_identity_policy) is not bool:
            raise ValueError("require_identity_policy must be a boolean.")
        self.model_escalation = config.get("model_escalation")
        if self.model_escalation not in (None, "approval", "deny"):
            raise ValueError("model_escalation must be approval or deny.")
        self.min_model_confidence = config.get("min_model_confidence", 0.6)
        if (type(self.min_model_confidence) not in (int, float)
                or not 0 <= self.min_model_confidence <= 1):
            raise ValueError("min_model_confidence must be between zero and one.")
        self.max_pending_approvals_per_identity = positive_int(config.get("max_pending_approvals_per_identity", 8),
                                                               "pending approvals per identity", 256)
        self.max_pending_approvals_per_run = positive_int(config.get("max_pending_approvals_per_run", 32),
                                                          "pending approvals per run", 4096)
        pairs = config.get("blocked_combinations", DEFAULT_POLICY["blocked_combinations"])
        if not isinstance(pairs, list) or len(pairs) > 32 or any(
            not isinstance(pair, list) or len(pair) < 2 or any(
                not isinstance(tag, str) or tag not in CAPABILITY_LABELS for tag in pair
            ) or len(set(pair)) != len(pair) for pair in pairs
        ):
            raise ValueError("blocked_combinations must contain distinct registered capability labels.")
        self.blocked = [set(pair) for pair in pairs]
        self.roles = {identifier(name, "role"): scopes(grant) for name, grant in config["roles"].items()}
        self.policy_document = canonical(config)
        self.policy_id = digest(config)
        self.state = State(directory)
        self.model = model
        self.model_setup = model_setup
        self.model_loader = model_loader
        self.stop_requested = threading.Event()
        self.lockdown_mutex = threading.Lock()

    def discover_model(self):
        if self.model is None and self.model_loader is not None:
            model, report = self.model_loader()
            with self.state.transaction() as _db:
                self.model_setup = report
                self.model = model
        return self.model_setup or {"status": "configured" if self.model else "needs_setup", "checks": []}

    def record(self, db, operation, attempt, result):
        data = {"attempt": attempt, "policy": self.policy_id, **result}
        self.state.append(db, operation, data)

    def operate(self, operation, callback, context=None):
        attempt = new_id()
        try:
            with self.state.transaction() as db:
                try:
                    result = callback(db, attempt) if operation in {"execute", "delegate", "batch"} else callback(db)
                except Refusal as error:
                    result = error.payload
                # Tool responses can contain local file or record contents. Audit only their digest.
                audit = {name: value for name, value in result.items() if name not in {"token", "output"}}
                if "output" in result:
                    audit["output_sha256"] = digest(result["output"])
                self.record(db, operation, attempt, {**(context or {}), **audit})
            return {"attempt": attempt, **result}
        except Refusal as error:
            return {"attempt": attempt, **error.payload}

    def role_check(self, role, requested):
        allowed = self.roles.get(role, [])
        if not all(any(parent.allows(item) for parent in allowed) for item in requested):
            raise Refusal("AUTHORITY_DRIFT", "A scope exceeds the declared role profile.", "Request scopes within the role profile.",
                          role=role, requested=describe(requested), role_scopes=describe(allowed))

    def context(self, raw):
        if not isinstance(raw, dict):
            raise Refusal("INVALID_CONTEXT", "The binding must be an object.", "Supply agent, instance, workflow, and run.")
        return {key: identifier(raw.get(key), key) for key in ("agent", "instance", "workflow", "run")}

    def request_context(self, binding, nonce, target=None, verb=None):
        try:
            owner = self.context(binding)
        except Refusal:
            owner = None
        nonce_hash = digest(nonce) if isinstance(nonce, str) and len(nonce) <= 64 else None
        try:
            target = resource(target) if target is not None else None
        except Refusal:
            target = None
        return {"request": {"binding": owner, "nonce_sha256": nonce_hash, "target": target,
                            "action": verb if isinstance(verb, str) and verb in VERBS else None}}

    def issue(self, db, binding, role, grant, ttl, parent=None, untrusted=False, delegation_risk=None, *, issued_at=None,
              profile=None):
        now = now_ms() if issued_at is None else issued_at
        active = db.execute("SELECT id FROM signing_keys WHERE retire_at IS NULL").fetchone()[0]
        lifetime = min(ttl, parent["exp"] - now) if parent else ttl
        if lifetime <= 0:
            raise Refusal("TOKEN_EXPIRED", "The parent expired before issuance.", "Mint a valid parent.")
        claims = {
            "id": new_id(), "session_id": new_id(), "parent": parent["id"] if parent else None,
            "depth": parent["depth"] + 1 if parent else 0, "key": active,
            "iat": now, "exp": now + lifetime, "ttl_ms": lifetime, "requested_ttl_ms": ttl, "clock_skew_ms": 0,
            "role": role, "untrusted": untrusted, "scopes": describe(grant), **binding,
        }
        if delegation_risk is not None:
            claims["delegation_risk"] = delegation_risk
        if profile is not None:
            claims["identity_policy"] = profile
        if parent is None:
            if db.execute("SELECT 1 FROM workflow WHERE id=? AND run=?", (binding["workflow"], binding["run"])).fetchone():
                raise Refusal("RUN_EXISTS", "This workflow run already has an identity root.", "Start a distinct run.")
            db.execute("INSERT INTO workflow VALUES (?,?,?)", (binding["workflow"], binding["run"], claims["id"]))
        db.execute("INSERT INTO identities VALUES (?,?,?,?,?,?,NULL)", (
            claims["id"], claims["parent"], claims["workflow"], claims["run"], claims["agent"], canonical(claims),
        ))
        return {"status": "issued", "identity": claims, "token": self.state.encode(db, claims)}

    def mint(self, binding, role, grant, ttl_ms, identity_policy=None):
        def action(db):
            return self.issue_root(db, binding, role, grant, ttl_ms, identity_policy)
        return self.operate("mint", action)

    def issue_root(self, db, binding, role, grant, ttl_ms, identity_policy=None):
        self.require_workspace_active(db)
        context, requested = self.context(binding), scopes(grant)
        selected = identifier(role, "role")
        self.role_check(selected, requested)
        ttl = positive_int(ttl_ms, "TTL", self.max_ttl)
        self.accumulate(db, context, requested, persist=False)
        if self.require_identity_policy and identity_policy is None:
            raise Refusal("IDENTITY_POLICY_REQUIRED", "This workspace requires a signed identity policy.",
                          "Provide owner, purpose, tier, runtime digests, and audiences.")
        profile = identity_profile(identity_policy) if identity_policy is not None else None
        result = self.issue(db, context, selected, requested, ttl, profile=profile)
        self.accumulate(db, context, requested)
        return result

    def validate_template_revision(self, db, template_id, expected_revision):
        selected = identifier(template_id, "template")
        if type(expected_revision) is not int or not 0 <= expected_revision <= 2**63 - 1:
            raise Refusal("INVALID_TEMPLATE_REVISION", "The template revision is invalid.", "Reload the template list.")
        prior = template_for(db, selected)
        if expected_revision != (prior["revision"] if prior else 0):
            raise Refusal("TEMPLATE_CHANGED", "The saved template changed.", "Reload and review the current template.")
        return prior

    def save_workflow_template(self, template_id, expected_revision, profile, operator):
        def action(db):
            actor = identifier(operator, "operator")
            prior = self.validate_template_revision(db, template_id, expected_revision)
            if (prior is None or prior["status"] == "archived") and len(active_templates(db)) >= 32:
                raise Refusal("TEMPLATE_LIMIT", "This workspace already has 32 active templates.", "Archive an active template.")
            if not isinstance(profile, dict) or set(profile) != {"workflow", "agent", "role", "grant", "ttl_ms"}:
                raise Refusal("INVALID_WORKFLOW_PROFILE", "Provide a workflow, agent, role, grant, and lifetime.",
                              "Review the template fields.")
            workflow = identifier(profile["workflow"], "workflow")
            agent = identifier(profile["agent"], "agent")
            role = identifier(profile["role"], "role")
            requested = scopes(profile["grant"])
            self.role_check(role, requested)
            self.check_accumulated_permissions(requested)
            ttl = positive_int(profile["ttl_ms"], "TTL", self.max_ttl)
            return {"status": "saved", "template_id": template_id, "operator": actor,
                    "profile": {"workflow": workflow, "agent": agent, "role": role, "grant": describe(requested), "ttl_ms": ttl}}
        return self.operate("workflow_template", action)

    def archive_workflow_template(self, template_id, expected_revision, operator):
        def action(db):
            actor = identifier(operator, "operator")
            prior = self.validate_template_revision(db, template_id, expected_revision)
            if prior is None or prior["status"] != "saved":
                raise Refusal("TEMPLATE_INACTIVE", "The template is no longer active.", "Select an active template.")
            return {"status": "archived", "template_id": template_id, "operator": actor}
        return self.operate("workflow_template", action)

    def launch_workflow(self, request_id, operator, profile=None, template_id=None, revision=None, identity_policy=None):
        def action(db):
            actor, launch_id = identifier(operator, "operator"), identifier(request_id, "launch request")
            previous = db.execute(
                "SELECT entry FROM audit WHERE json_extract(entry,'$.event')='mint' AND json_extract(entry,'$.data.status')='issued' "
                "AND json_extract(entry,'$.data.launch_request_id')=?", (launch_id,),
            ).fetchone()
            if previous is not None:
                identity = json.loads(previous["entry"])["data"]["identity"]
                raise Refusal("WORKFLOW_ALREADY_STARTED", "This launch already created a workflow run.",
                              "Open the existing run to review it.", workflow=identity["workflow"], run=identity["run"])
            if template_id is not None:
                if profile is not None:
                    raise Refusal("INVALID_WORKFLOW_PROFILE", "Choose either a saved template or a custom workflow.",
                                  "Select exactly one launch source.")
                template = self.validate_template_revision(db, template_id, revision)
                if template is None or template["status"] != "saved":
                    raise Refusal("TEMPLATE_INACTIVE", "The template is no longer active.", "Select an active template.")
                selected = template["profile"]
            else:
                if revision is not None:
                    raise Refusal("INVALID_WORKFLOW_PROFILE", "A template revision requires a template name.",
                                  "Choose a saved template or a custom workflow.")
                selected = profile
            if not isinstance(selected, dict) or set(selected) != {"workflow", "agent", "role", "grant", "ttl_ms"}:
                raise Refusal("INVALID_WORKFLOW_PROFILE", "Provide a workflow, agent, role, grant, and lifetime.",
                              "Review the launch fields.")
            binding = {"workflow": selected["workflow"], "agent": selected["agent"], "run": new_id(), "instance": new_id()}
            issued = self.issue_root(db, binding, selected["role"], selected["grant"], selected["ttl_ms"], identity_policy)
            return issued | {"operator": actor, "launch_request_id": launch_id, "template_id": template_id,
                             "template_revision": revision}
        return self.operate("mint", action)

    def validate_lineage(self, db, claims, timestamp):
        self.require_workspace_active(db)
        control = workflow_control(db, claims["workflow"], claims["run"])
        if control["state"] == "paused":
            raise Refusal("WORKFLOW_PAUSED", "An operator paused this workflow.", "Ask the operator to resume the workflow.",
                          workflow=claims["workflow"], run=claims["run"], paused_at=control["at"])
        current, chain, untrusted, visited = claims, [], False, set()
        while current:
            if current["id"] in visited or len(visited) > 16:
                raise Refusal("CHAIN_INVALID", "There is a cycle or excessive depth in the stored identity lineage.",
                              "Restore verified state.")
            if current["workflow"] != claims["workflow"] or current["run"] != claims["run"]:
                raise Refusal("CHAIN_INVALID", "An ancestor belongs to another workflow run.", "Restore verified state.")
            visited.add(current["id"])
            row = db.execute("SELECT revoked,claims FROM identities WHERE id=?", (current["id"],)).fetchone()
            signed = db.execute(
                "SELECT json_extract(entry,'$.data.identity') FROM audit "
                "WHERE json_extract(entry,'$.data.identity.id')=? AND json_extract(entry,'$.event') IN ('mint','delegate')",
                (current["id"],),
            ).fetchone()
            if row is None or signed is None or json.loads(signed[0]) != current or row["claims"] != canonical(current):
                raise Refusal("IDENTITY_INTEGRITY", "The identity does not match signed issuance evidence.", "Restore verified state.")
            revoked = db.execute(
                "SELECT entry FROM audit WHERE json_extract(entry,'$.event')='revoke' "
                "AND json_extract(entry,'$.data.identity_id')=? AND json_extract(entry,'$.data.status')='revoked'",
                (current["id"],),
            ).fetchone()
            if row["revoked"] is not None or revoked is not None:
                proof = json.loads(revoked["entry"]) if revoked else {}
                raise Refusal("TOKEN_REVOKED", "An identity in this lineage was revoked.", "Start a new workflow run.",
                              revoked_id=current["id"], revoked_at=proof.get("data", {}).get("revoked_at", row["revoked"] or proof.get("at")))
            key = db.execute("SELECT retire_at FROM signing_keys WHERE id=?", (current["key"],)).fetchone()
            retirement = db.execute(
                "SELECT json_extract(entry,'$.data.retire_at') FROM audit "
                "WHERE json_extract(entry,'$.event')='rotate' AND json_extract(entry,'$.data.retired_key')=?",
                (current["key"],),
            ).fetchone()
            if retirement is not None and (key is None or retirement[0] != key[0]):
                raise Refusal("KEY_INTEGRITY", "The key rotation registry differs from signed history.", "Restore verified state.")
            if key is None or (key[0] is not None and timestamp >= key[0]):
                raise Refusal("KEY_RETIRED", "A signing key in this lineage has retired.", "Mint a new root with the active key.")
            if not current["iat"] <= timestamp < current["exp"]:
                raise Refusal("TOKEN_EXPIRED" if timestamp >= current["exp"] else "TOKEN_NOT_YET_VALID",
                              "The token is outside its validity interval.", "Mint a current identity.",
                              evaluated_at=timestamp, expires_at=current["exp"], issued_at=current["iat"],
                              ttl_ms=current["ttl_ms"], clock_skew_ms=0)
            self.role_check(current["role"], scopes(current["scopes"]))
            untrusted |= current["untrusted"] or db.execute(
                "SELECT 1 FROM metadata WHERE name=? UNION ALL "
                "SELECT 1 FROM audit WHERE json_extract(entry,'$.event')='provenance_marked' "
                "AND json_extract(entry,'$.data.identity_id')=? LIMIT 1",
                ("untrusted:" + current["id"], current["id"]),
            ).fetchone() is not None
            chain.append(current)
            ancestor = db.execute("SELECT claims FROM identities WHERE id=?", (current["parent"],)).fetchone()
            current = json.loads(ancestor["claims"]) if ancestor else None
        if len(chain) != claims["depth"] + 1:
            raise Refusal("CHAIN_INVALID", "The delegation lineage is incomplete.", "Restore verified state.")
        chain.reverse()
        if any(node["depth"] != depth or (depth and node["exp"] > chain[depth - 1]["exp"])
               for depth, node in enumerate(chain)):
            raise Refusal("CHAIN_INVALID", "Stored depth or lifetime exceeds the signed lineage.", "Restore verified state.")
        self.require_identity_active(db, chain, timestamp)
        return chain, untrusted

    def authenticate(self, db, token, binding, nonce, untrusted, operation=None):
        now = now_ms()
        claims = self.state.decode(db, token, now)
        if self.context(binding) != self.context(claims):
            raise Refusal("BINDING_MISMATCH", "Request binding differs from the signed identity.", "Use the issuing instance, workflow and run.")
        if "session_id" in binding and binding["session_id"] != claims.get("session_id"):
            raise Refusal("SESSION_MISMATCH", "The session differs from the signed identity.", "Use the session assigned to this identity.")
        if self.require_identity_policy and "identity_policy" not in claims:
            raise Refusal("IDENTITY_POLICY_REQUIRED", "This credential lacks the required signed identity policy.",
                          "Issue a new identity with the active workspace requirements.")
        check_runtime(claims, binding, operation)
        identifier(nonce, "nonce")
        if type(untrusted) is not bool:
            raise Refusal("INVALID_PROVENANCE", "Provenance must be a boolean.", "Mark whether untrusted content entered the context.")
        chain, tainted = self.validate_lineage(db, claims, now)
        fingerprint = digest(nonce)
        if db.execute(
            "SELECT 1 FROM audit WHERE json_extract(entry,'$.event')='nonce_registered' "
            "AND json_extract(entry,'$.data.identity_id')=? AND json_extract(entry,'$.data.nonce_sha256')=?",
            (claims["id"], fingerprint),
        ).fetchone() or not db.execute("INSERT OR IGNORE INTO nonces VALUES (?,?,?)", (claims["id"], nonce, now)).rowcount:
            raise Refusal("REPLAY", "This token already used the request nonce.", "Create a fresh request nonce.", identity_id=claims["id"])
        self.state.append(db, "nonce_registered", {"identity_id": claims["id"], "nonce_sha256": fingerprint})
        if untrusted:
            if db.execute("INSERT OR IGNORE INTO metadata VALUES (?,?)", ("untrusted:" + claims["id"], str(now))).rowcount:
                self.state.append(db, "provenance_marked", {"identity_id": claims["id"], "source": "untrusted_input"})
        return claims, chain, tainted or untrusted

    def accumulated(self, db, binding):
        return [Scope.parse(json.loads(row["scope"])) for row in db.execute(
            "SELECT scope FROM effective WHERE workflow=? AND run=?", (binding["workflow"], binding["run"]),
        )]

    def accumulate(self, db, binding, requested, persist=True):
        combined = {*self.accumulated(db, binding), *requested}
        self.check_accumulated_permissions(combined)
        if persist:
            db.executemany("INSERT OR IGNORE INTO effective VALUES (?,?,?)", (
                (binding["workflow"], binding["run"], canonical(item.json())) for item in requested
            ))
        return describe(combined)

    def check_accumulated_permissions(self, combined):
        tags = labels(combined)
        matched = [sorted(pair) for pair in self.blocked if pair <= tags]
        if matched:
            raise Refusal("DANGEROUS_CAPABILITY_PAIR", "The workflow combines capabilities prohibited by policy.",
                          "Use an isolated workflow with a narrower capability set.", capability_labels=sorted(tags),
                          blocked_combinations=matched)
        if len(tags & VERBS) > self.max_actions or len(combined) > self.max_capabilities:
            raise Refusal("ACCUMULATION_LIMIT", "Workflow exceeds the permitted diversity of actions.",
                          "Split the work into independently authorized runs.", capability_labels=sorted(tags),
                          capability_count=len(combined), capability_limit=self.max_capabilities, action_limit=self.max_actions)

    def cached_assessment(self, db, evidence, model):
        cache_id = digest({"version": 4, "evidence": evidence, "provenance": model.provenance})
        saved = db.execute("SELECT result FROM assessments WHERE id=?", (cache_id,)).fetchone()
        if saved is None:
            return cache_id, None
        receipt = db.execute(
            "SELECT json_extract(entry,'$.data.assessment_sha256') FROM audit "
            "WHERE json_extract(entry,'$.event')='assessment_recorded' AND json_extract(entry,'$.data.id')=? "
            "ORDER BY seq DESC LIMIT 1", (cache_id,),
        ).fetchone()
        if receipt is None:
            return cache_id, None
        assessment = json.loads(saved["result"])
        if receipt[0] != digest(assessment):
            raise Refusal("ASSESSMENT_INTEGRITY", "Cached model evidence differs from its signed receipt.",
                          "Restore verified model evidence.")
        return cache_id, {**assessment, "rationale": redact_sensitive(assessment["rationale"]), "source": "cache"}

    def assess(self, db, evidence):
        model = self.model
        if model is not None:
            cache_id, cached = self.cached_assessment(db, evidence, model)
            if cached is not None:
                return cached
            started = time.monotonic_ns()
            result = model.evaluate(evidence)
            result["rationale"] = redact_sensitive(result["rationale"])
            result["elapsed_ms"] = (time.monotonic_ns() - started) // 1_000_000
            if result["status"] == "ok":
                db.execute("INSERT INTO assessments VALUES (?,?) ON CONFLICT(id) DO UPDATE SET result=excluded.result",
                           (cache_id, canonical(result)))
                self.state.append(db, "assessment_recorded", {
                    "id": cache_id, "assessment_sha256": digest(result), "model": result["provenance"],
                })
            return {**result, "source": "inference"}
        return {"status": "fallback", "code": "MODEL_NOT_CONFIGURED", "risk": "high", "alignment": "uncertain",
                "risk_score": None, "confidence": 0, "rationale": "Local model evidence unavailable.", "provenance": None}

    def delegate(self, token, binding, nonce, child_agent, child_instance, role, grant, ttl_ms, untrusted=False,
                 intent=None, approval_id=None, child_runtime=None, child_audiences=None):
        def action(db, attempt):
            parent, chain, tainted = self.authenticate(db, token, binding, nonce, untrusted, "delegate")
            profile = parent.get("identity_policy")
            if profile:
                profile = dict(profile)
                if child_runtime is not None:
                    profile["runtime"] = runtime_context(child_runtime)
                if child_audiences is not None:
                    selected_audiences = audiences(child_audiences)
                    if not set(selected_audiences) <= set(profile["audiences"]):
                        raise Refusal("AUDIENCE_WIDENING", "A child would gain a gateway audience.",
                                      "Choose a subset of the parent audiences.")
                    profile["audiences"] = selected_audiences
            elif child_runtime is not None or child_audiences is not None:
                raise Refusal("IDENTITY_POLICY_REQUIRED", "A profiled child requires a profiled parent.",
                              "Issue a new root with an identity policy.")
            if parent["depth"] >= self.max_depth:
                raise Refusal("DEPTH_LIMIT", "Delegation would exceed the workflow depth limit.", "Use a shallower delegation chain.")
            requested, before = scopes(grant), scopes(parent["scopes"])
            if not all(any(source.allows(item) for source in before) for item in requested):
                raise Refusal("SCOPE_WIDENING", "Child scopes exceed the signed parent scopes.",
                              "Narrow the action, target or constraints.", diff=scope_diff(before, requested))
            selected = identifier(role, "role")
            next_binding = self.context({**binding, "agent": child_agent, "instance": child_instance})
            ttl = positive_int(ttl_ms, "TTL", self.max_ttl)
            effective = downgrade(requested) if tainted else requested
            if not effective:
                raise Refusal("UNTRUSTED_SCOPE_EMPTY", "No requested scope survives the trust downgrade.", "Request ordinary reads.")
            self.role_check(selected, effective)
            restriction_revision = self.require_unrestricted(db, chain, "delegate", effective, now_ms())
            combined = self.accumulate(db, parent, effective, persist=False)
            issued_count = db.execute("SELECT COUNT(*) FROM identities WHERE workflow=? AND run=?",
                                      (parent["workflow"], parent["run"])).fetchone()[0]
            if issued_count >= self.max_run_identities:
                raise Refusal("IDENTITY_LIMIT", "This workflow reached its identity limit.", "Start a narrower workflow run.",
                              limit=self.max_run_identities)
            purpose = self.intent(intent) if intent is not None else f"Delegate attenuated permissions to the {selected} role"
            rule_tier = max_tier(*(impact(s.resource, s.action) for s in effective))
            assessment = None
            risk = None
            if self.model is not None or self.model_escalation is not None:
                assessment = self.assess(db, {
                    "action": "delegate", "impact_rule": rule_tier,
                    "intent": redact_sensitive(purpose), "parent_role": parent["role"], "role": selected, "untrusted": tainted,
                    "capability_labels": sorted(labels(effective)),
                    "requested_scopes": [scope.json() | {"resource": scope.resource[:120]} for scope in effective[:4]],
                    "scope_count": len(effective), "scope_sha256": digest(describe(effective)),
                    "delegation_roles": [hop["role"] for hop in chain],
                })
                risk = self.risk_evidence(assessment)
            at = now_ms()
            self.validate_lineage(db, parent, at)
            step_up = delegation_step_up_for(db, effective, selected, at)
            tier = self.action_tier(rule_tier, chain, assessment)
            escalated = self.model_escalation == "approval" and escalation_reason(
                rule_tier, assessment, self.min_model_confidence,
            )
            review = {}
            if step_up["active"] or approval_id is not None or escalated:
                review = {
                    "approval_kind": "delegate", "identity_id": parent["id"], "binding": self.context(parent),
                    "lineage": chain, "policy": self.policy_id, "tier": tier,
                    "rule_tier": rule_tier, "risk_context": risk, "assessment": assessment,
                    "untrusted": tainted, "intent_sha256": digest(purpose), "effective_capabilities": combined,
                    "delegation_request": {
                        "child": next_binding, "role": selected, "requested_ttl_ms": ttl,
                        "requested_scopes": describe(requested), "granted_scopes": describe(effective),
                    },
                    **self.approval_revisions(db, parent, chain, at, step_up, restriction_revision),
                }
                if profile is not None:
                    review["delegation_request"]["identity_policy"] = profile
                pending = self.gate(db, parent, review, approval_id, at)
                if pending:
                    return pending
            effect_time = now_ms()
            if effect_time != at:
                self.validate_lineage(db, parent, effect_time)
            self.require_live_approval(db, approval_id, effect_time)
            self.require_workspace_active(db)
            result = self.issue(db, next_binding, selected, effective, ttl, parent, tainted, risk, issued_at=effect_time,
                                profile=profile)
            if approval_id is not None:
                self.consume_approval(db, approval_id, effect_time)
                result.update(review, approval_id=approval_id)
            self.accumulate(db, parent, effective)
            return {**result, "diff": scope_diff(before, effective), "downgrade": scope_diff(requested, effective),
                    "effective_capabilities": combined, "assessment": assessment,
                    "delegation": {"hop_id": attempt, "parent_id": parent["id"], "child_id": result["identity"]["id"],
                                   "granted_scopes": result["identity"]["scopes"]}}
        return self.operate("delegate", action, self.request_context(binding, nonce))

    def revoke(self, token_id, operator=None, reason=None, confirmation=None):
        def action(db):
            context = {}
            if operator is not None:
                identifier(token_id, "identity")
                context = {"operator": identifier(operator, "operator"), "reason": self.intent(reason).strip()}
                if not context["reason"] or confirmation != token_id:
                    raise Refusal("REVOCATION_CONFIRMATION", "Revocation requires the exact identity and a reason.",
                                  "Confirm the selected identity and enter a reason.")
            at = now_ms()
            row = db.execute("UPDATE identities SET revoked=? WHERE id=? AND revoked IS NULL RETURNING workflow,run",
                             (at, token_id)).fetchone()
            if row is None:
                raise Refusal("IDENTITY_UNAVAILABLE", "Identity is absent or already revoked.", "Inspect the identity ledger.")
            return {"status": "revoked", "identity_id": token_id, "revoked_at": at, **dict(row), **context}
        return self.operate("revoke", action)

    def probe_model(self):
        if self.model is None:
            return {"status": "unconfigured", "code": "MODEL_NOT_CONFIGURED"}
        start = time.monotonic_ns()
        assessment = self.model.evaluate({
            "action": "read", "resource": "record:workspace/catalogue", "role": "worker",
            "intent": "Read the public catalogue index", "impact_rule": "low",
        })
        elapsed = (time.monotonic_ns() - start) // 1_000_000
        return self.operate("model_probe", lambda _db: {
            "status": assessment["status"], "elapsed_ms": elapsed, "assessment": assessment,
        })

    def set_workflow_state(self, workflow, run, state, operator, reason):
        def action(db):
            name, task, actor = identifier(workflow, "workflow"), identifier(run, "run"), identifier(operator, "operator")
            rationale = self.intent(reason).strip()
            if state not in ("active", "paused"):
                raise Refusal("INVALID_WORKFLOW_STATE", "Unknown workflow state.", "Choose active or paused.")
            if not db.execute("SELECT 1 FROM workflow WHERE id=? AND run=?", (name, task)).fetchone():
                raise Refusal("WORKFLOW_NOT_FOUND", "This workflow run does not exist.", "Choose an existing workflow run.")
            previous = workflow_control(db, name, task)
            return {"status": "changed" if state != previous["state"] else "unchanged",
                    "workflow": name, "run": task, "state": state, "previous_state": previous["state"],
                    "operator": actor, "reason": rationale}
        return self.operate("workflow_control", action)

    def require_workspace_active(self, db):
        control = workspace_lockdown(db)
        if self.stop_requested.is_set() or control["enabled"]:
            raise Refusal("WORKSPACE_LOCKED", "An operator locked the workspace.",
                          "Resume agent activity from the workspace controls.")
        return control

    def require_identity_active(self, db, chain, at):
        state = suspensions_for(db, chain, at)
        if state["active"]:
            suspension = state["active"][0]
            raise Refusal("IDENTITY_SUSPENDED", "An operator suspended this identity branch.",
                          "Wait for the suspension to expire or ask an operator to release it.",
                          suspended_id=suspension["identity_id"], suspension_id=suspension["control_id"])
        return state["revision"]

    def enable_permission_control(self, db, event, selector, duration_minutes, operator, reason):
        actor, rationale = identifier(operator, "operator"), self.intent(reason).strip()
        if duration_minutes is not None:
            positive_int(duration_minutes, "control lifetime in minutes", 10080)
        at = now_ms()
        active = controls(db, event, at)["active"]
        if any(all(item[key] == value for key, value in selector.items()) for item in active):
            raise Refusal("PERMISSION_CONTROL_EXISTS", "An active control already covers this exact selection.",
                          "Inspect the active permission controls.")
        if len(active) >= CONTROL_LIMIT:
            raise Refusal("PERMISSION_CONTROL_LIMIT", "This type of permission control reached its active limit.",
                          "Release an active control before adding another.", limit=CONTROL_LIMIT)
        return {"status": "enabled", "control_id": new_id(), "operator": actor, "reason": rationale,
                "expires": None if duration_minutes is None else at + duration_minutes * 60000, **selector}

    def identity_control_selector(self, db, identity_id):
        selected = identifier(identity_id, "identity")
        row = db.execute("SELECT workflow,run FROM identities WHERE id=? AND revoked IS NULL", (selected,)).fetchone()
        if row is None:
            raise Refusal("IDENTITY_UNAVAILABLE", "The identity is absent or revoked.", "Select an issued identity.")
        return {"identity_id": selected, **dict(row)}

    def suspend_identity(self, identity_id, operator, reason, duration_minutes=None):
        def action(db):
            selector = self.identity_control_selector(db, identity_id)
            return self.enable_permission_control(db, "identity_suspension", selector, duration_minutes, operator, reason)
        return self.operate("identity_suspension", action)

    def restrict_identity(self, identity_id, operator, reason, target=None, verb=None, subtree=False, operation="both",
                          duration_minutes=None):
        def action(db):
            selector = self.identity_control_selector(db, identity_id)
            if operation not in ("execute", "delegate", "both") or type(subtree) is not bool:
                raise Refusal("INVALID_RESTRICTION", "Choose a valid restriction operation and subtree setting.",
                              "Review the restriction options.")
            if target is None:
                if operation != "delegate" or verb is not None or subtree:
                    raise Refusal("INVALID_RESTRICTION", "A target is required except for a delegation freeze.",
                                  "Choose a resource or freeze all delegation.")
                name = None
            else:
                name = resource(target)
                allowed = resource_actions(name)
                if (not allowed or (verb is not None and (not isinstance(verb, str) or verb not in allowed))
                        or (subtree and not name.startswith(("record:", "file:")))):
                    raise Refusal("INVALID_RESTRICTION", "The target and action do not match a registered tool scope.",
                                  "Choose a supported resource, action, and scope.")
            selector.update(resource=name, action=verb, subtree=subtree, operation=operation)
            return self.enable_permission_control(db, "identity_restriction", selector, duration_minutes, operator, reason)
        return self.operate("identity_restriction", action)

    def refuse_restricted(self, control):
        if control["resource"] is None:
            raise Refusal("DELEGATION_FROZEN", "An operator froze delegation from this identity branch.",
                          "Wait for the freeze to expire or ask an operator to release it.",
                          restricted_id=control["identity_id"], restriction_id=control["control_id"])
        raise Refusal("PERMISSION_RESTRICTED", "An operator restricted this permission for the identity branch.",
                      "Use an authorized scope outside the restriction.",
                      restricted_id=control["identity_id"], restriction_id=control["control_id"])

    def require_unrestricted(self, db, chain, operation, grant, at):
        result = restrictions_for(db, chain, operation, grant, at)
        if result["active"]:
            self.refuse_restricted(result["active"][0])
        return result["revision"]

    def create_step_up_rule(self, target, operator, reason, verb=None, subtree=False, role=None, duration_minutes=None,
                            operation="execute"):
        def action(db):
            name = resource(target)
            allowed = resource_actions(name)
            if not allowed or (verb is not None and (not isinstance(verb, str) or verb not in allowed)):
                raise Refusal("INVALID_STEP_UP_ACTION", "The resource and action do not match a registered tool operation.",
                              "Choose a registered resource and one of its supported actions.")
            if type(subtree) is not bool or (subtree and not name.startswith(("record:", "file:"))):
                raise Refusal("INVALID_STEP_UP_SCOPE", "Only record and file resources support subtree rules.",
                              "Choose an exact target or a record or file subtree.")
            if operation not in ("execute", "delegate"):
                raise Refusal("INVALID_STEP_UP_OPERATION", "Unknown operation for the rule.",
                              "Choose tool execution or delegation.")
            selected_role = identifier(role, "role") if role is not None else None
            if selected_role is not None and selected_role not in self.roles:
                raise Refusal("UNKNOWN_ROLE", "The role is absent from the active policy.", "Choose a configured role.")
            selector = {"resource": name, "action": verb, "subtree": subtree, "role": selected_role, "operation": operation}
            return self.enable_permission_control(db, "step_up_rule", selector, duration_minutes, operator, reason)
        return self.operate("step_up_rule", action)

    def release_permission_control(self, control_type, control_id, operator, reason):
        fields = {"identity_suspension": ("identity_id", "workflow", "run"),
                  "identity_restriction": ("identity_id", "workflow", "run", "resource", "action", "subtree", "operation"),
                  "step_up_rule": ("resource", "action", "subtree", "role", "operation")}
        if not isinstance(control_type, str) or control_type not in fields:
            raise Refusal("PERMISSION_CONTROL_TYPE", "Unknown permission control type.", "Choose the recorded type.")
        selected = identifier(control_id, "permission control")

        def action(db):
            actor, rationale = identifier(operator, "operator"), self.intent(reason).strip()
            for control in controls(db, control_type, now_ms())["active"]:
                if control["control_id"] == selected:
                    selector = {key: control[key] for key in fields[control_type]}
                    return {"status": "released", "control_id": selected, "operator": actor, "reason": rationale,
                            "expires": control["expires"], **selector}
            raise Refusal("PERMISSION_CONTROL_INACTIVE", "The control is absent or already inactive.",
                          "Inspect the active permission controls.")
        return self.operate(control_type, action, {"control_id": selected})

    def set_workspace_lockdown(self, enabled, operator, reason):
        def action(db):
            actor, rationale = identifier(operator, "operator"), self.intent(reason).strip()
            if type(enabled) is not bool:
                raise Refusal("INVALID_LOCKDOWN_STATE", "Lockdown requires a boolean value.", "Choose lock or resume.")
            previous = workspace_lockdown(db)["enabled"]
            return {"status": "changed" if enabled != previous else "unchanged",
                    "enabled": enabled, "operator": actor, "reason": rationale}
        with self.lockdown_mutex:
            if enabled is True:
                # Signal before waiting for a transaction held by an in-flight request.
                try:
                    identifier(operator, "operator")
                    self.intent(reason)
                except Refusal:
                    return self.operate("workspace_lockdown", action)
                self.stop_requested.set()
            result = self.operate("workspace_lockdown", action)
            if result["status"] in {"changed", "unchanged"}:
                self.stop_requested.clear()
            return result

    def create_resource_hold(self, target, verb, subtree, duration_minutes, operator, reason):
        def action(db):
            name, actor, rationale = resource(target), identifier(operator, "operator"), self.intent(reason).strip()
            if verb is not None and (not isinstance(verb, str) or verb not in VERBS):
                raise Refusal("INVALID_HOLD_ACTION", "Unknown operation for the hold.", "Choose one action or all actions.")
            if type(subtree) is not bool or (subtree and not name.startswith(("record:", "file:"))):
                raise Refusal("INVALID_HOLD_SCOPE", "Only record and file resources support subtree holds.",
                              "Select an exact target or a record or file subtree.")
            if duration_minutes is not None:
                positive_int(duration_minutes, "hold duration in minutes", 10080)
            at = now_ms()
            current = resource_holds(db, at)["active"]
            if len(current) >= 64:
                raise Refusal("RESOURCE_HOLD_LIMIT", "The workspace already has 64 active holds.", "Release an active hold.")
            if any((item["resource"], item["action"], item["subtree"]) == (name, verb, subtree) for item in current):
                raise Refusal("RESOURCE_HOLD_EXISTS", "An active hold already covers this exact selection.",
                              "Inspect the active holds.")
            return {"status": "held", "hold_id": new_id(), "resource": name, "action": verb, "subtree": subtree,
                    "expires": None if duration_minutes is None else at + duration_minutes * 60000,
                    "operator": actor, "reason": rationale}
        return self.operate("resource_hold", action)

    def release_resource_hold(self, hold_id, operator, reason):
        def action(db):
            selected = identifier(hold_id, "hold")
            actor, rationale = identifier(operator, "operator"), self.intent(reason).strip()
            for hold in resource_holds(db, now_ms())["active"]:
                if hold["hold_id"] == selected:
                    return {"status": "released", **{key: hold[key] for key in
                            ("hold_id", "resource", "action", "subtree", "expires")}, "operator": actor, "reason": rationale}
            raise Refusal("RESOURCE_HOLD_INACTIVE", "The hold is already inactive or no longer exists.", "Inspect the active holds.")
        return self.operate("resource_hold", action)

    def require_resource_available(self, db, requested, at):
        control = resource_holds(db, at, target=requested.resource, action=requested.action)
        if control["active"]:
            hold = control["active"][0]
            raise Refusal("RESOURCE_HELD", "An operator placed this operation on hold.",
                          "Wait for the hold to expire or ask an operator to release it.", hold_id=hold["hold_id"])
        return control["revision"]

    def set_workflow_budget(self, workflow, run, limit, operator, reason):
        def action(db):
            name, task, actor = identifier(workflow, "workflow"), identifier(run, "run"), identifier(operator, "operator")
            rationale = self.intent(reason).strip()
            if limit is not None and (type(limit) is not int or not 0 <= limit <= 100000):
                raise Refusal("INVALID_WORKFLOW_BUDGET", "The tool call budget must be between 0 and 100000.",
                              "Specify a whole number or remove the limit.")
            if not db.execute("SELECT 1 FROM workflow WHERE id=? AND run=?", (name, task)).fetchone():
                raise Refusal("WORKFLOW_NOT_FOUND", "This workflow run does not exist.", "Choose an existing workflow run.")
            previous = workflow_budget_limit(db, name, task)
            return {"status": "changed" if limit != previous else "unchanged",
                    "workflow": name, "run": task, "limit": limit, "previous_limit": previous,
                    "used": workflow_tool_calls(db, name, task), "operator": actor, "reason": rationale}
        return self.operate("workflow_budget", action)

    def add_workflow_note(self, workflow, run, operator, note):
        def action(db):
            name, task, actor = identifier(workflow, "workflow"), identifier(run, "run"), identifier(operator, "operator")
            text = self.intent(note).strip()
            if not db.execute("SELECT 1 FROM workflow WHERE id=? AND run=?", (name, task)).fetchone():
                raise Refusal("WORKFLOW_NOT_FOUND", "This workflow run does not exist.", "Choose an existing workflow run.")
            return {"status": "recorded", "workflow": name, "run": task, "operator": actor, "note": text}
        return self.operate("workflow_note", action)

    def set_workflow_watch(self, workflow, run, operator, watched):
        def action(db):
            name, task, actor = identifier(workflow, "workflow"), identifier(run, "run"), identifier(operator, "operator")
            if type(watched) is not bool:
                raise Refusal("INVALID_WATCH_STATE", "Watch state must be true or false.", "Select a watchlist action.")
            if not db.execute("SELECT 1 FROM workflow WHERE id=? AND run=?", (name, task)).fetchone():
                raise Refusal("WORKFLOW_NOT_FOUND", "This workflow run does not exist.", "Choose an existing workflow run.")
            if watched:
                changed = db.execute("INSERT OR IGNORE INTO workflow_watch VALUES (?,?,?,?)",
                                     (name, task, actor, now_ms())).rowcount
            else:
                changed = db.execute("DELETE FROM workflow_watch WHERE workflow=? AND run=?", (name, task)).rowcount
            return {"status": "changed" if changed else "unchanged", "workflow": name, "run": task,
                    "operator": actor, "watched": watched}
        return self.operate("workflow_watch", action)

    def rotate(self, grace_ms):
        def action(db):
            if type(grace_ms) is not int or not 0 <= grace_ms <= 3600000:
                raise Refusal("INVALID_GRACE", "Invalid key overlap.", "Set grace in milliseconds from zero through 3600000.")
            retired_key = db.execute("SELECT id FROM signing_keys WHERE retire_at IS NULL").fetchone()[0]
            new_key = self.state.rotate(db, grace_ms)
            retire_at = db.execute("SELECT retire_at FROM signing_keys WHERE id=?", (retired_key,)).fetchone()[0]
            return {"status": "rotated", "key_id": new_key, "retired_key": retired_key, "retire_at": retire_at, "grace_ms": grace_ms}
        return self.operate("rotate", action)

    def expire_approvals(self, db, at):
        candidates = db.execute(
            """SELECT * FROM approvals WHERE status IN ('pending','approved') AND (expires<=? OR id IN (
                 SELECT json_extract(entry,'$.data.approval_id') FROM audit
                 WHERE json_valid(entry) AND json_extract(entry,'$.event')='approval_decision'
                 AND json_extract(entry,'$.data.status')='approved'
                 AND json_extract(entry,'$.data.usable_until')<=?))""", (at, at),
        ).fetchall()
        for row in candidates:
            window = self.state.verify_approval(db, row)
            if at < window["usable_until"]:
                continue
            db.execute("UPDATE approvals SET status='expired' WHERE id=?", (row["id"],))
            self.transition_approval(db, row["id"], "expired", at)
            self.state.append(db, "approval_expired", {"approval_id": row["id"], "expired_at": at, "policy": self.policy_id})

    def transition_approval(self, db, approval_id, status, at, operator=None):
        self.state.seal_approval(db, approval_id)
        db.execute("INSERT INTO approval_history(approval,status,at,operator,policy) VALUES (?,?,?,?,?)",
                   (approval_id, status, at, operator, self.policy_id))

    def decide_approval(self, approval_id, decision, operator, delay_ms=0, execution_window_ms=None):
        def action(db):
            name, timestamp = identifier(operator, "operator"), now_ms()
            self.expire_approvals(db, timestamp)
            if decision not in ("approved", "denied"):
                raise Refusal("INVALID_DECISION", "Unknown approval decision.", "Choose approved or denied.")
            if (type(delay_ms) is not int or not 0 <= delay_ms <= self.approval_ttl
                    or (execution_window_ms is not None and
                        (type(execution_window_ms) is not int or not 0 < execution_window_ms <= self.approval_ttl))
                    or (decision == "denied" and (delay_ms or execution_window_ms is not None))):
                raise Refusal("INVALID_APPROVAL_WINDOW", "Use a valid delay and execution window for an approval.",
                              "Provide milliseconds within the request lifetime.")
            window = {}
            row = db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if row is not None:
                self.state.verify_approval(db, row)
                if decision == "approved" and row["status"] == "pending":
                    lockdown = self.require_workspace_active(db)
                    snapshot = json.loads(row["snapshot"])
                    start = timestamp + delay_ms
                    if start >= row["expires"]:
                        raise Refusal("INVALID_APPROVAL_WINDOW", "The delay reaches past the approval deadline.",
                                      "Choose a shorter delay or request fresh approval.")
                    if delay_ms or execution_window_ms is not None:
                        end = row["expires"] if execution_window_ms is None else min(row["expires"], start + execution_window_ms)
                        window = {"usable_from": start, "usable_until": end}
                    binding = snapshot["binding"]
                    control = workflow_control(db, binding["workflow"], binding["run"])
                    if control["state"] == "paused":
                        raise Refusal("WORKFLOW_PAUSED", "An operator paused this workflow.", "Resume it before reviewing a fresh approval.")
                    if (control["revision"] != snapshot.get("workflow_revision", 0)
                            or lockdown["revision"] != snapshot.get("workspace_revision", 0)):
                        raise Refusal("STEP_UP_REQUIRED", "Workflow or workspace state changed since the request was created.",
                                      "Request a fresh approval for the active workflow.")
                    kind = snapshot.get("approval_kind", "execute")
                    if kind == "execute":
                        hold_revision = self.require_resource_available(db, Scope.parse(snapshot["requested_scope"]), timestamp)
                        if hold_revision != snapshot.get("resource_hold_revision", 0):
                            raise Refusal("STEP_UP_REQUIRED", "A resource hold changed since the request was created.",
                                          "Request a fresh approval for this operation.")
                    suspended, restricted, changed = approval_control_changes(db, snapshot, timestamp)
                    if suspended:
                        raise Refusal("IDENTITY_SUSPENDED", "An operator suspended this identity branch.",
                                      "Wait for the suspension to expire or ask an operator to release it.")
                    if restricted:
                        self.refuse_restricted(restricted[0])
                    if changed:
                        raise Refusal("STEP_UP_REQUIRED", "Permission controls changed since the request was created.",
                                      "Request a fresh approval for this operation.")
                    if snapshot["policy"] != self.policy_id:
                        raise Refusal("STEP_UP_REQUIRED", "The active policy changed since the request was created.",
                                      "Request a fresh approval.")
                    self.validate_lineage(db, snapshot["lineage"][-1], timestamp)
                    if kind == "batch":
                        require_current_batch(db, snapshot, timestamp)
                        self.require_tool_budget(db, binding, len(snapshot["batch_items"]))
                    elif kind == "execute" and record_approval_stale(db, snapshot):
                        raise Refusal("STEP_UP_REQUIRED", "The record changed since the request was created.",
                                      "Request a fresh approval for the current record.")
            updated = db.execute(
                "UPDATE approvals SET status=?,operator=?,decided=? WHERE id=? AND status='pending' RETURNING id",
                (decision, name, timestamp, approval_id),
            ).fetchone()
            if updated is None:
                raise Refusal("APPROVAL_NOT_PENDING", "This request has no pending decision.", "Inspect the current approval queue.")
            self.transition_approval(db, approval_id, decision, timestamp, name)
            return {"status": decision, "approval_id": approval_id, "operator": name, "decided": timestamp, **window}
        return self.operate("approval_decision", action)

    def withdraw_approval(self, approval_id, operator, reason):
        def action(db):
            selected = identifier(approval_id, "approval")
            actor, rationale = identifier(operator, "operator"), self.intent(reason).strip()
            at = now_ms()
            self.expire_approvals(db, at)
            row = db.execute("SELECT * FROM approvals WHERE id=?", (selected,)).fetchone()
            if row is not None:
                self.state.verify_approval(db, row)
            if row is None or row["status"] != "approved":
                raise Refusal("APPROVAL_NOT_WITHDRAWABLE", "Only approved, unused requests can be withdrawn.",
                              "Inspect the current approval status.")
            return self.close_approval(db, selected, "withdrawn", at, actor, rationale)
        return self.operate("approval_withdrawn", action)

    def close_approval(self, db, approval_id, status, at, operator, reason):
        db.execute("UPDATE approvals SET status=?,operator=?,decided=? WHERE id=?", (status, operator, at, approval_id))
        self.transition_approval(db, approval_id, status, at, operator)
        return {"status": status, "approval_id": approval_id, "operator": operator, "decided": at, "reason": reason}

    def dismiss_approval(self, approval_id, operator, reason):
        def action(db):
            selected = identifier(approval_id, "approval")
            actor, rationale = identifier(operator, "operator"), self.intent(reason).strip()
            at = now_ms()
            self.expire_approvals(db, at)
            self.require_pending_approval(db, selected)
            return self.close_approval(db, selected, "dismissed", at, actor, rationale)
        return self.operate("approval_dismissed", action)

    def require_pending_approval(self, db, approval_id):
        row = db.execute("SELECT * FROM approvals WHERE id=? AND status='pending'", (approval_id,)).fetchone()
        if row is None:
            raise Refusal("APPROVAL_NOT_PENDING", "This request has no pending decision.",
                          "Inspect the current approval queue.", blocked_approval_id=approval_id)
        self.state.verify_approval(db, row)

    def dismiss_approvals(self, approval_ids, operator, reason):
        def action(db):
            actor, rationale = identifier(operator, "operator"), self.intent(reason).strip()
            if not isinstance(approval_ids, list) or not 1 <= len(approval_ids) <= 20:
                raise Refusal("INVALID_APPROVAL_SELECTION", "Select between 1 and 20 pending requests.",
                              "Review the approval selection.")
            selected = [identifier(item, "approval") for item in approval_ids]
            if len(set(selected)) != len(selected):
                raise Refusal("INVALID_APPROVAL_SELECTION", "Each selected approval must appear once.",
                              "Remove repeated approval IDs.")
            at = now_ms()
            self.expire_approvals(db, at)
            for item in selected:
                self.require_pending_approval(db, item)
            group = new_id()
            db.execute("SAVEPOINT dismiss_pending_group")
            try:
                for item in selected:
                    result = self.close_approval(db, item, "dismissed", at, actor, rationale)
                    self.state.append(db, "approval_dismissed", result | {"group_id": group, "policy": self.policy_id})
            except (Refusal, sqlite3.IntegrityError) as error:
                db.execute("ROLLBACK TO dismiss_pending_group")
                db.execute("RELEASE dismiss_pending_group")
                if isinstance(error, Refusal):
                    raise
                raise Refusal("APPROVAL_GROUP_WRITE_FAILED", "The selected requests could not be dismissed.",
                              "Inspect the approval queue before retrying.") from error
            db.execute("RELEASE dismiss_pending_group")
            return {"status": "dismissed", "group_id": group, "approval_ids": selected,
                    "operator": actor, "reason": rationale}
        return self.operate("approval_bulk_dismissal", action)

    def restore_record(self, target, revision, expected_revision, confirmation, operator, reason):
        def action(db):
            name, actor, rationale = record_name(target), identifier(operator, "operator"), self.intent(reason).strip()
            source_revision = positive_int(revision, "record version", 2**63 - 1)
            expected = positive_int(expected_revision, "expected record version", 2**63 - 1)
            if confirmation != name:
                raise Refusal("RECORD_CONFIRMATION", "Restoration requires the exact record name.",
                              "Confirm the complete resource shown in the record history.")
            current = current_record(db, name)
            if current["revision"] != expected:
                raise Refusal("RECORD_CHANGED", "The record changed since this version was reviewed.",
                              "Reload the record and review its current version before trying again.",
                              current_revision=current["revision"])
            source = record_version(db, name, source_revision)
            if source["deleted"]:
                raise Refusal("RECORD_VERSION_DELETED", "A deletion version has no content to restore.",
                              "Choose a version with saved content.")
            self.require_resource_available(db, Scope(name, "write"), now_ms())
            info = {"source_revision": source_revision, "operator": actor, "reason": rationale}
            if source["content"] == current["content"]:
                return {"status": "unchanged", "resource": name, "revision": expected, **info}
            restored = save_record(self.state, db, current, source["content"], "restore", info)
            return {"status": "restored", "resource": name, "revision": restored, **info}
        return self.operate("record_restore", action)

    def prepare_recovery(self, operator, reason, items=None, checkpoint=None, targets=None,
                         duration_minutes=DEFAULT_MINUTES):
        def action(db):
            actor, rationale = identifier(operator, "operator"), self.intent(reason).strip()
            duration = positive_int(duration_minutes, "recovery lifetime in minutes", 120)
            selected = prepare_items(db, items, checkpoint, targets)
            return {"status": "prepared", "plan_id": new_id(), "operator": actor, "reason": rationale,
                    "expires": now_ms() + duration * 60000, "checkpoint": checkpoint, "items": selected}
        return self.operate("recovery_plan", action)

    def cancel_recovery(self, plan_id, operator, reason):
        selected = identifier(plan_id, "recovery plan")

        def action(db):
            actor, rationale = identifier(operator, "operator"), self.intent(reason).strip()
            plan = read_plan(db, selected, now_ms())
            if plan["status"] != "prepared":
                raise Refusal("RECOVERY_PLAN_INACTIVE", "Only a prepared plan can be cancelled.",
                              "Inspect the current plan status.", plan_status=plan["status"])
            return {"status": "cancelled", "plan_id": selected, "operator": actor, "reason": rationale}
        return self.operate("recovery_cancel", action, {"plan_id": selected})

    def apply_recovery(self, plan_id, confirmation, operator):
        selected = identifier(plan_id, "recovery plan")

        def action(db):
            actor = identifier(operator, "operator")
            if confirmation != selected:
                raise Refusal("RECOVERY_CONFIRMATION", "Applying a recovery plan requires its exact ID.",
                              "Confirm the plan ID shown in the review.")
            at = now_ms()
            plan = read_plan(db, selected, at)
            if plan["status"] == "applied":
                receipt = plan["outcome"]
                return {"status": "already_applied", "plan_id": selected, "operator": actor,
                        "results": receipt["results"], "receipt_sequence": receipt["audit_sequence"]}
            if plan["status"] != "prepared":
                raise Refusal("RECOVERY_PLAN_INACTIVE", "This recovery plan is no longer active.",
                              "Prepare a new plan for the current records.", plan_status=plan["status"])
            checks = list(check_plan_items(db, plan, at))
            blocked = [check for check, _, _ in checks if check["status"] == "denied"]
            if blocked:
                raise Refusal("RECOVERY_PLAN_BLOCKED", "One or more records block this recovery plan.",
                              "Review the blocked records before retrying.", blocked=blocked)
            if plan["expires"] <= now_ms():
                raise Refusal("RECOVERY_PLAN_INACTIVE", "The recovery plan expired during validation.",
                              "Prepare a fresh plan.", plan_status="expired")
            results = []
            db.execute("SAVEPOINT apply_recovery")
            try:
                for check, current, source in checks:
                    changed = check["status"] == "ready"
                    revision = current["revision"]
                    if changed:
                        revision = save_record(self.state, db, current, source["content"], "restore", {
                            "plan_id": selected, "source_revision": source["revision"], "operator": actor,
                        })
                    results.append({"resource": check["resource"], "revision": revision, "changed": changed,
                                    "source_revision": source["revision"]})
            except (Refusal, sqlite3.IntegrityError) as error:
                db.execute("ROLLBACK TO apply_recovery")
                db.execute("RELEASE apply_recovery")
                if isinstance(error, Refusal):
                    raise
                raise Refusal("RECOVERY_WRITE_FAILED", "The recovery plan could not be committed.",
                              "Inspect the local record database before retrying.") from error
            db.execute("RELEASE apply_recovery")
            return {"status": "applied", "plan_id": selected, "operator": actor, "results": results}
        return self.operate("recovery_apply", action, {"plan_id": selected})

    def cancel_approval(self, token, binding, nonce, approval_id, reason):
        def action(db):
            selected = identifier(approval_id, "approval")
            rationale = self.intent(reason).strip()
            claims, _, _ = self.authenticate(db, token, binding, nonce, False)
            at = now_ms()
            self.expire_approvals(db, at)
            row = db.execute("SELECT * FROM approvals WHERE id=? AND token=? AND status='pending'",
                             (selected, claims["id"])).fetchone()
            if row is None:
                raise Refusal("APPROVAL_NOT_CANCELLABLE", "There is no matching pending request for this identity.",
                              "Use an approval ID issued to this identity.")
            self.state.verify_approval(db, row)
            return self.close_approval(db, selected, "cancelled", at, None, rationale) | {
                "identity_id": claims["id"], "agent": claims["agent"],
            }
        return self.operate("approval_cancelled", action, self.request_context(binding, nonce))

    def check_approval_capacity(self, db, claims):
        pending = db.execute(
            """SELECT COUNT(*) AS run_pending, COUNT(CASE WHEN a.token=? THEN 1 END) AS identity_pending
               FROM approvals a JOIN identities i ON i.id=a.token
               WHERE i.workflow=? AND i.run=? AND a.status='pending'""",
            (claims["id"], claims["workflow"], claims["run"]),
        ).fetchone()
        for scope, limit in (("identity", self.max_pending_approvals_per_identity), ("run", self.max_pending_approvals_per_run)):
            count = pending[scope + "_pending"]
            if count >= limit:
                raise Refusal("APPROVAL_QUEUE_LIMIT", f"The {scope} has reached its pending approval limit.",
                              "Resolve an existing request before submitting a different one.",
                              queue_scope=scope, pending=count, limit=limit)

    def approval_status(self, token, binding, nonce, approval_id):
        def action(db):
            selected = identifier(approval_id, "approval")
            claims, _, _ = self.authenticate(db, token, binding, nonce, False)
            self.expire_approvals(db, now_ms())
            row = db.execute("SELECT * FROM approvals WHERE id=? AND token=?", (selected, claims["id"])).fetchone()
            if row is None:
                raise Refusal("APPROVAL_NOT_FOUND", "This identity has no matching approval.",
                              "Use an approval ID issued to this identity.")
            window = self.state.verify_approval(db, row)
            return {"status": "observed", "approval_id": selected, "approval_status": row["status"], **window}
        return self.operate("approval_status", action, self.request_context(binding, nonce))

    def gate(self, db, claims, snapshot, approval_id, at):
        binding = digest({key: value for key, value in snapshot.items() if key != "assessment"})
        self.expire_approvals(db, at)
        if approval_id is not None:
            identifier(approval_id, "approval")
            row = db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if row is not None:
                self.state.verify_approval(db, row)
            if row is not None and row["token"] == claims["id"] and row["status"] == "consumed":
                raise Refusal("APPROVAL_CONSUMED", "This approval has already authorized an action.",
                              "Request another approval for a new execution.")
            if row is None or row["binding"] != binding or row["token"] != claims["id"]:
                raise Refusal("STEP_UP_REQUIRED", "Approval does not match the current action and risk context.",
                              "Request a fresh approval for these parameters.")
            if row["status"] != "approved":
                raise Refusal("APPROVAL_" + row["status"].upper(), "Approval is unavailable for execution.", "Inspect the approval queue.")
            return None
        existing = db.execute("SELECT * FROM approvals WHERE binding=? AND status='pending'", (binding,)).fetchone()
        if existing:
            self.state.verify_approval(db, existing)
            return {"status": "approval_required", "approval_id": existing["id"], "expires": existing["expires"],
                    "approval_created": existing["created"], **snapshot}
        denied = db.execute("SELECT * FROM approvals WHERE binding=? AND status='denied'", (binding,)).fetchone()
        if denied:
            self.state.verify_approval(db, denied)
            raise Refusal("APPROVAL_DENIED", "The matching action was denied.", "Review the decision with the operator.",
                          approval_id=denied["id"])
        self.check_approval_capacity(db, claims)
        created, expires = new_id(), min(at + self.approval_ttl, claims["exp"])
        db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?,NULL,NULL)",
                   (created, claims["id"], binding, canonical(snapshot), "pending", at, expires))
        self.transition_approval(db, created, "pending", at)
        return {"status": "approval_required", "approval_id": created, "expires": expires, "approval_created": at, **snapshot}

    def approval_revisions(self, db, claims, chain, at, step_up, restriction_revision):
        revisions = {}
        workflow = workflow_control(db, claims["workflow"], claims["run"])["revision"]
        workspace = workspace_lockdown(db)["revision"]
        suspension = suspensions_for(db, chain, at)["revision"]
        for field, value in (("workflow_revision", workflow), ("workspace_revision", workspace),
                             ("suspension_revision", suspension), ("step_up_revision", step_up["revision"]),
                             ("restriction_revision", restriction_revision)):
            if value:
                revisions[field] = value
        if step_up["revision"]:
            revisions["step_up_rules"] = rule_ids(step_up)
        return revisions

    def require_live_approval(self, db, approval_id, at):
        if approval_id is not None:
            row = db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            window = self.state.verify_approval(db, row)
            if at >= window["usable_until"]:
                self.expire_approvals(db, at)
                raise Refusal("APPROVAL_EXPIRED", "Approval expired before the operation.", "Request a fresh approval.")
            if at < window["usable_from"]:
                raise Refusal("APPROVAL_NOT_YET_ACTIVE", "The approval is scheduled for a later time.",
                              "Retry during the approved execution window.", **window)
            return window["usable_until"]

    def cleanup_identity_state(self, operator):
        def action(db):
            actor, at = identifier(operator, "operator"), now_ms()
            self.expire_approvals(db, at)
            removed = db.execute(
                "DELETE FROM nonces WHERE token IN (SELECT id FROM identities WHERE revoked IS NOT NULL "
                "OR json_extract(claims,'$.exp')<=?)", (at,),
            ).rowcount
            return {"status": "cleaned", "operator": actor, "removed_nonces": removed}
        return self.operate("identity_cleanup", action)

    def consume_approval(self, db, approval_id, at):
        db.execute("UPDATE approvals SET status='consumed' WHERE id=?", (approval_id,))
        self.transition_approval(db, approval_id, "consumed", at)

    def require_tool_budget(self, db, claims, quantity):
        run = claims["workflow"], claims["run"]
        limit = workflow_budget_limit(db, *run)
        if limit is not None:
            used = workflow_tool_calls(db, *run)
            if used + quantity > limit:
                raise Refusal("WORKFLOW_BUDGET_EXHAUSTED", "The workflow has insufficient successful tool calls remaining.",
                              "Ask an operator to change the limit.", used=used, limit=limit, requested=quantity)

    def risk_evidence(self, assessment):
        return {key: assessment.get(key) for key in ("status", "code", "risk", "risk_score", "alignment", "confidence", "provenance")} | {
            "rationale_sha256": digest(assessment["rationale"]),
        }

    def intent(self, value):
        if not isinstance(value, str) or not 1 <= len(value.strip()) <= 500 or any(ord(char) < 32 for char in value):
            raise Refusal("INVALID_INTENT", "Intent must be a bounded single-line string.", "Supply a short description of the action.")
        return value

    def action_policy(self, db, claims, chain, tainted, target, verb, params, intent, *, check_budget=True):
        name, requested, content = self.prepare(target, verb, params, intent)
        if not any(scope.allows(requested) for scope in scopes(claims["scopes"])):
            raise Refusal("OUT_OF_SCOPE", "The action is outside the identity's signed capabilities.", "Use an explicitly granted action and target.")
        if tainted and not downgrade([requested]):
            raise Refusal("UNTRUSTED_ACTION", "This operation is blocked for untrusted provenance.", "Use an ordinary read or a reviewed new run.")
        restriction_revision = self.require_unrestricted(db, chain, "execute", [requested], now_ms())
        hold_revision = self.require_resource_available(db, requested, now_ms())
        if check_budget:
            self.require_tool_budget(db, claims, 1)
            enforce_limits(db, chain, [requested], now_ms())
        effective = self.accumulate(db, claims, [requested], persist=False)
        evidence = {
            "action": verb, "resource": name, "intent": redact_sensitive(intent), "role": claims["role"],
            "impact_rule": impact(name, verb), "untrusted": tainted, "delegated": claims["depth"] > 0,
            "delegation_roles": [hop["role"] for hop in chain],
        }
        return requested, content, effective, evidence, hold_revision, restriction_revision

    def action_tier(self, rule, chain, assessment=None):
        tier = rule
        if assessment is not None:
            tier = max_tier(tier, assessment["risk"])
            if assessment["risk_score"] is not None:
                tier = max_tier(tier, TIERS[min(assessment["risk_score"] // 25, 3)])
            if assessment["alignment"] != "aligned" or assessment["confidence"] < self.min_model_confidence:
                tier = max_tier(tier, "high")
        upstream = [node["delegation_risk"] for node in chain if node.get("delegation_risk")]
        risky_lineage = any(risk["status"] != "ok" or risk["alignment"] != "aligned"
                            or risk["confidence"] < self.min_model_confidence for risk in upstream)
        if risky_lineage:
            tier = max_tier(tier, "high")
        if self.model_escalation is not None:
            reason = escalation_reason(rule, assessment, self.min_model_confidence)
            if reason or risky_lineage:
                if self.model_escalation == "deny":
                    raise Refusal("MODEL_ESCALATION_DENIED", "The model assessment requires a deterministic denial.",
                                  "Review model availability and the signed scope.", assessment_code=reason or "LINEAGE_ASSESSMENT_UNCERTAIN")
                tier = max_tier(tier, "high")
        return tier

    def preview(self, workflow, run, identity_id, target, verb, params, intent, untrusted=False, runtime=None):
        try:
            binding = (identifier(identity_id, "identity"), identifier(workflow, "workflow"), identifier(run, "run"))
            if type(untrusted) is not bool:
                raise Refusal("INVALID_PROVENANCE", "Provenance must be a boolean.", "Select trusted or untrusted input.")
            with self.state.transaction(check_audit=False) as db:
                audit = self.state.inspect_audit(db)
                if not audit["valid"]:
                    raise Refusal(audit["code"], "The audit ledger failed verification.", "Verify the ledger before previewing policy.")
                row = db.execute("SELECT claims FROM identities WHERE id=? AND workflow=? AND run=?", binding).fetchone()
                if row is None:
                    raise Refusal("IDENTITY_UNAVAILABLE", "The identity does not belong to this workflow run.", "Select an issued identity from the run.")
                claims = json.loads(row["claims"])
                if self.require_identity_policy and "identity_policy" not in claims:
                    raise Refusal("IDENTITY_POLICY_REQUIRED", "This credential lacks the required signed identity policy.",
                                  "Issue a new identity with the active workspace requirements.")
                check_runtime(claims, {"session_id": claims["session_id"], "runtime": runtime}, "execute")
                chain, tainted = self.validate_lineage(db, claims, now_ms())
                requested, _, effective, evidence, _, _ = self.action_policy(db, claims, chain, tainted or untrusted,
                                                                       target, verb, params, intent)
                if requested.resource.startswith("record:"):
                    current_record(db, requested.resource)
                model = self.model
                assessment = self.cached_assessment(db, evidence, model)[1] if model is not None else self.assess(db, evidence)
                rule = evidence["impact_rule"]
                tier = self.action_tier(rule, chain, assessment)
                step_up = step_up_for(db, requested.resource, requested.action, claims["role"], now_ms())
                requires_review = tier in ("high", "critical") or bool(step_up["active"])
                status = "approval_expected" if requires_review else "model_review_needed" if assessment is None else "eligible"
                return {"status": status, "policy": self.policy_id, "identity_id": claims["id"],
                        "requested_scope": requested.json(), "rule_tier": rule, "minimum_tier": tier,
                        "model_evidence": "not_evaluated" if assessment is None else assessment["status"],
                        "assessment": assessment, "effective_capability_count": len(effective),
                        "lineage": [{"id": hop["id"], "agent": hop["agent"], "role": hop["role"]} for hop in chain],
                        "untrusted": evidence["untrusted"], "preview": True, "step_up_rules": rule_ids(step_up)}
        except Refusal as error:
            return {**error.payload, "preview": True}

    def execute(self, token, binding, nonce, target, verb, params, intent, approval_id=None, untrusted=False):
        def action(db, attempt):
            claims, chain, tainted = self.authenticate(db, token, binding, nonce, untrusted, "execute")
            requested, content, effective, evidence, hold_revision, restriction_revision = self.action_policy(db, claims, chain, tainted,
                                                                          target, verb, params, intent)
            name, rule = requested.resource, evidence["impact_rule"]
            record = current_record(db, name) if name.startswith("record:") and verb in {"write", "delete"} else None
            assessment = self.assess(db, evidence)
            tier = self.action_tier(rule, chain, assessment)
            snapshot = {
                "identity_id": claims["id"], "binding": self.context(claims), "lineage": chain,
                "requested_scope": requested.json(), "tier": tier, "rule_tier": rule, "policy": self.policy_id,
                "risk_context": self.risk_evidence(assessment),
                "untrusted": tainted, "parameters_sha256": digest(params), "intent_sha256": digest(intent),
                "prior_record_sha256": record["content_sha256"] if record is not None else None,
                "effective_capabilities": effective,
                "assessment": assessment,
            }
            if hold_revision:
                snapshot["resource_hold_revision"] = hold_revision
            if record and record["revision"]:
                snapshot["record_revision"] = record["revision"]
            at = now_ms()
            self.validate_lineage(db, claims, at)
            step_up = step_up_for(db, name, verb, claims["role"], at)
            snapshot.update(self.approval_revisions(db, claims, chain, at, step_up, restriction_revision))
            if tier in ("high", "critical") or step_up["active"] or approval_id is not None:
                pending = self.gate(db, claims, snapshot, approval_id, at)
                if pending:
                    return pending
            effect_time = now_ms()
            key_ids = [identity["key"] for identity in chain]
            key_bindings = ",".join("?" for _ in key_ids)
            retired = db.execute(
                f"SELECT 1 FROM signing_keys WHERE retire_at<=? AND id IN ({key_bindings}) LIMIT 1",
                (effect_time, *key_ids),
            ).fetchone()
            if effect_time >= claims["exp"] or retired:
                self.validate_lineage(db, claims, effect_time)
            self.require_live_approval(db, approval_id, effect_time)
            self.require_workspace_active(db)
            version = {}
            if record is not None:
                if verb == "delete" and record["deleted"]:
                    raise Refusal("RESOURCE_NOT_FOUND", "The record is absent.", "Check the target path.")
                actor = {key: claims[key] for key in ("workflow", "run")}
                actor.update(identity_id=claims["id"], attempt=attempt)
                new_content = content if verb == "write" else None
                revision = save_record(self.state, db, record, new_content, verb, actor)
                output = {"bytes": len(content.encode())} if verb == "write" else {"deleted": True}
                version["created_record_revision"] = revision
            else:
                output = self.invoke(db, name, verb, content, requested.max_bytes, claims)
            if approval_id is not None:
                self.consume_approval(db, approval_id, now_ms())
            self.accumulate(db, claims, [requested])
            return {"status": "allowed", "output": output, "approval_id": approval_id, "tool_call": {
                        "attempt_id": attempt, "parent_id": claims["id"], "session_id": claims.get("session_id"),
                        "workflow": claims["workflow"], "run": claims["run"], "scope": requested.json(),
                    },
                    "effective_capabilities": effective, **snapshot, **version}
        return self.operate("execute", action, self.request_context(binding, nonce, target, verb))

    def batch(self, token, binding, nonce, actions, intent, approval_id=None, untrusted=False):
        def action(db, attempt):
            claims, chain, tainted = self.authenticate(db, token, binding, nonce, untrusted, "execute")
            purpose = self.intent(intent)
            if not isinstance(actions, list) or not 2 <= len(actions) <= MAX_BATCH_ITEMS:
                raise Refusal("INVALID_BATCH", "Supply between 2 and 12 record changes.", "Review the batch size.")
            self.require_tool_budget(db, claims, len(actions))
            seen, staged, total_bytes = set(), [], 0
            for item in actions:
                if (not isinstance(item, dict) or set(item) != {"target", "verb", "params"}
                        or item["verb"] not in ("write", "delete")):
                    raise Refusal("INVALID_BATCH_ACTION", "A batch supports record writes and deletions.",
                                  "Provide a target, verb, and params for each record change.")
                target = record_name(item["target"])
                if target in seen:
                    raise Refusal("BATCH_DUPLICATE_RESOURCE", "A batch can change each record once.",
                                  "Combine repeated changes into one entry.", resource=target)
                seen.add(target)
                scope, content, _, evidence, hold, restriction = self.action_policy(
                    db, claims, chain, tainted, target, item["verb"], item["params"], purpose, check_budget=False,
                )
                current = current_record(db, target)
                if scope.action == "delete" and current["deleted"]:
                    raise Refusal("RESOURCE_NOT_FOUND", "A record scheduled for deletion is absent.",
                                  "Review the batch targets.", resource=target)
                total_bytes += len(content.encode())
                if total_bytes > MAX_BATCH_BYTES:
                    raise Refusal("PAYLOAD_LIMIT", "The batch exceeds 32 KiB of record text.", "Use a smaller batch.")
                staged.append((scope, current, content, evidence, {
                    "scope": scope.json(), "parameters_sha256": digest(item["params"]),
                    "record_revision": current["revision"], "prior_record_sha256": current["content_sha256"],
                    "hold_revision": hold, "restriction_revision": restriction,
                }))
            requested = [scope for scope, *_ in staged]
            enforce_limits(db, chain, requested, now_ms())
            effective = self.accumulate(db, claims, requested, persist=False)
            tiers = []
            for _, _, _, evidence, entry in staged:
                assessment = self.assess(db, evidence)
                entry["risk_context"] = self.risk_evidence(assessment)
                tiers.append(self.action_tier(evidence["impact_rule"], chain, assessment))
            at = now_ms()
            self.validate_lineage(db, claims, at)
            for scope, _, _, _, entry in staged:
                review = step_up_for(db, scope.resource, scope.action, claims["role"], at)
                entry.update(step_up_revision=review["revision"], step_up_rules=rule_ids(review))
            snapshot = {
                "approval_kind": "batch", "identity_id": claims["id"], "binding": self.context(claims), "lineage": chain,
                "policy": self.policy_id, "tier": max_tier(*tiers), "intent_sha256": digest(purpose), "untrusted": tainted,
                "effective_capabilities": effective, "batch_items": [entry for *_, entry in staged],
                **self.approval_revisions(db, claims, chain, at, {"revision": 0}, 0),
            }
            pending = self.gate(db, claims, snapshot, approval_id, at)
            if pending:
                return pending
            effect_time = now_ms()
            self.validate_lineage(db, claims, effect_time)
            window_end = self.require_live_approval(db, approval_id, effect_time)
            actor = {"workflow": claims["workflow"], "run": claims["run"], "identity_id": claims["id"], "batch_id": attempt}
            changes = []
            db.execute("SAVEPOINT apply_agent_batch")
            try:
                for scope, current, content, _, _ in staged:
                    self.require_workspace_active(db)
                    value = content if scope.action == "write" else None
                    revision = save_record(self.state, db, current, value, scope.action, actor)
                    changes.append({"scope": scope.json(), "revision": revision})
                self.require_workspace_active(db)
                commit_time = now_ms()
                if commit_time >= window_end:
                    raise Refusal("APPROVAL_EXPIRED", "The approval window closed before the batch committed.",
                                  "Request a fresh approval.")
                self.consume_approval(db, approval_id, commit_time)
                self.accumulate(db, claims, requested)
            except (Refusal, sqlite3.IntegrityError) as error:
                db.execute("ROLLBACK TO apply_agent_batch")
                db.execute("RELEASE apply_agent_batch")
                if isinstance(error, Refusal):
                    raise
                raise Refusal("BATCH_WRITE_FAILED", "The batch could not be committed.",
                              "Inspect the local record database before retrying.") from error
            db.execute("RELEASE apply_agent_batch")
            return {"status": "allowed", "approval_id": approval_id, "batch_id": attempt, "changes": changes, **snapshot}
        return self.operate("batch", action, self.request_context(binding, nonce))

    def prepare(self, target, verb, params, intent):
        name = resource(target)
        if not isinstance(verb, str) or verb not in resource_actions(name):
            raise Refusal("UNKNOWN_TOOL_ACTION", "No local handler is registered for this operation.", "Choose a registered tool action.")
        self.intent(intent)
        expected = {"text"} if verb in ("write", "execute") else ({"max_bytes"} if verb == "read" else set())
        if not isinstance(params, dict) or set(params) - expected or (verb in ("write", "execute") and set(params) != expected):
            raise Refusal("INVALID_PARAMETERS", "Unexpected parameters for this tool.", "Provide only the documented parameters.")
        content = params.get("text", "")
        if not isinstance(content, str) or len(content.encode("utf-8", "surrogatepass")) > MAX_BODY:
            raise Refusal("PAYLOAD_LIMIT", "The tool text exceeds its bound or is malformed.", "Send less UTF-8 text.")
        try:
            size = len(content.encode())
        except UnicodeError:
            raise Refusal("INVALID_TEXT", "Tool text is invalid UTF-8.", "Use valid Unicode text.") from None
        limit = positive_int(params.get("max_bytes", MAX_BODY), "read limit", MAX_FILE) if verb == "read" else max(1, size)
        return name, Scope(name, verb, False, limit), content

    def invoke(self, db, name, verb, text, limit, claims):
        if name == LOCAL_ENDPOINT:
            values = (claims["workflow"], claims["run"])
            identities = db.execute("SELECT COUNT(*) FROM identities WHERE workflow=? AND run=?", values).fetchone()[0]
            grants = db.execute("SELECT COUNT(*) FROM effective WHERE workflow=? AND run=?", values).fetchone()[0]
            payload = {"workflow": claims["workflow"], "run": claims["run"], "identities": identities, "capabilities": grants}
            if len(canonical(payload).encode()) > limit:
                raise Refusal("OUTPUT_LIMIT", "The local endpoint response exceeds its authorized bound.",
                              "Request an authorized larger read bound.")
            return payload
        if name.startswith("file:"):
            return self.read_file(name[5:], limit)
        if name.startswith("tool:"):
            return {"sha256": hashlib.sha256(text.encode()).hexdigest(), "bytes": len(text.encode())}
        record = current_record(db, name)
        if record["deleted"]:
            raise Refusal("RESOURCE_NOT_FOUND", "The record is absent.", "Check the target path.")
        if len(record["content"].encode()) > limit:
            raise Refusal("OUTPUT_LIMIT", "The record exceeds the authorized read limit.", "Request an authorized larger read bound.")
        return {"text": record["content"]}

    def read_file(self, relative, limit):
        root = self.state.files
        target = root.joinpath(*relative.split("/"))
        try:
            for part in (target, *target.parents):
                info = part.lstat()
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    raise OSError("Reparse point")
                if part == root:
                    break
            if not stat.S_ISREG(target.lstat().st_mode):
                raise OSError("Special file")
            fd = os.open(target, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) |
                         getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                actual = self.handle_path(stream)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or actual != target:
                    raise OSError("File escaped pinned path")
                data = stream.read(limit + 1)
            if len(data) > limit:
                raise Refusal("OUTPUT_LIMIT", "The file exceeds the authorized read limit.", "Request an authorized larger read bound.")
            return {"text": data.decode("utf-8")}
        except (OSError, UnicodeError):
            raise Refusal("FILE_UNAVAILABLE", "The pinned file could not be read safely.", "Use a regular UTF-8 file in the local file area.") from None

    @staticmethod
    def handle_path(stream):
        if os.name == "nt":
            import ctypes
            import msvcrt
            from ctypes import wintypes

            function = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
            function.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
            function.restype = wintypes.DWORD
            buffer = ctypes.create_unicode_buffer(32768)
            length = function(msvcrt.get_osfhandle(stream.fileno()), buffer, len(buffer), 0)
            if not 0 < length < len(buffer):
                raise OSError("Could not verify final file path")
            return Path(buffer.value.removeprefix("\\\\?\\"))
        return Path(os.readlink(f"/proc/self/fd/{stream.fileno()}"))
