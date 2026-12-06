import json
from collections import Counter

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .batches import require_current_batch
from .holds import resource_holds
from .permission_controls import approval_control_changes, controls
from .policy import Refusal, canonical, identifier, scope_diff, scopes
from .records import record_approval_stale
from .state import now_ms, unb64


def audit_event(db, sequence):
    row = db.execute("SELECT entry FROM audit WHERE seq=?", (sequence,)).fetchone()
    return json.loads(row["entry"]) if row else None


def audit_page(db, before, limit, event=None, status=None, search=None, *,
               since=None, until=None, operator=None, workflow=None, run=None):
    term = search.strip().lower() if search is not None else ""
    if len(term) > 160 or any(len(value) > 64 for value in (event, status) if value is not None):
        raise ValueError("Invalid audit filter")
    if any(value is not None and (type(value) is not int or not 0 <= value <= 253402300800000)
           for value in (since, until)) or (since is not None and until is not None and since >= until):
        raise ValueError("Invalid audit date range")
    if operator is not None:
        identifier(operator, "operator")
    if workflow is not None or run is not None:
        identifier(workflow, "workflow")
        identifier(run, "run")
    rows = db.execute(
        """SELECT entry FROM audit WHERE seq<?
           AND (? IS NULL OR json_extract(entry,'$.event')=?)
           AND (? IS NULL OR json_extract(entry,'$.data.status')=?)
           AND (? IS NULL OR json_extract(entry,'$.at')>=?)
           AND (? IS NULL OR json_extract(entry,'$.at')<?)
           AND (? IS NULL OR json_extract(entry,'$.data.operator')=?)
           AND (? IS NULL OR COALESCE(
             (COALESCE(json_extract(entry,'$.data.request.binding.workflow'),json_extract(entry,'$.data.binding.workflow'),
                       json_extract(entry,'$.data.identity.workflow'),json_extract(entry,'$.data.workflow'))=?
              AND COALESCE(json_extract(entry,'$.data.request.binding.run'),json_extract(entry,'$.data.binding.run'),
                           json_extract(entry,'$.data.identity.run'),json_extract(entry,'$.data.run'))=?),
             (SELECT i.workflow=? AND i.run=? FROM identities i WHERE i.id=COALESCE(
                json_extract(entry,'$.data.identity_id'),
                (SELECT a.token FROM approvals a WHERE a.id=json_extract(entry,'$.data.approval_id'))))
           ))
           AND (?='' OR instr(lower(
             COALESCE(json_extract(entry,'$.data.request.binding.workflow'),json_extract(entry,'$.data.binding.workflow'),
                      json_extract(entry,'$.data.identity.workflow'),json_extract(entry,'$.data.workflow'),'')
             || ' ' || COALESCE(json_extract(entry,'$.data.request.target'),json_extract(entry,'$.data.requested_scope.resource'),
                                 json_extract(entry,'$.data.resource'),'')
             || ' ' || COALESCE(json_extract(entry,'$.data.code'),'')
             || ' ' || COALESCE(json_extract(entry,'$.data.attempt'),'')
             || ' ' || COALESCE(json_extract(entry,'$.data.note'),'')
             || ' ' || COALESCE(json_extract(entry,'$.data.plan_id'),'')
           ),?)>0)
           ORDER BY seq DESC LIMIT ?""",
        (before, event, event, status, status, since, since, until, until, operator, operator,
         workflow, workflow, run, workflow, run, term, term, limit + 1),
    ).fetchall()
    events = [json.loads(row["entry"]) for row in rows[:limit]]
    return {"events": events, "next_before": events[-1]["seq"] if len(rows) > limit else None}


def workflow_directory(db, before, limit, state=None, search=None, watched_only=False):
    term = search.strip().lower() if search is not None else ""
    if state not in (None, "active", "paused") or len(term) > 128:
        raise ValueError("Invalid workflow filter")
    rows = db.execute(
        """WITH latest_control AS (
             SELECT json_extract(entry,'$.data.workflow') AS workflow,
                    json_extract(entry,'$.data.run') AS run,
                    json_extract(entry,'$.data.state') AS state,
                    ROW_NUMBER() OVER (
                        PARTITION BY json_extract(entry,'$.data.workflow'),json_extract(entry,'$.data.run')
                        ORDER BY seq DESC) AS position
             FROM audit WHERE json_extract(entry,'$.event')='workflow_control'
                          AND json_extract(entry,'$.data.status')='changed'
           )
           SELECT w.rowid AS cursor,w.id AS workflow,w.run,w.root,
                  COALESCE(c.state,'active') AS state,
                  (watch.run IS NOT NULL) AS watched,
                  (SELECT COUNT(*) FROM identities i WHERE i.workflow=w.id AND i.run=w.run) AS identities,
                  (SELECT COUNT(*) FROM approvals a JOIN identities i ON i.id=a.token
                    WHERE i.workflow=w.id AND i.run=w.run AND a.status='pending') AS pending,
                  json_extract(root.claims,'$.iat') AS created
           FROM workflow w
           LEFT JOIN identities root ON root.id=w.root
           LEFT JOIN latest_control c ON c.workflow=w.id AND c.run=w.run AND c.position=1
           LEFT JOIN workflow_watch watch ON watch.workflow=w.id AND watch.run=w.run
           WHERE w.rowid<? AND (? IS NULL OR COALESCE(c.state,'active')=?)
                 AND (?='' OR instr(lower(w.id || ' ' || w.run),?)>0 OR EXISTS (
                    SELECT 1 FROM identities i WHERE i.workflow=w.id AND i.run=w.run
                    AND instr(lower(i.agent || ' ' || i.id),?)>0
                 ))
                 AND (?=0 OR watch.run IS NOT NULL)
           ORDER BY w.rowid DESC LIMIT ?""",
        (before, state, state, term, term, term, int(watched_only), limit + 1),
    ).fetchall()
    return {"runs": [{key: value for key, value in dict(row).items() if key != "cursor"} | {"watched": bool(row["watched"])}
                     for row in rows[:limit]],
            "next_before": rows[limit - 1]["cursor"] if len(rows) > limit else None}


def workflow_control(db, workflow, run):
    row = db.execute(
        "SELECT entry FROM audit WHERE json_extract(entry,'$.event')='workflow_control' "
        "AND json_extract(entry,'$.data.workflow')=? AND json_extract(entry,'$.data.run')=? "
        "AND json_extract(entry,'$.data.status')='changed' ORDER BY seq DESC LIMIT 1", (workflow, run),
    ).fetchone()
    if row is None:
        return {"state": "active", "revision": 0}
    entry = json.loads(row["entry"])
    data = entry["data"]
    return {"state": data["state"], "revision": entry["seq"], "at": entry["at"],
            "operator": data["operator"], "reason": data["reason"]}


def workspace_lockdown(db):
    row = db.execute(
        "SELECT entry FROM audit WHERE json_extract(entry,'$.event')='workspace_lockdown' "
        "AND json_extract(entry,'$.data.status')='changed' ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return {"enabled": False, "revision": 0}
    entry = json.loads(row["entry"])
    return {"revision": entry["seq"], "at": entry["at"],
            **{name: entry["data"][name] for name in ("enabled", "operator", "reason")}}


def workflow_budget_limit(db, workflow, run):
    row = db.execute(
        "SELECT entry FROM audit WHERE json_extract(entry,'$.event')='workflow_budget' "
        "AND json_extract(entry,'$.data.status')='changed' AND json_extract(entry,'$.data.workflow')=? "
        "AND json_extract(entry,'$.data.run')=? ORDER BY seq DESC LIMIT 1", (workflow, run),
    ).fetchone()
    return json.loads(row["entry"])["data"]["limit"] if row else None


def workflow_tool_calls(db, workflow, run):
    return db.execute(
        "SELECT COALESCE(SUM(CASE WHEN json_extract(entry,'$.event')='batch' "
        "THEN json_array_length(entry,'$.data.changes') ELSE 1 END),0) "
        "FROM audit WHERE json_extract(entry,'$.event') IN ('execute','batch') "
        "AND json_extract(entry,'$.data.status')='allowed' "
        "AND COALESCE(json_extract(entry,'$.data.binding.workflow'),json_extract(entry,'$.data.request.binding.workflow'))=? "
        "AND COALESCE(json_extract(entry,'$.data.binding.run'),json_extract(entry,'$.data.request.binding.run'))=?",
        (workflow, run),
    ).fetchone()[0]


def workflow_report(db, workflow, run):
    values = (identifier(workflow, "workflow"), identifier(run, "run"))
    if not db.execute("SELECT 1 FROM workflow WHERE id=? AND run=?", values).fetchone():
        raise Refusal("WORKFLOW_NOT_FOUND", "This workflow run does not exist.", "Choose an existing workflow run.")
    watched = db.execute("SELECT 1 FROM workflow_watch WHERE workflow=? AND run=?", values).fetchone() is not None

    identities = [dict(json.loads(row["claims"]), revoked=row["revoked"]) for row in db.execute(
        "SELECT claims,revoked FROM identities WHERE workflow=? AND run=? ORDER BY rowid", values,
    )]
    by_id = {identity["id"]: identity for identity in identities}
    suspended = {control["identity_id"] for control in controls(db, "identity_suspension", now_ms())["active"]}
    at = now_ms()
    for identity in identities:
        identity["suspended"] = identity["id"] in suspended
        revoked = db.execute(
            "SELECT at FROM (SELECT COALESCE(json_extract(entry,'$.data.revoked_at'),json_extract(entry,'$.at')) AS at "
            "FROM audit WHERE json_extract(entry,'$.event')='revoke' AND json_extract(entry,'$.data.status')='revoked' "
            "AND json_extract(entry,'$.data.identity_id')=? ORDER BY seq DESC LIMIT 1)", (identity["id"],),
        ).fetchone()
        if revoked is not None:
            identity["revoked"] = revoked["at"]
        identity["provenance_marked"] = identity["untrusted"] or db.execute(
            "SELECT 1 FROM metadata WHERE name=? UNION ALL SELECT 1 FROM audit "
            "WHERE json_extract(entry,'$.event')='provenance_marked' AND json_extract(entry,'$.data.identity_id')=? LIMIT 1",
            ("untrusted:" + identity["id"], identity["id"]),
        ).fetchone() is not None
        parent = by_id.get(identity["parent"])
        if parent:
            identity["provenance_marked"] |= parent["provenance_marked"]
            identity["revocation_inherited"] = bool(parent["revoked"] or parent.get("revocation_inherited"))
            identity["suspension_inherited"] = bool(parent["suspended"] or parent.get("suspension_inherited"))
            identity["attenuation"] = scope_diff(scopes(parent["scopes"]), scopes(identity["scopes"]))
        identity["lifecycle"] = (
            "retired" if identity["revoked"] is not None or identity.get("revocation_inherited")
            else "expired" if identity["exp"] <= at
            else "suspended" if identity["suspended"] or identity.get("suspension_inherited")
            else "active"
        )
    scope_rows = db.execute("SELECT scope FROM effective WHERE workflow=? AND run=? ORDER BY scope", values)
    operations = [json.loads(row["entry"]) for row in db.execute(
        "SELECT entry FROM audit WHERE COALESCE(json_extract(entry,'$.data.request.binding.workflow'), "
        "json_extract(entry,'$.data.binding.workflow'),json_extract(entry,'$.data.identity.workflow'),json_extract(entry,'$.data.workflow'))=? "
        "AND COALESCE(json_extract(entry,'$.data.request.binding.run'),"
        "json_extract(entry,'$.data.binding.run'),json_extract(entry,'$.data.identity.run'),json_extract(entry,'$.data.run'))=? "
        "AND json_extract(entry,'$.event') IN ('delegate','execute','batch','workflow_control','revoke','identity_suspension','identity_restriction') "
        "ORDER BY seq DESC LIMIT 201", values,
    )]
    operations_truncated = len(operations) > 200
    operations = operations[:200]
    notes = []
    for row in db.execute(
        "SELECT entry FROM audit WHERE json_extract(entry,'$.event')='workflow_note' "
        "AND json_extract(entry,'$.data.workflow')=? AND json_extract(entry,'$.data.run')=? "
        "AND json_extract(entry,'$.data.status')='recorded' ORDER BY seq DESC LIMIT 101", values,
    ):
        entry = json.loads(row["entry"])
        notes.append({"seq": entry["seq"], "at": entry["at"], "operator": entry["data"]["operator"],
                      "note": entry["data"]["note"], "hash": entry["hash"]})
    tool_calls = []
    for event in operations:
        data = event["data"]
        if "tool_call" in data:
            tool_calls.append(data["tool_call"])
        elif event["event"] == "batch" and data.get("status") == "allowed":
            tool_calls.extend({"attempt_id": data["attempt"], "parent_id": data["identity_id"],
                               "session_id": data["lineage"][-1].get("session_id"), "workflow": workflow, "run": run,
                               "scope": change["scope"], "record_revision": change["revision"]}
                              for change in data["changes"])
        elif event["event"] == "execute" and data.get("status") == "allowed":
            tool_calls.append({"attempt_id": data["attempt"], "parent_id": data["identity_id"], "session_id": None,
                               "workflow": workflow, "run": run, "scope": data["requested_scope"]})
    return {"workflow": workflow, "run": run, "identities": identities, "control": workflow_control(db, *values),
            "tool_calls": tool_calls, "watched": watched, "notes": notes[:100], "notes_truncated": len(notes) > 100,
            "budget": {"limit": workflow_budget_limit(db, *values), "used": workflow_tool_calls(db, *values)},
            "operations": operations, "operations_truncated": operations_truncated,
            "effective": [json.loads(row["scope"]) for row in scope_rows]}


def evidence_message(payload):
    return b"aidfw:workflow-evidence:v1:" + canonical(payload).encode("ascii")


def compare_workflows(db, left_workflow, left_run, right_workflow, right_run):
    if (left_workflow, left_run) == (right_workflow, right_run):
        raise Refusal("SAME_WORKFLOW_RUN", "The comparison requires two different runs.", "Select another run.")
    left = workflow_report(db, left_workflow, left_run)
    right = workflow_report(db, right_workflow, right_run)

    def summary(report):
        identities = report["identities"]
        return {
            "workflow": report["workflow"], "run": report["run"], "state": report["control"]["state"],
            "identities": len(identities), "untrusted": sum(bool(item["provenance_marked"]) for item in identities),
            "revoked": sum(bool(item["revoked"] or item.get("revocation_inherited")) for item in identities),
            "roles": dict(Counter(item["role"] for item in identities)),
            "capabilities": len(report["effective"]), "tool_calls": len(report["tool_calls"]),
            "decisions": dict(Counter(item["data"].get("status", "recorded") for item in report["operations"])),
            "operations_truncated": report["operations_truncated"],
        }

    left_scopes = {canonical(item): item for item in left["effective"]}
    right_scopes = {canonical(item): item for item in right["effective"]}
    return {
        "baseline": summary(left), "candidate": summary(right),
        "scope_delta": {
            "removed": [left_scopes[key] for key in sorted(left_scopes.keys() - right_scopes.keys())],
            "added": [right_scopes[key] for key in sorted(right_scopes.keys() - left_scopes.keys())],
            "unchanged": len(left_scopes.keys() & right_scopes.keys()),
        },
    }


def workflow_evidence(state, db, workflow, run):
    checkpoint = state.inspect_audit(db)
    if not checkpoint["valid"]:
        raise Refusal(checkpoint["code"], "The audit checkpoint failed verification.", "Verify the local audit before exporting.")
    payload = {"format": "aidfw-workflow-evidence-v1", "exported_at": now_ms(), "checkpoint": checkpoint,
               "workflow": workflow_report(db, workflow, run)}
    key_id, signature = state.sign(db, evidence_message(payload))
    return {"payload": payload, "key_id": key_id, "signature": signature}


def verify_workflow_evidence(state, db, evidence):
    try:
        if not isinstance(evidence, dict) or set(evidence) != {"payload", "key_id", "signature"}:
            raise ValueError
        payload = evidence["payload"]
        if payload["format"] != "aidfw-workflow-evidence-v1":
            raise ValueError
        key_id = identifier(evidence["key_id"], "key")
        key = db.execute("SELECT public FROM signing_keys WHERE id=?", (key_id,)).fetchone()
        if key is None:
            return {"valid": False, "code": "EVIDENCE_KEY_UNKNOWN"}
        Ed25519PublicKey.from_public_bytes(key["public"]).verify(unb64(evidence["signature"]), evidence_message(payload))
        checkpoint = state.inspect_audit(db, anchor=payload["checkpoint"])
        if not checkpoint["valid"]:
            return checkpoint
        return {"valid": True, "key_id": key_id, "workflow": payload["workflow"]["workflow"],
                "run": payload["workflow"]["run"], "entries": payload["checkpoint"]["entries"]}
    except (InvalidSignature, ValueError, TypeError, KeyError, AttributeError):
        return {"valid": False, "code": "EVIDENCE_SIGNATURE_INVALID"}


def signed_approval_history(db, approval_id):
    history = []
    for row in db.execute(
        "SELECT entry FROM audit WHERE json_extract(entry,'$.data.approval_id')=? ORDER BY seq", (approval_id,),
    ):
        event = json.loads(row["entry"])
        data = event["data"]
        status = data.get("status", "expired" if event["event"] == "approval_expired" else None)
        history.append({"seq": event["seq"], "at": event["at"], "event": event["event"], "status": status,
                        "operator": data.get("operator"), "policy": data.get("policy"), "code": data.get("code")})
        if status in {"withdrawn", "dismissed", "cancelled"} and "reason" in data:
            history[-1]["reason"] = data["reason"]
        if status == "approved" and "usable_from" in data:
            history[-1].update(usable_from=data["usable_from"], usable_until=data["usable_until"])
        if event["event"] == "approval_dismissed" and status == "dismissed" and "group_id" in data:
            history[-1]["group_id"] = data["group_id"]
        if status == "cancelled" and event["event"] == "approval_cancelled":
            history[-1]["identity_id"] = data["identity_id"]
            history[-1]["agent"] = data["agent"]
    return history


def approval_page(firewall, db, status, before, limit, *, tier=None, workflow=None, readiness=None, due_minutes=None, kind=None):
    states = {"pending", "approved", "denied", "expired", "consumed", "withdrawn", "dismissed", "cancelled"}
    if status is not None and status not in states:
        raise ValueError("Invalid approval status")
    if tier not in (None, "low", "medium", "high", "critical") or readiness not in (
        None, "ready", "scheduled", "paused", "locked", "held", "suspended", "restricted", "budget", "stale", "unverified"
    ) or kind not in (None, "execute", "delegate", "batch"):
        raise ValueError("Invalid approval filter")
    if workflow is not None:
        identifier(workflow, "workflow")
    if due_minutes is not None and due_minutes not in (1, 5, 15, 30):
        raise ValueError("Invalid approval deadline filter")
    now = now_ms()
    deadline = None if due_minutes is None else now + due_minutes * 60000
    rows = db.execute(
        "SELECT a.rowid AS cursor,a.* FROM approvals a JOIN identities i ON i.id=a.token "
        "WHERE a.rowid<? AND (? IS NULL OR a.status=?) AND (? IS NULL OR i.workflow=?) "
        "AND (? IS NULL OR CASE WHEN json_valid(a.snapshot) THEN json_extract(a.snapshot,'$.tier') END=?) "
        "AND (? IS NULL OR CASE WHEN json_valid(a.snapshot) THEN COALESCE(json_extract(a.snapshot,'$.approval_kind'),'execute') END=?) "
        "AND (? IS NULL OR (a.status='pending' AND a.expires>? AND a.expires<=?)) ORDER BY a.rowid DESC",
        (before, status, status, workflow, workflow, tier, tier, kind, kind, deadline, now, deadline),
    )
    lockdown = workspace_lockdown(db)
    approvals = []
    next_before = None
    for row in rows:
        approval = dict(row)
        approval.pop("cursor")
        try:
            approval_window = firewall.state.verify_approval(db, approval)
            approval["integrity"] = "verified"
            approval.update(approval_window)
            snapshot = json.loads(row["snapshot"])
            approval["snapshot"] = snapshot
            if row["status"] in {"pending", "approved"}:
                context = snapshot["binding"]
                control = workflow_control(db, context["workflow"], context["run"])
                operation = snapshot.get("approval_kind", "execute")
                holds = {"active": [], "revision": 0}
                if operation == "execute":
                    scope = snapshot["requested_scope"]
                    holds = resource_holds(db, now, target=scope["resource"], action=scope["action"])
                suspended, restricted, permissions_changed = approval_control_changes(db, snapshot, now)
                if lockdown["enabled"]:
                    approval["review_state"] = "locked"
                elif control["state"] == "paused":
                    approval["review_state"] = "paused"
                elif holds["active"]:
                    approval["review_state"] = "held"
                elif suspended:
                    approval["review_state"] = "suspended"
                elif restricted:
                    approval["review_state"] = "restricted"
                elif (control["revision"] != snapshot.get("workflow_revision", 0)
                      or lockdown["revision"] != snapshot.get("workspace_revision", 0)
                      or holds["revision"] != snapshot.get("resource_hold_revision", 0)
                      or permissions_changed
                      or snapshot["policy"] != firewall.policy_id
                      or (operation == "execute" and record_approval_stale(db, snapshot))):
                    approval["review_state"] = "stale"
                else:
                    approval["review_state"] = "ready"
                    try:
                        firewall.validate_lineage(db, snapshot["lineage"][-1], now)
                    except Refusal:
                        approval["review_state"] = "stale"
                    if operation == "batch" and approval["review_state"] == "ready":
                        try:
                            require_current_batch(db, snapshot, now)
                            firewall.require_tool_budget(db, context, len(snapshot["batch_items"]))
                        except Refusal as error:
                            states_by_code = {"RESOURCE_HELD": "held", "PERMISSION_RESTRICTED": "restricted",
                                              "STEP_UP_REQUIRED": "stale", "WORKFLOW_BUDGET_EXHAUSTED": "budget"}
                            if error.payload["code"] not in states_by_code:
                                raise
                            approval["review_state"] = states_by_code[error.payload["code"]]
                    if (approval["review_state"] == "ready" and row["status"] == "approved"
                            and approval_window["usable_from"] > now):
                        approval["review_state"] = "scheduled"
        except (Refusal, ValueError):
            approval["integrity"] = "unverified"
            approval["snapshot"] = None
            approval["review_state"] = "unverified"
        if readiness is not None and approval.get("review_state") != readiness:
            continue
        if len(approvals) == limit:
            return {"approvals": approvals, "next_before": next_before}
        approval["history"] = signed_approval_history(db, row["id"])
        approvals.append(approval)
        next_before = row["cursor"]
    return {"approvals": approvals, "next_before": None}
