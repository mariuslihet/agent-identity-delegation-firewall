import json
from collections import Counter

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .policy import Refusal, canonical, identifier, scope_diff, scopes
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
             || ' ' || COALESCE(json_extract(entry,'$.data.request.target'),json_extract(entry,'$.data.requested_scope.resource'),'')
             || ' ' || COALESCE(json_extract(entry,'$.data.code'),'')
             || ' ' || COALESCE(json_extract(entry,'$.data.attempt'),'')
             || ' ' || COALESCE(json_extract(entry,'$.data.note'),'')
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


def workflow_report(db, workflow, run):
    values = (identifier(workflow, "workflow"), identifier(run, "run"))
    if not db.execute("SELECT 1 FROM workflow WHERE id=? AND run=?", values).fetchone():
        raise Refusal("WORKFLOW_NOT_FOUND", "This workflow run does not exist.", "Choose an existing workflow run.")
    watched = db.execute("SELECT 1 FROM workflow_watch WHERE workflow=? AND run=?", values).fetchone() is not None

    identities = [dict(json.loads(row["claims"]), revoked=row["revoked"]) for row in db.execute(
        "SELECT claims,revoked FROM identities WHERE workflow=? AND run=? ORDER BY rowid", values,
    )]
    by_id = {identity["id"]: identity for identity in identities}
    for identity in identities:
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
            identity["attenuation"] = scope_diff(scopes(parent["scopes"]), scopes(identity["scopes"]))
    scope_rows = db.execute("SELECT scope FROM effective WHERE workflow=? AND run=? ORDER BY scope", values)
    operations = [json.loads(row["entry"]) for row in db.execute(
        "SELECT entry FROM audit WHERE COALESCE(json_extract(entry,'$.data.request.binding.workflow'), "
        "json_extract(entry,'$.data.binding.workflow'),json_extract(entry,'$.data.identity.workflow'),json_extract(entry,'$.data.workflow'))=? "
        "AND COALESCE(json_extract(entry,'$.data.request.binding.run'),"
        "json_extract(entry,'$.data.binding.run'),json_extract(entry,'$.data.identity.run'),json_extract(entry,'$.data.run'))=? "
        "AND json_extract(entry,'$.event') IN ('delegate','execute','workflow_control','revoke') ORDER BY seq DESC LIMIT 201", values,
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
        elif event["event"] == "execute" and data.get("status") == "allowed":
            tool_calls.append({"attempt_id": data["attempt"], "parent_id": data["identity_id"], "session_id": None,
                               "workflow": workflow, "run": run, "scope": data["requested_scope"]})
    return {"workflow": workflow, "run": run, "identities": identities, "control": workflow_control(db, *values),
            "tool_calls": tool_calls, "watched": watched, "notes": notes[:100], "notes_truncated": len(notes) > 100,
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
    return history


def approval_page(firewall, db, status, before, limit, *, tier=None, workflow=None, readiness=None, due_minutes=None):
    states = {"pending", "approved", "denied", "expired", "consumed"}
    if status is not None and status not in states:
        raise ValueError("Invalid approval status")
    if tier not in (None, "low", "medium", "high", "critical") or readiness not in (None, "ready", "paused", "stale", "unverified"):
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
        "AND (? IS NULL OR (a.status='pending' AND a.expires>? AND a.expires<=?)) ORDER BY a.rowid DESC",
        (before, status, status, workflow, workflow, tier, tier, deadline, now, deadline),
    )
    approvals = []
    next_before = None
    for row in rows:
        approval = dict(row)
        approval.pop("cursor")
        try:
            firewall.state.verify_approval(db, approval)
            approval["integrity"] = "verified"
            snapshot = json.loads(row["snapshot"])
            approval["snapshot"] = snapshot
            if row["status"] in {"pending", "approved"}:
                context = snapshot["binding"]
                control = workflow_control(db, context["workflow"], context["run"])
                if control["state"] == "paused":
                    approval["review_state"] = "paused"
                elif control["revision"] != snapshot.get("workflow_revision", 0):
                    approval["review_state"] = "stale"
                else:
                    approval["review_state"] = "ready"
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
