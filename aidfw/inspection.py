import json

from .policy import Refusal, identifier, scope_diff, scopes


def audit_page(db, before, limit, event=None, status=None, search=None):
    term = search.strip().lower() if search is not None else ""
    if len(term) > 160 or any(len(value) > 64 for value in (event, status) if value is not None):
        raise ValueError("Invalid audit filter")
    rows = db.execute(
        """SELECT entry FROM audit WHERE seq<?
           AND (? IS NULL OR json_extract(entry,'$.event')=?)
           AND (? IS NULL OR json_extract(entry,'$.data.status')=?)
           AND (?='' OR instr(lower(
             COALESCE(json_extract(entry,'$.data.request.binding.workflow'),json_extract(entry,'$.data.binding.workflow'),
                      json_extract(entry,'$.data.identity.workflow'),json_extract(entry,'$.data.workflow'),'')
             || ' ' || COALESCE(json_extract(entry,'$.data.request.target'),json_extract(entry,'$.data.requested_scope.resource'),'')
             || ' ' || COALESCE(json_extract(entry,'$.data.code'),'')
             || ' ' || COALESCE(json_extract(entry,'$.data.attempt'),'')
           ),?)>0)
           ORDER BY seq DESC LIMIT ?""",
        (before, event, event, status, status, term, term, limit + 1),
    ).fetchall()
    events = [json.loads(row["entry"]) for row in rows[:limit]]
    return {"events": events, "next_before": events[-1]["seq"] if len(rows) > limit else None}


def workflow_directory(db, before, limit, state=None, search=None):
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
                  (SELECT COUNT(*) FROM identities i WHERE i.workflow=w.id AND i.run=w.run) AS identities,
                  (SELECT COUNT(*) FROM approvals a JOIN identities i ON i.id=a.token
                    WHERE i.workflow=w.id AND i.run=w.run AND a.status='pending') AS pending,
                  json_extract(root.claims,'$.iat') AS created
           FROM workflow w
           LEFT JOIN identities root ON root.id=w.root
           LEFT JOIN latest_control c ON c.workflow=w.id AND c.run=w.run AND c.position=1
           WHERE w.rowid<? AND (? IS NULL OR COALESCE(c.state,'active')=?)
                 AND (?='' OR instr(lower(w.id || ' ' || w.run),?)>0)
           ORDER BY w.rowid DESC LIMIT ?""",
        (before, state, state, term, term, limit + 1),
    ).fetchall()
    return {"runs": [{key: value for key, value in dict(row).items() if key != "cursor"} for row in rows[:limit]],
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
        "AND json_extract(entry,'$.event') IN ('delegate','execute','workflow_control','revoke') ORDER BY seq DESC LIMIT 200", values,
    )]
    tool_calls = []
    for event in operations:
        data = event["data"]
        if "tool_call" in data:
            tool_calls.append(data["tool_call"])
        elif event["event"] == "execute" and data.get("status") == "allowed":
            tool_calls.append({"attempt_id": data["attempt"], "parent_id": data["identity_id"], "session_id": None,
                               "workflow": workflow, "run": run, "scope": data["requested_scope"]})
    return {"workflow": workflow, "run": run, "identities": identities, "control": workflow_control(db, *values),
            "tool_calls": tool_calls,
            "operations": operations, "effective": [json.loads(row["scope"]) for row in scope_rows]}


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


def approval_page(firewall, db, status, before, limit):
    states = {"pending", "approved", "denied", "expired", "consumed"}
    if status is not None and status not in states:
        raise ValueError("Invalid approval status")
    rows = db.execute(
        "SELECT rowid AS cursor,* FROM approvals WHERE rowid<? AND (? IS NULL OR status=?) "
        "ORDER BY rowid DESC LIMIT ?", (before, status, status, limit + 1),
    ).fetchall()
    approvals = []
    for row in rows[:limit]:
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
        approval["history"] = signed_approval_history(db, row["id"])
        approvals.append(approval)
    return {"approvals": approvals, "next_before": rows[limit - 1]["cursor"] if len(rows) > limit else None}
