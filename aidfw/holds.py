import json


def resource_holds(db, at, *, target=None, action=None):
    """Derive effective holds and the latest matching revision from signed audit events."""
    events = db.execute(
        """SELECT seq,entry FROM audit
           WHERE json_extract(entry,'$.event')='resource_hold'
             AND json_extract(entry,'$.data.status') IN ('held','released')
             AND (? IS NULL OR (
               (json_extract(entry,'$.data.action') IS NULL OR json_extract(entry,'$.data.action')=?)
               AND (json_extract(entry,'$.data.resource')=?
                 OR (json_extract(entry,'$.data.subtree')=1
                     AND instr(?,json_extract(entry,'$.data.resource') || '/')=1))
             ))
           ORDER BY seq DESC""", (target, action, target, target),
    )
    active, seen, revision = [], set(), 0
    for row in events:
        if not revision:
            revision = row["seq"]
        event = json.loads(row["entry"])
        hold = event["data"]
        hold_id = hold["hold_id"]
        if hold_id in seen:
            continue
        seen.add(hold_id)
        if hold["status"] == "held" and (hold["expires"] is None or hold["expires"] > at):
            fields = ("hold_id", "resource", "action", "subtree", "expires", "operator", "reason")
            active.append({key: hold[key] for key in fields} | {"at": event["at"]})
    return {"revision": revision, "active": active}
