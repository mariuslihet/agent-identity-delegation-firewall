import json


def template_event(row):
    event = json.loads(row["entry"])
    return event["data"] | {"revision": event["seq"], "at": event["at"]}


def template_for(db, template_id):
    row = db.execute(
        "SELECT entry FROM audit WHERE json_extract(entry,'$.event')='workflow_template' "
        "AND json_extract(entry,'$.data.template_id')=? "
        "AND json_extract(entry,'$.data.status') IN ('saved','archived') ORDER BY seq DESC LIMIT 1", (template_id,),
    ).fetchone()
    return template_event(row) if row else None


def active_templates(db):
    rows = db.execute(
        """SELECT a.entry FROM audit a JOIN (
             SELECT MAX(seq) AS latest FROM audit WHERE json_extract(entry,'$.event')='workflow_template'
             AND json_extract(entry,'$.data.status') IN ('saved','archived')
             GROUP BY json_extract(entry,'$.data.template_id')
           ) versions ON a.seq=versions.latest
           WHERE json_extract(a.entry,'$.data.status')='saved'
           ORDER BY json_extract(a.entry,'$.data.template_id')"""
    )
    return [template_event(row) for row in rows]
