import json

from .holds import resource_holds
from .policy import Refusal, identifier, positive_int
from .records import current_record, record_name, record_version, verified_version


MAX_RECORDS = 20
DEFAULT_MINUTES = 30


def version_at(db, target, checkpoint):
    row = db.execute(
        """SELECT version.entry FROM audit version
           WHERE version.seq<=? AND json_extract(version.entry,'$.event')='record_version'
             AND json_extract(version.entry,'$.data.resource')=?
             AND (json_extract(version.entry,'$.data.plan_id') IS NULL OR EXISTS (
               SELECT 1 FROM audit receipt WHERE receipt.seq>version.seq AND receipt.seq<=?
                 AND json_extract(receipt.entry,'$.event')='recovery_apply'
                 AND json_extract(receipt.entry,'$.data.status')='applied'
                 AND json_extract(receipt.entry,'$.data.plan_id')=json_extract(version.entry,'$.data.plan_id')
             ))
             AND (json_extract(version.entry,'$.data.batch_id') IS NULL OR EXISTS (
               SELECT 1 FROM audit receipt WHERE receipt.seq>version.seq AND receipt.seq<=?
                 AND json_extract(receipt.entry,'$.event')='batch'
                 AND json_extract(receipt.entry,'$.data.status')='allowed'
                 AND json_extract(receipt.entry,'$.data.batch_id')=json_extract(version.entry,'$.data.batch_id')
             ))
           ORDER BY version.seq DESC LIMIT 1""", (checkpoint, target, checkpoint, checkpoint),
    ).fetchone()
    if row is None:
        raise Refusal("RECOVERY_SOURCE_MISSING", "The record has no saved version at the selected checkpoint.",
                      "Choose a later checkpoint or an explicit version.", resource=target)
    return verified_version(db, json.loads(row["entry"]))


def prepare_items(db, items, checkpoint, targets):
    if checkpoint is None:
        if targets is not None or not isinstance(items, list) or not 1 <= len(items) <= MAX_RECORDS or any(
            not isinstance(item, dict) or set(item) != {"target", "revision"} for item in items
        ):
            raise Refusal("RECOVERY_ITEMS_INVALID", "Provide between 1 and 20 resource and revision pairs.",
                          "Choose explicit versions or a checkpoint with resource names.")
        selection = [(record_name(item["target"]), positive_int(item["revision"], "record revision", 2**63 - 1))
                     for item in items]
    else:
        checkpoint = positive_int(checkpoint, "audit checkpoint sequence", 2**63 - 1)
        if items is not None or not isinstance(targets, list) or not 1 <= len(targets) <= MAX_RECORDS:
            raise Refusal("RECOVERY_ITEMS_INVALID", "Provide between 1 and 20 resource names with a checkpoint.",
                          "Choose explicit versions or a checkpoint with resource names.")
        if not db.execute("SELECT 1 FROM audit WHERE seq=?", (checkpoint,)).fetchone():
            raise Refusal("RECOVERY_CHECKPOINT_NOT_FOUND", "This audit sequence does not exist in the workspace.",
                          "Choose a signed event from the local audit ledger.")
        selection = [(record_name(target), None) for target in targets]
    if len({target for target, _ in selection}) != len(selection):
        raise Refusal("RECOVERY_DUPLICATE_RESOURCE", "A recovery plan can contain each resource once.",
                      "Remove repeated resource names.")
    result = []
    for target, revision in sorted(selection):
        source = version_at(db, target, checkpoint) if checkpoint is not None else record_version(db, target, revision)
        if source["deleted"]:
            raise Refusal("RECOVERY_SOURCE_DELETED", "The selected revision records a deletion.",
                          "Select a revision with saved content.", resource=target)
        current = current_record(db, target)
        result.append({"resource": target, "source_revision": source["revision"], "source_sha256": source["content_sha256"],
                       "expected_revision": current["revision"], "expected_sha256": current["content_sha256"]})
    return result


def read_plan(db, plan_id, at):
    selected = identifier(plan_id, "recovery plan")
    rows = db.execute(
        """SELECT entry FROM audit WHERE json_extract(entry,'$.data.plan_id')=?
           AND ((json_extract(entry,'$.event')='recovery_plan' AND json_extract(entry,'$.data.status')='prepared')
             OR (json_extract(entry,'$.event')='recovery_apply' AND json_extract(entry,'$.data.status')='applied')
             OR (json_extract(entry,'$.event')='recovery_cancel' AND json_extract(entry,'$.data.status')='cancelled'))
           ORDER BY seq LIMIT 2""", (selected,),
    ).fetchall()
    if not rows:
        raise Refusal("RECOVERY_PLAN_NOT_FOUND", "This recovery plan does not exist.", "Select a plan from the workspace.")
    creation = json.loads(rows[0]["entry"])
    plan = creation["data"] | {"prepared_at": creation["at"], "audit_sequence": creation["seq"]}
    if len(rows) == 2:
        terminal = json.loads(rows[1]["entry"])
        plan["status"] = terminal["data"]["status"]
        plan["outcome"] = terminal["data"] | {"audit_sequence": terminal["seq"]}
    elif plan["expires"] <= at:
        plan["status"] = "expired"
    return plan


def check_plan_items(db, plan, at):
    for item in plan["items"]:
        target = item["resource"]
        try:
            current = current_record(db, target)
            source = record_version(db, target, item["source_revision"])
            if source["deleted"] or source["content_sha256"] != item["source_sha256"]:
                raise Refusal("RECOVERY_SOURCE_CHANGED", "The saved source does not match the signed plan.",
                              "Review the record’s signed version history.")
            if current["revision"] != item["expected_revision"] or current["content_sha256"] != item["expected_sha256"]:
                raise Refusal("RECORD_CHANGED", "The record changed after the plan was prepared.",
                              "Review the current record and prepare a new plan.", current_revision=current["revision"])
            changed = current["content"] != source["content"]
            if changed and resource_holds(db, at, target=target, action="write")["active"]:
                raise Refusal("RESOURCE_HELD", "A write hold blocks this planned change.",
                              "Wait for the hold to expire or ask an operator to release it.")
        except Refusal as error:
            yield {"resource": target, **error.payload}, None, None
        else:
            yield {"resource": target, "status": "ready" if changed else "unchanged",
                   "current_revision": current["revision"]}, current, source


def inspect_plan(db, plan_id, at):
    plan = read_plan(db, plan_id, at)
    if plan["status"] == "prepared":
        plan["checks"] = [check for check, _, _ in check_plan_items(db, plan, at)]
        plan["ready"] = all(check["status"] != "denied" for check in plan["checks"])
    return plan


def recent_plans(db, limit, at):
    rows = db.execute(
        "SELECT json_extract(entry,'$.data.plan_id') AS plan_id FROM audit "
        "WHERE json_extract(entry,'$.event')='recovery_plan' AND json_extract(entry,'$.data.status')='prepared' "
        "ORDER BY seq DESC LIMIT ?", (limit,),
    ).fetchall()
    summaries = []
    for row in rows:
        plan = read_plan(db, row["plan_id"], at)
        summaries.append({key: plan[key] for key in ("plan_id", "status", "expires", "reason", "prepared_at", "audit_sequence")}
                         | {"records": len(plan["items"])})
    return {"plans": summaries}
