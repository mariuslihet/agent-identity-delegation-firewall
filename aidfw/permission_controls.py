import json

from .policy import scopes

CONTROL_LIMIT = 64


def controls(db, event, at, matches=None):
    rows = db.execute(
        "SELECT seq,entry FROM audit WHERE json_extract(entry,'$.event')=? "
        "AND json_extract(entry,'$.data.status') IN ('enabled','released') ORDER BY seq DESC", (event,),
    )
    active, seen, revision = [], set(), 0
    for row in rows:
        entry = json.loads(row["entry"])
        control = entry["data"]
        if event == "step_up_rule":
            control.setdefault("operation", "execute")
        if matches is not None and not matches(control):
            continue
        if not revision:
            revision = row["seq"]
        selected = control["control_id"]
        if selected in seen:
            continue
        seen.add(selected)
        if control["status"] == "enabled" and (control["expires"] is None or control["expires"] > at):
            active.append(control | {"at": entry["at"]})
    return {"revision": revision, "active": active}


def suspensions_for(db, chain, at):
    identities = {item["id"] for item in chain}
    return controls(db, "identity_suspension", at, lambda control: control["identity_id"] in identities)


def step_up_for(db, resource, action, role, at):
    def matches(rule):
        target = rule["resource"]
        return (rule["operation"] == "execute" and rule["action"] in (None, action) and rule["role"] in (None, role)
                and (resource == target or (rule["subtree"] and resource.startswith(target + "/"))))

    return controls(db, "step_up_rule", at, matches)


def delegation_step_up_for(db, grant, role, at):
    def matches(rule):
        if rule["operation"] != "delegate" or rule["role"] not in (None, role):
            return False
        target = rule["resource"]
        return any(rule["action"] in (None, scope.action)
                   and (target == scope.resource
                        or (rule["subtree"] and scope.resource.startswith(target + "/"))
                        or (scope.subtree and target.startswith(scope.resource + "/")))
                   for scope in grant)

    return controls(db, "step_up_rule", at, matches)


def rule_ids(control):
    return sorted(item["control_id"] for item in control["active"])


def approval_control_changes(db, snapshot, at):
    chain = snapshot["lineage"]
    suspension = suspensions_for(db, chain, at)
    if snapshot.get("approval_kind") == "delegate":
        delegation = snapshot["delegation_request"]
        rules = delegation_step_up_for(db, scopes(delegation["granted_scopes"]), delegation["role"], at)
    else:
        scope = snapshot["requested_scope"]
        rules = step_up_for(db, scope["resource"], scope["action"], chain[-1]["role"], at)
    changed = (suspension["revision"] != snapshot.get("suspension_revision", 0)
               or rules["revision"] != snapshot.get("step_up_revision", 0)
               or rule_ids(rules) != snapshot.get("step_up_rules", []))
    return suspension["active"], changed
