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
            active.append(control | {"at": entry["at"], "audit_sequence": entry["seq"]})
    return {"revision": revision, "active": active}


def suspensions_for(db, chain, at):
    identities = {item["id"] for item in chain}
    return controls(db, "identity_suspension", at, lambda control: control["identity_id"] in identities)


def overlaps(control, resource, action, subtree=False):
    target = control["resource"]
    return (control["action"] in (None, action)
            and (target == resource or (control["subtree"] and resource.startswith(target + "/"))
                 or (subtree and target.startswith(resource + "/"))))


def restrictions_for(db, chain, operation, grant, at):
    identities = {item["id"] for item in chain}

    def matches(control):
        return (control["identity_id"] in identities and control["operation"] in ("both", operation)
                and (control["resource"] is None or any(
                    overlaps(control, scope.resource, scope.action, scope.subtree) for scope in grant
                )))

    return controls(db, "identity_restriction", at, matches)


def step_up_for(db, resource, action, role, at):
    def matches(rule):
        return rule["operation"] == "execute" and rule["role"] in (None, role) and overlaps(rule, resource, action)

    return controls(db, "step_up_rule", at, matches)


def delegation_step_up_for(db, grant, role, at):
    def matches(rule):
        if rule["operation"] != "delegate" or rule["role"] not in (None, role):
            return False
        return any(overlaps(rule, scope.resource, scope.action, scope.subtree) for scope in grant)

    return controls(db, "step_up_rule", at, matches)


def rule_ids(control):
    return sorted(item["control_id"] for item in control["active"])


def approval_control_changes(db, snapshot, at):
    chain = snapshot["lineage"]
    suspension = suspensions_for(db, chain, at)
    if snapshot.get("approval_kind") == "batch":
        return suspension["active"], [], suspension["revision"] != snapshot.get("suspension_revision", 0)
    if snapshot.get("approval_kind") == "delegate":
        delegation = snapshot["delegation_request"]
        grant = scopes(delegation["granted_scopes"])
        rules = delegation_step_up_for(db, grant, delegation["role"], at)
        restrictions = restrictions_for(db, chain, "delegate", grant, at)
    else:
        scope = snapshot["requested_scope"]
        rules = step_up_for(db, scope["resource"], scope["action"], chain[-1]["role"], at)
        restrictions = restrictions_for(db, chain, "execute", scopes([scope]), at)
    changed = (suspension["revision"] != snapshot.get("suspension_revision", 0)
               or rules["revision"] != snapshot.get("step_up_revision", 0)
               or restrictions["revision"] != snapshot.get("restriction_revision", 0)
               or rule_ids(rules) != snapshot.get("step_up_rules", []))
    return suspension["active"], restrictions["active"], changed
