from .holds import resource_holds
from .permission_controls import restrictions_for, rule_ids, step_up_for
from .policy import Refusal, Scope
from .records import current_record


MAX_BATCH_ITEMS = 12
MAX_BATCH_BYTES = 32768


def require_current_batch(db, snapshot, at):
    chain = snapshot["lineage"]
    for item in snapshot["batch_items"]:
        scope = Scope.parse(item["scope"])
        target = scope.resource
        current = current_record(db, target)
        holds = resource_holds(db, at, target=target, action=scope.action)
        restrictions = restrictions_for(db, chain, "execute", [scope], at)
        review = step_up_for(db, target, scope.action, chain[-1]["role"], at)
        if holds["active"]:
            raise Refusal("RESOURCE_HELD", "A resource hold blocks a record in the batch.",
                          "Review the hold before retrying.", resource=target)
        if restrictions["active"]:
            raise Refusal("PERMISSION_RESTRICTED", "A branch restriction blocks a record in the batch.",
                          "Review the restriction before retrying.", resource=target)
        if (current["revision"] != item["record_revision"] or current["content_sha256"] != item["prior_record_sha256"]
                or holds["revision"] != item["hold_revision"] or restrictions["revision"] != item["restriction_revision"]
                or review["revision"] != item["step_up_revision"] or rule_ids(review) != item["step_up_rules"]):
            raise Refusal("STEP_UP_REQUIRED", "A record or permission control changed after this batch was staged.",
                          "Review the current state and request a fresh approval.", resource=target)
