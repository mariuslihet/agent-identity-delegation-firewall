import json

from .policy import CAPABILITY_LABELS, VERBS, Scope, labels, positive_int
from .risk_controls import escalation_reason


def compare_audit_policy(db, candidate, limit):
    allowed = {"max_workflow_actions", "blocked_combinations", "min_model_confidence", "model_escalation"}
    if not isinstance(candidate, dict) or not candidate or set(candidate) - allowed:
        raise ValueError("Provide supported candidate policy settings.")
    if "max_workflow_actions" in candidate:
        positive_int(candidate["max_workflow_actions"], "workflow actions", 4)
    if "blocked_combinations" in candidate:
        pairs = candidate["blocked_combinations"]
        if not isinstance(pairs, list) or len(pairs) > 32 or any(
            not isinstance(pair, list) or len(pair) < 2 or any(
                not isinstance(tag, str) or tag not in CAPABILITY_LABELS for tag in pair
            ) for pair in pairs
        ):
            raise ValueError("Provide registered capability combinations.")
    confidence = candidate.get("min_model_confidence", 0.6)
    escalation = candidate.get("model_escalation")
    if type(confidence) not in (int, float) or not 0 <= confidence <= 1 or escalation not in (None, "approval", "deny"):
        raise ValueError("Provide valid assessment policy settings.")
    results = []
    rows = db.execute(
        "SELECT entry FROM audit WHERE json_extract(entry,'$.event')='execute' "
        "AND json_extract(entry,'$.data.status') IN ('allowed','approval_required') "
        "AND json_type(entry,'$.data.effective_capabilities')='array' "
        "AND json_type(entry,'$.data.risk_context')='object' ORDER BY seq DESC LIMIT ?", (limit,),
    )
    for row in rows:
        entry = json.loads(row["entry"])
        data = entry["data"]
        tags = labels([Scope.parse(item) for item in data["effective_capabilities"]])
        prior = "require_approval" if data.get("approval_id") else "allow"
        decision, reason = prior, None
        if (len(tags & VERBS) > candidate.get("max_workflow_actions", 4)
                or any(set(pair) <= tags for pair in candidate.get("blocked_combinations", []))):
            decision, reason = "deny", "CAPABILITY_POLICY"
        else:
            assessment = data["risk_context"]
            cause = escalation_reason(data["rule_tier"], assessment, confidence)
            if escalation and cause:
                decision, reason = ("deny" if escalation == "deny" else "require_approval"), cause
            elif "min_model_confidence" in candidate and assessment["confidence"] < confidence:
                decision, reason = "require_approval", "ASSESSMENT_UNCERTAIN"
        results.append({"sequence": entry["seq"], "resource": data["requested_scope"]["resource"],
                        "action": data["requested_scope"]["action"], "historical_requirement": prior,
                        "candidate_requirement": decision, "historical_tier": data["tier"], "reason": reason})
    return {"results": results, "changed": sum(item["historical_requirement"] != item["candidate_requirement"]
                                               for item in results)}
