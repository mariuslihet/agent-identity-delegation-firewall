import re

from .policy import Refusal, digest, identifier, positive_int


RUNTIME_FIELDS = {"prompt_sha256", "model_sha256", "tools_sha256"}
AUDIENCES = {"execute", "delegate"}


def runtime_context(value):
    if not isinstance(value, dict) or set(value) != RUNTIME_FIELDS or any(
        not isinstance(item, str) or re.fullmatch(r"[a-f0-9]{64}", item) is None for item in value.values()
    ):
        raise Refusal("INVALID_RUNTIME_CONTEXT", "Provide three lowercase SHA-256 digests.",
                      "Supply prompt_sha256, model_sha256, and tools_sha256.")
    return value


def audiences(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 2 or any(
        not isinstance(item, str) or item not in AUDIENCES for item in value
    ) or len(set(value)) != len(value):
        raise Refusal("INVALID_AUDIENCE", "Choose execute, delegate, or both as the credential audience.",
                      "Review the intended gateway operations.")
    return sorted(value)


def identity_profile(value):
    fields = {"owner", "purpose", "tier", "runtime", "audiences"}
    if not isinstance(value, dict) or not fields <= set(value) <= fields | {"limits"}:
        raise Refusal("INVALID_IDENTITY_POLICY", "The identity policy is incomplete.", "Review the identity policy fields.")
    purpose, tier = value["purpose"], value["tier"]
    if (not isinstance(purpose, str) or not 1 <= len(purpose.strip()) <= 500 or any(ord(char) < 32 for char in purpose)
            or tier not in ("low", "medium", "high", "critical")):
        raise Refusal("INVALID_IDENTITY_POLICY", "Choose a purpose and a supported classification tier.",
                      "Supply a short purpose and a tier.")
    # Keep a commitment to the purpose outside the client rather than storing its text in the ledger.
    result = {"owner": identifier(value["owner"], "owner"), "purpose_sha256": digest(purpose), "tier": tier,
              "runtime": runtime_context(value["runtime"]), "audiences": audiences(value["audiences"])}
    if "limits" in value:
        limits = value["limits"]
        keys = {"window_ms": 3600000, "calls": 100000, "mutations": 100000, "targets": 100000}
        if not isinstance(limits, dict) or not limits or set(limits) - keys.keys() or (
            "window_ms" in limits and not {"calls", "mutations"} & limits.keys()
        ):
            raise Refusal("INVALID_IDENTITY_LIMITS", "Choose a call, mutation, or target limit.",
                          "Use calls and mutations per window, or targets per branch.")
        result["limits"] = {key: positive_int(number, key, keys[key]) for key, number in limits.items()}
    return result


def check_runtime(claims, binding, operation):
    profile = claims.get("identity_policy")
    if profile is None:
        return
    if binding.get("session_id") != claims["session_id"]:
        raise Refusal("SESSION_MISMATCH", "This credential requires its signed session ID.", "Supply the issuing session.")
    if binding.get("runtime") != profile["runtime"]:
        raise Refusal("RUNTIME_CONTEXT_MISMATCH", "Runtime digests differ from the signed identity.",
                      "Provide the recorded digests or issue a new identity for the changed runtime.")
    if operation is not None and operation not in profile["audiences"]:
        raise Refusal("AUDIENCE_MISMATCH", "The credential does not authorize this gateway operation.",
                      "Use a credential signed for this operation.")


def enforce_limits(db, chain, requested, at):
    for ancestor in chain:
        limits = ancestor.get("identity_policy", {}).get("limits")
        if not limits:
            continue
        since = at - limits.get("window_ms", 60000)
        history = db.execute(
            """WITH actions AS (
                 SELECT json_extract(a.entry,'$.at') AS at,
                   json_extract(action.value,'$.scope.resource') AS resource,
                   json_extract(action.value,'$.scope.action') AS verb
                 FROM audit a JOIN json_each(
                   CASE WHEN json_extract(a.entry,'$.event')='batch' THEN json_extract(a.entry,'$.data.changes')
                        ELSE json_array(json_object('scope',json_extract(a.entry,'$.data.requested_scope'))) END
                 ) action
                 WHERE json_extract(a.entry,'$.event') IN ('execute','batch')
                   AND json_extract(a.entry,'$.data.status')='allowed'
                   AND EXISTS (SELECT 1 FROM json_each(a.entry,'$.data.lineage') lineage
                               WHERE json_extract(lineage.value,'$.id')=?)
               ) SELECT at, resource, verb FROM actions""", (ancestor["id"],),
        ).fetchall()
        window = [row for row in history if since < row["at"]]
        usage = {"calls": len(window) + len(requested),
                 "mutations": sum(row["verb"] in ("write", "delete") for row in window)
                 + sum(scope.action in ("write", "delete") for scope in requested),
                 "targets": len({row["resource"] for row in history} | {scope.resource for scope in requested})}
        for key, used in usage.items():
            if key in limits and used > limits[key]:
                raise Refusal("IDENTITY_LIMIT_EXCEEDED", "The identity branch reached its operation limit.",
                              "Wait for the window to clear or narrow the request.", identity_id=ancestor["id"],
                              limit_type=key, limit=limits[key], projected=used)
