import re

from .policy import TIERS


SECRET_FIELD = re.compile(
    r"""(?ix)(\b(?:password|passwd|secret|api[_ -]?key|access[_ -]?token)\b\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)"""
)
BEARER = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/-]+=*")


def redact_sensitive(text):
    return BEARER.sub(r"\1[redacted]", SECRET_FIELD.sub(r"\1[redacted]", text))


def escalation_reason(rule, assessment, threshold):
    if assessment is None or assessment["status"] != "ok":
        return "ASSESSMENT_UNAVAILABLE"
    if assessment["alignment"] != "aligned" or assessment["confidence"] < threshold:
        return "ASSESSMENT_UNCERTAIN"
    if TIERS.index(assessment["risk"]) != TIERS.index(rule):
        return "ASSESSMENT_DISAGREEMENT"
    return None
