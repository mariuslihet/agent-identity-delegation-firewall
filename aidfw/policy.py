import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass


IDENTIFIER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}")
RESERVED = re.compile(r"(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?", re.I)
VERBS = {"read", "write", "delete", "execute"}
KINDS = {"file", "record", "tool", "endpoint"}
LOCAL_ENDPOINT = "endpoint:local/workflow/status"
CAPABILITY_LABELS = VERBS | {"sensitive_read", "local_endpoint_read", "filesystem_read", "tool_execution"}
TIERS = ("low", "medium", "high", "critical")
MAX_BODY = 8192
MAX_FILE = 65536


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


class Refusal(ValueError):
    def __init__(self, code, constraint, remediation, **detail):
        super().__init__(constraint)
        self.payload = {
            "status": "denied", "code": code, "constraint": constraint,
            "remediation": remediation, **detail,
        }


def identifier(value, label):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise Refusal("INVALID_IDENTIFIER", f"Invalid {label}.", "Use a 1–64 character identifier.")
    return value


def positive_int(value, label, ceiling):
    if type(value) is not int or not 1 <= value <= ceiling:
        raise Refusal("INVALID_LIMIT", f"{label} must be in [1, {ceiling}].", "Choose a bounded integer.")
    return value


def resource(value):
    if not isinstance(value, str) or len(value) > 400:
        raise Refusal("INVALID_RESOURCE", "Malformed resource.", "Use a typed local resource.")
    kind, _, name = value.partition(":")
    name = unicodedata.normalize("NFC", name.replace("\\", "/")).casefold()
    parts = name.split("/")
    if kind not in KINDS or any(
        not part or part in {".", ".."} or part.endswith((".", " "))
        or RESERVED.fullmatch(part)
        or any(c in '<>:"|?*%' or unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in part)
        for part in parts
    ):
        raise Refusal("INVALID_RESOURCE", "Unsafe local resource path.", "Use a portable relative path.")
    return kind + ":" + name


@dataclass(frozen=True, order=True)
class Scope:
    resource: str
    action: str
    subtree: bool = False
    max_bytes: int = MAX_FILE

    @classmethod
    def parse(cls, row):
        if not isinstance(row, dict) or set(row) - {"resource", "action", "subtree", "max_bytes"}:
            raise Refusal("INVALID_SCOPE", "Unknown scope constraints.", "Use resource, action, subtree and max_bytes.")
        name, action, subtree = resource(row.get("resource")), row.get("action"), row.get("subtree", False)
        if not isinstance(action, str) or action not in VERBS or type(subtree) is not bool:
            raise Refusal("INVALID_SCOPE", "Malformed scope.", "Select an action and a boolean subtree flag.")
        if name.startswith(("endpoint:", "tool:")) and (
            subtree or (name, action) not in {(LOCAL_ENDPOINT, "read"), ("tool:sha256", "execute")}
        ):
            raise Refusal("INVALID_SCOPE", "Tool and endpoint scopes must pin one registered operation.",
                          "Choose an exact local endpoint or tool and its registered verb.")
        return cls(name, action, subtree, positive_int(row.get("max_bytes", MAX_FILE), "max_bytes", MAX_FILE))

    def allows(self, child):
        within = self.resource == child.resource or (
            self.subtree and child.resource.startswith(self.resource + "/")
        )
        return self.action == child.action and within and (
            self.subtree or not child.subtree
        ) and child.max_bytes <= self.max_bytes

    def json(self):
        return vars(self)


def scopes(rows):
    if not isinstance(rows, list) or not 1 <= len(rows) <= 64:
        raise Refusal("INVALID_SCOPE", "A scope list must have 1–64 entries.", "Provide explicit capabilities.")
    result = sorted(set(Scope.parse(row) for row in rows))
    if len(canonical(describe(result))) > 32000:
        raise Refusal("SCOPE_SIZE_LIMIT", "The scope representation exceeds the signed token budget.", "Use shorter resource paths.")
    return result


def describe(items):
    return [scope.json() for scope in sorted(set(items))]


def scope_diff(parent, child):
    before, after = set(parent), set(child)
    return {
        "added": describe(after - before), "removed": describe(before - after), "unchanged": describe(before & after),
        "narrowed": [
            {"parent": ancestor.json(), "child": descendant.json()}
            for descendant in sorted(after - before) for ancestor in sorted(before)
            if ancestor.allows(descendant)
        ],
    }


def sensitive(name):
    return bool(set(re.split(r"[:/._-]", name)) & {"private", "secrets", "credentials", "restricted"})


def labels(items):
    tags = {scope.action for scope in items}
    if any(scope.action == "read" and sensitive(scope.resource) for scope in items):
        tags.add("sensitive_read")
    for kind, tag in (("endpoint:", "local_endpoint_read"), ("file:", "filesystem_read"), ("tool:", "tool_execution")):
        if any(scope.resource.startswith(kind) for scope in items):
            tags.add(tag)
    return tags


def impact(name, action):
    if action == "delete" or (action in {"write", "execute"} and sensitive(name)):
        return "critical"
    if action == "execute" or sensitive(name):
        return "high"
    return "medium" if action == "write" else "low"


def downgrade(items):
    return [scope for scope in items if scope.action == "read" and not sensitive(scope.resource)]


def max_tier(*tiers):
    return max(tiers, key=TIERS.index)
