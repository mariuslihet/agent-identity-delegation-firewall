import json
import unicodedata
from difflib import unified_diff

from .policy import Refusal, digest, resource


def record_name(target):
    name = resource(target)
    if not name.startswith("record:"):
        raise Refusal("INVALID_RECORD", "This operation requires a local record.", "Choose a record: resource.")
    return name


def integrity_error():
    return Refusal("RECORD_INTEGRITY", "The record data does not match the signed version history.",
                   "Inspect the audit ledger and recover the state from trusted evidence.")


def content_digest(content):
    if content is None:
        return None
    if not isinstance(content, str):
        raise integrity_error()
    return digest(content)


def record_events(db, name, before, limit):
    return [json.loads(row["entry"]) for row in db.execute(
        "SELECT entry FROM audit WHERE seq<? AND json_extract(entry,'$.event')='record_version' "
        "AND json_extract(entry,'$.data.resource')=? ORDER BY seq DESC LIMIT ?", (before, name, limit),
    )]


def version_metadata(event):
    return event["data"] | {"revision": event["seq"], "at": event["at"], "audit_hash": event["hash"]}


def verified_version(db, event):
    fields = version_metadata(event)
    row = db.execute("SELECT resource,content FROM record_versions WHERE revision=?", (fields["revision"],)).fetchone()
    if row is None or row["resource"] != fields["resource"]:
        raise integrity_error()
    content = row["content"]
    if fields["deleted"] != (content is None) or fields["content_sha256"] != content_digest(content):
        raise integrity_error()
    return fields | {"content": content}


def verify_legacy_record(db, name, content):
    row = db.execute(
        "SELECT entry FROM audit WHERE json_extract(entry,'$.event')='execute' "
        "AND json_extract(entry,'$.data.status')='allowed' "
        "AND json_extract(entry,'$.data.requested_scope.resource')=? "
        "AND json_extract(entry,'$.data.requested_scope.action') IN ('write','delete') "
        "ORDER BY seq DESC LIMIT 1", (name,),
    ).fetchone()
    if row is None:
        return
    change = json.loads(row["entry"])["data"]
    if change["requested_scope"]["action"] == "delete":
        if content is not None:
            raise integrity_error()
    elif content is None or ("parameters_sha256" in change and change["parameters_sha256"] != digest({"text": content})):
        raise integrity_error()


def current_record(db, name):
    events = record_events(db, name, 2**63 - 1, 1)
    live = db.execute("SELECT value FROM records WHERE resource=?", (name,)).fetchone()
    content = live["value"] if live else None
    latest = db.execute("SELECT MAX(revision) FROM record_versions WHERE resource=?", (name,)).fetchone()[0]
    if not events and latest is None:
        fingerprint = content_digest(content)
        verify_legacy_record(db, name, content)
        return {"resource": name, "revision": 0, "content": content,
                "content_sha256": fingerprint, "deleted": content is None}
    if not events or latest != events[0]["seq"]:
        raise integrity_error()
    version = verified_version(db, events[0])
    if version["content"] != content:
        raise integrity_error()
    return version


def record_version(db, name, revision):
    row = db.execute("SELECT entry FROM audit WHERE seq=?", (revision,)).fetchone()
    event = json.loads(row["entry"]) if row else None
    if event is None or event["event"] != "record_version" or event["data"]["resource"] != name:
        raise Refusal("RECORD_VERSION_NOT_FOUND", "This version does not belong to the requested record.",
                      "Select a version from this record’s history.")
    return verified_version(db, event)


def append_version(state, db, name, parent, content, action, actor):
    fields = {"resource": name, "action": action, "previous_revision": parent, "deleted": content is None,
              "content_sha256": content_digest(content), **actor}
    revision = state.append(db, "record_version", fields)
    db.execute("INSERT INTO record_versions(revision,resource,content) VALUES (?,?,?)", (revision, name, content))
    return revision


def save_record(state, db, current, content, action, actor):
    name, previous = current["resource"], current["revision"]
    if previous == 0 and current["content"] is not None:
        previous = append_version(state, db, name, 0, current["content"], "baseline", {})
    revision = append_version(state, db, name, previous, content, action, actor)
    if content is None:
        db.execute("DELETE FROM records WHERE resource=?", (name,))
    else:
        db.execute("INSERT INTO records VALUES (?,?) ON CONFLICT(resource) DO UPDATE SET value=excluded.value",
                   (name, content))
    return revision


def record_listing(db, after, limit, search):
    term = unicodedata.normalize("NFC", search.strip()).casefold()
    if len(term) > 400:
        raise ValueError("Invalid record search.")
    rows = db.execute(
        """SELECT names.resource, live.resource IS NULL AS deleted
           FROM (SELECT resource FROM records UNION
                 SELECT json_extract(entry,'$.data.resource') FROM audit WHERE json_extract(entry,'$.event')='record_version') names
           LEFT JOIN records live ON live.resource=names.resource
           WHERE names.resource>? AND instr(names.resource,?)>0
           ORDER BY names.resource LIMIT ?""", (after, term, limit + 1),
    ).fetchall()
    return {"records": [{"resource": row["resource"], "deleted": bool(row["deleted"])} for row in rows[:limit]],
            "next_after": rows[limit - 1]["resource"] if len(rows) > limit else None}


def record_history(db, name, before, limit):
    current = current_record(db, name)
    if not current["revision"] and current["deleted"]:
        raise Refusal("RECORD_NOT_FOUND", "This local record does not exist.", "Choose a record from the directory.")
    events = record_events(db, name, before, limit + 1)
    return {"current": {key: value for key, value in current.items() if key != "content"},
            "versions": [version_metadata(event) for event in events[:limit]],
            "next_before": events[limit - 1]["seq"] if len(events) > limit else None}


def compare_record_versions(db, name, left, right):
    before, after = record_version(db, name, left), record_version(db, name, right)
    left_lines = (before.pop("content") or "").splitlines(keepends=True)
    right_lines = (after.pop("content") or "").splitlines(keepends=True)
    lines = unified_diff(left_lines, right_lines, fromfile=f"revision {left}", tofile=f"revision {right}")
    return {"left": before, "right": after, "diff": [line.removesuffix("\n") for line in lines]}


def record_approval_stale(db, snapshot):
    scope = snapshot["requested_scope"]
    if not scope["resource"].startswith("record:") or scope["action"] not in {"write", "delete"}:
        return False
    current = current_record(db, scope["resource"])
    return (current["revision"] != snapshot.get("record_revision", 0)
            or current["content_sha256"] != snapshot.get("prior_record_sha256"))
