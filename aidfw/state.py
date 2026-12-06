import base64
import binascii
import json
import os
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager, nullcontext
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .policy import Refusal, canonical, digest


SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS signing_keys (
  id TEXT PRIMARY KEY, public BLOB NOT NULL, created INTEGER NOT NULL, retire_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS active_key ON signing_keys ((1)) WHERE retire_at IS NULL;
CREATE TABLE IF NOT EXISTS workflow (
  id TEXT NOT NULL, run TEXT NOT NULL, root TEXT NOT NULL, PRIMARY KEY (id, run)
);
CREATE TABLE IF NOT EXISTS workflow_watch (
  workflow TEXT NOT NULL, run TEXT NOT NULL, operator TEXT NOT NULL, at INTEGER NOT NULL,
  PRIMARY KEY (workflow, run), FOREIGN KEY (workflow, run) REFERENCES workflow(id, run)
);
CREATE TABLE IF NOT EXISTS identities (
  id TEXT PRIMARY KEY, parent TEXT REFERENCES identities(id), workflow TEXT NOT NULL,
  run TEXT NOT NULL, agent TEXT NOT NULL, claims TEXT NOT NULL, revoked INTEGER,
  FOREIGN KEY (workflow, run) REFERENCES workflow(id, run)
);
CREATE INDEX IF NOT EXISTS identities_workflow ON identities(workflow,run);
CREATE TABLE IF NOT EXISTS nonces (
  token TEXT NOT NULL REFERENCES identities(id), nonce TEXT NOT NULL,
  at INTEGER NOT NULL, PRIMARY KEY (token, nonce)
);
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY, token TEXT NOT NULL REFERENCES identities(id),
  binding TEXT NOT NULL, snapshot TEXT NOT NULL, status TEXT NOT NULL,
  created INTEGER NOT NULL, expires INTEGER NOT NULL, decided INTEGER, operator TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS approval_pending ON approvals(binding)
  WHERE status='pending';
CREATE INDEX IF NOT EXISTS approvals_token ON approvals(token,created);
CREATE TABLE IF NOT EXISTS approval_proofs (
  id TEXT PRIMARY KEY REFERENCES approvals(id), key_id TEXT NOT NULL REFERENCES signing_keys(id),
  signature TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approval_history (
  seq INTEGER PRIMARY KEY, approval TEXT NOT NULL REFERENCES approvals(id),
  status TEXT NOT NULL, at INTEGER NOT NULL, operator TEXT, policy TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS approval_history_by_id ON approval_history(approval,seq);
CREATE TABLE IF NOT EXISTS records (resource TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS assessments (id TEXT PRIMARY KEY, result TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS effective (
  workflow TEXT NOT NULL, run TEXT NOT NULL, scope TEXT NOT NULL,
  PRIMARY KEY (workflow, run, scope)
);
CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, entry TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS audit_approval_window ON audit(json_extract(entry,'$.data.usable_until'))
  WHERE json_valid(entry) AND json_extract(entry,'$.event')='approval_decision'
    AND json_extract(entry,'$.data.status')='approved';
CREATE TABLE IF NOT EXISTS record_versions (
  revision INTEGER PRIMARY KEY REFERENCES audit(seq), resource TEXT NOT NULL, content TEXT
);
CREATE INDEX IF NOT EXISTS record_versions_resource ON record_versions(resource,revision);
INSERT OR IGNORE INTO metadata VALUES ('exported', '0');
"""
ZERO_HASH = "0" * 64


def new_id():
    return str(uuid.uuid4())


def now_ms():
    return time.time_ns() // 1_000_000


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(value):
    data = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if b64(data) != value:
        raise ValueError("Noncanonical encoding")
    return data


def private_file(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as fd:
        fd.write(data)
        fd.flush()
        os.fsync(fd.fileno())


class State:
    def __init__(self, directory, initialize=True):
        self.root = Path(directory).resolve()
        self.keys = self.root / "keys"
        self.files = self.root / "files"
        self.journal = self.root / "audit.jsonl"
        self.database = self.root / "state.sqlite3"
        if not initialize:
            if not self.database.is_file():
                raise ValueError("Initialize local state first.")
            return
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.keys.mkdir(mode=0o700, exist_ok=True)
        self.files.mkdir(mode=0o700, exist_ok=True)
        try:
            private_file(self.database, b"")
        except FileExistsError:
            pass
        with self.connection() as db:
            db.executescript(SCHEMA)
        with self.transaction() as db:
            if not db.execute("SELECT 1 FROM signing_keys").fetchone():
                self.rotate(db, 0)
                self.append(db, "initialized", {})

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.database, timeout=60, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            yield db
        finally:
            db.close()

    @contextmanager
    def transaction(self, check_audit=True):
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if check_audit:
                    self.sync(db)
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise
            if check_audit:
                db.execute("BEGIN IMMEDIATE")
                try:
                    self.sync(db)
                    db.commit()
                except BaseException:
                    db.rollback()
                    raise

    def rotate(self, db, grace_ms):
        timestamp, key_id = now_ms(), new_id()
        key = Ed25519PrivateKey.generate()
        private_file(self.keys / (key_id + ".ed25519"), key.private_bytes_raw())
        db.execute("UPDATE signing_keys SET retire_at=? WHERE retire_at IS NULL", (timestamp + grace_ms,))
        db.execute("INSERT INTO signing_keys VALUES (?,?,?,NULL)", (key_id, key.public_key().public_bytes_raw(), timestamp))
        return key_id

    def local_operator(self):
        with self.transaction() as db:
            row = db.execute("SELECT value FROM metadata WHERE name='local_operator'").fetchone()
            if row is not None:
                return row["value"]
            operator = "op-" + uuid.uuid4().hex[:16]
            db.execute("INSERT INTO metadata VALUES ('local_operator',?)", (operator,))
            self.append(db, "operator_assigned", {"operator": operator})
            return operator

    def read_operator_access(self):
        path = self.keys / "operator-access"
        with path.open("rb") as stream:
            secret = stream.read(33)
        if len(secret) != 32:
            raise ValueError("The operator access file is invalid. Run access-link --rotate to replace it.")
        return b64(secret)

    def operator_access(self, *, rotate=False):
        if not rotate:
            try:
                return self.read_operator_access()
            except FileNotFoundError:
                pass
        path = self.keys / "operator-access"
        with self.transaction(check_audit=False):
            if not rotate:
                try:
                    return self.read_operator_access()
                except FileNotFoundError:
                    pass
            secret = secrets.token_bytes(32)
            temporary = self.keys / ("operator-access." + new_id())
            try:
                private_file(temporary, secret)
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)
            return b64(secret)

    def dashboard_port(self, port=None):
        if port is not None:
            with self.transaction(check_audit=False) as db:
                db.execute("INSERT INTO metadata VALUES ('dashboard_port',?) "
                           "ON CONFLICT(name) DO UPDATE SET value=excluded.value", (str(port),))
            return port
        with self.connection() as db:
            row = db.execute("SELECT value FROM metadata WHERE name='dashboard_port'").fetchone()
        return int(row["value"]) if row else 8765

    def sign(self, db, message):
        key = db.execute("SELECT id,public FROM signing_keys WHERE retire_at IS NULL").fetchone()
        private = Ed25519PrivateKey.from_private_bytes((self.keys / (key["id"] + ".ed25519")).read_bytes())
        if private.public_key().public_bytes_raw() != key["public"]:
            raise RuntimeError("Local signing key does not match the stored public key")
        return key["id"], b64(private.sign(message))

    def encode(self, db, claims):
        payload = b64(canonical(claims).encode())
        key_id, signature = self.sign(db, payload.encode())
        return ".".join((key_id, payload, signature))

    def approval_message(self, row):
        return ("aidfw:approval:v1:" + canonical(dict(row))).encode("ascii")

    def seal_approval(self, db, approval_id):
        row = db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        key, signature = self.sign(db, self.approval_message(row))
        db.execute(
            "INSERT INTO approval_proofs VALUES (?,?,?) ON CONFLICT(id) DO UPDATE "
            "SET key_id=excluded.key_id,signature=excluded.signature",
            (approval_id, key, signature),
        )

    def verify_approval(self, db, row):
        proof = db.execute(
            "SELECT signature,public FROM approval_proofs JOIN signing_keys ON signing_keys.id=key_id "
            "WHERE approval_proofs.id=?", (row["id"],),
        ).fetchone()
        if proof is not None:
            try:
                Ed25519PublicKey.from_public_bytes(proof["public"]).verify(
                    unb64(proof["signature"]), self.approval_message(row),
                )
            except (InvalidSignature, ValueError):
                raise Refusal("APPROVAL_INTEGRITY", "The approval record failed signature verification.",
                              "Restore the approval record from trusted audit evidence.") from None
        # A detached signature can be replayed with an older row. The chain fixes its latest state.
        snapshot = json.loads(row["snapshot"])
        events = [json.loads(item["entry"]) for item in db.execute(
            "SELECT entry FROM audit WHERE json_extract(entry,'$.data.approval_id')=? ORDER BY seq", (row["id"],),
        )]
        operation = snapshot.get("approval_kind", "execute")
        created = any(
            operation in ("execute", "delegate", "batch") and event["event"] == operation
            and event["data"].get("status") == "approval_required"
            and event["data"].get("expires") == row["expires"]
            and event["data"].get("approval_created", row["created"]) == row["created"]
            and all(event["data"].get(name) == value for name, value in snapshot.items())
            for event in events
        )
        transitions = {"approval_decision": {"approved", "denied"}, "approval_withdrawn": {"withdrawn"},
                       "approval_dismissed": {"dismissed"}, "approval_cancelled": {"cancelled"}}
        decisions = [event for event in events if event["event"] == "approval_expired"
                     or event["data"].get("status") in transitions.get(event["event"], ())]
        status = "pending"
        operator = decided = None
        start, end = None, row["expires"]
        for event in decisions:
            data = event["data"]
            if event["event"] == "approval_expired":
                status = "expired"
                if "expired_at" not in data:
                    decided = event["at"]
            else:
                status, operator, decided = data["status"], data["operator"], data["decided"]
                if event["event"] == "approval_decision" and status == "approved":
                    start = data.get("usable_from", decided)
                    end = data.get("usable_until", row["expires"])
        success = "issued" if operation == "delegate" else "allowed"
        consumed = any(event["event"] == operation and event["data"].get("status") == success for event in events)
        if consumed:
            status = "consumed"
        time_matches = row["decided"] == decided or (
            status == "expired" and type(row["decided"]) is int and row["expires"] <= row["decided"] <= decided
        )
        if (created and row["token"] == snapshot.get("identity_id")
                and row["binding"] == digest({name: value for name, value in snapshot.items() if name != "assessment"})
                and row["status"] == status and row["operator"] == operator and time_matches):
            return {"usable_from": start, "usable_until": end}
        raise Refusal("APPROVAL_INTEGRITY", "The approval record lacks matching signed audit evidence.",
                      "Restore the approval from trusted audit evidence.")

    def decode(self, db, token, timestamp):
        try:
            if not isinstance(token, str) or len(token) > 65536:
                raise ValueError("Token size")
            key_id, payload, signature = token.split(".")
            key = db.execute("SELECT * FROM signing_keys WHERE id=?", (key_id,)).fetchone()
            if key is None:
                raise ValueError("Unknown key")
            Ed25519PublicKey.from_public_bytes(key["public"]).verify(unb64(signature), payload.encode("ascii"))
            claims = json.loads(unb64(payload))
            stored = db.execute("SELECT claims FROM identities WHERE id=?", (claims["id"],)).fetchone()
            if stored is None or stored["claims"] != canonical(claims):
                raise ValueError("Unknown identity")
        except (ValueError, KeyError, TypeError, binascii.Error, InvalidSignature):
            raise Refusal("INVALID_TOKEN", "Identity signature or claims failed verification.", "Mint a fresh identity.") from None
        if key["retire_at"] is not None and timestamp >= key["retire_at"]:
            raise Refusal("KEY_RETIRED", "The token signing key has retired.", "Mint with the active key.",
                          key_id=key_id, retired_at=key["retire_at"], evaluated_at=timestamp)
        return claims

    def append(self, db, event, data):
        last = db.execute("SELECT seq,entry FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        body = {"seq": last["seq"] + 1 if last else 1, "at": now_ms(), "event": event, "data": data,
                "previous": json.loads(last["entry"])["hash"] if last else ZERO_HASH}
        body["hash"] = digest(body)
        key_id, signature = self.sign(db, body["hash"].encode("ascii"))
        row = dict(body, key_id=key_id, signature=signature)
        db.execute("INSERT INTO audit VALUES (?,?)", (row["seq"], canonical(row)))
        return row["seq"]

    def inspect_audit(self, db, repair=False, anchor=None):
        try:
            checkpoint = int(db.execute("SELECT value FROM metadata WHERE name='exported'").fetchone()[0])
            if checkpoint < 0:
                raise ValueError("Invalid export position")
            keys = {row["id"]: Ed25519PublicKey.from_public_bytes(row["public"])
                    for row in db.execute("SELECT id, public FROM signing_keys")}
        except (ValueError, TypeError):
            return {"valid": False, "code": "AUDIT_REGISTRY_INVALID", "sequence": 1}
        expected, previous, present, last = 1, ZERO_HASH, 0, 0
        partial_offset = None
        anchor_head = ZERO_HASH if anchor and anchor["entries"] == 0 else None
        file = self.journal.open("rb") if self.journal.exists() else nullcontext(None)
        with file as journal:
            for record in db.execute("SELECT seq,entry FROM audit ORDER BY seq"):
                last = record["seq"]
                try:
                    encoded = record["entry"].encode("ascii") + b"\n"
                    row = json.loads(record["entry"])
                    proof, key_id, signature = (row.pop(field) for field in ("hash", "key_id", "signature"))
                    if last != expected or row["seq"] != expected or row["previous"] != previous or digest(row) != proof:
                        raise ValueError("chain")
                    keys[key_id].verify(unb64(signature), proof.encode("ascii"))
                except (KeyError, ValueError, TypeError, InvalidSignature, binascii.Error):
                    return {"valid": False, "code": "SQLITE_AUDIT_MISMATCH", "sequence": expected}
                if anchor and expected == anchor["entries"]:
                    anchor_head = proof
                if journal:
                    offset = journal.tell()
                    line = journal.readline(len(encoded) + 1)
                    if line == encoded:
                        present = expected
                    elif line:
                        if repair and expected > checkpoint and len(line) < len(encoded) and encoded.startswith(line):
                            partial_offset = offset
                        else:
                            return {"valid": False, "code": "JSONL_AUDIT_MISMATCH", "sequence": expected}
                previous = proof
                expected += 1
            if journal and journal.read(1):
                return {"valid": False, "code": "JSONL_EXTRA_ENTRY", "sequence": expected}
        if present < checkpoint:
            return {"valid": False, "code": "AUDIT_ENTRY_MISSING", "sequence": present + 1}
        if anchor and anchor_head != anchor["head"]:
            return {"valid": False, "code": "AUDIT_CHECKPOINT_MISMATCH", "sequence": anchor["entries"]}
        if present < last and repair:
            fd = os.open(self.journal, os.O_CREAT | os.O_RDWR, 0o600)
            with os.fdopen(fd, "r+b") as log:
                if partial_offset is not None:
                    log.truncate(partial_offset)
                log.seek(0, os.SEEK_END)
                for record in db.execute("SELECT entry FROM audit WHERE seq>? ORDER BY seq", (present,)):
                    log.write(record["entry"].encode("ascii") + b"\n")
                log.flush()
                os.fsync(log.fileno())
        if repair:
            db.execute("UPDATE metadata SET value=? WHERE name='exported'", (str(last),))
        if present < last and not repair:
            return {"valid": False, "code": "AUDIT_EXPORT_PENDING", "sequence": present + 1}
        return {"valid": True, "entries": last, "head": previous}

    def sync(self, db):
        result = self.inspect_audit(db, repair=True)
        if not result["valid"]:
            raise Refusal(result["code"], "Audit integrity check failed.", "Inspect the audit and restore from trusted evidence.", **{
                "sequence": result["sequence"]
            })
