import json
import threading
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

import pytest

from aidfw.firewall import Firewall
from aidfw.inspection import approval_page
from aidfw.policy import Refusal, digest
from aidfw.records import current_record, record_history, record_listing, record_version
from aidfw.web import server_for
from test_firewall import binding, capability, execute, mint
from test_integration import api, cli


def issue_writer(firewall, target):
    owner = binding("document_review")
    root = mint(firewall, owner, *(capability(target, action) for action in ("write", "delete")))
    return owner, root


def write(firewall, root, owner, target, content):
    params = {} if content is None else {"text": content}
    action = "delete" if content is None else "write"
    pending = execute(firewall, root, owner, target, action, params)
    assert pending["status"] == "approval_required", pending
    approval = pending["approval_id"]
    assert firewall.decide_approval(approval, "approved", "reviewer")["status"] == "approved"
    result = execute(firewall, root, owner, target, action, params, approval_id=approval)
    assert result["status"] == "allowed", result
    return result["created_record_revision"]


def test_existing_workspace_captures_baseline_and_restores_deleted_records(tmp_path):
    target = "record:workspace/catalogue/item"
    legacy = Firewall(tmp_path)
    owner, root = issue_writer(legacy, target)
    original = "Private legacy content 87b8175."
    replacement = "Private revised content 5ecbc94."
    with legacy.state.connection() as db:
        db.execute("INSERT INTO records VALUES (?,?)", (target, original))
    with legacy.state.transaction() as db:
        legacy.state.append(db, "execute", {
            "status": "allowed", "requested_scope": capability(target, "write"),
            "parameters_sha256": digest({"text": original}),
        })
    pending = execute(legacy, root, owner, target, "write", {"text": replacement})
    assert pending["status"] == "approval_required" and "record_revision" not in pending
    # Reconstruct the prior schema while retaining the record and its pre-upgrade approval.
    with legacy.state.connection() as db:
        db.execute("DROP TABLE record_versions")

    firewall = Firewall(tmp_path)
    with firewall.state.transaction() as db:
        history = record_history(db, target, 2**63 - 1, 10)
        assert history["current"]["revision"] == 0 and not history["versions"]
        assert db.execute("SELECT COUNT(*) FROM record_versions").fetchone()[0] == 0
    approval = pending["approval_id"]
    assert firewall.decide_approval(approval, "approved", "reviewer")["status"] == "approved"
    result = execute(firewall, root, owner, target, "write", {"text": replacement}, approval_id=approval)
    assert result["status"] == "allowed"
    updated = result["created_record_revision"]
    deleted = write(firewall, root, owner, target, None)
    with firewall.state.transaction() as db:
        history = record_history(db, target, 2**63 - 1, 2)
        assert history["current"]["revision"] == deleted and history["current"]["deleted"]
        assert [version["action"] for version in history["versions"]] == ["delete", "write"]
        second = record_history(db, target, history["next_before"], 2)
        baseline = second["versions"][0]["revision"]
        assert second["versions"][0]["action"] == "baseline" and second["next_before"] is None
        assert record_version(db, target, baseline)["content"] == original
        assert record_version(db, target, deleted)["content"] is None
        assert current_record(db, target)["previous_revision"] == updated
        assert record_listing(db, "", 10, "CATALOGUE")["records"] == [{"resource": target, "deleted": True}]
    assert firewall.restore_record(target, deleted, deleted, target, "reviewer", "Test tombstone")["code"] == "RECORD_VERSION_DELETED"
    assert firewall.restore_record(target, baseline, deleted, "record:workspace/wrong", "reviewer", "Test confirmation")[
        "code"] == "RECORD_CONFIRMATION"
    restore = cli(tmp_path, "record-restore", target, str(baseline), "--expected-revision", str(deleted),
                  "--confirm", target, "--reason", "Recover the legacy catalogue entry")
    saved = json.loads(restore.stdout)
    assert restore.returncode == 0 and saved["status"] == "restored" and saved["revision"] > deleted
    operator = firewall.state.local_operator()
    with firewall.state.transaction() as db:
        current = current_record(db, target)
        assert current["content"] == original and current["previous_revision"] == deleted
        assert current["source_revision"] == baseline and current["operator"] == operator
        assert firewall.state.inspect_audit(db)["valid"]
    journal = firewall.state.journal.read_text(encoding="utf-8")
    assert original not in journal and replacement not in journal
    version = cli(tmp_path, "record-version", target, str(saved["revision"]))
    assert version.returncode == 0 and json.loads(version.stdout)["content"] == original
    comparison = cli(tmp_path, "record-compare", target, str(baseline), str(updated))
    assert comparison.returncode == 0 and "+" + replacement in json.loads(comparison.stdout)["diff"]


def test_legacy_record_cannot_be_sealed_when_it_disagrees_with_older_signed_write(tmp_path):
    firewall = Firewall(tmp_path)
    target = "record:workspace/catalogue/item"
    owner, root = issue_writer(firewall, target)
    with firewall.state.transaction() as db:
        db.execute("INSERT INTO records VALUES (?,?)", (target, "Altered outside the original gateway"))
        firewall.state.append(db, "execute", {
            "status": "allowed", "requested_scope": capability(target, "write"),
            "parameters_sha256": digest({"text": "Signed original text"}),
        })
    result = execute(firewall, root, owner, target, "write", {"text": "New edition"})
    assert result["code"] == "RECORD_INTEGRITY"
    with firewall.state.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM record_versions").fetchone()[0] == 0


def test_record_revision_prevents_approval_reuse_when_content_returns_to_prior_value(tmp_path):
    firewall = Firewall(tmp_path)
    target = "record:workspace/catalogue/item"
    owner, root = issue_writer(firewall, target)
    first = write(firewall, root, owner, target, "Published A")
    older_params = {"text": "Release a reviewed edit"}
    older = execute(firewall, root, owner, target, "write", older_params)
    waiting = execute(firewall, root, owner, target, "delete", {})
    assert older["record_revision"] == waiting["record_revision"] == first
    approval = older["approval_id"]
    assert firewall.decide_approval(approval, "approved", "reviewer")["status"] == "approved"
    write(firewall, root, owner, target, "Interim B")
    last = write(firewall, root, owner, target, "Published A")
    assert last > first
    assert firewall.decide_approval(waiting["approval_id"], "approved", "reviewer")["code"] == "STEP_UP_REQUIRED"
    assert execute(firewall, root, owner, target, "write", older_params, approval_id=approval)["code"] == "STEP_UP_REQUIRED"
    with firewall.state.transaction() as db:
        report = approval_page(firewall, db, None, 2**63 - 1, 10, readiness="stale")
        assert {item["id"] for item in report["approvals"]} == {approval, waiting["approval_id"]}
        assert record_version(db, target, first)["content_sha256"] == current_record(db, target)["content_sha256"]
        assert current_record(db, target)["revision"] == last


def test_restore_obeys_holds_and_rejects_concurrent_changes(tmp_path):
    firewall = Firewall(tmp_path)
    target = "record:workspace/catalogue/item"
    owner, root = issue_writer(firewall, target)
    first = write(firewall, root, owner, target, "Version A")
    second = write(firewall, root, owner, target, "Version B")
    third = write(firewall, root, owner, target, "Version C")
    hold = firewall.create_resource_hold(target, "write", False, None, "reviewer", "Investigate the record")

    def restore(source):
        return firewall.restore_record(target, source, third, target, "reviewer", "Restore reviewed text")

    assert restore(first)["code"] == "RESOURCE_HELD"
    assert firewall.release_resource_hold(hold["hold_id"], "reviewer", "Review complete")["status"] == "released"
    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(restore, (first, second)))
    assert sorted(result["status"] for result in results) == ["denied", "restored"]
    assert next(item["code"] for item in results if item["status"] == "denied") == "RECORD_CHANGED"
    restored = next(item for item in results if item["status"] == "restored")
    assert firewall.restore_record(target, restored["source_revision"], restored["revision"], target,
                                   "reviewer", "Confirm matching content")["status"] == "unchanged"
    with firewall.state.transaction() as db:
        versions = record_history(db, target, 2**63 - 1, 10)["versions"]
        assert len(versions) == 4 and versions[0]["action"] == "restore"


def test_record_routes_are_operator_only_and_refuse_changed_content(tmp_path):
    firewall = Firewall(tmp_path)
    target = "record:workspace/catalogue/item"
    owner, root = issue_writer(firewall, target)
    original = write(firewall, root, owner, target, "Reviewed edition")
    latest = write(firewall, root, owner, target, "Current edition")
    other_target = "record:workspace/catalogue/sibling"
    other_owner, other_root = issue_writer(firewall, other_target)
    other_revision = write(firewall, other_root, other_owner, other_target, "Another record")
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        query = urlencode({"target": target})
        history = f"/api/record/history?{query}"
        detail = f"/api/record/version?{query}&revision={original}"
        compare = f"/api/record/compare?{query}&left={original}&right={latest}"
        request = {"target": target, "revision": original, "expected_revision": latest,
                   "confirmation": target, "reason": "Recover the reviewed edition"}
        for endpoint in ("/api/records", history, detail, compare):
            assert api(server, "GET", endpoint, root["token"])[0] == 401
        assert api(server, "POST", "/api/record/restore", root["token"], request)[0] == 403
        list_page = json.loads(api(server, "GET", "/api/records?limit=1&search=CATALOGUE", secret)[1])
        assert list_page["next_after"] == target
        next_page = json.loads(api(server, "GET", "/api/records?" + urlencode({"after": target, "limit": 1}), secret)[1])
        assert next_page["records"] == [{"resource": other_target, "deleted": False}]
        assert "content" not in json.loads(api(server, "GET", history, secret)[1])["current"]
        assert "-Reviewed edition" in json.loads(api(server, "GET", compare, secret)[1])["diff"]
        wrong = f"/api/record/version?{query}&revision={other_revision}"
        assert json.loads(api(server, "GET", wrong, secret)[1])["code"] == "RECORD_VERSION_NOT_FOUND"
        with firewall.state.connection() as db:
            db.execute("UPDATE record_versions SET content='Altered history' WHERE revision=?", (original,))
        assert json.loads(api(server, "GET", detail, secret)[1])["code"] == "RECORD_INTEGRITY"
        assert json.loads(api(server, "POST", "/api/record/restore", secret, request)[1])["code"] == "RECORD_INTEGRITY"
        with firewall.state.transaction() as db:
            assert current_record(db, target)["revision"] == latest
        with firewall.state.connection() as db:
            db.execute("UPDATE records SET value='Altered current' WHERE resource=?", (target,))
        assert json.loads(api(server, "GET", history, secret)[1])["code"] == "RECORD_INTEGRITY"
        with firewall.state.transaction() as db, pytest.raises(Refusal, match="signed version history"):
            current_record(db, target)
    finally:
        server.shutdown()
        worker.join()
        server.server_close()
