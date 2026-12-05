import json
import threading
from concurrent.futures import ThreadPoolExecutor

from aidfw.firewall import Firewall
from aidfw.records import current_record
from aidfw.recovery import inspect_plan
from aidfw.state import now_ms
from aidfw.web import server_for
from test_integration import api, cli
from test_record_recovery import issue_writer, write


OPERATOR = "recovery_lead"


def record_pair(firewall):
    pair = {}
    for label in ("alpha", "beta"):
        target = "record:workspace/catalogue/" + label
        owner, root = issue_writer(firewall, target)
        first = write(firewall, root, owner, target, label + " original")
        pair[target] = (owner, root, first)
    return pair


def update_pair(firewall, pair, suffix):
    return {target: write(firewall, root, owner, target, target.rsplit("/", 1)[1] + " " + suffix)
            for target, (owner, root, _) in pair.items()}


def choices(pair):
    return [{"target": target, "revision": details[2]} for target, details in pair.items()]


def revisions(firewall, pair):
    with firewall.state.transaction() as db:
        return {target: current_record(db, target)["revision"] for target in pair}


def test_checkpoint_plan_previews_then_applies_with_signed_receipt_and_noop(tmp_path):
    firewall = Firewall(tmp_path)
    pair = record_pair(firewall)
    checkpoint = max(item[2] for item in pair.values())
    alpha, beta = tuple(pair)
    owner, root, _ = pair[alpha]
    changed = write(firewall, root, owner, alpha, "alpha edited")
    current = revisions(firewall, pair)
    request = {"checkpoint": checkpoint, "targets": list(pair), "reason": "Recover the opening catalogue"}
    server, secret = server_for(firewall)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        assert api(server, "POST", "/api/recovery/prepare", root["token"], request)[0] == 403
        assert api(server, "GET", "/api/recovery/plans", root["token"])[0] == 401
        status, payload, _ = api(server, "POST", "/api/recovery/prepare", secret, request)
        plan = json.loads(payload)
        assert status == 200 and plan["status"] == "prepared"
        assert revisions(firewall, pair) == current
        selected = plan["plan_id"]
        details = f"/api/recovery/plan?plan_id={selected}"
        report = json.loads(api(server, "GET", details, secret)[1])
        assert report["ready"] and report["checkpoint"] == checkpoint
        assert [row["status"] for row in report["checks"]] == ["ready", "unchanged"]
        assert report["items"][0]["expected_revision"] == changed
        assert report["items"][1]["source_revision"] == checkpoint
        assert all("content" not in item for item in report["items"])
        apply = {"plan_id": selected, "confirmation": selected}
        assert api(server, "POST", "/api/recovery/apply", root["token"], apply)[0] == 403
        assert json.loads(api(server, "POST", "/api/recovery/apply", secret, apply | {
            "confirmation": "different-plan",
        })[1])["code"] == "RECOVERY_CONFIRMATION"
        status, payload, _ = api(server, "POST", "/api/recovery/apply", secret, apply)
        outcome = json.loads(payload)
        assert status == 200 and outcome["status"] == "applied"
        report = json.loads(api(server, "GET", details, secret)[1])
        assert report["status"] == "applied" and report["outcome"]["results"] == outcome["results"]
        assert report["outcome"]["audit_sequence"] > report["audit_sequence"]
        assert [row["changed"] for row in outcome["results"]] == [True, False]
        assert revisions(firewall, pair)[beta] == current[beta]
        receipt = json.loads(api(server, "GET", f"/api/audit/event?sequence={report['outcome']['audit_sequence']}", secret)[1])
        assert receipt["event"] == "recovery_apply" and receipt["data"]["plan_id"] == selected and receipt["signature"]
        assert "alpha original" not in firewall.state.journal.read_text(encoding="utf-8")
        with firewall.state.transaction() as db:
            assert current_record(db, alpha)["content"] == "alpha original"
            assert firewall.state.inspect_audit(db)["valid"]
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_blocked_plan_never_partially_applies_after_hold_or_stale_record(tmp_path):
    firewall = Firewall(tmp_path)
    pair = record_pair(firewall)
    previous = update_pair(firewall, pair, "edited")
    alpha, beta = tuple(pair)
    plan = firewall.prepare_recovery(OPERATOR, "Review the catalogue", items=choices(pair))
    selected = plan["plan_id"]
    hold = firewall.create_resource_hold(beta, "write", False, None, OPERATOR, "Check the second record")
    preview = firewall.apply_recovery(selected, selected, OPERATOR)
    assert preview["code"] == "RECOVERY_PLAN_BLOCKED"
    assert [(item["resource"], item["code"]) for item in preview["blocked"]] == [(beta, "RESOURCE_HELD")]
    assert revisions(firewall, pair) == previous
    assert firewall.release_resource_hold(hold["hold_id"], OPERATOR, "Record checked")["status"] == "released"
    owner, root, _ = pair[beta]
    updated = write(firewall, root, owner, beta, "beta changed during review")
    preview = firewall.apply_recovery(selected, selected, OPERATOR)
    assert preview["code"] == "RECOVERY_PLAN_BLOCKED"
    assert preview["blocked"][0]["code"] == "RECORD_CHANGED"
    assert revisions(firewall, pair) == {alpha: previous[alpha], beta: updated}
    with firewall.state.transaction() as db:
        report = inspect_plan(db, selected, now_ms())
        assert not report["ready"] and report["status"] == "prepared"
        assert db.execute("SELECT COUNT(*) FROM record_versions").fetchone()[0] == 5
    refreshed = firewall.prepare_recovery(OPERATOR, "Review the updated catalogue", items=choices(pair))["plan_id"]
    with firewall.state.connection() as db:
        db.execute("UPDATE record_versions SET content='tampered' WHERE revision=?", (pair[beta][2],))
    result = firewall.apply_recovery(refreshed, refreshed, OPERATOR)
    assert result["blocked"][0]["resource"] == beta and result["blocked"][0]["code"] == "RECORD_INTEGRITY"
    assert revisions(firewall, pair) == {alpha: previous[alpha], beta: updated}


def test_database_abort_rolls_back_first_write_and_plan_can_be_retried(tmp_path):
    firewall = Firewall(tmp_path)
    pair = record_pair(firewall)
    previous = update_pair(firewall, pair, "edited")
    plan = firewall.prepare_recovery(OPERATOR, "Recover both records", items=choices(pair))
    selected = plan["plan_id"]
    with firewall.state.connection() as db:
        db.execute("""CREATE TRIGGER stop_second_restore BEFORE UPDATE ON records
                      WHEN NEW.resource='record:workspace/catalogue/beta'
                      BEGIN SELECT RAISE(ABORT,'test recovery write failure'); END""")
    assert firewall.apply_recovery(selected, selected, OPERATOR)["code"] == "RECOVERY_WRITE_FAILED"
    assert revisions(firewall, pair) == previous
    with firewall.state.transaction() as db:
        assert inspect_plan(db, selected, now_ms())["ready"]
        assert db.execute("SELECT COUNT(*) FROM record_versions").fetchone()[0] == 4
        assert db.execute(
            "SELECT COUNT(*) FROM audit WHERE json_extract(entry,'$.event')='record_version' "
            "AND json_extract(entry,'$.data.plan_id')=?", (selected,),
        ).fetchone()[0] == 0
    with firewall.state.connection() as db:
        db.execute("DROP TRIGGER stop_second_restore")

    start = threading.Barrier(2)

    def apply():
        start.wait(timeout=10)
        return firewall.apply_recovery(selected, selected, OPERATOR)

    with ThreadPoolExecutor(max_workers=2) as workers:
        requests = [workers.submit(apply) for _ in range(2)]
        results = [request.result(timeout=30) for request in requests]
    first, replay = sorted(results, key=lambda result: result["status"] != "applied")
    assert first["status"] == "applied" and replay["status"] == "already_applied"
    assert first["results"] == replay["results"]
    mid_batch = first["results"][0]["revision"]
    before_commit = firewall.prepare_recovery(OPERATOR, "Review the state before that commit",
                                               checkpoint=mid_batch, targets=list(pair))
    assert {item["resource"]: item["source_revision"] for item in before_commit["items"]} == previous
    after_commit = firewall.prepare_recovery(OPERATOR, "Review the committed state",
                                              checkpoint=replay["receipt_sequence"], targets=list(pair))
    assert {item["resource"]: item["source_revision"] for item in after_commit["items"]} == revisions(firewall, pair)
    with firewall.state.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM record_versions").fetchone()[0] == 6
        assert inspect_plan(db, selected, now_ms())["outcome"]["audit_sequence"] == replay["receipt_sequence"]
        assert firewall.state.inspect_audit(db)["valid"]


def test_cli_plan_persists_across_processes_and_can_be_cancelled(tmp_path):
    firewall = Firewall(tmp_path)
    pair = record_pair(firewall)
    previous = update_pair(firewall, pair, "edited")
    prepared = cli(tmp_path, "prepare-recovery", "-", data={"items": choices(pair), "reason": "Plan for review"})
    assert prepared.returncode == 0
    selected = json.loads(prepared.stdout)["plan_id"]
    listed = cli(tmp_path, "recovery-plans")
    assert json.loads(listed.stdout)["plans"][0]["plan_id"] == selected
    inspected = cli(tmp_path, "recovery-plan", selected)
    assert json.loads(inspected.stdout)["ready"]
    cancelled = cli(tmp_path, "cancel-recovery", selected, "--reason", "Retain the current editions")
    assert cancelled.returncode == 0 and json.loads(cancelled.stdout)["status"] == "cancelled"
    applied = cli(tmp_path, "apply-recovery", selected, "--confirm", selected)
    assert applied.returncode == 2 and json.loads(applied.stdout)["code"] == "RECOVERY_PLAN_INACTIVE"
    assert revisions(firewall, pair) == previous


def test_expired_or_invalid_recovery_sources_cannot_be_applied(tmp_path, monkeypatch):
    firewall = Firewall(tmp_path)
    pair = record_pair(firewall)
    alpha, beta = tuple(pair)
    first, second = [entry[2] for entry in pair.values()]
    missing = firewall.prepare_recovery(OPERATOR, "Too early", checkpoint=first, targets=[alpha, beta])
    assert missing["code"] == "RECOVERY_SOURCE_MISSING"
    absent = firewall.prepare_recovery(OPERATOR, "Unknown checkpoint", checkpoint=second + 9999, targets=[alpha])
    assert absent["code"] == "RECOVERY_CHECKPOINT_NOT_FOUND"
    duplicate = firewall.prepare_recovery(OPERATOR, "Duplicate target", items=[
        {"target": alpha, "revision": first}, {"target": alpha.upper().replace("RECORD:", "record:"), "revision": first},
    ])
    assert duplicate["code"] == "RECOVERY_DUPLICATE_RESOURCE"
    owner, root, _ = pair[beta]
    deleted = write(firewall, root, owner, beta, None)
    assert firewall.prepare_recovery(OPERATOR, "Deletion source", checkpoint=deleted, targets=[beta])[
        "code"] == "RECOVERY_SOURCE_DELETED"
    plan = firewall.prepare_recovery(OPERATOR, "Expiry check", items=choices(pair), duration_minutes=1)
    selected, expires = plan["plan_id"], plan["expires"]
    monkeypatch.setattr("aidfw.firewall.now_ms", lambda: expires)
    result = firewall.apply_recovery(selected, selected, OPERATOR)
    assert result["code"] == "RECOVERY_PLAN_INACTIVE" and result["plan_status"] == "expired"
    assert revisions(firewall, pair) == {alpha: first, beta: deleted}
