import errno
import hmac
import json
import os
import socket
import sys
import threading
import time
import webbrowser
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .holds import resource_holds
from .inspection import (approval_page, audit_event, audit_page, compare_workflows, signed_approval_history,
                         verify_workflow_evidence, workflow_directory, workflow_evidence, workflow_report, workspace_lockdown)
from .policy import Refusal, canonical, describe, positive_int
from .permission_controls import controls
from .records import compare_record_versions, record_history, record_listing, record_name, record_version
from .recovery import inspect_plan, recent_plans
from .replay import compare_audit_policy
from .scenario import CASES, resume_scenario, run_scenario
from .state import now_ms
from .templates import active_templates


STATIC = Path(__file__).with_name("static")
ASSETS = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"),
          "/app.js": ("app.js", "text/javascript")}
BODY_LIMIT = 65536
EVIDENCE_LIMIT = 16 * 1024 * 1024
OPERATOR_READS = {"/api/overview", "/api/workflow", "/api/workflow/evidence", "/api/workflow/compare", "/api/workflows", "/api/audit", "/api/audit/event",
                  "/api/approvals", "/api/checkpoint", "/api/runtime", "/api/telemetry", "/api/policy/export",
                  "/api/records", "/api/record/history", "/api/record/version", "/api/record/compare",
                  "/api/recovery/plans", "/api/recovery/plan", "/api/permission-controls", "/api/workflow/templates"}
DAY_MS = 86400000
TELEMETRY_WINDOWS = {"24h": DAY_MS, "7d": 7 * DAY_MS, "30d": 30 * DAY_MS, "all": None}


class DashboardServer(ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def telemetry(db, window="all", *, overview_activity=False, compare=False):
    if window not in TELEMETRY_WINDOWS:
        raise ValueError("Invalid telemetry period")
    now = now_ms()
    duration = TELEMETRY_WINDOWS[window]
    since = now - duration if duration is not None else None
    if compare and since is None:
        raise ValueError("Choose a bounded period to compare.")
    previous_since = since - duration if compare else None
    start = previous_since if compare else since
    latest_day = now // DAY_MS
    daily = {day: {"at": day * DAY_MS, "allowed": 0, "attention": 0}
             for day in range(latest_day - 6, latest_day + 1)} if overview_activity else {}
    metric_names = ("decisions", "tiers", "model", "scores", "latencies", "depths", "inference_times")
    metrics = {key: Counter() for key in metric_names}
    previous = {key: Counter() for key in metric_names} if compare else None
    events = []
    for row in db.execute(
        "SELECT entry FROM audit WHERE (? IS NULL OR json_extract(entry,'$.at')>=?) ORDER BY seq DESC", (start, start),
    ):
        item = json.loads(row["entry"])
        event, data = item["event"], item["data"]
        if overview_activity and len(events) < 60:
            events.append({key: value for key, value in item.items() if key != "data"} |
                          {"data": {key: data[key] for key in ("status", "code", "attempt", "approval_id") if key in data}})
        if event not in {"execute", "delegate", "batch"}:
            continue
        series = previous if compare and item["at"] < since else metrics
        series["decisions"][event + " · " + data.get("status", "unknown")] += 1
        day = daily.get(item["at"] // DAY_MS)
        if day is not None:
            day["allowed" if data.get("status") in {"issued", "allowed"} else "attention"] += 1
        if "tier" in data:
            series["tiers"][data["tier"]] += 1
        assessment = data.get("assessment")
        if assessment:
            series["model"][assessment["status"]] += 1
            if assessment.get("source") == "cache":
                series["model"]["cache hits"] += 1
            elif "elapsed_ms" in assessment:
                elapsed = assessment["elapsed_ms"]
                series["inference_times"]["Under 1 s" if elapsed < 1000 else "1–5 s" if elapsed < 5000 else "5 s or more"] += 1
            score = assessment.get("risk_score")
            if score is not None:
                series["scores"][("0–24", "25–49", "50–74", "75–100")[min(score // 25, 3)]] += 1
    for approval in db.execute("SELECT created,decided FROM approvals WHERE operator IS NOT NULL AND decided IS NOT NULL "
                               "AND status!='dismissed' AND (? IS NULL OR decided>=?)", (start, start)):
        elapsed = (approval["decided"] - approval["created"]) / 1000
        series = previous if compare and approval["decided"] < since else metrics
        series["latencies"]["Under 5 s" if elapsed < 5 else "5–30 s" if elapsed < 30 else "30 s or more"] += 1
    for row in db.execute(
        "SELECT json_extract(claims,'$.depth') AS depth, "
        "CASE WHEN json_extract(claims,'$.iat')<? THEN 1 ELSE 0 END AS prior, COUNT(*) AS total "
        "FROM identities WHERE (? IS NULL OR json_extract(claims,'$.iat')>=?) GROUP BY depth,prior",
        (since if compare else None, start, start),
    ):
        series = previous if row["prior"] else metrics
        series["depths"][str(row["depth"])] = row["total"]
    report = {"window": window, "since": since, "metrics": metrics, "events": events, "activity": list(daily.values())}
    if compare:
        report["previous"] = {"since": previous_since, "until": since, "metrics": previous}
    return report


def overview(firewall):
    with firewall.state.transaction() as db:
        firewall.expire_approvals(db, now_ms())
        approvals = [
            {**dict(row), "snapshot": json.loads(row["snapshot"]), "history": signed_approval_history(db, row["id"])}
            for row in db.execute("SELECT * FROM approvals ORDER BY created DESC LIMIT 200")
        ]
        identities = [dict(json.loads(row["claims"]), revoked=row["revoked"]) for row in db.execute(
            "SELECT claims,revoked FROM identities ORDER BY rowid DESC LIMIT 500"
        )]
        effective = [dict(row) | {"scope": json.loads(row["scope"])} for row in db.execute(
            "SELECT workflow,run,scope FROM effective ORDER BY workflow,run,scope LIMIT 1000"
        )]
        runs = workflow_directory(db, 2**63 - 1, 25)["runs"]
        totals = dict(db.execute(
            "SELECT (SELECT COUNT(*) FROM workflow) AS runs,(SELECT COUNT(*) FROM identities) AS identities,"
            "(SELECT COUNT(*) FROM approvals WHERE status='pending') AS pending"
        ).fetchone())
        stats = telemetry(db, overview_activity=True)
    with firewall.state.transaction(check_audit=False) as db:
        audit = firewall.state.inspect_audit(db)
    return {"identities": identities, "approvals": approvals, "effective": effective, "events": stats["events"],
            "runs": runs, "totals": totals, "activity": stats["activity"],
            "integrity": audit, "model": firewall.model.provenance if firewall.model else None,
            "metrics": stats["metrics"]}


def runtime_report(firewall, db):
    row = db.execute(
        "SELECT entry FROM audit WHERE json_extract(entry,'$.event')='model_probe' ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    model = firewall.model
    process = model.process if model else None
    return {
        "model": model.provenance if model else None, "running": process is not None and process.poll() is None,
        "setup": firewall.model_setup or {"status": "configured" if model else "needs_setup", "checks": []},
        "can_rescan": model is None and firewall.model_loader is not None,
        "last_probe": json.loads(row["entry"]) if row else None,
        "lockdown": workspace_lockdown(db),
        "resource_holds": resource_holds(db, now_ms())["active"],
        "policy": {"id": firewall.policy_id, "depth": firewall.max_depth, "ttl_ms": firewall.max_ttl,
                   "approval_ttl_ms": firewall.approval_ttl, "workflow_capabilities": firewall.max_capabilities,
                   "workflow_identities": firewall.max_run_identities, "workflow_actions": firewall.max_actions,
                   "pending_approvals_per_identity": firewall.max_pending_approvals_per_identity,
                   "pending_approvals_per_run": firewall.max_pending_approvals_per_run,
                   "blocked_combinations": [sorted(group) for group in firewall.blocked],
                   "roles": {name: describe(scopes) for name, scopes in firewall.roles.items()}},
        "keys": [dict(row) for row in db.execute(
            "SELECT id,created,retire_at FROM signing_keys ORDER BY created DESC LIMIT 50"
        )],
    }


def server_for(firewall, port=0):
    credential = firewall.state.operator_access()
    local_operator = firewall.state.local_operator()
    diagnostic_lock = threading.Lock()
    agent_operations = {
        "/api/agent/execute": firewall.execute, "/api/agent/delegate": firewall.delegate,
        "/api/agent/batch": firewall.batch,
        "/api/agent/cancel-approval": firewall.cancel_approval,
        "/api/agent/approval-status": firewall.approval_status,
    }

    def operator_payload(body, fields):
        keys = set(body)
        if keys != fields and keys != fields | {"operator"}:
            raise ValueError("Invalid operator request.")
        operator = body.get("operator", local_operator)
        if not isinstance(operator, str) or not operator.strip():
            raise ValueError("Invalid operator ID.")
        return {**body, "operator": operator}

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(130)

        def log_message(self, *_):
            pass

        def reply(self, body, status=200, kind="application/json"):
            if not isinstance(body, bytes):
                body = canonical(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(body)

        def host_allowed(self):
            return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

        def authorized(self):
            supplied = self.headers.get("Authorization", "")
            if not supplied.startswith("Bearer ") or len(supplied) != 50:
                return False
            try:
                expected = firewall.state.read_operator_access()
            except (OSError, ValueError):
                return False
            return hmac.compare_digest(supplied[7:].encode(), expected.encode())

        def reject_post(self, message):
            # Closing a socket with an unread request body can reset the response on Windows.
            timeout = self.connection.gettimeout()
            deadline = time.monotonic() + 0.2
            try:
                remaining = int(self.headers.get("Content-Length", "0"))
                while 0 < remaining <= BODY_LIMIT:
                    allowance = deadline - time.monotonic()
                    if allowance <= 0:
                        break
                    self.connection.settimeout(allowance)
                    chunk = self.rfile.read1(min(remaining, 8192))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            except (OSError, ValueError):
                pass
            finally:
                self.connection.settimeout(timeout)
            self.reply({"error": message}, 403)

        def do_GET(self):
            url = urlsplit(self.path)
            path = url.path
            if not self.host_allowed():
                self.reply({"error": "Use the loopback dashboard address."}, 403)
            elif path in ASSETS:
                file, kind = ASSETS[path]
                self.reply((STATIC / file).read_bytes(), kind=kind)
            elif path in OPERATOR_READS and self.authorized():
                try:
                    if path == "/api/overview":
                        self.reply({**overview(firewall), "operator": {"id": local_operator}})
                    elif path == "/api/checkpoint":
                        with firewall.state.transaction(check_audit=False) as db:
                            result = firewall.state.inspect_audit(db)
                        self.reply(result, 200 if result["valid"] else 409)
                    else:
                        query = parse_qs(url.query, strict_parsing=True, max_num_fields=10)
                        if any(len(values) != 1 for values in query.values()):
                            raise ValueError("Repeated filter")
                        with firewall.state.transaction() as db:
                            if path == "/api/workflow":
                                result = workflow_report(db, query["workflow"][0], query["run"][0])
                            elif path == "/api/workflow/evidence":
                                result = workflow_evidence(firewall.state, db, query["workflow"][0], query["run"][0])
                            elif path == "/api/workflow/compare":
                                result = compare_workflows(db, *(query[field][0] for field in
                                                           ("left_workflow", "left_run", "right_workflow", "right_run")))
                            elif path == "/api/runtime":
                                result = runtime_report(firewall, db)
                            elif path == "/api/telemetry":
                                comparison = query.get("compare", [None])[0]
                                if comparison not in (None, "1"):
                                    raise ValueError("Invalid comparison")
                                result = telemetry(db, query.get("window", ["all"])[0], compare=comparison == "1")
                            elif path == "/api/audit/event":
                                sequence = positive_int(int(query["sequence"][0]), "sequence", 2**63 - 1)
                                result = audit_event(db, sequence)
                                if result is None:
                                    self.reply({"error": "This audit event does not exist."}, 404)
                                    return
                            elif path == "/api/policy/export":
                                result = {"policy_id": firewall.policy_id, "policy": json.loads(firewall.policy_document)}
                            elif path == "/api/recovery/plans":
                                limit = positive_int(int(query.get("limit", ["20"])[0]), "page size", 200)
                                result = recent_plans(db, limit, now_ms())
                            elif path == "/api/recovery/plan":
                                result = inspect_plan(db, query["plan_id"][0], now_ms())
                            elif path == "/api/workflow/templates":
                                result = {"templates": active_templates(db), "roles": sorted(firewall.roles),
                                          "max_ttl_ms": firewall.max_ttl}
                            elif path == "/api/permission-controls":
                                timestamp = now_ms()
                                result = {"identity_suspensions": controls(db, "identity_suspension", timestamp)["active"],
                                          "identity_restrictions": controls(db, "identity_restriction", timestamp)["active"],
                                          "step_up_rules": controls(db, "step_up_rule", timestamp)["active"],
                                          "roles": sorted(firewall.roles),
                                          "identity_choices": [dict(row) for row in db.execute(
                                              "SELECT id,agent,workflow,json_extract(claims,'$.role') AS role FROM identities "
                                              "WHERE revoked IS NULL AND json_extract(claims,'$.exp')>? ORDER BY rowid DESC LIMIT 200",
                                              (timestamp,),
                                          )]}
                            elif path == "/api/records":
                                limit = positive_int(int(query.get("limit", ["30"])[0]), "page size", 200)
                                after = record_name(query["after"][0]) if "after" in query else ""
                                result = record_listing(db, after, limit, query.get("search", [""])[0])
                            elif path == "/api/record/history":
                                target = record_name(query["target"][0])
                                limit = positive_int(int(query.get("limit", ["30"])[0]), "page size", 200)
                                before = positive_int(int(query.get("before", [str(2**63 - 1)])[0]), "record cursor", 2**63 - 1)
                                result = record_history(db, target, before, limit)
                            elif path in {"/api/record/compare", "/api/record/version"}:
                                target = record_name(query["target"][0])
                                if path.endswith("/version"):
                                    revision = positive_int(int(query["revision"][0]), "record version", 2**63 - 1)
                                    result = record_version(db, target, revision)
                                else:
                                    left, right = (positive_int(int(query[key][0]), "record version", 2**63 - 1)
                                                   for key in ("left", "right"))
                                    result = compare_record_versions(db, target, left, right)
                            else:
                                limit = positive_int(int(query.get("limit", ["60"])[0]), "page size", 200)
                                before = positive_int(int(query.get("before", [str(2**63 - 1)])[0]), "cursor", 2**63 - 1)
                                if path == "/api/audit":
                                    result = audit_page(db, before, limit, query.get("event", [None])[0],
                                                        query.get("status", [None])[0], query.get("search", [None])[0],
                                                        since=int(query["since"][0]) if "since" in query else None,
                                                        until=int(query["until"][0]) if "until" in query else None,
                                                        operator=query.get("operator", [None])[0],
                                                        workflow=query.get("workflow", [None])[0],
                                                        run=query.get("run", [None])[0])
                                elif path == "/api/workflows":
                                    firewall.expire_approvals(db, now_ms())
                                    watched = query.get("watched", [None])[0]
                                    if watched not in (None, "1"):
                                        raise ValueError("Invalid watchlist filter.")
                                    result = workflow_directory(db, before, limit, query.get("state", [None])[0],
                                                                query.get("search", [None])[0], watched_only=watched == "1")
                                else:
                                    firewall.expire_approvals(db, now_ms())
                                    result = approval_page(firewall, db, query.get("status", [None])[0], before, limit,
                                                           tier=query.get("tier", [None])[0], workflow=query.get("workflow", [None])[0],
                                                           readiness=query.get("readiness", [None])[0], kind=query.get("kind", [None])[0],
                                                           due_minutes=int(query["due"][0]) if "due" in query else None)
                        self.reply(result)
                except Refusal as error:
                    self.reply(error.payload, 409)
                except (KeyError, ValueError):
                    self.reply({"error": "Invalid inspection filters."}, 400)
            elif path in OPERATOR_READS:
                self.reply({"error": "The dashboard access key is required."}, 401)
            else:
                self.reply({"error": "Route not found."}, 404)

        def do_POST(self):
            path = urlsplit(self.path).path
            origin = self.headers.get("Origin")
            agent = agent_operations.get(path)
            header = self.headers.get("Authorization", "")
            if not self.host_allowed() or (origin and origin != "http://" + self.headers["Host"]):
                self.reject_post("Dashboard authorization required.")
                return
            if (agent and not header.startswith("Bearer ")) or (not agent and not self.authorized()):
                self.reject_post("Authorization required.")
                return
            if self.headers.get_content_type() != "application/json":
                self.reply({"error": "Expected a JSON body."}, 415)
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                body_limit = EVIDENCE_LIMIT if path == "/api/workflow/evidence/verify" else BODY_LIMIT
                if size > body_limit and path == "/api/workflow/evidence/verify":
                    self.reply({"error": "The JSON file or request exceeds the upload limit."}, 413)
                    return
                if not 0 < size <= body_limit:
                    raise ValueError("Body size")
                body = json.loads(self.rfile.read(size))
                if not isinstance(body, dict):
                    raise ValueError("Body format")
                if agent:
                    if "token" in body:
                        raise ValueError("Supply the token in the authorization header.")
                    result = agent(header[7:], **body)
                    status = 429 if result.get("code") == "APPROVAL_QUEUE_LIMIT" else {
                        "denied": 403, "approval_required": 409,
                    }.get(result["status"], 200)
                    self.reply(result, status)
                    return
                if path == "/api/approval":
                    timing = set(body) & {"delay_ms", "execution_window_ms"}
                    action = operator_payload(body, {"id", "decision"} | timing)
                    result = firewall.decide_approval(action["id"], action["decision"], action["operator"],
                                                      **{key: action[key] for key in timing})
                elif path == "/api/approval/withdraw":
                    result = firewall.withdraw_approval(**operator_payload(body, {"approval_id", "reason"}))
                elif path == "/api/approval/dismiss":
                    result = firewall.dismiss_approval(**operator_payload(body, {"approval_id", "reason"}))
                elif path == "/api/approval/dismiss-bulk":
                    result = firewall.dismiss_approvals(**operator_payload(body, {"approval_ids", "reason"}))
                elif path == "/api/workflow/templates/save":
                    fields = {"template_id", "expected_revision", "profile"}
                    result = firewall.save_workflow_template(**operator_payload(body, fields))
                elif path == "/api/workflow/templates/archive":
                    result = firewall.archive_workflow_template(**operator_payload(body, {"template_id", "expected_revision"}))
                elif path == "/api/workflow/start":
                    fields = set(body) - {"operator"}
                    if fields - {"identity_policy"} not in ({"request_id", "profile"}, {"request_id", "template_id", "revision"}):
                        raise ValueError("Invalid workflow launch.")
                    result = firewall.launch_workflow(**operator_payload(body, fields))
                elif path == "/api/identity/cleanup":
                    result = firewall.cleanup_identity_state(**operator_payload(body, set()))
                elif path == "/api/policy/replay":
                    if set(body) != {"candidate", "limit"}:
                        raise ValueError("Invalid replay selection.")
                    with firewall.state.transaction(check_audit=False) as db:
                        audit = firewall.state.inspect_audit(db)
                        if not audit["valid"]:
                            self.reply(audit, 409)
                            return
                        result = compare_audit_policy(db, body["candidate"], positive_int(body["limit"], "limit", 200))
                elif path == "/api/record/restore":
                    fields = {"target", "revision", "expected_revision", "confirmation", "reason"}
                    result = firewall.restore_record(**operator_payload(body, fields))
                elif path == "/api/recovery/prepare":
                    fields = set(body) - {"operator"}
                    if "reason" not in fields or fields - {"reason", "items", "checkpoint", "targets", "duration_minutes"}:
                        raise ValueError("Invalid recovery plan.")
                    result = firewall.prepare_recovery(**operator_payload(body, fields))
                elif path == "/api/recovery/apply":
                    result = firewall.apply_recovery(**operator_payload(body, {"plan_id", "confirmation"}))
                elif path == "/api/recovery/cancel":
                    result = firewall.cancel_recovery(**operator_payload(body, {"plan_id", "reason"}))
                elif path == "/api/permissions/suspend":
                    fields = set(body) - {"operator"}
                    if not {"identity_id", "reason"} <= fields <= {"identity_id", "reason", "duration_minutes"}:
                        raise ValueError("Invalid identity suspension.")
                    result = firewall.suspend_identity(**operator_payload(body, fields))
                elif path == "/api/permissions/restrict":
                    fields = set(body) - {"operator"}
                    if not {"identity_id", "reason"} <= fields <= {
                        "identity_id", "reason", "target", "verb", "subtree", "operation", "duration_minutes"
                    }:
                        raise ValueError("Invalid identity restriction.")
                    result = firewall.restrict_identity(**operator_payload(body, fields))
                elif path == "/api/permissions/step-up":
                    fields = set(body) - {"operator"}
                    if not {"target", "reason"} <= fields <= {
                        "target", "reason", "verb", "subtree", "role", "duration_minutes", "operation"
                    }:
                        raise ValueError("Invalid step-up rule.")
                    result = firewall.create_step_up_rule(**operator_payload(body, fields))
                elif path == "/api/permissions/release":
                    result = firewall.release_permission_control(**operator_payload(body, {"control_type", "control_id", "reason"}))
                elif path == "/api/workspace/lockdown":
                    result = firewall.set_workspace_lockdown(**operator_payload(body, {"enabled", "reason"}))
                elif path == "/api/resource-hold":
                    fields = {"target", "verb", "subtree", "duration_minutes", "reason"}
                    result = firewall.create_resource_hold(**operator_payload(body, fields))
                elif path == "/api/resource-hold/release":
                    result = firewall.release_resource_hold(**operator_payload(body, {"hold_id", "reason"}))
                elif path == "/api/workflow/control":
                    result = firewall.set_workflow_state(**operator_payload(body, {"workflow", "run", "state", "reason"}))
                elif path == "/api/workflow/budget":
                    result = firewall.set_workflow_budget(**operator_payload(body, {"workflow", "run", "limit", "reason"}))
                elif path == "/api/workflow/note":
                    result = firewall.add_workflow_note(**operator_payload(body, {"workflow", "run", "note"}))
                elif path == "/api/workflow/watch":
                    result = firewall.set_workflow_watch(**operator_payload(body, {"workflow", "run", "watched"}))
                elif path == "/api/workflow/evidence/verify":
                    with firewall.state.transaction(check_audit=False) as db:
                        result = verify_workflow_evidence(firewall.state, db, body)
                elif path == "/api/policy/preview":
                    fields = {"workflow", "run", "identity_id", "target", "verb", "params", "intent"}
                    if not fields <= set(body) <= fields | {"untrusted", "runtime"}:
                        raise ValueError("Invalid policy preview request.")
                    result = firewall.preview(**body)
                elif path == "/api/identity/revoke":
                    result = firewall.revoke(**operator_payload(body, {"token_id", "reason", "confirmation"}))
                elif path in {"/api/runtime/probe", "/api/runtime/discover"}:
                    if body:
                        raise ValueError("The runtime action takes no parameters.")
                    if not diagnostic_lock.acquire(blocking=False):
                        self.reply({"error": "A model operation is already running."}, 409)
                        return
                    try:
                        result = firewall.probe_model() if path.endswith("/probe") else firewall.discover_model()
                    finally:
                        diagnostic_lock.release()
                elif path == "/api/scenario" and body.get("case") in CASES:
                    result = run_scenario(firewall, body["case"], body.get("note"))
                elif path == "/api/scenario/resume":
                    result = resume_scenario(firewall, body["request"], body["approval_id"])
                else:
                    self.reply({"error": "Route or scenario not found."}, 404)
                    return
                self.reply(result)
            except Refusal as error:
                self.reply(error.payload, 400)
            except (TypeError, ValueError, KeyError, RecursionError):
                self.reply({"error": "Invalid request parameters."}, 400)

    server = DashboardServer(("127.0.0.1", port), Handler)
    return server, credential


def serve(firewall, port, *, open_browser=False):
    try:
        server, credential = server_for(firewall, firewall.state.dashboard_port() if port is None else port)
    except OSError as error:
        occupied = error.errno == errno.EADDRINUSE or getattr(error, "winerror", None) in {10013, 10048}
        if port is not None or not occupied:
            raise
        server, credential = server_for(firewall)
    with server:
        firewall.state.dashboard_port(server.server_port)
        url = operator_url(server.server_port, credential)
        print(f"Dashboard {url}", flush=True)
        if open_browser:
            threading.Thread(target=open_dashboard, args=(url,), daemon=True).start()
        server.serve_forever()


def operator_url(port, credential):
    return f"http://127.0.0.1:{port}/#{credential}"


def open_dashboard(url):
    try:
        opened = webbrowser.open(url, new=2)
    except (OSError, webbrowser.Error):
        opened = False
    if not opened:
        print("Open the dashboard link in your browser.", file=sys.stderr, flush=True)
