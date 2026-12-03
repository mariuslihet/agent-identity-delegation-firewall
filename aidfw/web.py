import hmac
import json
import secrets
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .inspection import approval_page, audit_page, signed_approval_history, workflow_directory, workflow_report
from .policy import Refusal, canonical, describe, positive_int
from .scenario import CASES, resume_scenario, run_scenario
from .state import now_ms


STATIC = Path(__file__).with_name("static")
ASSETS = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"),
          "/app.js": ("app.js", "text/javascript")}
BODY_LIMIT = 65536
OPERATOR_READS = {"/api/overview", "/api/workflow", "/api/workflows", "/api/audit",
                  "/api/approvals", "/api/checkpoint", "/api/runtime"}
DAY_MS = 86400000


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
        depths = {str(row["depth"]): row["total"] for row in db.execute(
            "SELECT json_extract(claims,'$.depth') AS depth,COUNT(*) AS total FROM identities GROUP BY depth"
        )}
        decisions = Counter()
        tiers = Counter()
        model = Counter()
        scores = Counter()
        latencies = Counter()
        inference_times = Counter()
        events = []
        latest_day = now_ms() // DAY_MS
        daily = {day: {"at": day * DAY_MS, "allowed": 0, "attention": 0} for day in range(latest_day - 6, latest_day + 1)}
        for entry in db.execute("SELECT entry FROM audit ORDER BY seq DESC"):
            item = json.loads(entry["entry"])
            event, data = item["event"], item["data"]
            if len(events) < 60:
                events.append({key: value for key, value in item.items() if key != "data"} |
                              {"data": {key: data[key] for key in ("status", "code", "attempt", "approval_id") if key in data}})
            if event in {"execute", "delegate"}:
                decisions[event + " · " + data.get("status", "unknown")] += 1
                day = daily.get(item["at"] // DAY_MS)
                if day is not None:
                    day["allowed" if data.get("status") in {"issued", "allowed"} else "attention"] += 1
                if "tier" in data:
                    tiers[data["tier"]] += 1
                if data.get("assessment"):
                    assessment = data["assessment"]
                    model[assessment["status"]] += 1
                    if assessment.get("source") == "cache":
                        model["cache hits"] += 1
                    elif "elapsed_ms" in assessment:
                        duration = assessment["elapsed_ms"]
                        inference_times["Under 1 s" if duration < 1000 else "1–5 s" if duration < 5000 else "5 s or more"] += 1
                    score = assessment.get("risk_score")
                    if score is not None:
                        scores[("0–24", "25–49", "50–74", "75–100")[min(score // 25, 3)]] += 1
        for approval in db.execute("SELECT created,decided FROM approvals WHERE operator IS NOT NULL AND decided IS NOT NULL"):
            elapsed = (approval["decided"] - approval["created"]) / 1000
            latencies["Under 5 s" if elapsed < 5 else "5–30 s" if elapsed < 30 else "30 s or more"] += 1
    with firewall.state.transaction(check_audit=False) as db:
        audit = firewall.state.inspect_audit(db)
    return {"identities": identities, "approvals": approvals, "effective": effective, "events": events,
            "runs": runs, "totals": totals, "activity": list(daily.values()),
            "integrity": audit, "model": firewall.model.provenance if firewall.model else None,
            "metrics": {"decisions": decisions, "tiers": tiers, "model": model, "scores": scores, "latencies": latencies,
                        "depths": depths, "inference_times": inference_times}}


def runtime_report(firewall, db):
    row = db.execute(
        "SELECT entry FROM audit WHERE json_extract(entry,'$.event')='model_probe' ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    model = firewall.model
    process = model.process if model else None
    return {
        "model": model.provenance if model else None, "running": process is not None and process.poll() is None,
        "last_probe": json.loads(row["entry"]) if row else None,
        "policy": {"id": firewall.policy_id, "depth": firewall.max_depth, "ttl_ms": firewall.max_ttl,
                   "approval_ttl_ms": firewall.approval_ttl, "workflow_capabilities": firewall.max_capabilities,
                   "workflow_identities": firewall.max_run_identities, "workflow_actions": firewall.max_actions,
                   "blocked_combinations": [sorted(group) for group in firewall.blocked],
                   "roles": {name: describe(scopes) for name, scopes in firewall.roles.items()}},
        "keys": [dict(row) for row in db.execute(
            "SELECT id,created,retire_at FROM signing_keys ORDER BY created DESC LIMIT 50"
        )],
    }


def server_for(firewall, port=0):
    credential = secrets.token_urlsafe(32)
    local_operator = firewall.state.local_operator()
    diagnostic_lock = threading.Lock()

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
            return hmac.compare_digest(self.headers.get("Authorization", "").encode(), ("Bearer " + credential).encode())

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
                        query = parse_qs(url.query, strict_parsing=True, max_num_fields=6)
                        if any(len(values) != 1 for values in query.values()):
                            raise ValueError("Repeated filter")
                        with firewall.state.transaction() as db:
                            if path == "/api/workflow":
                                result = workflow_report(db, query["workflow"][0], query["run"][0])
                            elif path == "/api/runtime":
                                result = runtime_report(firewall, db)
                            else:
                                limit = positive_int(int(query.get("limit", ["60"])[0]), "page size", 200)
                                before = positive_int(int(query.get("before", [str(2**63 - 1)])[0]), "cursor", 2**63 - 1)
                                if path == "/api/audit":
                                    result = audit_page(db, before, limit, query.get("event", [None])[0],
                                                        query.get("status", [None])[0], query.get("search", [None])[0])
                                elif path == "/api/workflows":
                                    firewall.expire_approvals(db, now_ms())
                                    result = workflow_directory(db, before, limit, query.get("state", [None])[0],
                                                                query.get("search", [None])[0])
                                else:
                                    firewall.expire_approvals(db, now_ms())
                                    result = approval_page(firewall, db, query.get("status", [None])[0], before, limit)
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
            agent = path in {"/api/agent/execute", "/api/agent/delegate"}
            header = self.headers.get("Authorization", "")
            if not self.host_allowed() or (origin and origin != "http://" + self.headers["Host"]):
                self.reply({"error": "Dashboard authorization required."}, 403)
                return
            if (agent and not header.startswith("Bearer ")) or (not agent and not self.authorized()):
                self.reply({"error": "Authorization required."}, 403)
                return
            if self.headers.get_content_type() != "application/json":
                self.reply({"error": "Expected a JSON body."}, 415)
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= BODY_LIMIT:
                    raise ValueError("Body size")
                body = json.loads(self.rfile.read(size))
                if not isinstance(body, dict):
                    raise ValueError("Body format")
                if agent:
                    if "token" in body:
                        raise ValueError("Supply the token in the authorization header.")
                    operation = firewall.execute if path.endswith("/execute") else firewall.delegate
                    result = operation(header[7:], **body)
                    status = {"denied": 403, "approval_required": 409}.get(result["status"], 200)
                    self.reply(result, status)
                    return
                if path == "/api/approval":
                    action = operator_payload(body, {"id", "decision"})
                    result = firewall.decide_approval(action["id"], action["decision"], action["operator"])
                elif path == "/api/workflow/control":
                    result = firewall.set_workflow_state(**operator_payload(body, {"workflow", "run", "state", "reason"}))
                elif path == "/api/identity/revoke":
                    result = firewall.revoke(**operator_payload(body, {"token_id", "reason", "confirmation"}))
                elif path == "/api/runtime/probe":
                    if body:
                        raise ValueError("The diagnostic uses a fixed local prompt.")
                    if not diagnostic_lock.acquire(blocking=False):
                        self.reply({"error": "A model diagnostic is already running."}, 409)
                        return
                    try:
                        result = firewall.probe_model()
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
            except (TypeError, ValueError, KeyError):
                self.reply({"error": "Invalid request parameters."}, 400)

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    return server, credential


def serve(firewall, port):
    server, credential = server_for(firewall, port)
    with server:
        print(f"Dashboard http://127.0.0.1:{server.server_port}/#{credential}", flush=True)
        server.serve_forever()
