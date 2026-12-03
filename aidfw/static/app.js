"use strict";

const byId = (id) => document.getElementById(id);
const make = (tag, text, className) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
};
const names = {overview: "Overview", workflows: "Workflows", approvals: "Approvals", scenarios: "Scenario lab",
  audit: "Audit ledger", telemetry: "Telemetry", runtime: "Runtime & policy"};
const fragment = location.hash.slice(1);
const credentialFormat = /^[A-Za-z0-9_-]{43}$/;
if (credentialFormat.test(fragment)) {
  sessionStorage.setItem("aidfw-operator", fragment);
  history.replaceState(null, "", "/");
}
let credential = sessionStorage.getItem("aidfw-operator");
const pretty = (body) => JSON.stringify(body, null, 2);
const readable = (value) => String(value ?? "recorded").replaceAll("_", " ");
const date = (time) => time == null ? "—" : new Date(time).toLocaleString(undefined, {dateStyle: "medium", timeStyle: "short"});
const count = new Intl.NumberFormat();
let activeView;
let snapshot;
let selectedRun = sessionStorage.getItem("aidfw-workflow") || "";
let chainRequest = 0;
let workflowControl;
let continuation;
let nextWorkflow, nextApproval, nextAudit;
let listVersions = {workflows: 0, approvals: 0, audit: 0};
let auditEvents = [];

function message(value) {
  byId("status").textContent = value;
}

function tag(value) {
  const styles = {active: "good", allowed: "good", issued: "good", approved: "good", ok: "good",
    paused: "warn", pending: "warn", approval_required: "warn", fallback: "warn", retiring: "warn",
    denied: "bad", revoked: "bad", critical: "bad", high: "warn", low: "good"};
  return make("span", readable(value), "tag " + (styles[value] || "neutral"));
}

function empty(text) {
  return make("p", text, "empty panel-empty");
}

function detail(label, value) {
  const node = make("details");
  node.append(make("summary", label), make("pre", pretty(value)));
  return node;
}

function cells(...values) {
  const row = make("tr");
  for (const value of values) {
    const cell = make("td");
    if (value instanceof Node) cell.append(value);
    else cell.textContent = value;
    row.append(cell);
  }
  return row;
}

async function request(path, body) {
  const headers = {Authorization: "Bearer " + credential};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {method: body === undefined ? "GET" : "POST", headers,
    body: body === undefined ? undefined : JSON.stringify(body)});
  const result = await response.json();
  if (!response.ok) {
    const error = new Error(result.error || result.constraint || (result.code ? readable(result.code) : "Dashboard request failed."));
    error.status = response.status;
    throw error;
  }
  return result;
}

function connection(label, state) {
  const node = byId("connection");
  node.className = "tag " + state;
  node.replaceChildren(make("i"), document.createTextNode(label));
}

function reportError(error) {
  if (error.status === 401) {
    byId("access-panel").hidden = false;
    for (const section of document.querySelectorAll("[data-screen]")) section.hidden = true;
    connection("Access required", "warn");
  }
  message(error instanceof TypeError ? "Couldn’t reach the local service. Refresh to retry." : error.message);
}

async function act(button, callback) {
  if (button) button.disabled = true;
  try {
    await callback();
  } catch (error) {
    reportError(error);
  } finally {
    if (button) button.disabled = false;
  }
}

function showView(view, focus = false) {
  activeView = view;
  for (const section of document.querySelectorAll("[data-screen]")) section.hidden = section.dataset.screen !== view;
  for (const link of document.querySelectorAll("[data-view]")) {
    if (link.dataset.view === view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  byId("breadcrumb").textContent = names[view];
  document.title = names[view] + " · Agent Identity Firewall";
  byId("navigation").classList.remove("open");
  byId("nav-toggle").setAttribute("aria-expanded", "false");
  if (focus) {
    const title = byId(view).querySelector("h1");
    title.tabIndex = -1;
    title.focus();
    window.scrollTo(0, 0);
  }
}

function setWorkflow(workflow, run, focus = true) {
  selectedRun = workflow + "/" + run;
  sessionStorage.setItem("aidfw-workflow", selectedRun);
  if (activeView === "workflows") {
    void act(null, showChain);
  } else {
    location.hash = "workflows";
  }
  if (focus && activeView === "workflows") byId("workflow-label").scrollIntoView({block: "nearest"});
}

function workflowRow(item, includeDate) {
  const title = make("div");
  const link = make("button", item.workflow, "table-link");
  link.type = "button";
  link.dataset.run = item.workflow + "/" + item.run;
  link.setAttribute("aria-pressed", String(link.dataset.run === selectedRun));
  link.addEventListener("click", () => setWorkflow(item.workflow, item.run));
  title.append(link, make("small", item.run.slice(0, 12), "table-id"));
  const data = [title, tag(item.state), count.format(item.identities), count.format(item.pending)];
  if (includeDate) data.push(date(item.created));
  return cells(...data);
}

function paintChart() {
  const canvas = byId("activity-chart");
  if (!snapshot || canvas.hidden || !canvas.clientWidth) return;
  const data = snapshot.activity || [];
  if (!data.length) return;
  const context = canvas.getContext("2d");
  const {clientWidth: width, clientHeight: height} = canvas;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  context.scale(ratio, ratio);
  const inset = 25, baseline = height - 23, chartHeight = baseline - 12;
  const max = Math.max(3, ...data.map(({allowed, attention}) => Math.max(allowed, attention)));
  const step = Math.ceil(max / 3), top = step * 3;
  context.font = "11px Segoe UI, sans-serif";
  context.fillStyle = "#52637d";
  context.strokeStyle = "#e0e7f2";
  for (let tick = 0; tick <= 3; tick += 1) {
    const y = baseline - chartHeight * tick / 3;
    context.fillText(String(tick * step), 0, y + 3);
    context.beginPath();
    context.moveTo(inset, y);
    context.lineTo(width, y);
    context.stroke();
  }
  const column = (width - inset) / data.length;
  const bar = Math.min(19, column / 3);
  const formatDay = new Intl.DateTimeFormat(undefined, {weekday: "short", timeZone: "UTC"});
  const spoken = [];
  data.forEach((day, index) => {
    const center = inset + column * (index + .5);
    const label = formatDay.format(day.at);
    for (const [value, x, fill] of [[day.allowed, center - bar - 1, "#4e78cc"], [day.attention, center + 1, "#d69543"]]) {
      const size = value / top * chartHeight;
      context.fillStyle = fill;
      context.fillRect(x, baseline - size, bar, size);
    }
    context.fillStyle = "#52637d";
    context.fillText(label, center - context.measureText(label).width / 2, height - 5);
    spoken.push(label + " " + day.allowed + " allowed, " + day.attention + " for review or denied");
  });
  canvas.setAttribute("aria-label", spoken.join(". "));
  byId("activity-empty").hidden = data.some((day) => day.allowed || day.attention);
}

function showOverview() {
  const {totals, runs, integrity, events, approvals} = snapshot;
  byId("integrity").textContent = integrity.valid ? "Verified" : "Review required";
  byId("head").textContent = count.format(integrity.entries ?? 0) + " audit records";
  byId("run-count").textContent = count.format(totals.runs);
  const paused = runs.filter((item) => item.state === "paused").length;
  byId("runs").textContent = paused ? count.format(paused) + " paused in recent runs" : "Stored locally";
  byId("identities").textContent = count.format(totals.identities);
  byId("pending").textContent = count.format(totals.pending);
  byId("nav-pending").textContent = totals.pending;
  byId("nav-pending").hidden = !totals.pending;
  byId("overview-workflows").replaceChildren(...runs.slice(0, 5).map((item) => workflowRow(item, false)));
  byId("overview-workflows-empty").hidden = Boolean(runs.length);
  const inbox = approvals.filter((item) => item.status === "pending").slice(0, 5).map((item) => {
    const target = item.snapshot?.requested_scope;
    const row = make("div", undefined, "inbox-item");
    const title = make("div");
    title.append(make("strong", target ? readable(target.action) + " · " + target.resource : "Approval request"),
      make("small", "Expires " + date(item.expires)));
    row.append(title, tag(item.snapshot?.tier || "pending"));
    return row;
  });
  byId("overview-approvals").replaceChildren(...(inbox.length ? inbox : [empty("No pending approvals.")]));
  byId("overview-approvals").setAttribute("aria-busy", "false");
  const feed = events.slice(0, 5).map((event) => {
    const row = make("li", undefined, "feed-item");
    const title = make("div");
    title.append(make("strong", readable(event.event)), make("small", date(event.at) + " · #" + event.seq));
    row.append(title, tag(event.data.status || "recorded"));
    return row;
  });
  if (!feed.length) feed.push(make("li", "No signed events.", "empty panel-empty"));
  byId("overview-events").replaceChildren(...feed);
  paintChart();
}

async function loadWorkflows(before) {
  const version = ++listVersions.workflows;
  const query = new URLSearchParams({limit: "15"});
  const state = byId("workflow-filter-state").value, search = byId("workflow-search").value.trim();
  if (state) query.set("state", state);
  if (search) query.set("search", search);
  if (before) query.set("before", before);
  const report = await request("/api/workflows?" + query);
  if (version !== listVersions.workflows) return;
  if (!before) byId("directory").replaceChildren();
  if (!selectedRun && report.runs.length) {
    const first = report.runs[0];
    selectedRun = first.workflow + "/" + first.run;
  }
  byId("directory").append(...report.runs.map((item) => workflowRow(item, true)));
  nextWorkflow = report.next_before;
  byId("older-workflows").hidden = !nextWorkflow;
  byId("directory-empty").hidden = Boolean(byId("directory").childElementCount);
  await showChain();
}

function scopeList(scopes) {
  const list = make("ul", undefined, "scope-list");
  for (const scope of scopes) {
    const row = make("li");
    row.append(make("strong", scope.action + " "), make("code", scope.resource),
      document.createTextNode(" · " + scope.max_bytes + " B" + (scope.subtree ? " · subtree" : "")));
    list.append(row);
  }
  return scopes.length ? list : empty("No effective permissions.");
}

async function showChain() {
  const version = ++chainRequest;
  const [workflow, run] = selectedRun.split("/");
  const report = selectedRun ? await request("/api/workflow?" + new URLSearchParams({workflow, run})) : null;
  if (version !== chainRequest) return;
  const entries = report?.identities || [];
  const control = report?.control;
  workflowControl = control && {workflow, run, state: control.state};
  byId("workflow").replaceChildren(...(selectedRun ? [new Option(workflow, selectedRun)] : []));
  byId("workflow-control").hidden = !control;
  byId("workflow-label").textContent = control ? workflow + " · " + run : "Select a workflow to inspect.";
  byId("workflow-tag").hidden = !control;
  if (control) {
    const badge = tag(control.state);
    byId("workflow-tag").className = badge.className;
    byId("workflow-tag").textContent = badge.textContent;
  }
  byId("workflow-state").textContent = control?.operator ? readable(control.state) + " · " + control.operator + " · " + control.reason : "Select a workflow first.";
  if (control && !control.operator) byId("workflow-state").textContent = "This workflow is active.";
  byId("change-workflow-state").textContent = control?.state === "paused" ? "Resume workflow" : "Pause workflow";
  const revocable = entries.filter((entry) => entry.revoked == null && !entry.revocation_inherited && entry.exp > Date.now());
  byId("revoke-identity").hidden = !revocable.length;
  byId("revoke-target").replaceChildren(...revocable.map((entry) => new Option(entry.agent + " · " + entry.id.slice(0, 8), entry.id)));
  byId("revoke-confirm").checked = false;
  for (const button of document.querySelectorAll(".table-link[data-run]")) {
    button.setAttribute("aria-pressed", String(button.dataset.run === selectedRun));
  }
  const chain = make("ul", undefined, "chain");
  function children(parent, list) {
    for (const entry of entries.filter((item) => item.parent === parent)) {
      const row = make("li");
      const headline = make("div", undefined, "identity-line");
      headline.append(make("strong", entry.agent), make("small", entry.role + " · hop " + entry.depth));
      if (entry.revoked) headline.append(tag("revoked"));
      else if (entry.revocation_inherited) headline.append(tag("ancestor_revoked"));
      else if (entry.exp <= Date.now()) headline.append(tag("expired"));
      if (entry.provenance_marked) headline.append(tag("untrusted"));
      row.append(headline, detail("Scope and attenuation", {
        identity: entry.id, instance: entry.instance, session: entry.session_id,
        expires: date(entry.exp), scopes: entry.scopes, attenuation: entry.attenuation,
        delegation_risk: entry.delegation_risk,
      }));
      const nested = make("ul", undefined, "chain");
      children(entry.id, nested);
      if (nested.children.length) row.append(nested);
      list.append(row);
    }
  }
  children(null, chain);
  byId("chain").replaceChildren(entries.length ? chain : empty("No delegation entries yet."));
  byId("effective").replaceChildren(scopeList(report?.effective || []));
  const decisions = (report?.operations || []).map((entry) =>
    detail([readable(entry.event), entry.data.requested_scope?.resource || entry.data.identity?.agent,
      readable(entry.data.code || entry.data.status)].filter(Boolean).join(" · "), entry.data));
  byId("workflow-decisions").replaceChildren(...(decisions.length ? decisions : [empty("No decisions recorded for this run.")]));
}

async function showApprovals(before) {
  const version = ++listVersions.approvals;
  const query = new URLSearchParams({limit: "30"});
  const status = byId("approval-status").value;
  if (status) query.set("status", status);
  if (before) query.set("before", before);
  const report = await request("/api/approvals?" + query);
  if (version !== listVersions.approvals) return;
  if (!before) byId("queue").replaceChildren();
  for (const item of report.approvals) {
    const row = make("article", undefined, "approval");
    const head = make("div", undefined, "approval-head");
    const title = make("div");
    const target = item.snapshot?.requested_scope;
    title.append(make("strong", target ? target.action + " " + target.resource : "Approval integrity needs review"),
      make("small", "Expires " + date(item.expires) + " · " + (item.snapshot?.tier || "unverified") + " impact"));
    head.append(title, tag(item.status));
    row.append(head);
    if (item.review_state === "paused" || item.review_state === "stale") {
      row.append(make("small", item.review_state === "paused" ? "Workflow paused" : "Workflow state changed. Request fresh approval."));
    }
    if (item.snapshot?.assessment?.rationale) row.append(make("small", item.snapshot.assessment.rationale));
    row.append(detail("Review approval context", item));
    if (item.status === "pending" && item.integrity === "verified") {
      const actions = make("div", undefined, "toolbar");
      for (const decision of item.review_state === "ready" ? ["approved", "denied"] : ["denied"]) {
        const button = make("button", decision === "approved" ? "Approve" : "Deny", "button " + (decision === "approved" ? "primary" : "danger"));
        button.type = "button";
        button.addEventListener("click", () => {
          void act(button, async () => {
            const result = await request("/api/approval", {id: item.id, decision});
            message(result.constraint || "Approval " + result.status + ".");
            await refresh();
          });
        });
        actions.append(button);
      }
      row.append(actions);
    }
    byId("queue").append(row);
  }
  if (!byId("queue").children.length) byId("queue").append(empty("No approvals match this view."));
  nextApproval = report.next_before;
  byId("older-approvals").hidden = !nextApproval;
}

async function loadAudit(before) {
  const version = ++listVersions.audit;
  const query = new URLSearchParams({limit: "30"});
  for (const name of ["event", "status", "search"]) {
    const value = byId("audit-" + name).value.trim();
    if (value) query.set(name, value);
  }
  if (before) query.set("before", before);
  const report = await request("/api/audit?" + query);
  if (version !== listVersions.audit) return;
  if (!before) {
    auditEvents = [];
    byId("events").replaceChildren();
  }
  auditEvents.push(...report.events);
  byId("events").append(...report.events.map((entry) => cells("#" + entry.seq, date(entry.at), readable(entry.event),
    detail(readable(entry.data.code || entry.data.status), entry))));
  nextAudit = report.next_before;
  byId("older-audit").hidden = !nextAudit;
  byId("audit-empty").hidden = Boolean(auditEvents.length);
  byId("export-audit").disabled = !auditEvents.length;
}

function showCharts() {
  const titles = {decisions: "Policy decisions", tiers: "Risk tiers", scores: "Model risk scores", model: "Inference outcomes",
    latencies: "Approval latency", depths: "Delegation depth", inference_times: "Inference duration"};
  byId("charts").replaceChildren(...Object.entries(titles).map(([key, title]) => {
    const box = make("article", undefined, "card metric");
    box.append(make("h2", title));
    const entries = Object.entries(snapshot?.metrics[key] || {});
    const maximum = Math.max(1, ...entries.map(([, value]) => value));
    for (const [label, value] of entries) {
      const row = make("div", undefined, "bar");
      const meter = make("meter");
      meter.min = 0;
      meter.max = maximum;
      meter.value = value;
      meter.setAttribute("aria-label", readable(label));
      row.append(make("span", readable(label)), make("strong", count.format(value)), meter);
      box.append(row);
    }
    if (!entries.length) box.append(make("p", "No recorded data", "empty"));
    return box;
  }));
}

function facts(id, entries) {
  byId(id).replaceChildren(...entries.flatMap(([label, value]) => [make("dt", label), make("dd", value)]));
}

async function showRuntime() {
  const report = await request("/api/runtime");
  const model = report.model;
  byId("model").textContent = model?.version || "No local model configured";
  const marker = tag(model ? report.running ? "active" : "configured" : "unconfigured");
  byId("model-indicator").className = marker.className;
  byId("model-indicator").textContent = marker.textContent;
  byId("model-probe").disabled = !model;
  facts("model-metadata", model ? [
    ["Engine", model.engine + " " + model.engine_version], ["Quantization", model.quantization],
    ["Timeout", model.timeout_ms / 1000 + " s"], ["Memory limit", model.memory_mib + " MiB"],
    ["Weight SHA-256", model.sha256], ["Weights", model.path],
  ] : [["Configuration", "Run model-configure to install pinned local weights."]]);
  const policy = report.policy;
  facts("policy-metadata", [
    ["Delegation depth", policy.depth], ["Identity lifetime", policy.ttl_ms / 1000 + " s"],
    ["Approval lifetime", policy.approval_ttl_ms / 1000 + " s"], ["Workflow identities", policy.workflow_identities],
    ["Workflow capabilities", policy.workflow_capabilities], ["Workflow actions", policy.workflow_actions],
    ["Policy digest", policy.id],
  ]);
  byId("role-capabilities").replaceChildren(...Object.entries(policy.roles).map(([name, scopes]) => {
    const wrap = make("div");
    wrap.append(make("h3", name), scopeList(scopes));
    return wrap;
  }), detail("Blocked capability combinations", policy.blocked_combinations));
  byId("signing-keys").replaceChildren(...report.keys.map((key) => cells(make("code", key.id, "code"),
    tag(key.retire_at == null ? "active" : key.retire_at > Date.now() ? "retiring" : "retired"),
    date(key.created), date(key.retire_at))));
  const probe = report.last_probe;
  if (probe) {
    const assessment = probe.data.assessment;
    byId("model-diagnostic").replaceChildren(tag(probe.data.status),
      make("p", date(probe.at) + " · " + probe.data.elapsed_ms + " ms"),
      make("p", assessment.rationale || assessment.code), detail("Diagnostic details", assessment));
  } else {
    byId("model-diagnostic").textContent = "No diagnostic recorded.";
  }
}

function showScenario(result) {
  const {continuation: next, ...display} = result;
  continuation = next ? {request: next, approval_id: result[next.verb].approval_id} : null;
  byId("scenario-actions").hidden = !continuation;
  byId("scenario-details").hidden = false;
  byId("scenario-empty").hidden = true;
  byId("scenario-output").textContent = pretty(display);
  byId("scenario-state").textContent = readable(result.status);
  const summary = byId("scenario-summary");
  summary.replaceChildren(tag(result.status));
  for (const operation of ["write", "read", "execute"]) {
    const item = result[operation];
    if (item) summary.append(make("p", readable(operation) + " · " + readable(item.code || item.status)));
  }
  if (result.widening_attempt) summary.append(make("p", "Scope widening · " + readable(result.widening_attempt.code)));
  message("Scenario result: " + readable(result.status));
}

function saveJSON(file, content) {
  const url = URL.createObjectURL(new Blob([pretty(content) + "\n"], {type: "application/json"}));
  const link = make("a");
  link.href = url;
  link.download = file;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function loadView() {
  const view = activeView, section = byId(view);
  section.setAttribute("aria-busy", "true");
  try {
    if (view === "overview" && snapshot) showOverview();
    if (view === "workflows") await loadWorkflows();
    if (view === "approvals") await showApprovals();
    if (view === "audit") await loadAudit();
    if (view === "telemetry") showCharts();
    if (view === "runtime") await showRuntime();
  } finally {
    section.setAttribute("aria-busy", "false");
  }
}

async function refresh() {
  if (!credential) {
    reportError(Object.assign(new Error("Open the local server’s operator link."), {status: 401}));
    return;
  }
  connection("Syncing", "neutral");
  try {
    snapshot = await request("/api/overview");
  } catch (error) {
    connection("Needs attention", "warn");
    throw error;
  }
  byId("access-panel").hidden = true;
  showView(activeView || "overview");
  connection(snapshot.integrity.valid ? "Local online" : "Audit review", snapshot.integrity.valid ? "good" : "warn");
  const pending = byId("nav-pending");
  pending.textContent = snapshot.totals.pending;
  pending.hidden = !snapshot.totals.pending;
  byId("operator").value = snapshot.operator?.id || "";
  byId("copy-operator").disabled = !snapshot.operator?.id;
  await loadView();
}

window.addEventListener("hashchange", () => {
  const next = location.hash.slice(1);
  if (credentialFormat.test(next)) {
    credential = next;
    sessionStorage.setItem("aidfw-operator", credential);
    history.replaceState(null, "", "/");
    showView("overview");
    void act(null, refresh);
    return;
  }
  if (next === "main" || !Object.hasOwn(names, next)) return;
  if (!credential || !byId("access-panel").hidden) return;
  showView(next, true);
  void act(null, loadView);
});
window.addEventListener("resize", paintChart);
byId("nav-toggle").addEventListener("click", (event) => {
  const open = byId("navigation").classList.toggle("open");
  event.currentTarget.setAttribute("aria-expanded", String(open));
});
byId("refresh").addEventListener("click", (event) => { void act(event.currentTarget, refresh); });
byId("retry-access").addEventListener("click", (event) => { void act(event.currentTarget, refresh); });
byId("copy-operator").addEventListener("click", async () => {
  const field = byId("operator");
  try {
    await navigator.clipboard.writeText(field.value);
    message("Operator ID copied.");
  } catch {
    field.select();
    message("Operator ID selected. Use your keyboard’s copy command.");
  }
});
byId("workflow-filter").addEventListener("submit", (event) => {
  event.preventDefault();
  void act(event.submitter, () => loadWorkflows());
});
byId("older-workflows").addEventListener("click", (event) => { void act(event.currentTarget, () => loadWorkflows(nextWorkflow)); });
byId("workflow-control").addEventListener("submit", (event) => {
  event.preventDefault();
  const reason = byId("control-reason").value.trim();
  if (!workflowControl || !reason) return;
  void act(event.submitter, async () => {
    const {workflow, run, state} = workflowControl;
    const result = await request("/api/workflow/control", {workflow, run, state: state === "paused" ? "active" : "paused", reason});
    message(result.constraint || "Workflow is " + result.state + ".");
    if (result.status === "changed") byId("control-reason").value = "";
    await refresh();
  });
});
byId("revoke-identity").addEventListener("submit", (event) => {
  event.preventDefault();
  const token_id = byId("revoke-target").value;
  const reason = byId("revoke-reason").value.trim();
  if (!reason || !token_id || !byId("revoke-confirm").checked) return;
  void act(event.submitter, async () => {
    const result = await request("/api/identity/revoke", {token_id, reason, confirmation: token_id});
    message(result.constraint || "Identity revoked.");
    if (result.status === "revoked") byId("revoke-reason").value = "";
    await refresh();
  });
});
byId("approval-status").addEventListener("change", () => { void act(null, () => showApprovals()); });
byId("older-approvals").addEventListener("click", (event) => { void act(event.currentTarget, () => showApprovals(nextApproval)); });
byId("audit-filter").addEventListener("submit", (event) => {
  event.preventDefault();
  void act(event.submitter, () => loadAudit());
});
byId("older-audit").addEventListener("click", (event) => { void act(event.currentTarget, () => loadAudit(nextAudit)); });
byId("export-audit").addEventListener("click", () => {
  if (!auditEvents.length) return;
  saveJSON("aidfw-audit-events.json", auditEvents);
  message("Exported " + auditEvents.length + " audit events.");
});
byId("save-checkpoint").addEventListener("click", (event) => {
  void act(event.currentTarget, async () => {
    const report = await request("/api/checkpoint");
    saveJSON("aidfw-checkpoint-" + report.entries + ".json", report);
    message("Downloaded checkpoint for " + report.entries + " audit events.");
  });
});
byId("model-probe").addEventListener("click", (event) => {
  void act(event.currentTarget, async () => {
    const previous = byId("model-diagnostic").textContent;
    byId("model-diagnostic").textContent = "Running the local inference check…";
    try {
      const result = await request("/api/runtime/probe", {});
      message("Model diagnostic: " + readable(result.status));
      await showRuntime();
    } catch (error) {
      byId("model-diagnostic").textContent = previous;
      throw error;
    }
  });
});
byId("runner").addEventListener("submit", (event) => {
  event.preventDefault();
  void act(event.submitter, async () => {
    const fields = new FormData(event.currentTarget);
    const args = {case: fields.get("case")};
    if (fields.get("note").trim()) args.note = fields.get("note");
    byId("scenario-state").textContent = "Local workflow running…";
    message("Running local workflow…");
    try {
      const result = await request("/api/scenario", args);
      if (result.workflow && result.run) {
        selectedRun = result.workflow + "/" + result.run;
        sessionStorage.setItem("aidfw-workflow", selectedRun);
      }
      showScenario(result);
      await refresh();
    } catch (error) {
      byId("scenario-state").textContent = "Run needs attention";
      throw error;
    }
  });
});
byId("resume").addEventListener("click", (event) => {
  void act(event.currentTarget, async () => {
    const operation = continuation.request.verb;
    const result = await request("/api/scenario/resume", continuation);
    if (result[operation]?.code === "APPROVAL_PENDING") {
      message("The action is still waiting for a decision.");
      return;
    }
    showScenario(result);
    await refresh();
  });
});

showView(Object.hasOwn(names, fragment) ? fragment : "overview");
void act(null, refresh);
