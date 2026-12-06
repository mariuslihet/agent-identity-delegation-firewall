"use strict";

const byId = (id) => document.getElementById(id);
const make = (tag, text, className) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
};
const names = {overview: "Overview", workflows: "Workflows", launch: "Start workflow", permissions: "Permissions", records: "Records", approvals: "Approvals", scenarios: "Scenario lab", "policy-lab": "Policy lab",
  audit: "Audit ledger", telemetry: "Telemetry", runtime: "Runtime & policy"};
const fragment = location.hash.slice(1);
const credentialFormat = /^[A-Za-z0-9_-]{43}$/;
const identifierFormat = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$/;
const accessStorageKey = "aidfw-operator";
function savedAccess() {
  try {
    return localStorage.getItem(accessStorageKey) || sessionStorage.getItem(accessStorageKey);
  } catch {
    return sessionStorage.getItem(accessStorageKey);
  }
}
function rememberAccess(value) {
  sessionStorage.setItem(accessStorageKey, value);
  try {
    localStorage.setItem(accessStorageKey, value);
  } catch {
    // Keep the current browser session usable if persistent storage is blocked.
  }
}
if (credentialFormat.test(fragment)) {
  history.replaceState(null, "", "/");
}
let credential = credentialFormat.test(fragment) ? fragment : savedAccess();
const pretty = (body) => JSON.stringify(body, null, 2);
const readable = (value) => String(value ?? "recorded").replaceAll("_", " ");
const date = (time) => time == null ? "—" : new Date(time).toLocaleString(undefined, {dateStyle: "medium", timeStyle: "short"});
const count = new Intl.NumberFormat();
let activeView;
let snapshot;
let selectedRun = sessionStorage.getItem("aidfw-workflow") || "";
let chainRequest = 0;
let workflowControl;
let workspaceLockdown;
let workflowIdentities = [];
let auditScope = "";
let auditSequence = "";
let continuation;
let nextWorkflow, nextApproval, nextAudit;
const selectedApprovalIds = new Set();
let permissionListRequest = 0;
let launchTemplates = [];
let loadedLaunchTemplate;
let launchAttempt;
let launchViewVersion = 0;
const listVersions = {workflows: 0, approvals: 0, audit: 0, telemetry: 0};
let auditEvents = [];
let previewVersion = 0;
let recordTarget = "";
let recordsSearch = "";
let currentRecord, viewedRecord, nextRecord, nextRecordVersion;
const recordRequests = {directory: 0, history: 0, content: 0, comparison: 0};
let activeRecovery;
let recoveryRequest = 0;
let recoveryListRequest = 0;

function message(value) {
  byId("status").textContent = value;
}

function stateText(value) {
  return make("span", readable(value), "state-text");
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

async function request(path, body, {encoded = false} = {}) {
  const headers = {Authorization: "Bearer " + credential};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {method: body === undefined ? "GET" : "POST", headers,
    body: encoded ? body : JSON.stringify(body)});
  const result = await response.json();
  if (!response.ok) {
    const error = new Error(result.error || result.constraint || (result.code ? readable(result.code) : "Dashboard request failed."));
    error.status = response.status;
    throw error;
  }
  return result;
}

function connection(label) {
  byId("connection").textContent = label;
}

function reportError(error) {
  if (error.status === 401) {
    clearLaunchResult();
    byId("access-panel").hidden = false;
    for (const section of document.querySelectorAll("[data-screen]")) section.hidden = true;
    connection("Access required");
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
  if (view !== "launch") {
    launchViewVersion++;
    clearLaunchResult();
  }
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

function workflowFragment(workflow, run, watchedOnly = false) {
  const query = new URLSearchParams({workflow, run});
  if (watchedOnly) query.set("watch", "1");
  return "#workflows?" + query;
}

function auditFragment(scope, sequence) {
  const query = new URLSearchParams(scope);
  if (sequence) query.set("sequence", sequence);
  return "#audit" + (query.size ? "?" + query : "");
}

function route(fragment) {
  const [view, query = ""] = fragment.split("?", 2);
  if (!Object.hasOwn(names, view)) return null;
  if (view === "workflows") {
    const filters = new URLSearchParams(query);
    const workflow = filters.get("workflow"), run = filters.get("run");
    byId("workflow-watched-only").checked = filters.get("watch") === "1";
    if (workflow && run && identifierFormat.test(workflow) && identifierFormat.test(run)) {
      selectedRun = workflow + "/" + run;
      sessionStorage.setItem("aidfw-workflow", selectedRun);
    }
  }
  if (view === "audit") {
    const filters = new URLSearchParams(query);
    const workflow = filters.get("workflow"), run = filters.get("run");
    const scope = workflow && run && identifierFormat.test(workflow) && identifierFormat.test(run)
      ? new URLSearchParams({workflow, run}).toString() : "";
    if (scope !== auditScope) byId("audit-filter").reset();
    auditScope = scope;
    const sequence = filters.get("sequence");
    auditSequence = sequence && /^[1-9][0-9]{0,18}$/.test(sequence) ? sequence : "";
  }
  if (view === "records") {
    const target = new URLSearchParams(query).get("target");
    recordTarget = target?.startsWith("record:") && target.length <= 400 ? target : "";
  }
  if (view === "permissions") {
    const identity = new URLSearchParams(query).get("identity");
    byId("permission-identity").value = identity && identifierFormat.test(identity) ? identity : "";
    if (identity) byId("permission-mode").value = "suspend";
    updatePermissionFields();
  }
  return view;
}

function setWorkflow(workflow, run) {
  selectedRun = workflow + "/" + run;
  sessionStorage.setItem("aidfw-workflow", selectedRun);
  if (activeView === "workflows") {
    history.replaceState(null, "", workflowFragment(workflow, run, byId("workflow-watched-only").checked));
    void act(null, showChain);
    byId("workflow-label").scrollIntoView({block: "nearest"});
  } else {
    location.hash = workflowFragment(workflow, run);
  }
}

function workflowRow(item, includeDate) {
  const title = make("div");
  const link = make("button", item.workflow, "table-link");
  link.type = "button";
  link.dataset.run = item.workflow + "/" + item.run;
  link.setAttribute("aria-pressed", String(link.dataset.run === selectedRun));
  link.addEventListener("click", () => setWorkflow(item.workflow, item.run));
  title.append(link, make("small", (item.watched ? "Watched · " : "") + item.run.slice(0, 12), "table-id"));
  const data = [title, stateText(item.state), count.format(item.identities), count.format(item.pending)];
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

function approvalTitle(snapshot, fallback) {
  if (snapshot?.batch_items) return "Change " + snapshot.batch_items.length + " records";
  const delegation = snapshot?.delegation_request;
  if (delegation) return "Delegate to " + delegation.child.agent + " · " + delegation.role;
  const scope = snapshot?.requested_scope;
  return scope ? readable(scope.action) + " " + scope.resource : fallback;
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
  byId("overview-workflows").replaceChildren(...runs.slice(0, 5).map((item) => workflowRow(item, false)));
  byId("overview-workflows-empty").hidden = Boolean(runs.length);
  const inbox = approvals.filter((item) => item.status === "pending").slice(0, 5).map((item) => {
    const row = make("div", undefined, "inbox-item");
    const title = make("div");
    title.append(make("strong", approvalTitle(item.snapshot, "Approval request")),
      make("small", "Expires " + date(item.expires)));
    row.append(title, stateText(item.snapshot?.tier || "pending"));
    return row;
  });
  byId("overview-approvals").replaceChildren(...(inbox.length ? inbox : [empty("No pending approvals.")]));
  byId("overview-approvals").setAttribute("aria-busy", "false");
  const feed = events.slice(0, 5).map((event) => {
    const row = make("li", undefined, "feed-item");
    const title = make("div");
    title.append(make("strong", readable(event.event)), make("small", date(event.at) + " · #" + event.seq));
    row.append(title, stateText(event.data.status || "recorded"));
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
  if (byId("workflow-watched-only").checked) query.set("watched", "1");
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

function showIdentityLifecycle() {
  const selected = byId("identity-state").value, now = Date.now();
  const ordered = workflowIdentities.slice().sort((left, right) => left.exp - right.exp);
  const rows = [];
  for (const identity of ordered) {
    let state, label;
    if (identity.revoked != null || identity.revocation_inherited) {
      state = "revoked";
      label = identity.revoked != null ? "Revoked directly" : "Revoked through ancestor";
    } else if (identity.exp <= now) {
      state = "expired";
      label = "Expired";
    } else if (identity.suspended || identity.suspension_inherited) {
      state = "suspended";
      label = identity.suspended ? "Suspended directly" : "Suspended through ancestor";
    } else if (identity.exp - now <= 300000) {
      state = "soon";
      label = "Expires soon";
    } else {
      state = "active";
      label = "Active";
    }
    if (!selected || selected === state) {
      const agent = make("div");
      agent.append(make("strong", identity.agent), make("small", identity.id));
      rows.push(cells(agent, label, date(identity.exp)));
    }
  }
  byId("identity-rows").replaceChildren(...rows);
  byId("identity-table").hidden = !rows.length;
  byId("identity-empty").hidden = Boolean(rows.length);
}

async function showChain() {
  const version = ++chainRequest;
  const [workflow, run] = selectedRun.split("/");
  const report = selectedRun ? await request("/api/workflow?" + new URLSearchParams({workflow, run})) : null;
  if (version !== chainRequest) return;
  const entries = report?.identities || [];
  const control = report?.control;
  if (workflowControl?.run !== run || workflowControl?.workflow !== workflow) {
    byId("workflow-note").value = "";
    byId("identity-state").value = "";
    byId("workflow-budget-reason").value = "";
  }
  workflowControl = control && {workflow, run, state: control.state, watched: report.watched};
  workflowIdentities = entries;
  byId("identity-lifecycle").hidden = !control;
  showIdentityLifecycle();
  byId("workflow-audit").href = auditFragment(new URLSearchParams({workflow, run}));
  byId("workflow-evidence").hidden = !control;
  byId("workflow-notes-panel").hidden = !control;
  byId("workflow-shortcuts").hidden = !control;
  byId("workflow-link-fallback").hidden = true;
  byId("watch-workflow").setAttribute("aria-pressed", String(Boolean(report?.watched)));
  byId("watch-workflow").textContent = report?.watched ? "Remove from watchlist" : "Watch workflow";
  byId("workflow").replaceChildren(...(selectedRun ? [new Option(workflow, selectedRun)] : []));
  byId("workflow-control").hidden = !control;
  byId("workflow-budget").hidden = !control;
  if (report) {
    const {used, limit} = report.budget;
    byId("workflow-budget-limit").value = limit ?? "";
    byId("workflow-budget-status").textContent = count.format(used) +
      (limit === null ? " successful calls · No limit" : " of " + count.format(limit) + " successful calls used");
  }
  byId("workflow-label").textContent = control ? workflow + " · " + run : "Select a workflow to inspect.";
  const workflowState = byId("workflow-state-text");
  workflowState.hidden = !control;
  workflowState.textContent = control ? readable(control.state) : "";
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
      if (entry.revoked) headline.append(stateText("revoked"));
      else if (entry.revocation_inherited) headline.append(stateText("ancestor_revoked"));
      else if (entry.exp <= Date.now()) headline.append(stateText("expired"));
      else if (entry.suspended) headline.append(stateText("suspended"));
      else if (entry.suspension_inherited) headline.append(stateText("ancestor_suspended"));
      if (entry.provenance_marked) headline.append(stateText("untrusted"));
      if (entry.revoked == null && !entry.revocation_inherited && entry.exp > Date.now()) {
        const manage = make("a", "Manage branch");
        manage.href = "#permissions?" + new URLSearchParams({identity: entry.id});
        manage.setAttribute("aria-label", "Manage permissions for " + entry.agent);
        headline.append(manage);
      }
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
  if (report?.operations_truncated) byId("workflow-decisions").append(empty("Showing the latest 200 decisions. Open the audit ledger for earlier events."));
  const notes = (report?.notes || []).map((entry) => {
    const row = make("li", undefined, "feed-item");
    const content = make("div");
    content.append(make("strong", entry.note), make("small", entry.operator + " · " + date(entry.at) + " · #" + entry.seq));
    row.append(content);
    return row;
  });
  if (!notes.length) notes.push(make("li", "No notes yet.", "empty panel-empty"));
  if (report?.notes_truncated) notes.push(make("li", "Showing the latest 100 notes. Open the audit ledger for earlier notes.", "empty panel-empty"));
  byId("workflow-notes").replaceChildren(...notes);
}

function updateApprovalSelection() {
  const selected = selectedApprovalIds.size;
  const reachedLimit = selected >= 20;
  byId("dismiss-selected-form").hidden = !selected;
  byId("selected-approval-count").textContent = selected + (selected === 1 ? " request selected" : " requests selected")
    + (reachedLimit ? " · Selection limit reached" : "");
  for (const checkbox of document.querySelectorAll(".approval-selection")) {
    checkbox.disabled = reachedLimit && !checkbox.checked;
  }
}

async function showApprovals(before) {
  const version = ++listVersions.approvals;
  const query = new URLSearchParams({limit: "30"});
  const status = byId("approval-status").value;
  if (status) query.set("status", status);
  for (const filter of ["workflow", "tier", "readiness", "due", "kind"]) {
    const value = byId("approval-" + filter).value.trim();
    if (value) query.set(filter, value);
  }
  if (before) query.set("before", before);
  const report = await request("/api/approvals?" + query);
  if (version !== listVersions.approvals) return;
  if (!before) {
    selectedApprovalIds.clear();
    byId("dismiss-selected-form").reset();
    byId("queue").replaceChildren();
  }
  for (const item of report.approvals) {
    const row = make("article", undefined, "approval");
    const head = make("div", undefined, "approval-head");
    const title = make("div");
    const delegation = item.snapshot?.delegation_request;
    title.append(make("strong", approvalTitle(item.snapshot, "Approval integrity needs review")),
      make("small", "Expires " + date(item.usable_until ?? item.expires) + " · " + (item.snapshot?.tier || "unverified") + " impact"));
    if (item.review_state === "scheduled") title.append(make("small", "Available from " + date(item.usable_from)));
    if (delegation) {
      title.append(make("small", delegation.granted_scopes.length + " granted scopes · Requested lifetime " +
        delegation.requested_ttl_ms / 1000 + " s"));
    }
    if (item.snapshot?.batch_items) {
      title.append(make("small", item.snapshot.batch_items.map(({scope}) => scope.action + " " + scope.resource).join(" · ")));
    }
    if (item.snapshot?.binding) {
      const {workflow, run} = item.snapshot.binding;
      const link = make("a", "Open workflow");
      link.href = workflowFragment(workflow, run);
      title.append(link);
    }
    head.append(title, stateText(item.status));
    row.append(head);
    const reviewNotes = {paused: "Workflow paused", locked: "Workspace locked", held: "Resource on hold", suspended: "Identity branch suspended",
      restricted: "Permission restricted for this branch", budget: "Insufficient workflow budget",
      stale: "A control changed. Request fresh approval."};
    if (reviewNotes[item.review_state]) row.append(make("small", reviewNotes[item.review_state]));
    if (item.snapshot?.step_up_rules?.length) row.append(make("small", "Scoped permission rules require this approval."));
    if (item.snapshot?.assessment?.rationale) row.append(make("small", item.snapshot.assessment.rationale));
    row.append(detail("Review approval context", item));
    if (item.status === "pending" && item.integrity === "verified") {
      const label = make("label", undefined, "checkbox");
      const checkbox = make("input", undefined, "approval-selection");
      checkbox.type = "checkbox";
      checkbox.setAttribute("aria-label", "Select " + approvalTitle(item.snapshot, "request") + " for dismissal");
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) selectedApprovalIds.add(item.id);
        else selectedApprovalIds.delete(item.id);
        updateApprovalSelection();
      });
      label.append(checkbox, document.createTextNode("Select for dismissal"));
      row.append(label);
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
      if (item.review_state === "ready") {
        const schedule = make("details");
        const form = make("form");
        const delayLabel = make("label", "Wait before activation (seconds)");
        const delay = make("input");
        delay.type = "number";
        delay.min = "0";
        delay.required = true;
        delay.value = "0";
        delayLabel.append(delay);
        const windowLabel = make("label", "Execution window (seconds, optional)");
        const windowLength = make("input");
        windowLength.type = "number";
        windowLength.min = "1";
        windowLabel.append(windowLength);
        const submit = make("button", "Schedule approval", "button primary");
        submit.type = "submit";
        form.append(delayLabel, windowLabel, submit);
        form.addEventListener("submit", (event) => {
          event.preventDefault();
          void act(submit, async () => {
            const result = await request("/api/approval", {
              id: item.id, decision: "approved", delay_ms: Number(delay.value) * 1000,
              ...(windowLength.value ? {execution_window_ms: Number(windowLength.value) * 1000} : {}),
            });
            message(result.constraint || "Approval scheduled.");
            await refresh();
          });
        });
        schedule.append(make("summary", "Set an execution window"), form);
        row.append(schedule);
      }
    }
    const close = {approved: ["withdraw", "Withdraw approval", "withdrawn"],
      pending: ["dismiss", "Dismiss request", "dismissed"]}[item.status];
    if (close && item.integrity === "verified") {
      const [action, title, outcome] = close;
      const panel = make("details");
      const form = make("form");
      const label = make("label", "Reason");
      const reason = make("input");
      reason.required = true;
      reason.maxLength = 500;
      label.append(reason);
      const submit = make("button", title, "button danger");
      submit.type = "submit";
      form.append(label, submit);
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        void act(submit, async () => {
          const result = await request("/api/approval/" + action, {approval_id: item.id, reason: reason.value.trim()});
          message(result.constraint || "Approval " + outcome + ".");
          if (result.status === outcome) await refresh();
        });
      });
      panel.append(make("summary", title), form);
      row.append(panel);
    }
    byId("queue").append(row);
  }
  if (!byId("queue").children.length) byId("queue").append(empty("No approvals match this view."));
  updateApprovalSelection();
  nextApproval = report.next_before;
  byId("older-approvals").hidden = !nextApproval;
}

function updatePermissionFields() {
  const mode = byId("permission-mode").value;
  const workspaceRule = mode === "step-up";
  const scoped = workspaceRule || mode === "restrict";
  byId("permission-identity-field").hidden = workspaceRule;
  byId("permission-identity").required = !workspaceRule;
  byId("permission-scope-fields").hidden = !scoped;
  byId("permission-target").required = scoped;
  byId("permission-role-field").hidden = !workspaceRule;
  const operation = byId("permission-operation");
  operation.options[0].disabled = workspaceRule;
  if (workspaceRule && operation.value === "both") operation.value = "execute";
}

async function showPermissions() {
  const version = ++permissionListRequest;
  const report = await request("/api/permission-controls");
  if (version !== permissionListRequest) return;
  byId("permission-identities").replaceChildren(...report.identity_choices.map((item) =>
    new Option(item.agent + " · " + item.workflow + " · " + item.role, item.id)));
  byId("permission-roles").replaceChildren(...report.roles.map((role) => new Option(role, role)));
  const active = byId("active-permission-controls");
  const groups = [
    ["identity_suspension", report.identity_suspensions],
    ["identity_restriction", report.identity_restrictions],
    ["step_up_rule", report.step_up_rules],
  ];
  active.replaceChildren();
  for (const [type, controls] of groups) {
    for (const control of controls) {
      const row = make("article", undefined, "permission-control");
      const title = type === "identity_suspension" ? "Identity branch suspended"
        : type === "step_up_rule" ? "Approval required" : control.resource ? "Branch permission restricted" : "Delegation frozen";
      row.append(make("h3", title));
      const context = [control.resource, control.resource && (control.action || "All actions"),
        control.subtree && "Includes child paths", control.operation && readable(control.operation),
        control.role && "Role " + control.role].filter(Boolean);
      if (context.length) row.append(make("p", context.join(" · ")));
      row.append(make("p", control.reason + " · " + (control.expires === null ? "Until released" : "Expires " + date(control.expires))));
      const links = make("div", undefined, "toolbar");
      if (control.identity_id) {
        const branch = make("a", "Open workflow");
        branch.href = workflowFragment(control.workflow, control.run);
        row.append(make("p", control.identity_id, "empty"));
        links.append(branch);
      }
      const audit = make("a", "Signed event");
      audit.href = auditFragment("", control.audit_sequence);
      links.append(audit);
      row.append(links);
      const details = make("details");
      const form = make("form");
      const label = make("label", "Reason for release");
      const reason = make("input");
      reason.required = true;
      reason.maxLength = 500;
      label.append(reason);
      const submit = make("button", "Release control", "button secondary");
      submit.type = "submit";
      form.append(label, submit);
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        void act(submit, async () => {
          const result = await request("/api/permissions/release", {
            control_type: type, control_id: control.control_id, reason: reason.value.trim()
          });
          message(result.constraint || "Permission control released.");
          if (result.status === "released" || result.code === "PERMISSION_CONTROL_INACTIVE") await showPermissions();
        });
      });
      details.append(make("summary", "Release control"), form);
      row.append(details);
      active.append(row);
    }
  }
  if (!active.children.length) active.append(empty("No active permission controls."));
}

function clearLaunchResult() {
  byId("agent-credential").value = "";
  byId("launch-binding").textContent = "";
  byId("launch-handoff").hidden = true;
  byId("launch-result").hidden = true;
}

function addLaunchScope(value) {
  const list = byId("launch-grant");
  if (list.children.length >= 64) return;
  const row = make("div", undefined, "launch-scope");
  const resourceLabel = make("label", "Resource");
  const resource = make("input");
  resource.className = "launch-scope-resource";
  resource.required = true;
  resource.maxLength = 400;
  resource.placeholder = "record:workspace/catalogue/item";
  resource.value = value?.resource ?? "";
  resourceLabel.append(resource);
  const actionLabel = make("label", "Action");
  const action = make("select", undefined, "launch-scope-action");
  for (const verb of ["read", "write", "delete", "execute"]) action.add(new Option(readable(verb), verb));
  action.value = value?.action ?? "read";
  actionLabel.append(action);
  const subtreeLabel = make("label", undefined, "checkbox");
  const subtree = make("input", undefined, "launch-scope-subtree");
  subtree.type = "checkbox";
  subtree.checked = Boolean(value?.subtree);
  subtreeLabel.append(subtree, document.createTextNode("Include child paths"));
  const boundLabel = make("label", "Maximum bytes (optional)");
  const bound = make("input", undefined, "launch-scope-bytes");
  bound.type = "number";
  bound.min = "1";
  bound.step = "1";
  bound.value = value?.max_bytes ?? "";
  boundLabel.append(bound);
  const remove = make("button", "Remove capability", "button secondary");
  remove.type = "button";
  remove.addEventListener("click", () => {
    row.remove();
    if (!list.children.length) addLaunchScope();
    byId("add-launch-scope").disabled = false;
    showLaunchSource();
  });
  row.append(resourceLabel, actionLabel, subtreeLabel, boundLabel, remove);
  list.append(row);
  byId("add-launch-scope").disabled = list.children.length >= 64;
}

function launchProfile() {
  const grant = Array.from(byId("launch-grant").children, (row) => {
    const bytes = row.querySelector(".launch-scope-bytes");
    const scope = {
      resource: row.querySelector(".launch-scope-resource").value.trim(),
      action: row.querySelector(".launch-scope-action").value,
      subtree: row.querySelector(".launch-scope-subtree").checked
    };
    if (bytes.value) scope.max_bytes = bytes.valueAsNumber;
    return scope;
  });
  return {workflow: byId("launch-workflow").value.trim(), agent: byId("launch-agent").value.trim(),
    role: byId("launch-role").value, ttl_ms: byId("launch-ttl").valueAsNumber, grant};
}

function profileKey(profile) {
  return JSON.stringify([profile.workflow, profile.agent, profile.role, profile.ttl_ms,
    profile.grant.map((scope) => [scope.resource, scope.action, Boolean(scope.subtree), scope.max_bytes ?? null])]);
}

function showLaunchSource() {
  const usesTemplate = loadedLaunchTemplate && profileKey(launchProfile()) === profileKey(loadedLaunchTemplate.profile);
  byId("launch-source").textContent = usesTemplate ? "Starts a fresh run from the saved template." : "Starts a run from the current settings.";
}

function selectLaunchTemplate(template) {
  loadedLaunchTemplate = template;
  byId("archive-launch-template").hidden = !template;
  byId("launch-template-name").value = template?.template_id ?? "";
  if (template) {
    const profile = template.profile;
    byId("launch-workflow").value = profile.workflow;
    byId("launch-agent").value = profile.agent;
    byId("launch-role").value = profile.role;
    byId("launch-ttl").value = profile.ttl_ms;
    byId("launch-grant").replaceChildren();
    profile.grant.forEach(addLaunchScope);
  }
  showLaunchSource();
}

async function loadLauncher(savedId) {
  const report = await request("/api/workflow/templates");
  launchTemplates = report.templates;
  const role = byId("launch-role");
  const requestedRole = role.value || "worker";
  role.replaceChildren(...report.roles.map((item) => new Option(item, item)));
  if (report.roles.includes(requestedRole)) role.value = requestedRole;
  const ttl = byId("launch-ttl");
  ttl.max = report.max_ttl_ms;
  if (!byId("launch-grant").children.length) {
    addLaunchScope();
    ttl.value = Math.min(60000, report.max_ttl_ms);
  }
  const select = byId("launch-template");
  select.replaceChildren(new Option("Custom workflow", ""), ...launchTemplates.map((item) =>
    new Option(item.template_id, item.template_id)));
  if (savedId) selectLaunchTemplate(launchTemplates.find((item) => item.template_id === savedId));
  const currentId = loadedLaunchTemplate?.template_id || "";
  select.value = launchTemplates.some((item) => item.template_id === currentId) ? currentId : "";
  showLaunchSource();
}

function showLaunchedWorkflow(result) {
  const identity = result.identity || result;
  byId("launch-summary").textContent = identity.workflow + " · Run " + identity.run +
    (result.token ? " · Credential expires " + date(identity.exp) : "");
  byId("open-launched-workflow").href = workflowFragment(identity.workflow, identity.run);
  byId("launch-result").hidden = false;
  byId("launch-handoff").hidden = !result.token;
  byId("agent-credential").value = result.token || "";
  if (result.token) {
    const {agent, instance, workflow, run, session_id} = identity;
    const binding = {agent, instance, workflow, run, session_id};
    if (identity.identity_policy) binding.runtime = identity.identity_policy.runtime;
    byId("launch-binding").textContent = pretty(binding);
  }
}

async function loadAudit(before) {
  const version = ++listVersions.audit;
  const scope = auditScope, sequence = auditSequence;
  const query = new URLSearchParams(scope);
  byId("audit-entry").hidden = !sequence;
  byId("audit-directory").hidden = Boolean(sequence);
  if (sequence) {
    byId("audit-entry-title").textContent = "Event #" + sequence;
    byId("audit-entry-time").textContent = "";
    byId("audit-entry-back").href = auditFragment(scope);
    const body = byId("audit-entry-payload");
    body.replaceChildren(empty("Loading audit event…"));
    try {
      const event = await request("/api/audit/event?" + new URLSearchParams({sequence}));
      if (version !== listVersions.audit) return;
      byId("audit-entry-title").textContent = "Event #" + sequence + " · " + readable(event.event);
      byId("audit-entry-time").textContent = date(event.at);
      body.replaceChildren(make("pre", pretty(event)));
    } catch (error) {
      if (version !== listVersions.audit) return;
      body.replaceChildren(empty(error.message));
      if (error.status !== 404) throw error;
    }
    return;
  }
  byId("audit-run-scope").hidden = !scope;
  byId("audit-run-label").textContent = scope ? query.get("workflow") + " · " + query.get("run") : "";
  query.set("limit", "30");
  for (const name of ["event", "status", "search", "operator"]) {
    const value = byId("audit-" + name).value.trim();
    if (value) query.set(name, value);
  }
  const from = byId("audit-since").value, through = byId("audit-until").value;
  if (from && through && from > through) throw new Error("From date must be on or before the through date.");
  if (from) query.set("since", new Date(from + "T00:00:00").getTime());
  if (through) {
    const nextDay = new Date(through + "T00:00:00");
    nextDay.setDate(nextDay.getDate() + 1);
    query.set("until", nextDay.getTime());
  }
  if (before) query.set("before", before);
  const report = await request("/api/audit?" + query);
  if (version !== listVersions.audit) return;
  if (!before) {
    auditEvents = [];
    byId("events").replaceChildren();
  }
  auditEvents.push(...report.events);
  byId("events").append(...report.events.map((entry) => {
    const link = make("a", "#" + entry.seq);
    link.href = auditFragment(scope, entry.seq);
    link.setAttribute("aria-label", "Open audit event " + entry.seq);
    return cells(link, date(entry.at), readable(entry.event), detail(readable(entry.data.code || entry.data.status), entry));
  }));
  nextAudit = report.next_before;
  byId("older-audit").hidden = !nextAudit;
  byId("audit-empty").hidden = Boolean(auditEvents.length);
  byId("export-audit").disabled = !auditEvents.length;
}

async function loadTelemetry() {
  const version = ++listVersions.telemetry;
  const window = byId("telemetry-window").value, compare = byId("telemetry-compare");
  compare.disabled = window === "all";
  if (compare.disabled) compare.checked = false;
  const query = new URLSearchParams({window});
  if (compare.checked) query.set("compare", "1");
  const report = await request("/api/telemetry?" + query);
  if (version === listVersions.telemetry) {
    const range = byId("telemetry-range");
    range.hidden = !report.previous;
    range.textContent = report.previous ? "Preceding period: " + date(report.previous.since) + " to " + date(report.previous.until) : "";
    showCharts(report.metrics, report.previous?.metrics);
  }
}

function showCharts(metrics, previous) {
  const titles = {decisions: "Policy decisions", tiers: "Risk tiers", scores: "Model risk scores", model: "Inference outcomes",
    latencies: "Approval latency", depths: "Delegation depth", inference_times: "Inference duration"};
  byId("charts").replaceChildren(...Object.entries(titles).map(([key, title]) => {
    const box = make("article", undefined, "card metric");
    box.append(make("h2", title));
    const current = metrics[key], preceding = previous?.[key];
    const labels = new Set([...Object.keys(current), ...Object.keys(preceding || {})]);
    const maximum = Math.max(1, ...Object.values(current));
    for (const label of labels) {
      const value = current[label] || 0;
      const row = make("div", undefined, "bar");
      const meter = make("meter");
      meter.min = 0;
      meter.max = maximum;
      meter.value = value;
      meter.setAttribute("aria-label", readable(label));
      row.append(make("span", readable(label)), make("strong", count.format(value)), meter);
      if (preceding) {
        const earlier = preceding[label] || 0, change = value - earlier;
        const difference = change > 0 ? "+" + count.format(change) : count.format(change);
        row.append(make("small", "Previous " + count.format(earlier) + " · Change " + difference, "metric-comparison"));
      }
      box.append(row);
    }
    if (!labels.size) box.append(make("p", "No recorded data", "empty"));
    return box;
  }));
}

function facts(id, entries) {
  byId(id).replaceChildren(...entries.flatMap(([label, value]) => [make("dt", label), make("dd", value)]));
}

async function loadRecords(after) {
  const version = ++recordRequests.directory;
  const query = new URLSearchParams({limit: "30"});
  if (!after) recordsSearch = byId("record-search").value.trim();
  if (recordsSearch) query.set("search", recordsSearch);
  if (after) query.set("after", after);
  const report = await request("/api/records?" + query);
  if (version !== recordRequests.directory) return;
  const list = byId("record-list");
  if (!after) list.replaceChildren();
  for (const item of report.records) {
    const link = make("a", item.resource);
    link.href = "#records?" + new URLSearchParams({target: item.resource});
    list.append(cells(link, item.deleted ? "Deleted" : "Present"));
  }
  nextRecord = report.next_after;
  byId("more-records").hidden = !nextRecord;
  byId("records-empty").hidden = Boolean(list.children.length);
}

async function loadRecordHistory(before) {
  const version = ++recordRequests.history;
  const panel = byId("record-history");
  const rows = byId("record-versions");
  const left = byId("record-compare-left"), right = byId("record-compare-right");
  if (!before) {
    ++recordRequests.content;
    ++recordRequests.comparison;
    currentRecord = viewedRecord = null;
    panel.hidden = true;
    byId("record-content").hidden = true;
    byId("record-restore-form").reset();
    byId("record-diff").replaceChildren();
    rows.replaceChildren();
    left.replaceChildren();
    right.replaceChildren();
  }
  if (!recordTarget) return;
  const query = new URLSearchParams({target: recordTarget});
  if (before) query.set("before", before);
  const report = await request("/api/record/history?" + query);
  if (version !== recordRequests.history) return;
  if (before && currentRecord?.revision !== report.current.revision) {
    message("The record changed. Review its latest version.");
    await loadRecordHistory();
    return;
  }
  currentRecord = report.current;
  const {revision, deleted, resource} = currentRecord;
  byId("record-history-title").textContent = resource;
  byId("record-history-summary").textContent = revision
    ? (deleted ? "Deleted" : "Present") + " · Current revision " + revision
    : "This pre-existing record will enter version history on its next successful write or delete.";
  for (const item of report.versions) {
    const open = make("button", "#" + item.revision, "table-link");
    open.type = "button";
    open.addEventListener("click", () => { void act(open, () => loadRecordContent(resource, item.revision)); });
    const audit = make("a", "Open event");
    audit.href = auditFragment("", item.revision);
    rows.append(cells(open, readable(item.action), date(item.at), audit));
    const label = "#" + item.revision + " · " + readable(item.action);
    left.add(new Option(label, item.revision));
    right.add(new Option(label, item.revision));
  }
  if (!before && left.options.length > 1) left.selectedIndex = 1;
  byId("record-compare-form").hidden = left.options.length < 2;
  nextRecordVersion = report.next_before;
  byId("more-record-versions").hidden = !nextRecordVersion;
  panel.hidden = false;
}

async function loadRecordContent(target, revision) {
  const version = ++recordRequests.content;
  const expected = currentRecord?.revision;
  viewedRecord = null;
  const restore = byId("record-restore-form");
  restore.hidden = true;
  const report = await request("/api/record/version?" + new URLSearchParams({target, revision}));
  if (version !== recordRequests.content || currentRecord?.revision !== expected) return;
  viewedRecord = {...report, expectedRevision: expected};
  byId("record-content-title").textContent = "Revision #" + revision;
  byId("record-content-digest").textContent = report.content_sha256 ? "Content fingerprint " + report.content_sha256 : "";
  byId("record-content-text").textContent = report.content ?? "";
  byId("record-content-text").hidden = report.deleted;
  byId("record-content-deleted").hidden = !report.deleted;
  byId("record-content").hidden = false;
  restore.reset();
  restore.hidden = report.deleted || revision === expected;
}

async function loadRecoveryList() {
  const version = ++recoveryListRequest;
  const report = await request("/api/recovery/plans");
  if (version !== recoveryListRequest) return;
  const select = byId("recent-recovery-plans");
  select.replaceChildren(new Option("Select a plan", ""), ...report.plans.map((plan) =>
    new Option(plan.reason + " · " + readable(plan.status), plan.plan_id)));
  if (report.plans.some((plan) => plan.plan_id === activeRecovery?.plan_id)) select.value = activeRecovery.plan_id;
}

async function inspectRecovery(planId) {
  const version = ++recoveryRequest;
  activeRecovery = null;
  byId("recovery-review").hidden = true;
  const plan = await request("/api/recovery/plan?" + new URLSearchParams({plan_id: planId}));
  if (version !== recoveryRequest) return;
  activeRecovery = plan;
  byId("recovery-plan-id").value = plan.plan_id;
  const select = byId("recent-recovery-plans");
  select.value = Array.from(select.options).some((option) => option.value === plan.plan_id) ? plan.plan_id : "";
  byId("recovery-review-title").textContent = "Plan " + plan.plan_id;
  const status = plan.status === "prepared" ? (plan.ready ? "Ready to apply" : "Blocked") : readable(plan.status);
  byId("recovery-review-status").textContent = status + " · " + plan.reason +
    (plan.status === "prepared" ? " · Expires " + date(plan.expires) : "");
  const links = byId("recovery-review-links");
  links.replaceChildren();
  for (const [label, sequence] of [["Signed plan", plan.audit_sequence], ["Source checkpoint", plan.checkpoint],
    [plan.status === "cancelled" ? "Signed cancellation" : "Signed receipt", plan.outcome?.audit_sequence]]) {
    if (!sequence) continue;
    const link = make("a", label);
    link.href = auditFragment("", sequence);
    links.append(link);
  }
  const checks = new Map((plan.checks || []).map((item) => [item.resource, item]));
  const receipts = new Map((plan.outcome?.results || []).map((item) => [item.resource, item]));
  const rows = plan.items.map((item) => {
    const link = make("a", item.resource);
    link.href = "#records?" + new URLSearchParams({target: item.resource});
    const check = checks.get(item.resource), receipt = receipts.get(item.resource);
    const result = receipt ? (receipt.changed ? "Restored as #" : "Unchanged at #") + receipt.revision
      : check ? check.constraint || (check.status === "ready" ? "Ready to restore" : "Already current") : readable(plan.status);
    return cells(link, "#" + item.source_revision, "#" + item.expected_revision, result);
  });
  byId("recovery-review-items").replaceChildren(...rows);
  byId("recovery-apply-form").reset();
  byId("recovery-apply-form").hidden = !plan.ready;
  byId("recovery-cancel-form").reset();
  byId("recovery-cancel").hidden = plan.status !== "prepared";
  byId("recovery-review").hidden = false;
}

function updatePreviewFields() {
  const verb = byId("preview-verb").value;
  byId("preview-byte-field").hidden = verb !== "read";
  byId("preview-bytes").disabled = verb !== "read";
  byId("preview-content-field").hidden = !["write", "execute"].includes(verb);
}

async function loadPreviewIdentities() {
  const version = ++previewVersion;
  const [workflow, run] = byId("preview-run").value.split("/");
  const select = byId("preview-identity"), previous = select.value;
  const button = byId("preview-submit");
  button.disabled = true;
  select.replaceChildren();
  if (!run) return;
  const report = await request("/api/workflow?" + new URLSearchParams({workflow, run}));
  if (version !== previewVersion) return;
  select.replaceChildren(...report.identities.map((identity) => new Option(
    identity.agent + " · " + identity.role + (identity.revoked || identity.revocation_inherited ? " · revoked" : identity.exp <= Date.now() ? " · expired" : ""),
    identity.id,
  )));
  if ([...select.options].some((option) => option.value === previous)) select.value = previous;
  button.disabled = !select.options.length;
}

async function loadPolicyLab() {
  const items = snapshot?.runs.map(({workflow, run}) => ({
    value: workflow + "/" + run, label: workflow + " · " + run.slice(0, 12),
  })) || [];
  if (selectedRun && !items.some(({value}) => value === selectedRun)) {
    const [workflow, run] = selectedRun.split("/");
    items.unshift({value: selectedRun, label: workflow + " · " + run.slice(0, 12)});
  }
  for (const [id, fallback] of [["preview-run", selectedRun || items[0]?.value], ["compare-baseline", items[0]?.value],
    ["compare-candidate", items[1]?.value]]) {
    const select = byId(id), previous = select.value;
    select.replaceChildren(...items.map(({label, value}) => new Option(label, value)));
    if (items.some(({value}) => value === previous)) select.value = previous;
    else if (fallback) select.value = fallback;
  }
  byId("compare-submit").disabled = items.length < 2;
  updatePreviewFields();
  await loadPreviewIdentities();
}

function showPreview(result) {
  const panel = byId("preview-result");
  panel.replaceChildren(stateText(result.status));
  if (result.constraint) {
    panel.append(make("p", result.constraint), make("p", result.remediation, "empty"));
  } else {
    const explanation = {
      approval_expected: result.step_up_rules?.length ? "Scoped permission rules require operator approval."
        : "Known policy requires operator approval.",
      model_review_needed: "Scope checks passed. A live request still needs a model assessment.",
      eligible: "Known checks passed. A live request still needs valid credentials and a fresh nonce.",
    };
    panel.append(make("p", explanation[result.status]),
      make("p", "Rule tier " + result.rule_tier + " · Minimum tier " + result.minimum_tier));
  }
  panel.append(detail("Evaluation details", result));
}

function showComparison(report) {
  const panel = byId("compare-result");
  const {baseline, candidate, scope_delta: delta} = report;
  const table = make("table"), body = make("tbody");
  table.setAttribute("aria-label", "Workflow comparison");
  const headings = make("tr"), header = make("thead");
  headings.append(...["Metric", baseline.workflow, candidate.workflow].map((name) => {
    const cell = make("th", name);
    cell.scope = "col";
    return cell;
  }));
  header.append(headings);
  body.append(cells("Run", baseline.run.slice(0, 12), candidate.run.slice(0, 12)));
  for (const [label, key] of [["State", "state"], ["Identities", "identities"], ["Revoked identities", "revoked"],
    ["Untrusted identities", "untrusted"], ["Effective capabilities", "capabilities"], ["Recent tool calls", "tool_calls"]]) {
    body.append(cells(label, baseline[key], candidate[key]));
  }
  table.append(header, body);
  const container = make("div", undefined, "table-wrap");
  container.append(table);
  const added = make("details"), removed = make("details");
  added.append(make("summary", "Added capabilities · " + delta.added.length), scopeList(delta.added));
  removed.append(make("summary", "Removed capabilities · " + delta.removed.length), scopeList(delta.removed));
  panel.replaceChildren(container, make("p", delta.unchanged + " unchanged capabilities"), added, removed,
    detail("Roles and recent decision counts", {
      baseline: {roles: baseline.roles, decisions: baseline.decisions, truncated: baseline.operations_truncated},
      candidate: {roles: candidate.roles, decisions: candidate.decisions, truncated: candidate.operations_truncated},
    }));
}

async function showRuntime() {
  const report = await request("/api/runtime");
  showResourceHolds(report.resource_holds);
  workspaceLockdown = report.lockdown.enabled;
  byId("lockdown-status").textContent = (workspaceLockdown ? "Workspace locked" : "Agent activity enabled") +
    (report.lockdown.reason ? " · " + report.lockdown.reason : "");
  const lockdownButton = byId("lockdown-submit");
  lockdownButton.textContent = workspaceLockdown ? "Resume agent activity" : "Lock workspace";
  lockdownButton.disabled = false;
  const model = report.model;
  const setup = report.setup;
  const setupMessage = {detected: "Ollama and the pinned model were found. Run a diagnostic to verify inference.",
    configured: "The local model is configured.", disabled: "This session is using conservative policy without model inference.",
    needs_setup: "The dashboard is available. Model-based assessments need a compatible Ollama installation and the pinned weights."};
  byId("setup-summary").textContent = setupMessage[setup.status];
  facts("setup-checks", setup.checks.map((check) => {
    const parts = [readable(check.status), check.version, check.origin, check.path].filter(Boolean);
    if (check.status === "missing" || check.status === "incompatible") parts.push("Required " + check.required);
    return [check.name, parts.join(" · ")];
  }));
  byId("rescan-model").hidden = !report.can_rescan;
  byId("model").textContent = model?.version || "No local model configured";
  byId("model-indicator").textContent = readable(model ? report.running ? "active" : "configured" : "unconfigured");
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
    ["Pending approvals per identity", policy.pending_approvals_per_identity],
    ["Pending approvals per run", policy.pending_approvals_per_run],
    ["Policy digest", policy.id],
  ]);
  byId("role-capabilities").replaceChildren(...Object.entries(policy.roles).map(([name, scopes]) => {
    const wrap = make("div");
    wrap.append(make("h3", name), scopeList(scopes));
    return wrap;
  }), detail("Blocked capability combinations", policy.blocked_combinations));
  byId("signing-keys").replaceChildren(...report.keys.map((key) => cells(make("code", key.id, "code"),
    stateText(key.retire_at == null ? "active" : key.retire_at > Date.now() ? "retiring" : "retired"),
    date(key.created), date(key.retire_at))));
  const probe = report.last_probe;
  if (probe) {
    const assessment = probe.data.assessment;
    byId("model-diagnostic").replaceChildren(stateText(probe.data.status),
      make("p", date(probe.at) + " · " + probe.data.elapsed_ms + " ms"),
      make("p", assessment.rationale || assessment.code), detail("Diagnostic details", assessment));
  } else {
    byId("model-diagnostic").textContent = "No diagnostic recorded.";
  }
}

function showResourceHolds(holds) {
  const panel = byId("active-holds");
  panel.replaceChildren();
  for (const hold of holds) {
    const section = make("article", undefined, "approval");
    const title = make("h3", hold.resource + (hold.subtree ? " and child paths" : ""));
    const terms = [hold.action || "All actions", hold.expires === null ? "Until released" : "Expires " + date(hold.expires)];
    const details = make("details");
    const form = make("form");
    const label = make("label", "Reason for releasing the hold");
    const reason = make("input");
    reason.required = true;
    reason.maxLength = 500;
    label.append(reason);
    const submit = make("button", "Release hold", "button secondary");
    submit.type = "submit";
    form.append(label, submit);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void act(submit, async () => {
        const result = await request("/api/resource-hold/release", {hold_id: hold.hold_id, reason: reason.value.trim()});
        message(result.constraint || "Resource hold released.");
        await showRuntime();
      });
    });
    details.append(make("summary", "Release hold"), form);
    section.append(title, make("p", terms.join(" · ")), make("p", hold.reason + " · " + hold.operator), details);
    panel.append(section);
  }
  if (!holds.length) panel.append(empty("No active resource holds."));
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
  summary.replaceChildren(stateText(result.status));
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
    if (view === "launch") await loadLauncher();
    if (view === "permissions") await showPermissions();
    if (view === "records") {
      const currentPlan = activeRecovery?.plan_id;
      await Promise.all([loadRecords(), loadRecordHistory(), loadRecoveryList(),
        currentPlan ? inspectRecovery(currentPlan) : Promise.resolve()]);
    }
    if (view === "approvals") await showApprovals();
    if (view === "audit") await loadAudit();
    if (view === "policy-lab") await loadPolicyLab();
    if (view === "telemetry") await loadTelemetry();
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
  connection("Syncing");
  let authenticating = credential;
  let data;
  try {
    try {
      data = await request("/api/overview");
    } catch (error) {
      const saved = savedAccess();
      if (credential !== authenticating) return;
      if (error.status !== 401 || !saved || saved === authenticating) throw error;
      credential = saved;
      authenticating = saved;
      data = await request("/api/overview");
    }
  } catch (error) {
    if (credential !== authenticating) return;
    connection("Needs attention");
    throw error;
  }
  if (credential !== authenticating) return;
  snapshot = data;
  byId("access-panel").hidden = true;
  rememberAccess(authenticating);
  showView(activeView || "overview");
  connection(snapshot.integrity.valid ? "Local online" : "Audit review");
  byId("operator").value = snapshot.operator?.id || "";
  byId("copy-operator").disabled = !snapshot.operator?.id;
  await loadView();
}

window.addEventListener("hashchange", () => {
  const next = location.hash.slice(1);
  if (credentialFormat.test(next)) {
    credential = next;
    history.replaceState(null, "", "/");
    showView("overview");
    void act(null, refresh);
    return;
  }
  if (next === "main") return;
  if (!credential || !byId("access-panel").hidden) return;
  const view = route(next);
  if (!view) return;
  showView(view, true);
  void act(null, loadView);
});
window.addEventListener("storage", (event) => {
  if (event.key !== accessStorageKey) return;
  if (event.newValue) {
    credential = event.newValue;
    void act(null, refresh);
  } else {
    credential = null;
    continuation = null;
    sessionStorage.removeItem(accessStorageKey);
    reportError(Object.assign(new Error("Signed out. Open your saved operator link to reconnect."), {status: 401}));
  }
});
window.addEventListener("resize", paintChart);
window.addEventListener("pagehide", () => {
  launchViewVersion++;
  clearLaunchResult();
});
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
byId("forget-access").addEventListener("click", () => {
  sessionStorage.removeItem(accessStorageKey);
  try {
    localStorage.removeItem(accessStorageKey);
  } catch {
    // Session storage is already cleared.
  }
  history.replaceState(null, "", "/");
  location.reload();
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
byId("workflow-note-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const field = byId("workflow-note"), note = field.value.trim();
  if (!workflowControl || !note) return;
  const {workflow, run} = workflowControl;
  if (selectedRun !== workflow + "/" + run) return;
  void act(event.submitter, async () => {
    const result = await request("/api/workflow/note", {workflow, run, note});
    message(result.constraint || "Note saved to the signed audit ledger.");
    if (result.status === "recorded" && selectedRun === workflow + "/" + run) field.value = "";
    await refresh();
  });
});
byId("workflow-evidence").addEventListener("click", (event) => {
  if (!workflowControl) return;
  const {workflow, run} = workflowControl;
  if (selectedRun !== workflow + "/" + run) return;
  void act(event.currentTarget, async () => {
    const evidence = await request("/api/workflow/evidence?" + new URLSearchParams({workflow, run}));
    saveJSON("aidfw-evidence-" + workflow + "-" + run + ".json", evidence);
    message("Downloaded signed workflow evidence.");
  });
});
byId("watch-workflow").addEventListener("click", (event) => {
  if (!workflowControl) return;
  const {workflow, run, watched} = workflowControl;
  if (selectedRun !== workflow + "/" + run) return;
  void act(event.currentTarget, async () => {
    const result = await request("/api/workflow/watch", {workflow, run, watched: !watched});
    message(result.constraint || (result.watched ? "Workflow added to your watchlist." : "Workflow removed from your watchlist."));
    await refresh();
  });
});
byId("copy-workflow-link").addEventListener("click", async () => {
  if (!workflowControl) return;
  const {workflow, run} = workflowControl;
  if (selectedRun !== workflow + "/" + run) return;
  const url = new URL(workflowFragment(workflow, run), location.origin + "/").href;
  try {
    await navigator.clipboard.writeText(url);
    message("Run link copied.");
  } catch {
    byId("workflow-link-fallback").hidden = false;
    const field = byId("workflow-link-value");
    field.value = url;
    field.select();
    message("Run link selected. Use your keyboard’s copy command.");
  }
});
byId("approval-status").addEventListener("change", () => { void act(null, () => showApprovals()); });
byId("dismiss-selected-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const approvalIds = [...selectedApprovalIds];
  if (!approvalIds.length) return;
  const reason = byId("dismiss-selected-reason").value.trim();
  void act(event.submitter, async () => {
    const result = await request("/api/approval/dismiss-bulk", {approval_ids: approvalIds, reason});
    message(result.constraint || "Dismissed " + result.approval_ids.length + " pending requests.");
    await refresh();
  });
});
byId("permission-mode").addEventListener("change", updatePermissionFields);
byId("add-launch-scope").addEventListener("click", () => {
  addLaunchScope();
  showLaunchSource();
});
byId("launch-form").addEventListener("input", showLaunchSource);
byId("launch-template").addEventListener("change", (event) => {
  selectLaunchTemplate(launchTemplates.find((item) => item.template_id === event.currentTarget.value));
});
byId("launch-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const profile = launchProfile();
  if (event.submitter?.id === "save-launch-template") {
    const name = byId("launch-template-name").value.trim();
    const revision = loadedLaunchTemplate?.template_id === name ? loadedLaunchTemplate.revision : 0;
    void act(event.submitter, async () => {
      if (!name) throw new Error("Enter a template name before saving.");
      const result = await request("/api/workflow/templates/save", {template_id: name, expected_revision: revision, profile});
      message(result.constraint || "Workflow template saved.");
      if (result.status === "saved") await loadLauncher(name);
    });
    return;
  }
  const template = loadedLaunchTemplate;
  const selection = template && profileKey(template.profile) === profileKey(profile)
    ? {template_id: template.template_id, revision: template.revision} : {profile};
  const identityPolicy = byId("launch-identity-policy").value.trim();
  if (identityPolicy) {
    try { selection.identity_policy = JSON.parse(identityPolicy); }
    catch {
      message("Enter a valid JSON identity policy.");
      return;
    }
  }
  const key = JSON.stringify(selection);
  if (launchAttempt?.key !== key) launchAttempt = {key, id: crypto.randomUUID()};
  const requestId = launchAttempt.id, version = launchViewVersion, operatorAccess = credential;
  clearLaunchResult();
  void act(event.submitter, async () => {
    const result = await request("/api/workflow/start", {...selection, request_id: requestId});
    if (launchAttempt?.id === requestId && (result.status === "issued" || result.code === "WORKFLOW_ALREADY_STARTED")) {
      launchAttempt = null;
    }
    if (activeView !== "launch" || version !== launchViewVersion || credential !== operatorAccess) return;
    message(result.constraint || "Workflow started.");
    if (result.status === "issued" || result.code === "WORKFLOW_ALREADY_STARTED") showLaunchedWorkflow(result);
  });
});
byId("archive-launch-template").addEventListener("click", (event) => {
  const template = loadedLaunchTemplate;
  if (!template) return;
  void act(event.currentTarget, async () => {
    const result = await request("/api/workflow/templates/archive", {
      template_id: template.template_id, expected_revision: template.revision
    });
    message(result.constraint || "Workflow template archived.");
    if (result.status === "archived") {
      selectLaunchTemplate();
      await loadLauncher();
    }
  });
});
byId("copy-agent-credential").addEventListener("click", async () => {
  const field = byId("agent-credential");
  if (!field.value) return;
  try {
    await navigator.clipboard.writeText(field.value);
    message("Agent credential copied.");
  } catch {
    field.select();
    message("Agent credential selected. Use your keyboard’s copy command.");
  }
});
byId("permission-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const mode = byId("permission-mode").value;
  const duration = byId("permission-minutes");
  const body = {reason: byId("permission-reason").value.trim(),
    duration_minutes: duration.value === "" ? null : duration.valueAsNumber};
  if (mode !== "step-up") body.identity_id = byId("permission-identity").value.trim();
  if (mode === "restrict" || mode === "step-up") {
    body.target = byId("permission-target").value.trim();
    body.verb = byId("permission-verb").value || null;
    body.subtree = byId("permission-subtree").checked;
    body.operation = byId("permission-operation").value;
  }
  if (mode === "step-up") body.role = byId("permission-role").value.trim() || null;
  if (mode === "freeze") body.operation = "delegate";
  void act(event.submitter, async () => {
    const path = mode === "freeze" ? "restrict" : mode;
    const result = await request("/api/permissions/" + path, body);
    message(result.constraint || "Permission control enabled.");
    if (result.status === "enabled") {
      byId("permission-reason").value = "";
      await showPermissions();
    }
  });
});
byId("record-search-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void act(event.submitter, () => loadRecords());
});
byId("more-records").addEventListener("click", (event) => {
  void act(event.currentTarget, () => loadRecords(nextRecord));
});
byId("more-record-versions").addEventListener("click", (event) => {
  void act(event.currentTarget, () => loadRecordHistory(nextRecordVersion));
});
byId("record-compare-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (!currentRecord) return;
  const version = ++recordRequests.comparison;
  const panel = byId("record-diff");
  const left = byId("record-compare-left").value, right = byId("record-compare-right").value;
  if (left === right) {
    panel.replaceChildren(empty("Select two different revisions."));
    return;
  }
  const query = new URLSearchParams({target: currentRecord.resource, left, right});
  void act(event.submitter, async () => {
    const report = await request("/api/record/compare?" + query);
    if (version !== recordRequests.comparison) return;
    const summary = report.left.deleted !== report.right.deleted
      ? "The record " + (report.right.deleted ? "was deleted" : "is present in the later revision") + "."
      : "";
    panel.replaceChildren();
    if (summary) panel.append(make("p", summary));
    panel.append(report.diff.length ? make("pre", report.diff.join("\n")) : empty("There are no text changes."));
  });
});
byId("record-restore-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (!currentRecord || !viewedRecord) return;
  const requestBody = {
    target: currentRecord.resource, expected_revision: viewedRecord.expectedRevision, revision: viewedRecord.revision,
    reason: byId("record-restore-reason").value.trim(), confirmation: byId("record-restore-confirm").value.trim()
  };
  void act(event.submitter, async () => {
    const result = await request("/api/record/restore", requestBody);
    message(result.constraint || (result.status === "restored" ? "Record restored as revision #" + result.revision + "." : "The record already has this content."));
    if (result.status === "restored" && currentRecord?.resource === result.resource) {
      await Promise.all([loadRecords(), loadRecordHistory()]);
    }
  });
});
byId("recovery-mode").addEventListener("change", () => {
  const checkpoint = byId("recovery-mode").value === "checkpoint";
  const number = byId("recovery-checkpoint");
  number.hidden = number.disabled = !checkpoint;
  number.required = checkpoint;
  byId("recovery-checkpoint-label").hidden = !checkpoint;
  byId("recovery-selection-label").textContent = checkpoint ? "One record resource per line"
    : "One record and revision per line, separated by a vertical bar";
  byId("recovery-selection").placeholder = checkpoint ? "record:workspace/catalogue/item" : "record:workspace/catalogue/item | 42";
});
byId("recovery-prepare-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const lines = byId("recovery-selection").value.split("\n").map((line) => line.trim()).filter(Boolean);
  const input = {
    reason: byId("recovery-reason").value.trim(),
    duration_minutes: byId("recovery-minutes").valueAsNumber
  };
  void act(event.submitter, async () => {
    if (byId("recovery-mode").value === "checkpoint") {
      input.checkpoint = byId("recovery-checkpoint").valueAsNumber;
      if (!Number.isSafeInteger(input.checkpoint)) throw new Error("Enter a valid signed audit sequence.");
      input.targets = lines;
    } else {
      input.items = lines.map((line) => {
        const [target, revision, extra] = line.split("|").map((part) => part.trim());
        const number = Number(revision);
        if (extra !== undefined || !target || !/^[1-9][0-9]*$/.test(revision) || !Number.isSafeInteger(number)) {
          throw new Error("Use one record and revision per line, separated by a vertical bar.");
        }
        return {target, revision: number};
      });
    }
    const result = await request("/api/recovery/prepare", input);
    message(result.constraint || "Recovery plan prepared.");
    if (result.status === "prepared") await Promise.all([loadRecoveryList(), inspectRecovery(result.plan_id)]);
  });
});
byId("recent-recovery-plans").addEventListener("change", (event) => {
  const selected = event.currentTarget.value;
  if (selected) void act(null, () => inspectRecovery(selected));
});
byId("recovery-inspect-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void act(event.submitter, () => inspectRecovery(byId("recovery-plan-id").value.trim()));
});
byId("recovery-apply-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (!activeRecovery?.ready) return;
  const plan = activeRecovery.plan_id;
  const confirmation = byId("recovery-confirm").value.trim();
  void act(event.submitter, async () => {
    const result = await request("/api/recovery/apply", {plan_id: plan, confirmation});
    const applied = ["applied", "already_applied"].includes(result.status);
    message(result.constraint || (applied ? "Recovery plan applied." : "Review the recovery outcome."));
    if (activeRecovery?.plan_id === plan) await inspectRecovery(plan);
    await loadRecoveryList();
    if (applied) await Promise.all([loadRecords(), loadRecordHistory()]);
  });
});
byId("recovery-cancel-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (activeRecovery?.status !== "prepared") return;
  const plan = activeRecovery.plan_id;
  const reason = byId("recovery-cancel-reason").value.trim();
  void act(event.submitter, async () => {
    const result = await request("/api/recovery/cancel", {plan_id: plan, reason});
    message(result.constraint || "Recovery plan cancelled.");
    if (activeRecovery?.plan_id === plan) await inspectRecovery(plan);
    await loadRecoveryList();
  });
});
byId("workflow-budget-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (!workflowControl) return;
  const {workflow, run} = workflowControl;
  if (selectedRun !== workflow + "/" + run) return;
  const amount = byId("workflow-budget-limit"), reason = byId("workflow-budget-reason");
  const limit = amount.value === "" ? null : amount.valueAsNumber;
  void act(event.submitter, async () => {
    const result = await request("/api/workflow/budget", {workflow, run, limit, reason: reason.value.trim()});
    message(result.constraint || "Tool call budget saved.");
    if (!result.constraint && selectedRun === workflow + "/" + run) {
      reason.value = "";
      await showChain();
    }
  });
});
byId("lockdown-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (workspaceLockdown === undefined) return;
  const reason = byId("lockdown-reason");
  void act(event.submitter, async () => {
    const result = await request("/api/workspace/lockdown", {enabled: !workspaceLockdown, reason: reason.value.trim()});
    message(result.constraint || (result.enabled ? "Workspace locked." : "Agent activity resumed."));
    if (!result.constraint) {
      reason.value = "";
      await showRuntime();
    }
  });
});
byId("resource-hold-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget, duration = byId("hold-minutes");
  const input = {
    target: byId("hold-target").value.trim(), verb: byId("hold-action").value || null,
    subtree: byId("hold-subtree").checked,
    duration_minutes: duration.value === "" ? null : duration.valueAsNumber,
    reason: byId("hold-reason").value.trim()
  };
  void act(event.submitter, async () => {
    const result = await request("/api/resource-hold", input);
    message(result.constraint || "Resource hold placed.");
    if (result.status === "held") {
      form.reset();
      await showRuntime();
    }
  });
});
byId("telemetry-window").addEventListener("change", () => { void act(null, loadTelemetry); });
byId("telemetry-compare").addEventListener("change", () => { void act(null, loadTelemetry); });
byId("identity-state").addEventListener("change", showIdentityLifecycle);
byId("identity-lifecycle").addEventListener("toggle", () => {
  if (byId("identity-lifecycle").open) showIdentityLifecycle();
});
byId("preview-verb").addEventListener("change", updatePreviewFields);
byId("preview-run").addEventListener("change", () => { void act(null, loadPreviewIdentities); });
byId("preview-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const [workflow, run] = byId("preview-run").value.split("/");
  const identity_id = byId("preview-identity").value;
  if (!run || !identity_id) return;
  const verb = byId("preview-verb").value;
  const params = {};
  if (verb === "read" && byId("preview-bytes").value) params.max_bytes = byId("preview-bytes").valueAsNumber;
  if (["write", "execute"].includes(verb)) params.text = byId("preview-content").value;
  void act(event.submitter, async () => {
    const result = await request("/api/policy/preview", {workflow, run, identity_id, verb, params,
      target: byId("preview-target").value.trim(), intent: byId("preview-intent").value.trim(),
      untrusted: byId("preview-untrusted").checked});
    showPreview(result);
  });
});
byId("compare-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const [left_workflow, left_run] = byId("compare-baseline").value.split("/");
  const [right_workflow, right_run] = byId("compare-candidate").value.split("/");
  if (left_workflow === right_workflow && left_run === right_run) {
    byId("compare-result").replaceChildren(empty("Select two different workflow runs."));
    return;
  }
  void act(event.submitter, async () => {
    const comparison = await request("/api/workflow/compare?" +
      new URLSearchParams({left_workflow, left_run, right_workflow, right_run}));
    showComparison(comparison);
  });
});
byId("policy-replay-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void act(event.submitter, async () => {
    let candidate;
    try { candidate = JSON.parse(byId("policy-replay-candidate").value); }
    catch { throw new Error("Enter a valid JSON candidate policy."); }
    const report = await request("/api/policy/replay", {candidate, limit: byId("policy-replay-limit").valueAsNumber});
    const result = byId("policy-replay-result");
    const summary = report.results.length ? report.changed + " changed requirements across " + report.results.length + " recorded decisions."
      : "No recorded execution decisions to compare.";
    result.replaceChildren(make("p", summary));
    for (const item of report.results) {
      if (item.historical_requirement === item.candidate_requirement) continue;
      const link = make("a", "Audit event #" + item.sequence);
      link.href = auditFragment("", item.sequence);
      const row = make("p", item.action + " " + item.resource + " · " + readable(item.historical_requirement) +
        " to " + readable(item.candidate_requirement) + " · ");
      row.append(link);
      result.append(row);
    }
  });
});
byId("approval-filter").addEventListener("submit", (event) => {
  event.preventDefault();
  void act(event.submitter, () => showApprovals());
});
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
byId("export-policy").addEventListener("click", (event) => {
  void act(event.currentTarget, async () => {
    const report = await request("/api/policy/export");
    saveJSON("aidfw-policy.json", report);
    message("Downloaded the active policy.");
  });
});
byId("evidence-file").addEventListener("change", () => { byId("evidence-result").hidden = true; });
byId("evidence-verify").addEventListener("submit", (event) => {
  event.preventDefault();
  const file = byId("evidence-file").files[0];
  if (!file) return;
  void act(event.submitter, async () => {
    const result = byId("evidence-result");
    result.hidden = false;
    result.textContent = "Verifying evidence…";
    try {
      if (file.size > 16 * 1024 * 1024) throw new Error("Choose a JSON file smaller than 16 MB.");
      const evidence = await file.text();
      if (file !== byId("evidence-file").files[0]) return;
      const report = await request("/api/workflow/evidence/verify", evidence, {encoded: true});
      if (file !== byId("evidence-file").files[0]) return;
      result.textContent = report.valid
        ? "Verified " + report.workflow + " · " + report.run + " · " + count.format(report.entries) + " audit entries"
        : "Verification failed · " + readable(report.code);
    } catch (error) {
      if (file !== byId("evidence-file").files[0]) return;
      result.textContent = error.message;
      if (error.status === 401) throw error;
    }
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
byId("rescan-model").addEventListener("click", (event) => {
  void act(event.currentTarget, async () => {
    byId("setup-summary").textContent = "Checking local setup…";
    try {
      const result = await request("/api/runtime/discover", {});
      message(result.status === "detected" ? "Local model found." : "Setup still needs attention.");
    } finally {
      await showRuntime();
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

showView(route(fragment) || "overview");
void act(null, refresh);
