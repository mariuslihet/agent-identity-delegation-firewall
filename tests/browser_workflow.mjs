import assert from "node:assert/strict";
import {readdir, readFile, writeFile} from "node:fs/promises";
import {join} from "node:path";

const [debugPort, dashboard, downloadPath, evidencePath, batchRequest] = process.argv.slice(2);
const target = (await (await fetch(`http://127.0.0.1:${debugPort}/json/list`)).json())
  .find((entry) => entry.type === "page");
assert.ok(target?.webSocketDebuggerUrl);
const socket = new WebSocket(target.webSocketDebuggerUrl);
const pending = new Map();
let sequence = 0;
const pause = (duration) => new Promise((resolve) => setTimeout(resolve, duration));

await new Promise((resolve, reject) => {
  socket.addEventListener("open", resolve, {once: true});
  socket.addEventListener("error", reject, {once: true});
});
socket.addEventListener("message", (event) => {
  const message = JSON.parse(event.data);
  const task = pending.get(message.id);
  if (!task) return;
  pending.delete(message.id);
  clearTimeout(task.timeout);
  if (message.error) task.reject(new Error(message.error.message));
  else task.resolve(message.result);
});

function command(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = ++sequence;
    const timeout = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`Timed out waiting for ${method}`));
    }, 5000);
    pending.set(id, {resolve, reject, timeout});
    socket.send(JSON.stringify({id, method, params}));
  });
}

async function evaluate(expression) {
  const result = await command("Runtime.evaluate", {expression, returnByValue: true});
  if (result.exceptionDetails) {
    throw new Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text);
  }
  return result.result.value;
}

async function until(expression) {
  const deadline = Date.now() + 12000;
  while (Date.now() < deadline) {
    if (await evaluate(expression)) return;
    await pause(80);
  }
  assert.fail(`Browser did not reach expected state: ${expression}`);
}

async function view(view) {
  await evaluate("location.hash = " + JSON.stringify(view));
  await until(`!document.getElementById(${JSON.stringify(view.split("?")[0])}).hidden`);
}

async function download(pattern) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    const downloaded = (await readdir(downloadPath)).find((file) => pattern.test(file));
    if (downloaded) return JSON.parse(await readFile(join(downloadPath, downloaded), "utf8"));
    await pause(80);
  }
  assert.fail("Dashboard did not save its download");
}

async function capture(width, height, file) {
  await command("Emulation.setDeviceMetricsOverride", {width, height, deviceScaleFactor: 1, mobile: false});
  await until(`window.innerWidth === ${width} && document.getElementById('activity-chart').width > 0`);
  assert.ok(await evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"));
  const image = await command("Page.captureScreenshot", {format: "png"});
  await writeFile(join(evidencePath, file), Buffer.from(image.data, "base64"));
}

async function submit(path, body, credential = dashboard.split("#")[1]) {
  const response = await fetch(new URL(path, dashboard), {
    method: "POST",
    headers: {Authorization: "Bearer " + credential, "Content-Type": "application/json"},
    body: JSON.stringify(body),
  });
  const result = await response.json();
  assert.ok(response.ok || response.status === 409, (result.code || "HTTP error") + " at " + path);
  return result;
}

async function commitRecordDraft(draft, approvalId) {
  const {token, ...action} = draft;
  const pending = approvalId ? {approval_id: approvalId}
    : await submit("/api/agent/execute", {...action, nonce: crypto.randomUUID()}, token);
  assert.ok(pending.approval_id);
  const decision = await submit("/api/approval", {id: pending.approval_id, decision: "approved"});
  assert.equal(decision.status, "approved");
  const result = await submit("/api/agent/execute", {
    ...action, nonce: crypto.randomUUID(), approval_id: pending.approval_id,
  }, token);
  assert.equal(result.status, "allowed");
  return result.created_record_revision;
}

try {
  await command("Browser.setDownloadBehavior", {behavior: "allow", downloadPath});
  await command("Page.navigate", {url: dashboard.split("#")[0]});
  await until("!document.getElementById('access-panel').hidden");
  await command("Page.navigate", {url: dashboard});
  await until("document.getElementById('integrity')?.textContent === 'Verified'");
  await evaluate("sessionStorage.removeItem('aidfw-operator')");
  await command("Page.reload");
  await until("document.getElementById('integrity')?.textContent === 'Verified'");
  const staleLink = dashboard.split("#")[0] + "#" + "x".repeat(43);
  await command("Page.navigate", {url: staleLink});
  await until("document.getElementById('connection').textContent.includes('Local online')");
  assert.equal(await evaluate("document.querySelector('.brand-mark, .tag, .kpi-icon, #nav-pending, .live-dot') === null"), true);
  assert.equal(await evaluate("/\\p{Extended_Pictographic}/u.test(document.body.textContent)"), false);
  assert.match(await evaluate("document.getElementById('activity-empty').textContent"), /No policy activity/);
  await view("scenarios");
  const started = await evaluate(`document.getElementById("case").value = "checksum";
    document.querySelector("#runner button[type=submit]").click();
    document.getElementById("scenario-state").textContent === "Local workflow running…" &&
      document.querySelector("#runner button[type=submit]").disabled`);
  assert.ok(started);
  await until("!document.getElementById('scenario-actions').hidden");
  await view("approvals");
  await until("document.querySelector('.approval button')?.textContent === 'Approve'");
  await evaluate(`document.getElementById("approval-workflow").value = "shipping";
    document.getElementById("approval-tier").value = "critical";
    document.getElementById("approval-filter").requestSubmit()`);
  await until("document.getElementById('queue').textContent.includes('No approvals match')");
  await evaluate(`document.getElementById("approval-tier").value = "high";
    document.getElementById("approval-readiness").value = "ready";
    document.getElementById("approval-due").value = "5";
    document.getElementById("approval-filter").requestSubmit()`);
  await until("document.querySelector('.approval button')?.textContent === 'Approve'");
  const operator = await evaluate("document.getElementById('operator').value");
  assert.match(operator, /^op-[a-f0-9]{16}$/);
  assert.equal(await evaluate("document.getElementById('operator').readOnly"), true);
  await evaluate(`(() => {
    const schedule = [...document.querySelectorAll(".approval details")]
      .find((detail) => detail.querySelector("summary")?.textContent === "Set an execution window");
    schedule.open = true;
    schedule.querySelectorAll("input")[1].value = "60";
    schedule.querySelector("form").requestSubmit();
  })()`);
  await until("document.getElementById('queue').textContent.includes('No approvals match')");
  await evaluate(`document.getElementById("approval-readiness").value = "";
    document.getElementById("approval-due").value = "";
    document.getElementById("approval-filter").requestSubmit()`);
  await until("document.querySelector('.approval .state-text')?.textContent === 'approved'");
  await view("scenarios");
  await evaluate("document.getElementById('resume').click()");
  await until("document.getElementById('status').textContent === 'Scenario result: allowed'");
  const output = JSON.parse(await evaluate("document.getElementById('scenario-output').textContent"));
  assert.match(output.execute.output.sha256, /^[a-f0-9]{64}$/);
  assert.equal(output.execute.tool_call.scope.resource, "tool:sha256");
  assert.ok(!JSON.stringify(output).includes('"token":'));
  await view("approvals");
  await until("document.querySelector('.approval .state-text')?.textContent === 'consumed'");
  await evaluate(`document.getElementById("approval-status").value = "consumed";
    document.getElementById("approval-status").dispatchEvent(new Event("change"))`);
  await view("workflows");
  await until("document.getElementById('workflow-decisions').textContent.includes('tool:sha256')");
  assert.equal(await evaluate("document.getElementById('chain').querySelectorAll('li').length"), 3);
  await evaluate(`document.getElementById("workflow-search").value = "missing-workflow";
    document.getElementById("workflow-filter").requestSubmit()`);
  await until("!document.getElementById('directory-empty').hidden");
  await evaluate(`document.getElementById("workflow-search").value = "shipping";
    document.getElementById("workflow-filter").requestSubmit()`);
  await until("document.querySelector('#directory .table-link')?.textContent === 'shipping'");
  await evaluate(`document.getElementById("control-reason").value = "Review the shipping manifest";
    document.getElementById("change-workflow-state").click()`);
  await until("document.getElementById('workflow-state').textContent.startsWith('paused')");
  assert.ok(await evaluate(`document.getElementById('workflow-state').textContent.includes(${JSON.stringify(operator)})`));
  await until("document.getElementById('change-workflow-state').disabled === false");
  await evaluate(`document.getElementById("control-reason").value = "Manifest review completed";
    document.getElementById("change-workflow-state").click()`);
  await until("document.getElementById('workflow-state').textContent.startsWith('active')");
  await evaluate(`document.getElementById("workflow-note").value = "Checked the manifest against the signed receipt";
    document.getElementById("workflow-note-form").requestSubmit()`);
  await until("document.getElementById('workflow-notes').textContent.includes('Checked the manifest')");
  await evaluate("document.getElementById('watch-workflow').click()");
  await until("document.getElementById('watch-workflow').getAttribute('aria-pressed') === 'true'");
  await view("workflows?watch=1");
  await until("document.getElementById('workflow-watched-only').checked && document.querySelectorAll('#directory tr').length === 1");
  await evaluate("document.querySelector('#directory .table-link').click()");
  const deepLink = await evaluate("location.hash");
  assert.match(deepLink, /^#workflows\?workflow=shipping&run=[a-f0-9-]+/);
  assert.ok(!deepLink.includes(dashboard.split("#")[1]));
  await evaluate("document.getElementById('workflow-evidence').click()");
  const evidence = await download(/^aidfw-evidence-shipping-[a-f0-9-]+\.json$/);
  assert.equal(evidence.payload.workflow.notes[0].operator, operator);
  assert.match(evidence.signature, /^[\w-]+$/);
  await evaluate("document.getElementById('workflow-audit').click()");
  await until("!document.getElementById('audit-run-scope').hidden && document.getElementById('events').textContent.includes('workflow note')");
  const noteSequence = evidence.payload.workflow.notes[0].seq;
  await evaluate(`Array.from(document.querySelectorAll('#events a')).find((link) => link.textContent === '#${noteSequence}').click()`);
  await until("document.getElementById('audit-entry-payload').textContent.includes('Checked the manifest')");
  assert.match(await evaluate("location.hash"), new RegExp("sequence=" + noteSequence + "$"));
  await command("Page.reload");
  await until("document.getElementById('audit-entry-payload').textContent.includes('Checked the manifest')");
  await evaluate("document.getElementById('audit-entry-back').click()");
  await until("!document.getElementById('audit-directory').hidden && !document.getElementById('audit-run-scope').hidden");
  await view("audit");
  await until("document.getElementById('events').children.length > 0");
  await evaluate(`document.getElementById("audit-event").value = "execute";
    document.getElementById("audit-status").value = "allowed";
    document.getElementById("audit-search").value = "shipping";
    document.getElementById("audit-filter").requestSubmit()`);
  await until("document.getElementById('events').children.length === 1");
  await evaluate("document.getElementById('export-audit').click()");
  const exported = await download(/^aidfw-audit-events\.json$/);
  assert.equal(exported.length, 1);
  assert.equal(exported[0].event, "execute");
  assert.match(exported[0].signature, /^[\w-]+$/);
  await evaluate(`document.getElementById("audit-until").value = "2001-01-01";
    document.getElementById("audit-filter").requestSubmit()`);
  await until("!document.getElementById('audit-empty').hidden");
  await evaluate("document.getElementById('save-checkpoint').click()");
  const checkpoint = await download(/^aidfw-checkpoint-\d+\.json$/);
  assert.equal(checkpoint.valid, true);
  assert.match(checkpoint.head, /^[a-f0-9]{64}$/);
  await view("telemetry");
  await until("document.querySelector('#charts .bar')");
  await evaluate(`window.previousChart = document.querySelector("#charts .metric");
    const period = document.getElementById("telemetry-window");
    period.value = "24h";
    period.dispatchEvent(new Event("change"))`);
  await until("document.querySelector('#charts .metric') !== window.previousChart");
  await evaluate("document.getElementById('telemetry-compare').click()");
  await until("document.querySelector('.metric-comparison')?.textContent.includes('Previous 0')");
  assert.equal(await evaluate("document.getElementById('telemetry-range').hidden"), false);
  await view("runtime");
  await until("document.getElementById('signing-keys').children.length === 1");
  assert.equal(await evaluate("document.getElementById('model-probe').disabled"), true);
  await evaluate("document.getElementById('export-policy').click()");
  const policy = await download(/^aidfw-policy\.json$/);
  assert.match(policy.policy_id, /^[a-f0-9]{64}$/);
  assert.ok(policy.policy.roles.operator);
  const evidenceFile = join(downloadPath, (await readdir(downloadPath)).find((file) => file.startsWith("aidfw-evidence-")));
  const {root} = await command("DOM.getDocument");
  const {nodeId} = await command("DOM.querySelector", {nodeId: root.nodeId, selector: "#evidence-file"});
  await command("DOM.setFileInputFiles", {nodeId, files: [evidenceFile]});
  await evaluate("document.getElementById('evidence-verify').requestSubmit()");
  await until("document.getElementById('evidence-result').textContent.startsWith('Verified shipping')");
  await evaluate(`document.getElementById("workspace-lockdown").open = true;
    document.getElementById("lockdown-reason").value = "Reconcile the shipping register";
    document.getElementById("lockdown-submit").click()`);
  await until("document.getElementById('lockdown-status').textContent.startsWith('Workspace locked') && !document.getElementById('lockdown-submit').disabled");
  await evaluate(`document.getElementById("lockdown-reason").value = "Shipping register reconciled";
    document.getElementById("lockdown-submit").click()`);
  await until("document.getElementById('lockdown-status').textContent.startsWith('Agent activity enabled')");
  await evaluate(`document.getElementById("resource-holds").open = true;
    document.getElementById("hold-target").value = "record:workspace/catalogue";
    document.getElementById("hold-action").value = "write";
    document.getElementById("hold-subtree").checked = true;
    document.getElementById("hold-minutes").value = "15";
    document.getElementById("hold-reason").value = "Verify catalogue intake";
    document.querySelector("#resource-hold-form button").click()`);
  await until("document.querySelector('#active-holds article')?.textContent.includes('catalogue and child paths')");
  await evaluate(`document.querySelector("#active-holds details").open = true;
    document.querySelector("#active-holds input").value = "Intake review complete";
    document.querySelector("#active-holds button").click()`);
  await until("document.getElementById('active-holds').textContent.includes('No active resource holds')");
  await view("workflows");
  await evaluate("sessionStorage.removeItem('aidfw-workflow')");
  await command("Page.navigate", {url: dashboard.split("#")[0] + deepLink});
  await command("Page.reload");
  await until("document.getElementById('workflow-label').textContent.includes('shipping')");
  await evaluate(`document.getElementById("workflow-budget").open = true;
    document.getElementById("workflow-budget-limit").value = "1";
    document.getElementById("workflow-budget-reason").value = "Limit each run to one checksum";
    document.querySelector("#workflow-budget-form button").click()`);
  await until("document.getElementById('workflow-budget-status').textContent === '1 of 1 successful calls used'");
  await until("!document.getElementById('revoke-identity').hidden");
  await evaluate(`document.getElementById("identity-lifecycle").open = true;
    document.getElementById("identity-state").value = "active";
    document.getElementById("identity-state").dispatchEvent(new Event("change"))`);
  await until("document.querySelectorAll('#identity-rows tr').length === 3");
  assert.equal(await evaluate(`(() => {
    const now = Date.now;
    const select = document.getElementById("identity-state");
    try {
      Date.now = () => now() + 6 * 60 * 1000;
      select.value = "soon";
      select.dispatchEvent(new Event("change"));
      return [...document.querySelectorAll("#identity-rows tr")].every((row) => row.cells[1].textContent === "Expires soon")
        && document.querySelectorAll("#identity-rows tr").length === 3;
    } finally { Date.now = now; }
  })()`), true);
  await evaluate(`document.getElementById("revoke-target").selectedIndex = 1;
    document.getElementById("revoke-reason").value = "Browser identity review complete";
    document.getElementById("revoke-confirm").checked = true;
    document.getElementById("revoke-identity").requestSubmit()`);
  await until("document.getElementById('chain').textContent.includes('revoked')");
  await evaluate(`document.getElementById("identity-state").value = "revoked";
    document.getElementById("identity-state").dispatchEvent(new Event("change"))`);
  await until("document.getElementById('identity-rows').textContent.includes('Revoked through ancestor')");
  assert.match(await evaluate("document.getElementById('identity-rows').textContent"), /Revoked directly/);
  await view("overview");
  await until("document.querySelector('#overview-workflows .table-link')?.textContent === 'shipping'");
  await capture(1440, 960, "dashboard-desktop.png");
  await capture(390, 844, "dashboard-mobile.png");
  await evaluate("document.querySelector('.brand').focus()");
  await command("Input.dispatchKeyEvent", {type: "keyDown", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9});
  await command("Input.dispatchKeyEvent", {type: "keyUp", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9});
  await until("document.activeElement.id === 'nav-toggle' && document.activeElement.matches(':focus-visible') && getComputedStyle(document.activeElement).outlineStyle !== 'none'");
  await evaluate("document.getElementById('nav-toggle').click()");
  await until("document.getElementById('nav-toggle').getAttribute('aria-expanded') === 'true'");
  await command("Network.enable");
  await command("Network.setBlockedURLs", {urls: ["*/api/workflows*"]});
  await view("workflows");
  await until("document.getElementById('status').textContent.includes('Refresh to retry')");
  await command("Network.setBlockedURLs", {urls: []});
  await evaluate("document.getElementById('refresh').click()");
  await until("document.querySelector('#directory .table-link')?.textContent === 'shipping'");
  await view("scenarios");
  await evaluate(`document.getElementById("case").value = "workflow-status";
    document.querySelector("#runner button[type=submit]").click()`);
  await until("document.getElementById('scenario-output').textContent.includes('survey')");
  await view("policy-lab");
  await until("document.getElementById('preview-identity').options.length === 3");
  await evaluate(`document.getElementById("preview-target").value = "endpoint:local/workflow/status";
    document.getElementById("preview-intent").value = "Check access to the workflow status";
    document.getElementById("preview-form").requestSubmit()`);
  await until("document.getElementById('preview-result').textContent.includes('approval expected')");
  await evaluate(`document.getElementById("preview-target").value = "record:workspace/private";
    document.getElementById("preview-form").requestSubmit()`);
  await until("document.getElementById('preview-result').textContent.includes('outside the identity')");
  await evaluate("document.getElementById('compare-form').requestSubmit()");
  await until("document.getElementById('compare-result').textContent.includes('Added capabilities')");
  assert.ok(await evaluate("document.querySelector('#compare-result table').textContent.includes('shipping')"));
  await view("approvals");
  await evaluate(`document.getElementById("approval-workflow").value = "survey";
    document.getElementById("approval-filter").requestSubmit()`);
  await until("document.querySelector('.approval button')?.textContent === 'Approve'");
  await evaluate("document.querySelector('.approval button').click()");
  await until("document.querySelector('.approval .state-text')?.textContent === 'approved'");
  await evaluate(`document.querySelector(".approval form").closest("details").open = true;
    document.querySelector(".approval form input").value = "Review the survey before granting access";
    document.querySelector(".approval form button").click()`);
  await until("document.querySelector('.approval .state-text')?.textContent === 'withdrawn'");
  await view("scenarios");
  await evaluate(`document.getElementById("case").value = "workflow-status";
    document.querySelector("#runner button[type=submit]").click()`);
  await until("!document.getElementById('scenario-actions').hidden && !document.querySelector('#runner button[type=submit]').disabled");
  await view("approvals");
  await until("document.querySelector('.approval .state-text')?.textContent === 'pending'");
  await evaluate(`(() => {
    const dismiss = [...document.querySelectorAll(".approval details")]
      .find((detail) => detail.querySelector("summary")?.textContent === "Dismiss request");
    dismiss.open = true;
    dismiss.querySelector("input").value = "The pending status request is no longer needed";
    dismiss.querySelector("form").requestSubmit();
  })()`);
  await until("document.querySelector('.approval .state-text')?.textContent === 'dismissed'");
  const archived = await submit("/api/scenario", {case: "archive", note: "Original reviewed catalogue text"});
  const draft = archived.continuation;
  const olderRevision = await commitRecordDraft(draft, archived.write.approval_id);
  const editedRevision = await commitRecordDraft({...draft, params: {text: "Second catalogue revision"}});
  const secondArchive = await submit("/api/scenario", {case: "archive", note: "Original text of the second record"});
  const secondDraft = secondArchive.continuation;
  const recoveryCheckpoint = await commitRecordDraft(secondDraft, secondArchive.write.approval_id);
  await view("records");
  const recordLink = "Array.from(document.querySelectorAll('#record-list a')).find((link) => link.textContent === " +
    JSON.stringify(draft.target) + ")";
  await until(recordLink);
  await evaluate(recordLink + ".click()");
  await until("document.querySelectorAll('#record-versions tr').length === 2");
  await evaluate("document.querySelector('#record-compare-form button').click()");
  await until("document.getElementById('record-diff').textContent.includes('-Original reviewed catalogue text')");
  assert.match(await evaluate("document.getElementById('record-diff').textContent"), /\+Second catalogue revision/);
  const olderButton = "Array.from(document.querySelectorAll('#record-versions button')).find((button) => button.textContent === '#" +
    olderRevision + "')";
  await evaluate(olderButton + ".click()");
  await until("!document.getElementById('record-restore-form').hidden");
  assert.match(await evaluate("document.getElementById('record-history-summary').textContent"), new RegExp(String(editedRevision)));
  const concurrentRevision = await commitRecordDraft({...draft, params: {text: "Change made after review"}});
  const restore = `document.getElementById("record-restore-confirm").value = ${JSON.stringify(draft.target)};
    document.getElementById("record-restore-reason").value = "Recover the reviewed catalogue text";
    document.querySelector("#record-restore-form button").click()`;
  await evaluate(restore);
  await until("document.getElementById('status').textContent.includes('The record changed since')");
  await evaluate("document.getElementById('refresh').click()");
  await until(`document.getElementById('record-history-summary').textContent.endsWith('${concurrentRevision}')
    && document.querySelectorAll('#record-versions tr').length === 3`);
  await evaluate(olderButton + ".click()");
  await until("!document.getElementById('record-restore-form').hidden");
  await evaluate(restore);
  await until("document.querySelector('#record-versions tr')?.textContent.includes('restore')");
  await evaluate("document.querySelector('#record-versions button').click()");
  await until("document.getElementById('record-content-text').textContent === 'Original reviewed catalogue text'");
  assert.ok(await evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"));
  await commitRecordDraft({...secondDraft, params: {text: "The second record was edited after the checkpoint"}});
  await evaluate(`document.getElementById("recovery-plans").open = true;
    const mode = document.getElementById("recovery-mode");
    mode.value = "checkpoint";
    mode.dispatchEvent(new Event("change"));
    document.getElementById("recovery-checkpoint").value = "${recoveryCheckpoint}";
    document.getElementById("recovery-selection").value = ${JSON.stringify(draft.target + "\n" + secondDraft.target)};
    document.getElementById("recovery-reason").value = "Restore both records to the catalogue checkpoint";
    document.querySelector("#recovery-prepare-form button").click()`);
  await until("document.getElementById('recovery-review-status').textContent.startsWith('Ready to apply')");
  assert.equal(await evaluate("document.querySelectorAll('#recovery-review-items tr').length"), 2);
  await evaluate(`document.getElementById("recovery-confirm").value = document.getElementById("recovery-plan-id").value;
    document.querySelector("#recovery-apply-form button").click()`);
  await until("document.querySelector('#recovery-review-links a:last-child')?.textContent === 'Signed receipt'");
  assert.equal(await evaluate("Array.from(document.querySelectorAll('#recovery-review-items tr')).filter((row) => row.textContent.includes('Restored as #')).length"), 2);
  await until("document.querySelectorAll('#record-versions tr').length === 5");
  await evaluate("document.querySelector('#record-versions button').click()");
  await until("document.getElementById('record-content-text').textContent === 'Second catalogue revision'");
  const archiveView = "workflows?" + new URLSearchParams({workflow: archived.workflow, run: archived.run});
  await view(archiveView);
  const manageBranch = "Array.from(document.querySelectorAll('#chain a')).find((link) => link.hash.endsWith(" +
    JSON.stringify("identity=" + archived.write.identity_id) + "))";
  await until(manageBranch);
  await evaluate(manageBranch + ".click()");
  await until("!document.getElementById('permissions').hidden");
  assert.equal(await evaluate("document.getElementById('permission-identity').value"), archived.write.identity_id);
  await evaluate(`document.getElementById("permission-reason").value = "Review the catalogue worker";
    document.querySelector("#permission-form button").click()`);
  await until("document.getElementById('active-permission-controls').textContent.includes('Identity branch suspended')");
  assert.ok(await evaluate("document.querySelector('#active-permission-controls a[href*=sequence]')?.hash"));
  await view(archiveView);
  await until("document.getElementById('chain').textContent.includes('suspended')");
  await evaluate(`document.getElementById("identity-lifecycle").open = true;
    document.getElementById("identity-state").value = "suspended";
    document.getElementById("identity-state").dispatchEvent(new Event("change"))`);
  assert.match(await evaluate("document.getElementById('identity-rows').textContent"), /Suspended directly/);
  await view("permissions");
  await until("document.querySelector('#active-permission-controls details')");
  await evaluate(`document.querySelector("#active-permission-controls details").open = true;
    document.querySelector("#active-permission-controls input").value = "Catalogue worker reviewed";
    document.querySelector("#active-permission-controls button").click()`);
  await until("document.getElementById('active-permission-controls').textContent.includes('No active permission controls')");
  await view(archiveView);
  await until("document.getElementById('chain').querySelectorAll('li').length === 3 && !document.getElementById('chain').textContent.includes('suspended')");
  await view("permissions");
  await evaluate(`const controlType = document.getElementById("permission-mode");
    controlType.value = "step-up";
    controlType.dispatchEvent(new Event("change"));
    document.getElementById("permission-operation").value = "delegate";
    document.getElementById("permission-target").value = ${JSON.stringify(draft.target)};
    document.getElementById("permission-verb").value = "read";
    document.getElementById("permission-role").value = "worker";
    document.getElementById("permission-reason").value = "Review catalogue delegation";
    document.querySelector("#permission-form button").click()`);
  await until("document.getElementById('active-permission-controls').textContent.includes('Review catalogue delegation')");
  const childRequest = {
    binding: draft.binding, child_agent: "assistant_cataloguer", child_instance: crypto.randomUUID(), role: "worker",
    grant: [{resource: draft.target, action: "read"}], ttl_ms: 30000,
  };
  const delegationPending = await submit("/api/agent/delegate", {...childRequest, nonce: crypto.randomUUID()}, draft.token);
  assert.equal(delegationPending.status, "approval_required");
  assert.ok(!delegationPending.token);
  await view("approvals");
  await evaluate(`document.getElementById("approval-workflow").value = "archive";
    document.getElementById("approval-kind").value = "delegate";
    document.getElementById("approval-status").value = "";
    document.getElementById("approval-filter").requestSubmit()`);
  await until("document.querySelector('.approval strong')?.textContent.includes('Delegate to assistant_cataloguer')");
  const freeze = await submit("/api/permissions/restrict", {
    identity_id: archived.write.identity_id, operation: "delegate", reason: "Freeze the catalogue branch",
  });
  assert.equal(freeze.status, "enabled");
  await evaluate("document.getElementById('refresh').click()");
  await until("document.querySelector('.approval')?.textContent.includes('Permission restricted for this branch')");
  assert.equal(await evaluate("Array.from(document.querySelectorAll('.approval button')).some((button) => button.textContent === 'Approve')"), false);
  const unfrozen = await submit("/api/permissions/release", {
    control_type: "identity_restriction", control_id: freeze.control_id, reason: "Catalogue branch reviewed",
  });
  assert.equal(unfrozen.status, "released");
  const freshDelegation = await submit("/api/agent/delegate", {...childRequest, nonce: crypto.randomUUID()}, draft.token);
  assert.notEqual(freshDelegation.approval_id, delegationPending.approval_id);
  await evaluate("document.getElementById('refresh').click()");
  await until("document.querySelector('.approval button')?.textContent === 'Approve'");
  await evaluate("document.querySelector('.approval button').click()");
  await until("document.querySelector('.approval .state-text')?.textContent === 'approved'");
  const delegated = await submit("/api/agent/delegate", {
    ...childRequest, nonce: crypto.randomUUID(), approval_id: freshDelegation.approval_id,
  }, draft.token);
  assert.equal(delegated.status, "issued");
  await evaluate("document.getElementById('refresh').click()");
  await until("document.querySelector('.approval .state-text')?.textContent === 'consumed'");
  const {token: batchToken, ...batch} = JSON.parse(await readFile(batchRequest, "utf8"));
  const pendingBatch = await submit("/api/agent/batch", {...batch, nonce: crypto.randomUUID()}, batchToken);
  assert.equal(pendingBatch.status, "approval_required");
  await evaluate(`document.getElementById("approval-workflow").value = "browser_batch";
    document.getElementById("approval-kind").value = "batch";
    document.getElementById("approval-filter").requestSubmit()`);
  await until("document.querySelector('.approval strong')?.textContent === 'Change 2 records'");
  await evaluate("document.querySelector('.approval button').click()");
  await until("document.querySelector('.approval .state-text')?.textContent === 'approved'");
  const appliedBatch = await submit("/api/agent/batch", {
    ...batch, nonce: crypto.randomUUID(), approval_id: pendingBatch.approval_id,
  }, batchToken);
  assert.equal(appliedBatch.status, "allowed");
  assert.equal(appliedBatch.changes.length, 2);
  await evaluate("document.getElementById('refresh').click()");
  await until("document.querySelector('.approval .state-text')?.textContent === 'consumed'");
  const pendingGroup = [];
  for (const suffix of ["first", "second"]) {
    const staged = await submit("/api/agent/batch", {
      ...batch, nonce: crypto.randomUUID(), intent: "Review the " + suffix + " later request",
    }, batchToken);
    assert.equal(staged.status, "approval_required");
    pendingGroup.push(staged.approval_id);
  }
  assert.notEqual(pendingGroup[0], pendingGroup[1]);
  await evaluate("document.getElementById('refresh').click()");
  await until("document.querySelectorAll('.approval-selection').length === 2");
  await evaluate(`document.querySelectorAll(".approval-selection").forEach((input) => input.click());
    document.getElementById("dismiss-selected-reason").value = "Consolidate the later batches";
    document.querySelector("#dismiss-selected-form button").click()`);
  await until("Array.from(document.querySelectorAll('.approval .state-text')).filter((item) => item.textContent === 'dismissed').length === 2");
  await view("launch");
  await until("document.getElementById('launch-role').options.length && document.querySelector('.launch-scope-resource')");
  await evaluate(`document.getElementById("launch-workflow").value = "browser_custom";
    document.getElementById("launch-agent").value = "template_reader";
    document.getElementById("launch-role").value = "worker";
    document.querySelector(".launch-scope-resource").value = "endpoint:local/workflow/status";
    document.getElementById("launch-template-name").value = "browser-reader";
    document.getElementById("save-launch-template").click()`);
  await until("document.getElementById('launch-template').value === 'browser-reader'");
  const runtime = Object.fromEntries(await Promise.all(["prompt", "model", "tools"].map(async (item) => {
    const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(item + "-browser-context"));
    return [item + "_sha256", Buffer.from(bytes).toString("hex")];
  })));
  const launchIdentityPolicy = {owner: "browser_operator", purpose: "Read this run", tier: "low", runtime, audiences: ["execute"]};
  await evaluate("document.getElementById('launch-identity-policy').value = " + JSON.stringify(JSON.stringify(launchIdentityPolicy)));
  await evaluate("document.getElementById('start-workflow').click()");
  await until("document.getElementById('agent-credential').value.length > 0");
  const firstBinding = JSON.parse(await evaluate("document.getElementById('launch-binding').textContent"));
  assert.deepEqual(firstBinding.runtime, runtime);
  const firstCredential = await evaluate("document.getElementById('agent-credential').value");
  const scopedRead = await submit("/api/agent/execute", {
    binding: firstBinding, nonce: crypto.randomUUID(), target: "endpoint:local/workflow/status",
    verb: "read", params: {}, intent: "Inspect the launched workflow",
  }, firstCredential);
  assert.equal(scopedRead.status, "approval_required");
  await evaluate("document.getElementById('start-workflow').click()");
  await until("document.getElementById('agent-credential').value.length > 0 && document.getElementById('launch-binding').textContent.includes('browser_custom')");
  const newBinding = JSON.parse(await evaluate("document.getElementById('launch-binding').textContent"));
  assert.notEqual(newBinding.run, firstBinding.run);
  await evaluate("document.getElementById('open-launched-workflow').click()");
  await until("document.getElementById('workflow-label').textContent.includes('browser_custom')");
  assert.equal(await evaluate("document.getElementById('agent-credential').value"), "");
  await view("policy-lab");
  await evaluate("document.querySelector('#policy-replay-form button').click()");
  await until("document.getElementById('policy-replay-result').textContent.includes('changed requirements across')");
  assert.ok(await evaluate("document.querySelector('#policy-replay-result a[href*=sequence]')?.hash"));
  await view("approvals");
  await evaluate("document.getElementById('forget-access').click()");
  await until("!document.getElementById('access-panel').hidden && !localStorage.getItem('aidfw-operator')");
  await command("Page.navigate", {url: dashboard});
  await until("document.getElementById('integrity')?.textContent === 'Verified'");
} finally {
  socket.close();
}
