import assert from "node:assert/strict";
import {readdir, readFile, writeFile} from "node:fs/promises";
import {join} from "node:path";

const [debugPort, dashboard, downloadPath, evidencePath] = process.argv.slice(2);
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
  await evaluate("document.querySelector('.approval button').click()");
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
  await view("workflows");
  await evaluate("sessionStorage.removeItem('aidfw-workflow')");
  await command("Page.navigate", {url: dashboard.split("#")[0] + deepLink});
  await command("Page.reload");
  await until("document.getElementById('workflow-label').textContent.includes('shipping')");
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
  await evaluate("document.getElementById('forget-access').click()");
  await until("!document.getElementById('access-panel').hidden && !localStorage.getItem('aidfw-operator')");
  await command("Page.navigate", {url: dashboard});
  await until("document.getElementById('integrity')?.textContent === 'Verified'");
} finally {
  socket.close();
}
