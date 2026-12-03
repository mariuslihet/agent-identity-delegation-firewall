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
  await until(`!document.getElementById(${JSON.stringify(view)}).hidden`);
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
  const operator = await evaluate("document.getElementById('operator').value");
  assert.match(operator, /^op-[a-f0-9]{16}$/);
  assert.equal(await evaluate("document.getElementById('operator').readOnly"), true);
  await evaluate("document.querySelector('.approval button').click()");
  await until("document.querySelector('.approval .tag')?.textContent === 'approved'");
  await view("scenarios");
  await evaluate("document.getElementById('resume').click()");
  await until("document.getElementById('status').textContent === 'Scenario result: allowed'");
  const output = JSON.parse(await evaluate("document.getElementById('scenario-output').textContent"));
  assert.match(output.execute.output.sha256, /^[a-f0-9]{64}$/);
  assert.equal(output.execute.tool_call.scope.resource, "tool:sha256");
  assert.ok(!JSON.stringify(output).includes('"token":'));
  await view("approvals");
  await until("document.querySelector('.approval .tag')?.textContent === 'consumed'");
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
  await evaluate("document.getElementById('save-checkpoint').click()");
  const checkpoint = await download(/^aidfw-checkpoint-\d+\.json$/);
  assert.equal(checkpoint.valid, true);
  assert.match(checkpoint.head, /^[a-f0-9]{64}$/);
  await view("runtime");
  await until("document.getElementById('signing-keys').children.length === 1");
  assert.equal(await evaluate("document.getElementById('model-probe').disabled"), true);
  await view("workflows");
  await until("!document.getElementById('revoke-identity').hidden");
  await evaluate(`document.getElementById("revoke-target").selectedIndex = 2;
    document.getElementById("revoke-reason").value = "Browser identity review complete";
    document.getElementById("revoke-confirm").checked = true;
    document.getElementById("revoke-identity").requestSubmit()`);
  await until("document.getElementById('chain').textContent.includes('revoked')");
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
} finally {
  socket.close();
}
