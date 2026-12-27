// Native Windows E2E uses WebView2 CDP and process-scoped dialog automation, with isolated debug data.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createServer } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

if (process.platform !== 'win32') throw new Error('This native smoke test requires Windows dialog controls.');
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const isolated = await mkdtemp(path.join(tmpdir(), 'threattrace-smoke-'));
const executable = path.join(root, 'target', 'debug', 'threattrace.exe');
const reservation = createServer();
await new Promise((resolve, reject) => { reservation.once('error', reject); reservation.listen(0, '127.0.0.1', resolve); });
const port = reservation.address().port;
await new Promise((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()));
const app = spawn(executable, [], { cwd: root, windowsHide: true, stdio: 'pipe', env: {
  ...process.env, THREATTRACE_DEV_DATA_DIR: path.join(isolated, 'data'), WEBVIEW2_USER_DATA_FOLDER: path.join(isolated, 'webview'),
  WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port} --remote-debugging-address=127.0.0.1`,
} });
let appOutput = '';
app.stdout.on('data', chunk => { appOutput += chunk; });
app.stderr.on('data', chunk => { appOutput += chunk; });
let startupError;
app.on('error', error => { startupError = error; });
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
async function waitFor(operation, description, timeout = 30_000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (startupError) throw startupError;
    if (app.exitCode !== null) throw new Error(`Desktop exited (${app.exitCode}): ${appOutput}`);
    try { const result = await operation(); if (result) return result; } catch (error) { if (Date.now() + 150 >= deadline) throw error; }
    await delay(100);
  }
  throw new Error(`Timed out: ${description}`);
}
let socket;
try {
  const target = await waitFor(async () => {
    const response = await fetch(`http://127.0.0.1:${port}/json/list`);
    return (await response.json()).find(item => item.type === 'page' && item.webSocketDebuggerUrl);
  }, 'WebView2 debugger');
  socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => { socket.addEventListener('open', resolve, { once: true }); socket.addEventListener('error', reject, { once: true }); });
  let sequence = 0;
  const pending = new Map();
  socket.addEventListener('message', event => {
    const message = JSON.parse(event.data);
    const request = pending.get(message.id);
    if (!request) return;
    pending.delete(message.id); clearTimeout(request.timer);
    if (message.error) request.reject(new Error(JSON.stringify(message.error))); else request.resolve(message.result);
  });
  function rpc(method, params = {}) {
    const id = ++sequence;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { pending.delete(id); reject(new Error(`CDP request timed out: ${method}`)); }, 20_000);
      pending.set(id, { resolve, reject, timer }); socket.send(JSON.stringify({ id, method, params }));
    });
  }
  async function evaluate(expression) {
    const result = await rpc('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
    return result.result.value;
  }
  const invoke = (command, args = {}) => evaluate(`window.__TAURI_INTERNALS__.invoke(${JSON.stringify(command)}, ${JSON.stringify(args)})`);
  const click = label => evaluate(`(() => { const button = [...document.querySelectorAll('button')].find(item => item.textContent.trim() === ${JSON.stringify(label)}); if (!button || button.disabled) return false; button.click(); return true; })()`);
  const bodyHas = text => evaluate(`document.body.innerText.includes(${JSON.stringify(text)})`);
  const navigate = route => evaluate(`document.querySelector(${JSON.stringify(`a[href="#${route}"]`)}).click()`);
  async function nativeDialog(title, filename, button) {
    try { await new Promise((resolve, reject) => {
      const helper = spawn('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(root, 'scripts', 'desktop-dialog.ps1'), '-DialogTitle', title, '-FilePath', filename, '-ButtonText', button, '-ThreatTraceProcessId', String(app.pid)], { windowsHide: true, stdio: 'pipe' });
      let output = ''; helper.stdout.on('data', chunk => { output += chunk; }); helper.stderr.on('data', chunk => { output += chunk; });
      helper.on('error', reject); helper.on('exit', code => code === 0 ? resolve() : reject(new Error(output)));
    }); } catch (error) { throw new Error(`${error.message}\nIsolated app state: ${await evaluate('document.body.innerText.slice(0,1800)')}`); }
  }
  await waitFor(() => evaluate('Boolean(window.__TAURI_INTERNALS__) && document.body.innerText.includes("ThreatTrace")'), 'desktop shell');
  assert.equal((await invoke('get_database_status')).healthy, true);
  assert.equal((await invoke('get_dashboard', { filter: { from: null, to: null, severity: [], source: null } })).totalEvents, 0);
  const backup = path.join(isolated, 'empty-workspace.ttbackup');
  await navigate('/settings');
  await waitFor(() => click('Create backup'), 'database backup button');
  await nativeDialog('Save database backup', backup, 'Save');
  await waitFor(() => bodyHas('Database backup saved.'), 'standalone backup');
  assert.ok((await stat(backup)).size > 0, 'backup must exist in the isolated test directory');
  assert.equal((await invoke('get_database_job')).status, 'completed');
  const settingsShot = await rpc('Page.captureScreenshot', { format: 'png' });
  await writeFile(path.join(root, 'target', 'desktop-settings.png'), Buffer.from(settingsShot.data, 'base64'));
  await navigate('/imports');
  await waitFor(() => click('Select files'), 'file selection button');
  await nativeDialog('Select security log files', path.join(root, 'test-data', 'sample-events.jsonl'), 'Open');
  await waitFor(() => click('Preview & map'), 'selected file review');
  await waitFor(() => bodyHas('Successful local sign-in'), 'real preview records');
  assert.equal(await bodyHas('Preview record errors'), false);
  assert.equal(await click('Queue import'), true);
  const job = await waitFor(async () => (await invoke('list_import_jobs')).find(item => ['completed', 'completed_with_errors', 'failed'].includes(item.status)), 'committed import');
  assert.equal(job.status, 'completed'); assert.equal(job.imported, 4);
  await navigate('/events');
  await waitFor(() => bodyHas('Event Explorer'), 'Event Explorer');
  await waitFor(() => evaluate('Boolean(document.querySelector(\'[aria-label="Search query"]\'))'), 'Event Explorer search input');
  await evaluate(`(() => { const input = document.querySelector('[aria-label="Search query"]'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, 'severity=high'); input.dispatchEvent(new Event('input', {bubbles:true})); })()`);
  await delay(150);
  assert.equal(await click('Search'), true);
  await waitFor(() => evaluate(`new URLSearchParams(location.hash.split('?')[1] ?? '').get('q') === 'severity=high' && document.querySelector('.count-badge')?.innerText.trim() === '1'`), 'filtered UI result count');
  await waitFor(() => bodyHas('powershell.exe -EncodedCommand'), 'searched event');
  const filtered = await invoke('query_events', { request: { query: 'severity=high', severity: [], source: null, from: null, to: null, cursor: null, limit: 100, direction: 'desc' } });
  assert.equal(filtered.total, 1); assert.equal(filtered.items[0].severity, 'high');
  assert.equal((await invoke('get_event', { id: filtered.items[0].id })).recordNumber, 3);
  await evaluate(`document.querySelector('table[aria-label="Security events"] tbody tr.selectable-row').click()`);
  await waitFor(() => bodyHas('Normalized fields and original source record.'), 'event detail panel');
  await waitFor(() => click('Raw source'), 'raw source tab');
  await waitFor(() => bodyHas('"process_id":4120'), 'original event content');
  await evaluate(`document.querySelector('[role="dialog"] button[aria-label="Close dialog"]').click()`);
  await click('Export CSV');
  const output = path.join(isolated, 'events.csv');
  await nativeDialog('Export matching events', output, 'Save');
  await waitFor(() => bodyHas('Exported 1 matching events.'), 'completed native CSV export');
  assert.match(await readFile(output, 'utf8'), /powershell\.exe -EncodedCommand/);
  await navigate('/dashboard');
  await waitFor(() => bodyHas('Recent events'), 'database-backed dashboard');
  assert.equal((await invoke('get_dashboard', { filter: { from: null, to: null, severity: [], source: null } })).totalEvents, 4);
  await delay(2400);
  const screenshot = await rpc('Page.captureScreenshot', { format: 'png' });
  await writeFile(path.join(root, 'target', 'desktop-smoke.png'), Buffer.from(screenshot.data, 'base64'));
  await navigate('/settings');
  await waitFor(() => click('Restore backup'), 'database restore button');
  await nativeDialog('Choose database backup', backup, 'Open');
  await waitFor(() => bodyHas('empty-workspace.ttbackup'), 'backup confirmation');
  assert.equal((await invoke('list_import_jobs')).length, 1);
  assert.equal(await click('Replace database'), true);
  await waitFor(() => bodyHas('Database restored.'), 'database replacement');
  assert.equal((await invoke('list_import_jobs')).length, 0);
  await navigate('/dashboard');
  await waitFor(() => bodyHas('Start with your first log file'), 'refreshed empty dashboard');
  await navigate('/imports');
  await waitFor(() => click('Select files'), 'XML file selection');
  await nativeDialog('Select security log files', path.join(root, 'test-data', 'sample-events.xml'), 'Open');
  await waitFor(() => click('Preview & map'), 'XML review');
  await waitFor(() => bodyHas('Local audit & review'), 'decoded XML fields');
  assert.equal(await bodyHas('Preview record errors'), false);
  assert.equal(await click('Queue import'), true);
  const xmlJob = await waitFor(async () => (await invoke('list_import_jobs')).find(item => item.format === 'xml' && item.finishedAt), 'committed XML');
  assert.equal(xmlJob.status, 'completed'); assert.equal(xmlJob.imported, 2);
  const xmlEvent = await invoke('get_event', { id: 1 });
  assert.equal(xmlEvent.host, 'demo-host');
  assert.equal(xmlEvent.severity, 'medium');
  assert.match(xmlEvent.raw, /Local audit &amp; review/);
  console.log(JSON.stringify({ status: 'passed', platform: 'Windows/WebView2', imported: 4, searchMatches: 1, exported: 1, xmlImportedAfterRestore: 2, isolatedData: isolated, checks: ['native launch', 'empty persisted dashboard', 'native backup save', 'file picker', 'preview', 'field mapping queue', 'batch commit', 'event search', 'raw provenance', 'native CSV save', 'populated dashboard', 'confirmed restore', 'refreshed dashboard', 'XML preview, import and provenance'] }, null, 2));
} finally {
  socket?.close();
  app.kill();
}
