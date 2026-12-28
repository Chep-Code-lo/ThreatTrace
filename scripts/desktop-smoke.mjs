// Native Windows E2E uses WebView2 CDP and process-scoped dialog automation, with isolated debug data.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, mkdtemp, readFile, rename, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createServer } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

if (process.platform !== 'win32') throw new Error('This native smoke test requires Windows dialog controls.');
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const executable = path.join(root, 'target', 'debug', 'threattrace.exe');
const mode = process.argv[2] ?? '--smoke';
const dialogs = process.argv[3] ?? '16';
const dialogControl = mode === '--profile-dialogs' || mode === '--profile-dialog-host';
assert.ok(dialogControl
  ? process.argv.length <= 4 && /^(16|32|48|64|80|96)$/.test(dialogs)
  : ['--smoke', '--gallery', '--profile', '--soak', '--soak-workspace'].includes(mode) && process.argv.length <= 3,
  'Expected --smoke, --gallery, --profile, --soak, --soak-workspace, --profile-dialogs or --profile-dialog-host [16|32|48|64|80|96]');
const isolated = await mkdtemp(path.join(tmpdir(), 'threattrace-smoke-'));
const soaking = mode.startsWith('--soak');
const reservation = createServer();
await new Promise((resolve, reject) => { reservation.once('error', reject); reservation.listen(0, '127.0.0.1', resolve); });
const port = reservation.address().port;
await new Promise((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()));
const launchedAt = performance.now();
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
async function fileSha256(filename) {
  const hash = createHash('sha256');
  for await (const bytes of createReadStream(filename)) hash.update(bytes);
  return hash.digest('hex');
}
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
  let idleRequests = null;
  socket.addEventListener('message', event => {
    const message = JSON.parse(event.data);
    if (idleRequests && message.method === 'Network.requestWillBeSent') {
      const {hostname, pathname} = new URL(message.params.request.url);
      if (hostname === 'ipc.localhost' && message.params.request.method === 'POST' && /^\/[a-z_]+$/.test(pathname)) {
        const name = pathname.slice(1);
        idleRequests[name] = (idleRequests[name] ?? 0) + 1;
      }
    }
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
  async function observeIdle(ms) {
    // Count only IPC command names during an idle window. Verify visibility
    // with a control call before starting the counter. Never retain payloads.
    await rpc('Network.enable', { maxPostDataSize: 0, maxTotalBufferSize: 65536 });
    try {
      idleRequests = Object.create(null);
      await invoke('get_database_status');
      const observable = !!idleRequests.get_database_status;
      idleRequests = Object.create(null);
      await delay(ms);
      return { ms, observable, calls: observable ? idleRequests : null };
    } finally {
      idleRequests = null;
      await rpc('Network.disable');
    }
  }
  async function nativeDialog(title, filename, button) {
    try { await new Promise((resolve, reject) => {
      const helper = spawn('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(root, 'scripts', 'desktop-dialog.ps1'), '-DialogTitle', title, '-FilePath', filename, '-ButtonText', button, '-ThreatTraceProcessId', String(app.pid)], { windowsHide: true, stdio: 'pipe' });
      let output = ''; helper.stdout.on('data', chunk => { output += chunk; }); helper.stderr.on('data', chunk => { output += chunk; });
      helper.on('error', reject); helper.on('exit', code => code === 0 ? resolve() : reject(new Error(output)));
    }); } catch (error) { throw new Error(`${error.message}\nIsolated app state: ${await evaluate('document.body.innerText.slice(0,1800)')}`); }
  }
  await waitFor(() => evaluate('Boolean(window.__TAURI_INTERNALS__) && document.body.innerText.includes("ThreatTrace")'), 'desktop shell');
  assert.ok((await stat(path.join(isolated, 'data', 'threattrace.db'))).isFile(), 'debug data override required');
  assert.equal((await invoke('get_database_status')).healthy, true);
  assert.equal((await invoke('get_dashboard', { filter: { from: null, to: null, severity: [], source: null } })).totalEvents, 0);
  const debugStartupMs = Math.round(performance.now() - launchedAt);
  if (dialogControl) {
    const { profileDialogs } = await import('./desktop-profile.mjs');
    await profileDialogs({ app, isolated, rpc, nativeDialog, invoke, observeIdle,
      count: Number(dialogs), hostOnly: mode === '--profile-dialog-host' });
  } else if (mode === '--profile') {
    const { profileDesktop } = await import('./desktop-profile.mjs');
    await profileDesktop({ app, isolated, debugStartupMs, rpc, evaluate, navigate, click, nativeDialog, waitFor, bodyHas, invoke });
  } else {
  const soak = soaking ? await import('./desktop-profile.mjs') : null;
  const gallery = mode === '--gallery' ? await (await import('./desktop-gallery.mjs')).createGallery({
    root, rpc, evaluate, navigate, click, nativeDialog, waitFor, bodyHas, invoke,
  }) : null;
  const initialMemory = await soak?.sampleMemory(app, rpc, 'empty dashboard');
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
  await gallery?.capture('import-preview');
  if (gallery) {
    await evaluate("document.querySelector('[role=dialog] .import-options').scrollIntoView({block:'end'})");
    await gallery.capture('import-mapping');
  }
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
  await gallery?.capture('event-search');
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
  await waitFor(() => bodyHas('Exported 1 matching event.'), 'completed native CSV export');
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
  const evtxFile = path.join(root, 'test-data', 'sample-events.evtx');
  const binary = await readFile(evtxFile);
  const sha = createHash('sha256').update(binary).digest('hex');
  for (let pass = 0; pass < 2; pass++) {
    await waitFor(() => click('Select files'), 'EVTX native file selection');
    await nativeDialog('Select security log files', evtxFile, 'Open');
    await waitFor(() => click('Preview & map'), 'EVTX review');
    await waitFor(() => bodyHas('9007199254740993'), 'EVTX preview with exact record ID');
    if (pass === 1) {
      await evaluate(`(() => { const select = document.querySelector('#import-format'); select.value='evtx'; select.dispatchEvent(new Event('change', {bubbles:true})); })()`);
      await waitFor(() => bodyHas('ThreatTrace-Demo'), 'explicit EVTX preview');
      await gallery?.capture('evtx-preview');
    }
    assert.equal(await bodyHas('Preview record errors'), false);
    await waitFor(() => click('Queue import'), 'queue EVTX');
    const jobs = await waitFor(async () => {
      const done = (await invoke('list_import_jobs')).filter(j => j.format === 'evtx' && j.finishedAt);
      return done.length === pass + 1 && done;
    }, 'EVTX import history');
    assert.equal(jobs[0].status, 'completed');
    assert.equal(jobs[0].sourceSha256, sha);
    assert.equal(jobs[0].imported, pass ? 0 : 7);
    assert.equal(jobs[0].duplicates, pass ? 7 : 0);
  }
  const evtxPage = await invoke('query_events', { request: { source: 'ThreatTrace-Demo', direction: 'asc' } });
  assert.equal(evtxPage.total, 7);
  if (gallery) {
    await waitFor(() => evaluate("document.querySelectorAll('table[aria-label=\"Import history\"] .status-completed').length === 3"), 'three completed import history rows');
    await gallery.capture('imports');
    await navigate('/dashboard');
    await waitFor(() => bodyHas('Synthetic audit'), 'recent EVTX records');
    await gallery.capture('dashboard-evtx');
    await navigate('/events');
    await waitFor(() => bodyHas('Synthetic -EncodedCommand indicator'), 'unfiltered EVTX records');
    await gallery.capture('events-evtx');
  }
  const evtx = await invoke('get_event', { id: evtxPage.items[0].id });
  assert.equal(evtx.fields.EventRecordID, '9007199254740993');
  assert.equal(evtx.fields.EventID, '4104');
  assert.equal(evtx.evtx.sourceSha256, sha);
  assert.equal(evtx.evtx.frameHex, binary.subarray(4608, 4608 + binary.readUInt32LE(4612)).toString('hex').toUpperCase());
  await evaluate(`location.hash='#/events?id=${evtx.id}'`);
  await waitFor(() => bodyHas(sha), 'Explorer source hash');
  if (gallery) {
    await gallery.capture('event-overview');
    await waitFor(() => click('Fields'), 'decoded EVTX fields');
    await waitFor(() => bodyHas('9007199254740993'), 'exact Windows record number');
    await gallery.capture('event-fields');
  }
  await waitFor(() => click('Rendered XML'), 'rendered event XML');
  await waitFor(() => bodyHas('<EventRecordID>9007199254740993</EventRecordID>'), 'rendered Windows event');
  await gallery?.capture('event-xml');
  await waitFor(() => click('Binary frame'), 'original EVTX frame');
  await waitFor(() => bodyHas(evtx.evtx.frameHex.slice(0,32)), 'original hex frame');
  const evtxShot = await rpc('Page.captureScreenshot', { format: 'png' });
  await writeFile(path.join(root, 'target', 'desktop-evtx.png'), Buffer.from(evtxShot.data, 'base64'));
  assert.equal((await invoke('get_event', { id: 1 })).raw, xmlEvent.raw);
  await evaluate(`document.querySelector('[role="dialog"] button[aria-label="Close dialog"]').click()`);
  await navigate('/detection');
  await waitFor(() => bodyHas('Encoded command indicator'), 'deterministic EVTX alert list');
  const detection = await invoke('detection_overview');
  assert.equal(detection.totalAlerts, 2);
  const alerts = await invoke('query_alerts', { request: { severity: 'high', status: 'new', limit: 25 } });
  assert.equal(alerts.total, 2);
  const alert = alerts.items[0];
  await gallery?.capture('detections');
  await evaluate(`document.querySelector('table[aria-label="Detection alerts"] tbody tr.selectable-row').click()`);
  await waitFor(() => bodyHas('Review status'), 'review an alert');
  await gallery?.capture('alert-review');
  await evaluate(`(() => { const select = document.querySelector('[role="dialog"] select'); select.value='triage'; select.dispatchEvent(new Event('change', {bubbles:true})); })()`);
  await waitFor(() => click('Save review'), 'save analyst decision');
  await waitFor(async () => (await invoke('get_alert', {id:alert.id})).alert.status === 'triage', 'persisted alert review');
  await waitFor(() => click('Detection rules'), 'inspect rules');
  await waitFor(() => bodyHas('Encoded command indicator'), 'rule list');
  await evaluate(`[...document.querySelectorAll('table[aria-label="Detection rules"] tbody tr.selectable-row')].find(r=>r.textContent.includes('Encoded command indicator')).click()`);
  await waitFor(() => bodyHas('Version history'), 'versioned rule history');
  await gallery?.capture('rule-history');
  await waitFor(() => click('Disable rule'), 'disable versioned rule');
  await waitFor(async () => (await invoke('rule_versions',{id:alert.ruleId,cursor:null})).items[0]?.definition.version === 2, 'next disabled rule version');
  assert.equal((await invoke('get_alert', {id:alert.id})).rule.version, 1);
  await waitFor(() => click('Alerts'), 'return to alerts');
  await waitFor(() => click('Scan all events'), 'reanalysis');
  const scan = await waitFor(async () => {const result=await invoke('analysis_status'); return result?.finishedAt && result;},'completed reanalysis');
  assert.equal(scan.status, 'completed'); assert.equal(scan.processed, 9);
  assert.equal((await invoke('detection_overview')).totalAlerts, detection.totalAlerts);
  await waitFor(() => bodyHas('Last scan · completed'), 'analysis UI progress');
  await delay(300);
  const detectionShot = await rpc('Page.captureScreenshot', { format: 'png' });
  await writeFile(path.join(root, 'target', 'desktop-detection.png'), Buffer.from(detectionShot.data, 'base64'));
  const indicatorFile = path.join(isolated,'indicators.json');
  const linked = (await invoke('get_alert',{id:alert.id})).iocs;
  assert.ok(linked.length>0);
  await navigate('/indicators');
  await waitFor(() => bodyHas('matching indicators'), 'indicator list');
  const before = await invoke('ioc_overview');
  assert.ok(before.total>0);
  await evaluate(`location.hash='#/indicators?id=${linked[0].id}'`);
  await waitFor(() => bodyHas('Local verdict'), 'indicator assessment');
  const detail = await invoke('get_ioc',{id:linked[0].id});
  assert.ok(detail.events.some(e=>e.id===alert.eventId));
  assert.ok(detail.alerts.some(a=>a.id===alert.id));
  await evaluate(`(() => {const select=document.querySelector('[role="dialog"] select'); select.value="suspicious"; select.dispatchEvent(new Event('change',{bubbles:true})); document.querySelector('#watch-indicator').click();})()`);
  await waitFor(() => click('Save indicator'), 'local watchlist and verdict');
  await waitFor(() => bodyHas('Local indicator saved.'), 'committed indicator');
  await gallery?.capture('indicators');
  assert.equal((await invoke('query_iocs',{request:{watchlist:true,verdict:'suspicious'}})).total,1);
  await waitFor(()=>click('Export filtered'),'export indicators');
  await nativeDialog('Export matching indicators',indicatorFile,'Save');
  await waitFor(async ()=>(await bodyHas('Exported '))&&bodyHas('source rows.'),'indicator file');
  const documentRows=JSON.parse(await readFile(indicatorFile,'utf8'));
  assert.ok(documentRows.some(i=>i.value===linked[0].value&&i.source==='Local analyst'&&i.watchlist));
  await waitFor(()=>click('Import JSON'),'import indicators');
  await nativeDialog('Choose indicator JSON',indicatorFile,'Open');
  await waitFor(()=>bodyHas('validated source rows'),'indicator review');
  await waitFor(()=>click('Confirm import'),'confirmed indicator import');
  await waitFor(()=>bodyHas('Imported '+documentRows.length+' source rows.'),'indicator round trip');
  assert.equal((await invoke('ioc_overview')).total,before.total);
  assert.equal((await invoke('get_ioc',{id:linked[0].id})).events.length,detail.events.length);
  const indicatorShot = await rpc('Page.captureScreenshot', { format: 'png' });
  await writeFile(path.join(root, 'target', 'desktop-indicators.png'), Buffer.from(indicatorShot.data, 'base64'));
  await navigate('/correlation');
  await waitFor(()=>click('Run correlation'),'correlation job');
  await waitFor(()=>bodyHas('Observed timeline'),'chronological observations');
  const run=await invoke('correlation_status');
  assert.equal(run.status,'completed');
  assert.equal(run.processed,9);
  assert.equal(run.result,null);
  const page=await invoke('correlation_page',{jobId:run.id,groupOffset:0,timelineOffset:0,group:null});
  assert.equal(page.timeline.length,9);
  assert.equal(page.timeline.at(-1).timestamp,null);
  const hosts=page.result.groups.find(g=>g.relationship==='host');
  assert.equal(hosts.value,'demo.example.test');
  assert.equal(hosts.hypothesis,true);
  assert.deepEqual(hosts.eventIds,[3,4,5,6,7,8,9]);
  await waitFor(()=>click('View 7 events'),'focus on related observations');
  await waitFor(()=>bodyHas('Related events · 7'),'filtered correlation timeline');
  await waitFor(()=>click('Show full timeline'),'return to all observations');
  await waitFor(()=>bodyHas('Observed timeline · 9'),'original timeline');
  await gallery?.capture('correlation');
  const correlationShot=await rpc('Page.captureScreenshot',{format:'png'});
  await writeFile(path.join(root,'target','desktop-correlation.png'),Buffer.from(correlationShot.data,'base64'));
  await evaluate(`location.hash='#/events?id=${evtx.id}'`);
  await waitFor(()=>bodyHas('Bookmark in a case'),'case bookmark action');
  await evaluate(`document.querySelector('a.case-bookmark').click()`);
  await waitFor(()=>bodyHas('Choose a case to link event'),'case selection');
  await waitFor(()=>click('New case'),'create an investigation');
  await waitFor(()=>bodyHas('Case title'),'case form');
  async function fill(selector,value) {
    await evaluate(`(() => {const input=document.querySelector(${JSON.stringify(selector)}); const proto=input instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype; Object.getOwnPropertyDescriptor(proto,'value').set.call(input,${JSON.stringify(value)}); input.dispatchEvent(new Event('input',{bubbles:true}));})()`);
  }
  await fill('[role="dialog"] form label:nth-child(1) input','Synthetic investigation');
  await fill('[role="dialog"] form label:nth-child(2) input','Test analyst');
  await waitFor(()=>click('Create case'),'save case');
  await waitFor(()=>click('Link item'),'link selected event');
  await waitFor(()=>bodyHas('Item linked to case.'),'case event bookmark');
  const cases=await invoke('query_investigations',{request:{query:'Synthetic investigation'}});
  assert.equal(cases.total,1);
  const caseId=cases.items[0].id;
  await waitFor(()=>click('Notes'),'case notes');
  await fill('.case-workspace textarea','Synthetic observation');
  await waitFor(()=>click('Add note'),'record case note');
  await waitFor(()=>bodyHas('Note recorded.'),'saved note');
  await waitFor(()=>click('Edit case'),'edit case');
  await evaluate(`(() => {const select=document.querySelector('[role="dialog"] form select'); select.value='investigating'; select.dispatchEvent(new Event('change',{bubbles:true}));})()`);
  await waitFor(()=>click('Save case'),'save case status');
  await waitFor(async()=>(await invoke('get_investigation',{id:caseId})).investigation.status==='investigating','updated status');
  const caseDetail=await invoke('get_investigation',{id:caseId});
  assert.equal(caseDetail.artifacts[0].id,String(evtx.id));
  assert.equal(caseDetail.notes[0].text,'Synthetic observation');
  await waitFor(()=>click('Activity'),'case audit history');
  await waitFor(()=>bodyHas('artifact attached'),'audit entry');
  assert.equal((await invoke('case_activity',{id:caseId,cursor:null})).items.length,4);
  await waitFor(()=>click('Timeline'),'case timeline');
  await waitFor(()=>bodyHas('Synthetic observation'),'case timeline note');
  await gallery?.capture('investigation');
  const caseShot=await rpc('Page.captureScreenshot',{format:'png'});
  await writeFile(path.join(root,'target','desktop-case.png'),Buffer.from(caseShot.data,'base64'));
  await evaluate(`document.querySelector('a[href^="#/evidence?case="]').click()`);
  await waitFor(()=>bodyHas('New evidence will link to case'),'evidence acquisition scope');
  await waitFor(()=>click('Select evidence'),'select original evidence');
  await nativeDialog('Select original evidence',evtxFile,'Open');
  await waitFor(()=>bodyHas('Acquiring analyst'),'acquisition metadata');
  await fill('[role="dialog"] form label:nth-of-type(1) input','Test analyst');
  await fill('[role="dialog"] form label:nth-of-type(2) input','Synthetic fixture');
  await waitFor(()=>click('Copy and hash'),'confirmed evidence copy');
  const record=await waitFor(async()=>(await invoke('query_evidence',{request:{limit:1}})).items[0],'acquired evidence');
  assert.equal(record.sha256,sha);
  assert.equal(record.size,binary.length);
  await waitFor(()=>evaluate(`!!document.querySelector('table[aria-label="Evidence inventory"] .selectable-row')`),'evidence row');
  await evaluate(`document.querySelector('table[aria-label="Evidence inventory"] .selectable-row').click()`);
  await waitFor(()=>click('Inspect evidence'),'attributed evidence access');
  await waitFor(()=>bodyHas(sha),'acquisition hash');
  await waitFor(()=>click('Verify SHA-256'),'verify managed evidence');
  await waitFor(()=>bodyHas('Matched SHA-256'),'integrity check');
  await gallery?.capture('evidence');
  const inspected=await invoke('inspect_evidence',{id:record.id,actor:'Test analyst'});
  assert.equal(inspected.availability,'available');
  assert.ok(inspected.cases.includes(caseId));
  assert.ok(inspected.detail.custody.some(c=>c.operation==='integrity_verified'));
  const verified=path.join(isolated,'verified.bin');
  await waitFor(()=>click('Export verified copy'),'start verified copy');
  await nativeDialog('Export verified evidence',verified,'Save');
  await waitFor(async()=>(await stat(verified)).size===binary.length,'published evidence copy');
  assert.deepEqual(await readFile(verified),binary);
  const manifest=path.join(isolated,'custody.json');
  await waitFor(()=>click('Export manifest'),'start custody export');
  await nativeDialog('Export custody manifest',manifest,'Save');
  const exported=await waitFor(async()=>JSON.parse(await readFile(manifest,'utf8')),'published custody manifest');
  assert.equal(exported.evidence.sha256,sha);
  assert.ok(exported.custody.some(c=>c.operation==='verified_copy_exported'));
  assert.deepEqual(await readFile(evtxFile),binary);
  await waitFor(()=>bodyHas('manifest exported'),'custody publication recorded');
  const evidenceShot=await rpc('Page.captureScreenshot',{format:'png'});
  await writeFile(path.join(root,'target','desktop-evidence.png'),Buffer.from(evidenceShot.data,'base64'));
  await evaluate(`document.querySelector('[role="dialog"] button[aria-label="Close dialog"]').click()`);
  await navigate('/attack');
  await waitFor(()=>bodyHas('With observed alerts'),'ATT&CK aggregate matrix');
  await gallery?.capture('attack');
  await fill('[aria-label="Find technique"]','T1059.001');
  await waitFor(()=>bodyHas('T1059.001'),'mapped PowerShell technique');
  await evaluate(`document.querySelector('.attack-line button').click()`);
  await waitFor(()=>bodyHas('Current rule coverage'),'technique details');
  assert.ok(await bodyHas('tt-encoded-command v1'));
  assert.ok(await bodyHas('disabled'));
  await gallery?.capture('technique');
  await evaluate(`document.querySelector('[role="dialog"] button[aria-label="Close dialog"]').click()`);
  await evaluate(`(() => {const select=document.querySelector('[aria-label="ATT&CK severity"]');select.value='info';select.dispatchEvent(new Event('change',{bubbles:true}));})()`);
  await waitFor(()=>evaluate(`document.querySelector('.detection-overview > div:last-child strong')?.textContent==='0'`),'severity filtering');
  const filter={source:null,from:null,to:null,severity:['high']};
  const coverage=await invoke('attack_matrix',{filter});
  assert.equal(coverage.techniques.find(t=>t.id==='T1059.001').observedAlerts,2);
  assert.equal(coverage.techniques.length,706);
  await evaluate(`(() => {const select=document.querySelector('[aria-label="ATT&CK severity"]');select.value='high';select.dispatchEvent(new Event('change',{bubbles:true}));})()`);
  await waitFor(()=>bodyHas('With observed alerts'),'refresh matrix');
  await delay(350);
  const attackShot=await rpc('Page.captureScreenshot',{format:'png'});
  await writeFile(path.join(root,'target','desktop-attack.png'),Buffer.from(attackShot.data,'base64'));
  await navigate('/feeds');
  await waitFor(()=>click('Choose feed'),'local feed selection');
  await nativeDialog('Choose local intelligence feed',path.join(root,'test-data','sample-feed.csv'),'Open');
  await waitFor(()=>click('Import feed'),'confirm local feed');
  await waitFor(()=>bodyHas('completed with errors'),'feed completion with a malformed row');
  const feeds=await invoke('local_feeds');
  assert.equal(feeds[0].records,1);
  assert.equal(feeds[0].endpoint,null);
  assert.equal(feeds[0].enabled,false);
  assert.equal((await invoke('local_feed_errors',{id:feeds[0].id})).length,1);
  assert.equal((await invoke('get_ioc',{id:linked[0].id})).ioc.verdict,'suspicious');
  const added=await invoke('query_iocs',{request:{query:'198.51.100.22'}});
  assert.equal(added.total,1);
  assert.equal(added.items[0].verdict,'unknown');
  const feedShot=await rpc('Page.captureScreenshot',{format:'png'});
  await writeFile(path.join(root,'target','desktop-feeds.png'),Buffer.from(feedShot.data,'base64'));
  await navigate('/reports');
  await waitFor(()=>click('Preview report'),'preview event summary');
  await waitFor(()=>bodyHas('Included event records'),'event summary sample');
  await gallery?.capture('report-preview');
  const reportFile=path.join(isolated,'summary.json');
  await waitFor(()=>click('Save report'),'save event summary');
  await nativeDialog('Save a new ThreatTrace report',reportFile,'Save');
  const report=await waitFor(async()=>JSON.parse(await readFile(reportFile,'utf8')),'published report');
  assert.equal(report.kind,'overview');
  assert.equal(report.sections[0].rows[0].value,JSON.parse(await readFile(path.join(root,'package.json'),'utf8')).version);
  assert.equal(report.sections.find(s=>s.title==='Included event records').rows.length,9);
  await waitFor(()=>bodyHas('Report saved with scope'),'completed report job');
  const makePreview=(kind,ids={})=>invoke('preview_report',{request:{title:'Synthetic test',analyst:'Test analyst',scope:{},format:'json',kind,maxRecords:100,...ids}});
  for (const [kind,ids,section] of [
    ['incident',{investigationId:caseId},'Incident summary'],
    ['timeline',{investigationId:caseId},'Timeline'],
    ['investigation',{investigationId:caseId},'Analyst notes'],
    ['evidence',{evidenceId:record.id},'Recorded chain of custody'],
    ['evidence_inventory',{},'Evidence inventory'],
    ['attack',{},'Theoretical mapping and observed rule matches'],
    ['detection',{},'Detection hypotheses related to included events'],
    ['ioc',{},'IOC analysis inventory']
  ]) {
    const preview=await makePreview(kind,ids);
    assert.ok(preview.sections.find(s=>s.title===section)?.rows.length,kind);
    assert.ok(Buffer.byteLength(JSON.stringify(preview))<=65536);
  }
  const reportShot=await rpc('Page.captureScreenshot',{format:'png'});
  await writeFile(path.join(root,'target','desktop-reports.png'),Buffer.from(reportShot.data,'base64'));
  async function maintenance(snapshot, { restore = false, full = false } = {}) {
    const button = (name) => waitFor(() => click(name), name);
    const previous = await invoke("get_database_job");
    await navigate('/settings');
    if (restore) {
      await button(full ? "Restore full workspace" : "Restore backup");
      await nativeDialog(full ? "Choose full workspace backup" : "Choose database backup", snapshot, "Open");
      await waitFor(() => bodyHas(path.basename(snapshot)), "review chosen snapshot");
      await button(full ? "Replace workspace" : "Replace database");
    } else {
      await button(full ? "Full workspace backup" : "Create backup");
      await nativeDialog(full ? "Save full workspace backup" : "Save database backup", snapshot, "Save");
    }
    const job = await waitFor(async () => {
      const current = await invoke("get_database_job");
      return current && current.id !== previous?.id && !["pending", "running"].includes(current.status) && current;
    }, "terminal maintenance job");
    assert.equal(job.kind, (full ? "workspace_" : "") + (restore ? "restore" : "backup"));
    assert.equal(job.status, "completed", "maintenance must complete");
    const message = restore
      ? (full ? "Workspace restored" : "Database restored.")
      : (full ? "Full workspace backup saved." : "Database backup saved.");
    await waitFor(() => bodyHas(message), "maintenance UI result");
    return job;
  }
  if (soaking) {
    await soak.soakDesktop({
      app, isolated, initialMemory, debugStartupMs, rpc, evaluate, invoke, waitFor, click,
      bodyHas, navigate, nativeDialog, fill, observeIdle, sha,
      full: mode === '--soak-workspace', maintenance,
    });
  } else {
  // Exercise a full replacement only in this launch's fresh temporary workspace.
  // Prove both stores came from the backup by first restoring an empty database
  // and moving only our own fixture's managed copy outside the evidence root.
  const snapshot = path.join(isolated, 'investigation.ttworkspace');
  await maintenance(snapshot, { full: true });
  if (gallery) {
    await evaluate(`document.querySelector('[aria-label="Database backups"]').scrollIntoView({ block: 'nearest' })`);
    await gallery.capture('workspace-backup');
  }
  assert.ok((await stat(snapshot)).size > 0);
  const snapshotDigest = await fileSha256(snapshot);
  await maintenance(backup, { restore: true });
  assert.equal((await invoke('query_events', {request:{limit:1}})).total, 0);
  assert.equal((await invoke('query_evidence', {request:{limit:1}})).total, 0);
  assert.match(record.id, /^[0-9a-f-]{36}$/i);
  const evidenceDir = path.join(isolated, 'data', 'evidence');
  assert.ok((await lstat(evidenceDir)).isDirectory());
  const managed = path.join(evidenceDir, record.id + '.bin');
  assert.ok((await lstat(managed)).isFile());
  assert.deepEqual(await readFile(managed), binary);
  await rename(managed, path.join(isolated, 'held-synthetic.bin'));
  await maintenance(snapshot, { restore: true, full: true });
  assert.equal((await invoke('get_database_status')).healthy, true);
  assert.equal((await invoke('query_events', {request:{limit:1}})).total, 9);
  const restored = await invoke('get_event', {id:evtx.id});
  assert.equal(restored.evtx.frameHex, evtx.evtx.frameHex);
  assert.equal(restored.evtx.sourceSha256, sha);
  assert.equal(restored.raw, evtx.raw);
  assert.equal((await invoke('get_alert',{id:alert.id})).alert.status, 'triage');
  assert.equal((await invoke('rule_versions',{id:alert.ruleId,cursor:null})).items[0].definition.version, 2);
  assert.equal((await invoke('get_ioc',{id:linked[0].id})).ioc.verdict,'suspicious');
  assert.equal((await invoke('local_feeds'))[0].id, feeds[0].id);
  assert.equal((await invoke('get_investigation',{id:caseId})).notes[0].text,'Synthetic observation');
  const checkJob = await invoke('verify_evidence',{id:record.id,actor:'Test analyst'});
  const finished = await waitFor(async () =>
    (await invoke('evidence_jobs')).find(job => job.id === checkJob.id && job.finishedAt), 'reverify restored managed bytes');
  assert.equal(finished.status,'completed');
  const recovered = await invoke('inspect_evidence',{id:record.id,actor:'Test analyst'});
  assert.ok(recovered.cases.includes(caseId));
  assert.equal(recovered.availability,'available');
  assert.equal(recovered.detail.evidence.integrity,true);
  assert.equal(recovered.detail.evidence.sha256,sha);
  assert.equal(await fileSha256(snapshot), snapshotDigest);
  assert.deepEqual(await readFile(evtxFile),binary);
  await navigate('/events');
  await waitFor(() => evaluate("document.querySelector('.count-badge')?.textContent.trim()==='9'"), 'refreshed Explorer after workspace restore');
  await gallery?.overview();
  console.log(JSON.stringify({ status: 'passed', debugStartupMs, evtxImported: 7, evtxDuplicates: 7, platform: 'Windows/WebView2', imported: 4, searchMatches: 1, exported: 1, xmlImportedAfterRestore: 2, isolatedData: isolated, checks: ['native launch', 'empty persisted dashboard', 'native backup save', 'file picker', 'preview', 'field mapping queue', 'batch commit', 'event search', 'raw provenance', 'native CSV save', 'populated dashboard', 'confirmed restore', 'refreshed dashboard', 'XML preview, import and provenance', 'EVTX preview, import, reimport, source SHA-256, rendered XML and binary frame', 'alert review, rule versioning and reanalysis', 'indicator review, watchlist, related events and alerts, native JSON round trip', 'correlation, group focus and chronological observations', 'case creation, event bookmark, note, status, audit and timeline', 'evidence acquisition, case association, SHA-256, verified copy and manifest', 'offline ATT&CK matrix, historical alerts and severity', 'local feed validation, duplicates and analyst verdict preservation', 'nine report previews, native JSON save, provenance and completed job', 'full workspace backup, empty database restore, verified managed evidence recovery and refreshed Explorer'] }, null, 2));
  }
  }
} finally {
  socket?.close();
  app.kill();
}
