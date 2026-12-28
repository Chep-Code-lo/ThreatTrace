// Run with node scripts/desktop-smoke.mjs --profile. Debug-only isolated data.
// Only aggregate timings, sizes, process counters and public page labels leave the WebView.
import assert from "node:assert/strict";
import { open, writeFile } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

async function processMemory(pid, idleDatabase) {
  // Include all descendants of this test process, including the debug
  // console host. Working-set sums may count shared pages more than once.
  assert.ok(Number.isSafeInteger(pid) && pid > 0);
  const script = [
    "$ErrorActionPreference='Stop'",
    "$app=Get-Process -Id " + pid,
    "$tree=@($app.Id)",
    "$ids=Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId",
    "do {$children=@($ids|Where-Object {$_.ParentProcessId -in $tree -and $_.ProcessId -notin $tree}|ForEach-Object {$_.ProcessId}); $tree+=$children} while($children.Count)",
    "$processes=@($tree|Where-Object {$_ -ne $app.Id}|ForEach-Object {Get-Process -Id $_ -ErrorAction SilentlyContinue})",
    "$views=@($processes|Where-Object {$_.ProcessName -eq 'msedgewebview2'})",
    'if(!$views.Count){throw "No test WebView2 processes found"}',
    "$working=($processes|Measure-Object WorkingSet64 -Sum).Sum",
    "$private=($processes|Measure-Object PrivateMemorySize64 -Sum).Sum",
    // A read-only, zero-share open on the isolated idle database rules out
    // outstanding Windows handles at this instant. Never write or rename it.
    "$probe=$null",
    "if ($env:TT_SOAK_DB) {try {$file=[IO.File]::Open($env:TT_SOAK_DB,'Open','Read','None'); $file.Dispose(); $probe='closed'} catch [IO.IOException] {$probe='busy'}}",
    "[PSCustomObject]@{dbHandleProbe=$probe; hostWorkingBytes=$app.WorkingSet64; hostPrivateBytes=$app.PrivateMemorySize64; hostPeakWorkingBytes=$app.PeakWorkingSet64; hostHandles=$app.HandleCount; hostThreads=$app.Threads.Count; webviewProcesses=$views.Count; webviewWorkingBytes=($views|Measure-Object WorkingSet64 -Sum).Sum; webviewPrivateBytes=($views|Measure-Object PrivateMemorySize64 -Sum).Sum; webviewHandles=($views|Measure-Object HandleCount -Sum).Sum; treeProcesses=1+$processes.Count; treeWorkingBytes=$app.WorkingSet64+$working; treePrivateBytes=$app.PrivateMemorySize64+$private} | ConvertTo-Json -Compress",
  ].join("; ");
  const { stdout } = await promisify(execFile)(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", script],
    {
      windowsHide: true,
      timeout: 30000,
      env: { ...process.env, TT_SOAK_DB: idleDatabase ?? "" },
    },
  );
  return JSON.parse(stdout);
}

export async function sampleMemory(app, rpc, stage, idleDatabase) {
  const { usedSize, totalSize } = await rpc("Runtime.getHeapUsage");
  const { documents, nodes, jsEventListeners } = await rpc(
    "Memory.getDOMCounters",
  );
  // A missed cleanup can leave a global listener after a page unmounts.
  // Release all handles to the inspected objects and callbacks after counting.
  const globals = {};
  try {
    for (const expression of ["window", "document"]) {
      const { result } = await rpc("Runtime.evaluate", {
        expression,
        objectGroup: "desktop-listener-count",
      });
      const { listeners } = await rpc("DOMDebugger.getEventListeners", {
        objectId: result.objectId,
        depth: 0,
      });
      globals[expression] = listeners.length;
    }
  } finally {
    await rpc("Runtime.releaseObjectGroup", {
      objectGroup: "desktop-listener-count",
    });
  }
  return {
    stage,
    jsUsed: usedSize,
    jsTotal: totalSize,
    documents,
    nodes,
    jsEventListeners,
    globals,
    ...(await processMemory(app.pid, idleDatabase)),
  };
}

async function debugBuild() {
  const hash = createHash("sha256");
  for await (const bytes of createReadStream(
    new URL("../target/debug/threattrace.exe", import.meta.url),
  ))
    hash.update(bytes);
  const { stdout } = await promisify(execFile)("git", ["rev-parse", "HEAD"], {
    cwd: fileURLToPath(new URL("..", import.meta.url)),
    windowsHide: true,
  });
  return { debugBinarySha256: hash.digest("hex"), revision: stdout.trim() };
}

const routes = {
  imports: "Import History",
  dashboard: "Security overview",
  events: "Event Explorer",
  detection: "Detections",
  indicators: "IOC Intelligence",
  correlation: "Event correlation",
  investigations: "Investigations",
  evidence: "Evidence",
  attack: "MITRE ATT&CK",
  reports: "Reports",
  feeds: "Local threat intelligence",
  settings: "Workspace settings",
};

// Host-only control. Query just the launched PID through Windows performance
// counters and GetGuiResources. Do not enumerate processes or inspect handles.
async function sampleDialogHost(pid, stage) {
  assert.ok(Number.isSafeInteger(pid) && pid > 0);
  const script = [
    "$ErrorActionPreference='Stop'",
    "Add-Type -Namespace ThreatTrace -Name ResourceCounter -MemberDefinition '[DllImport(\"user32.dll\", SetLastError=true)] public static extern uint GetGuiResources(IntPtr process, uint flags);'",
    "$app=Get-Process -Id " + pid,
    "$gdi=[ThreatTrace.ResourceCounter]::GetGuiResources($app.Handle,0)",
    "$user=[ThreatTrace.ResourceCounter]::GetGuiResources($app.Handle,1)",
    "if (!$gdi -or !$user) {throw 'GUI object counts unavailable'}",
    "[PSCustomObject]@{hostGdi=$gdi; hostUser=$user; hostHandles=$app.HandleCount; hostThreads=$app.Threads.Count; hostPrivateBytes=$app.PrivateMemorySize64; hostWorkingBytes=$app.WorkingSet64} | ConvertTo-Json -Compress",
  ].join("; ");
  const { stdout } = await promisify(execFile)(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", script],
    { windowsHide: true, timeout: 30000 },
  );
  return { stage, ...JSON.parse(stdout) };
}

// Separate native file-dialog churn from React navigation and ingestion.
// Only the latest evidence selection grant is retained by the desktop host.
export async function profileDialogs({
  app,
  isolated,
  rpc,
  nativeDialog,
  invoke,
  observeIdle,
  count,
  hostOnly,
}) {
  assert.ok(
    Number.isInteger(count) && count >= 16 && count <= 96 && count % 16 === 0,
  );
  const started = performance.now();
  const elapsed = () => Math.round(performance.now() - started);
  const probe = path.join(isolated, "data", "threattrace.db");
  const file = path.join(isolated, "synthetic-dialog-test.txt");
  await writeFile(file, "Synthetic dialog timing fixture.\n", { flag: "wx" });
  const memory = [],
    idle = [],
    batches = [];
  const record = async (stage) => {
    memory.push({
      ...(hostOnly
        ? await sampleDialogHost(app.pid, stage)
        : await sampleMemory(app, rpc, stage, probe)),
      elapsedMs: elapsed(),
    });
  };
  await record("start");
  for (let index = 0; index < 64; index++)
    assert.ok((await invoke("get_database_status")).healthy);
  await record("64 database status calls");
  let batchStarted = elapsed();
  for (let number = 1; number <= count; number++) {
    const [selection] = await Promise.all([
      invoke("select_evidence_file"),
      nativeDialog("Select original evidence", file, "Open"),
    ]);
    assert.equal(selection.name, path.basename(file));
    if ([1, 4, 8, 12].includes(number) || number % 16 === 0)
      await record("dialog " + number);
    if (number % 16 === 0) {
      batches.push({ dialogs: number, elapsedMs: elapsed() - batchStarted });
      idle.push({ dialogs: number, ...(await observeIdle(32_000)) });
      await record("settled " + number);
      batchStarted = elapsed();
    }
  }
  if (count > 16) {
    idle.push({ dialogs: count, ...(await observeIdle(60_000)) });
    await record("extended idle");
  }
  const result = {
    ...(await debugBuild()),
    memory,
    idle,
    hostOnly,
    batches,
    elapsedMs: elapsed(),
  };
  await writeFile(
    path.join(isolated, "desktop-dialogs.json"),
    JSON.stringify(result, null, 2),
    { flag: "wx" },
  );
  console.log(JSON.stringify({ isolated, ...result }, null, 2));
}

export async function profileDesktop({
  app,
  isolated,
  debugStartupMs,
  rpc,
  evaluate,
  navigate,
  click,
  nativeDialog,
  waitFor,
  bodyHas,
  invoke,
}) {
  const results = {
    debugStartupMs,
    routes: [],
    memory: [],
    layouts: [],
    ipc: {},
  };
  Object.assign(results, await debugBuild());
  // A test-only DevTools commit counter, installed before React loads. No
  // event data, component props or internal state are collected.
  await rpc("Page.enable");
  await rpc("Page.addScriptToEvaluateOnNewDocument", {
    source:
      "window.__ttCommits=0;window.__REACT_DEVTOOLS_GLOBAL_HOOK__={supportsFiber:true,inject(){return 1},onCommitFiberRoot(){window.__ttCommits++},onCommitFiberUnmount(){},checkDCE(){}}",
  });
  await rpc("Page.reload");
  await waitFor(
    () =>
      evaluate(
        "typeof window.__ttCommits==='number' && !!document.querySelector('main .page')",
      ),
    "profile hook and desktop shell",
  );
  assert.ok(
    await evaluate("window.__ttCommits>0"),
    "React commit counter must be available",
  );
  const nextPaint =
    "new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))";
  const ready = (condition) =>
    evaluate(
      "(async()=>{const until=performance.now()+10000;while(!(" +
        condition +
        ')){if(performance.now()>until)throw Error("View did not settle");await new Promise(requestAnimationFrame)}await ' +
        nextPaint +
        ";return {at: performance.now(), commits: window.__ttCommits}})()",
    );
  async function measure(label, action, condition) {
    const before = await evaluate(
      "({at:performance.now(),commits:window.__ttCommits})",
    );
    await action();
    const after = await ready(condition);
    return {
      label,
      ms: Math.round((after.at - before.at) * 10) / 10,
      commits: after.commits - before.commits,
    };
  }
  async function recordMemory(stage) {
    results.memory.push(await sampleMemory(app, rpc, stage));
  }
  await recordMemory("empty dashboard");
  const filename = path.join(isolated, "synthetic-ui-profile.jsonl");
  const dataset = Array.from({ length: 1000 }, (_, i) =>
    JSON.stringify({
      message:
        "Synthetic desktop profile " +
        i +
        (i % 10 === 0 ? " profilemarker" : ""),
      host: "synthetic-" + (i % 30),
      source: "synthetic",
      severity: i % 20 === 0 ? "high" : "info",
      timestamp: new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString(),
    }),
  ).join("\n");
  await writeFile(filename, dataset + "\n", { flag: "wx" });
  results.fixtureSha256 = createHash("sha256")
    .update(dataset + "\n")
    .digest("hex");
  await navigate("/imports");
  await waitFor(() => click("Select files"), "select test data");
  await nativeDialog("Select security log files", filename, "Open");
  await waitFor(() => click("Preview & map"), "review profile fixture");
  await waitFor(
    () => bodyHas("Synthetic desktop profile 0"),
    "synthetic preview",
  );
  await waitFor(() => click("Queue import"), "start profile import");
  const job = await waitFor(
    async () =>
      (await invoke("list_import_jobs")).find((j) => j.finishedAt !== null),
    "committed profile data",
    90000,
  );
  assert.equal(job.status, "completed");
  assert.equal(job.imported, 1000);
  await waitFor(
    () => evaluate("!!document.querySelector('.job-status.status-completed')"),
    "import status in React",
  );
  const table = 'table[aria-label="Security events"]';
  const rows = table + " tr.selectable-row";
  const onRoute = (key) =>
    "document.querySelector('main h1')?.textContent===" +
    JSON.stringify(routes[key]) +
    " && !document.querySelector('main .state-panel .spin')";
  async function visit(key) {
    const duration = await measure(
      key,
      () => navigate("/" + key),
      onRoute(key),
    );
    assert.equal(
      await evaluate("!!document.querySelector('main .error-panel')"),
      false,
      key + " failed to load",
    );
    return duration;
  }
  for (let pass = 1; pass <= 3; pass++) {
    for (const key of Object.keys(routes))
      results.routes.push({ pass, ...(await visit(key)) });
    await recordMemory("navigation " + pass);
  }
  await visit("events");
  await ready("!!document.querySelector(" + JSON.stringify(rows) + ")");
  results.scroll = await evaluate(`(async()=>{
    const holder=document.querySelector('.events-panel .table-scroll');
    const list=()=>holder.querySelectorAll('.selectable-row');
    const start=performance.now(),commits=window.__ttCommits;
    let maxMounted=0;
    for(let i=0;i<=20;i++){
      holder.scrollTop=(holder.scrollHeight-holder.clientHeight)*i/20;
      await new Promise(requestAnimationFrame);
      maxMounted=Math.max(maxMounted,list().length);
    }
    await new Promise(requestAnimationFrame);
    const reachedEnd=list()[list().length-1]?.cells[0]?.textContent==='#901';
    holder.scrollTop=0;
    return {steps:20,ms:performance.now()-start,commits:window.__ttCommits-commits,maxMounted,reachedEnd};
  })()`);
  assert.ok(
    results.scroll.reachedEnd && results.scroll.maxMounted < 50,
    "virtualized page should reach the final row",
  );
  await evaluate(nextPaint);
  const timing = await evaluate(
    "({at:performance.now(),commits:window.__ttCommits})",
  );
  await evaluate(
    "document.querySelector('[aria-label=\"Search query\"]').focus()",
  );
  for (const text of "profilemarker") await rpc("Input.insertText", { text });
  await evaluate(nextPaint);
  const typed = await evaluate(
    "({at:performance.now(),commits:window.__ttCommits})",
  );
  results.typing = {
    ms: typed.at - timing.at,
    commits: typed.commits - timing.commits,
  };
  results.search = await measure(
    "search",
    () => click("Search"),
    "document.querySelector('.count-badge')?.textContent.trim()==='100'",
  );
  results.filter = await measure(
    "severity",
    () =>
      evaluate(
        "(()=>{const s=document.querySelector('.filter-bar select');s.value='high';s.dispatchEvent(new Event('change',{bubbles:true}))})()",
      ),
    "document.querySelector('.count-badge')?.textContent.trim()==='50'",
  );
  const samples = {
    query_events: { request: { limit: 100 } },
    get_event: { id: 1 },
    list_import_jobs: {},
    get_dashboard: { filter: { severity: [] } },
    attack_matrix: { filter: { severity: [] } },
  };
  for (const [command, args] of Object.entries(samples)) {
    results.ipc[command] = await evaluate(
      "(async()=>{const start=performance.now();const response=await window.__TAURI_INTERNALS__.invoke(" +
        JSON.stringify(command) +
        "," +
        JSON.stringify(args) +
        ");return {ms:performance.now()-start,jsonBytes:new TextEncoder().encode(JSON.stringify(response)).length}})()",
    );
  }
  const dimensions = [
    [1366, 768],
    [1920, 1080],
    [2560, 1600],
  ];
  const layoutProblems = [];
  try {
    for (const [w, h] of dimensions)
      for (const factor of [1, 1.25, 1.5, 1.75]) {
        const width = Math.floor(w / factor),
          height = Math.floor(h / factor);
        await rpc("Emulation.setDeviceMetricsOverride", {
          width,
          height,
          deviceScaleFactor: factor,
          mobile: false,
        });
        await evaluate(nextPaint);
        const check = await evaluate(`(()=>{
        const nav=document.querySelector('.sidebar nav'), items=nav.querySelectorAll('a');
        nav.scrollTop=nav.scrollHeight;
        const bounds=items[items.length-1].getBoundingClientRect(),parent=nav.getBoundingClientRect();
        const visible=bounds.top>=parent.top-1&&bounds.bottom<=parent.bottom+1;
        nav.scrollTop=0;
        return {width:innerWidth,height:innerHeight,dpr:devicePixelRatio,overflow:document.documentElement.scrollWidth-document.documentElement.clientWidth,links:items.length,lastLinkReachable:visible,tableHeight:document.querySelector('.events-panel .table-scroll')?.clientHeight};
      })()`);
        assert.equal(check.width, width);
        assert.equal(check.height, height);
        assert.equal(check.dpr, factor);
        assert.equal(check.links, 12);
        await evaluate(
          "document.querySelector(" + JSON.stringify(rows) + ").click()",
        );
        await ready("!!document.querySelector('[role=dialog] .dialog-body')");
        const fits = await evaluate(
          "(()=>{const rect=document.querySelector('[role=dialog]').getBoundingClientRect();return rect.top>=-1&&rect.bottom<=innerHeight+1&&rect.left>=-1&&rect.right<=innerWidth+1})()",
        );
        await evaluate(
          "document.querySelector('[role=dialog] button[aria-label=\"Close dialog\"]').click()",
        );
        await ready("!document.querySelector('[role=dialog]')");
        results.layouts.push({ physical: [w, h], ...check, dialogFits: fits });
        if (
          !fits ||
          !check.lastLinkReachable ||
          check.overflow > 1 ||
          !check.tableHeight
        )
          layoutProblems.push([width, height, factor]);
        // Every route must keep its panels within the viewport. A wide
        // virtual table may scroll independently inside its own container.
        for (const route of Object.keys(routes)) {
          await visit(route);
          const overflow = await evaluate(
            "document.documentElement.scrollWidth-document.documentElement.clientWidth",
          );
          if (overflow > 1)
            layoutProblems.push([width, height, factor, route, overflow]);
        }
        await visit("events");
        await ready("!!document.querySelector(" + JSON.stringify(rows) + ")");
      }
  } finally {
    await rpc("Emulation.clearDeviceMetricsOverride");
  }
  await recordMemory("after scrolling, search and display emulation");
  await writeFile(
    path.join(isolated, "desktop-profile.json"),
    JSON.stringify(results, null, 2),
    { flag: "wx" },
  );
  console.log(JSON.stringify({ isolated, ...results }, null, 2));
  assert.deepEqual(layoutProblems, [], "Unusable viewport configurations");
}

// Exercise the same nine persisted events, one case and one evidence record
// after each restore. Keep one app and renderer alive across all four cycles.
export async function soakDesktop({
  app,
  isolated,
  initialMemory,
  debugStartupMs,
  rpc,
  evaluate,
  invoke,
  waitFor,
  click,
  bodyHas,
  navigate,
  nativeDialog,
  fill,
  observeIdle,
  sha,
  full,
  maintenance,
}) {
  const results = {
    ...(await debugBuild()),
    debugStartupMs,
    backup: full ? "workspace" : "database",
    memory: [initialMemory],
    idle: [],
    cycles: [],
  };
  const probe = path.join(isolated, "data", "threattrace.db");
  const file = path.join(isolated, "soak.jsonl");
  const large = path.join(isolated, "cancel.jsonl");
  const batch = Array.from(
    { length: 1000 },
    (_, index) =>
      JSON.stringify({
        message: "Synthetic soak " + index + " marker" + (index % 10),
        host: "synthetic-" + (index % 30),
        severity: index % 2 ? "high" : "info",
        source: "soak",
        timestamp: new Date(Date.UTC(2026, 0, 1, 0, 0, index)).toISOString(),
      }) + "\n",
  ).join("");
  await writeFile(file, batch, { flag: "wx" });
  const out = await open(large, "wx");
  try {
    for (let i = 0; i < 100; i++) await out.writeFile(batch);
  } finally {
    await out.close();
  }
  results.batchSha256 = createHash("sha256").update(batch).digest("hex");
  const measure = async (stage, idle = false) =>
    results.memory.push(
      await sampleMemory(app, rpc, stage, idle ? probe : undefined),
    );
  const button = (name) => waitFor(() => click(name), name);
  const select = (query) =>
    waitFor(
      () =>
        evaluate(
          `(()=>{const node=document.querySelector(${JSON.stringify(query)});if(!node)return false;node.click();return true})()`,
        ),
      query,
    );
  const view = async (route) => {
    await navigate("/" + route);
    await waitFor(
      () =>
        evaluate(
          `document.querySelector('main h1')?.textContent===${JSON.stringify(routes[route])}`,
        ),
      route,
    );
  };
  async function idle(stage, ms) {
    await view("dashboard");
    await waitFor(() => bodyHas("Recent events"), "idle dashboard");
    await delay(1200);
    results.idle.push({ stage, ...(await observeIdle(ms)) });
    await measure(stage, true);
  }
  async function runImport(filename, cancel) {
    const before = new Set((await invoke("list_import_jobs")).map((j) => j.id));
    await view("imports");
    await button("Select files");
    await nativeDialog("Select security log files", filename, "Open");
    await button("Preview & map");
    await waitFor(() => bodyHas("Synthetic soak 0"), "synthetic preview");
    await button("Queue import");
    if (cancel) {
      await select('table[aria-label="Import history"] .selectable-row button');
    }
    const job = await waitFor(
      async () =>
        (await invoke("list_import_jobs")).find(
          (j) => !before.has(j.id) && j.finishedAt !== null,
        ),
      "terminal import history",
      90000,
    );
    assert.equal(job.status, cancel ? "cancelled" : "completed");
    if (!cancel) assert.equal(job.imported, 1000);
    await waitFor(
      () =>
        evaluate(
          `!!document.querySelector('.job-status.status-${job.status}') && !document.querySelector('.job-status.status-running,.job-status.status-pending')`,
        ),
      "settled import UI",
    );
    return job;
  }
  await idle("populated", 2500);
  for (let cycle = 1; cycle <= 4; cycle++) {
    const snapshot = path.join(
      isolated,
      "snapshot-" + cycle + (full ? ".ttworkspace" : ".ttbackup"),
    );
    await maintenance(snapshot, { full });
    await runImport(file, false);
    await measure("import " + cycle);
    await view("events");
    for (const query of ["marker1", "marker2", "marker3"]) {
      await waitFor(
        () =>
          evaluate("!!document.querySelector('[aria-label=\"Search query\"]')"),
        "search input",
      );
      await fill('[aria-label="Search query"]', query);
      await button("Search");
      await waitFor(
        () =>
          evaluate(
            `document.querySelector('.count-badge')?.textContent.trim()==='100' && document.querySelector('.selectable-row')?.textContent.includes('${query}')`,
          ),
        "matching projection",
      );
    }
    await view("investigations");
    await select('table[aria-label="Investigations"] .selectable-row');
    await waitFor(() => bodyHas("Synthetic observation"), "case timeline");
    await button("All cases");
    await waitFor(
      () => evaluate("!document.querySelector('.case-workspace')"),
      "case closed",
    );
    await view("evidence");
    await select('table[aria-label="Evidence inventory"] .selectable-row');
    await waitFor(() => bodyHas("Reviewing analyst"), "evidence review");
    await fill('[role="dialog"] form input', "Test analyst");
    await button("Inspect evidence");
    await waitFor(() => bodyHas(sha), "matching evidence digest");
    await select('[role="dialog"] button[aria-label="Close dialog"]');
    await view("reports");
    await button("Preview report");
    await waitFor(() => bodyHas("Included event records"), "overview preview");
    await measure("preview " + cycle);
    const cancelled = await runImport(large, true);
    const events = await invoke("query_events", { request: { limit: 1 } });
    assert.equal(events.total, 1009 + cancelled.imported);
    await maintenance(snapshot, { restore: true, full });
    assert.equal(
      (await invoke("query_events", { request: { limit: 1 } })).total,
      9,
    );
    assert.equal(
      (await invoke("query_evidence", { request: { limit: 1 } })).items[0]
        ?.sha256,
      sha,
    );
    assert.equal((await invoke("get_database_status")).healthy, true);
    results.cycles.push({
      cycle,
      imported: 1000,
      cancelled: cancelled.status,
      committedOnCancel: cancelled.imported,
      restored: 9,
    });
    await idle("restored " + cycle, 2500);
  }
  // Exceed the 30 s inactive query retention period before collecting a
  // separate diagnostic sample. Compare natural idle and forced GC explicitly.
  await idle("settled", 32000);
  await rpc("HeapProfiler.collectGarbage");
  await measure("after forced renderer GC", true);
  await writeFile(
    path.join(isolated, "desktop-soak.json"),
    JSON.stringify(results, null, 2),
    { flag: "wx" },
  );
  console.log(JSON.stringify({ isolated, ...results }, null, 2));
}
