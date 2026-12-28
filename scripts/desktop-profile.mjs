// Run with node scripts/desktop-smoke.mjs --profile. Debug-only isolated data.
// Only aggregate timings, sizes, process counters and public page labels leave the WebView.
import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

async function processMemory(pid) {
  // Scope the working set and private-byte samples to this test process and
  // its own WebView2 descendants. Shared pages may be counted more than once.
  assert.ok(Number.isSafeInteger(pid) && pid > 0);
  const script = [
    "$ErrorActionPreference='Stop'",
    "$app=Get-Process -Id " + pid,
    "$tree=@($app.Id)",
    "$web=Get-CimInstance Win32_Process -Filter \"Name='msedgewebview2.exe'\"",
    "do {$children=@($web|Where-Object {$_.ParentProcessId -in $tree -and $_.ProcessId -notin $tree}|ForEach-Object {$_.ProcessId}); $tree+=$children} while($children.Count)",
    "$views=@($tree|Where-Object {$_ -ne $app.Id}|ForEach-Object {Get-Process -Id $_ -ErrorAction SilentlyContinue})",
    'if(!$views.Count){throw "No test WebView2 processes found"}',
    "[PSCustomObject]@{hostWorkingBytes=$app.WorkingSet64; hostPrivateBytes=$app.PrivateMemorySize64; hostPeakWorkingBytes=$app.PeakWorkingSet64; webviewProcesses=$views.Count; webviewWorkingBytes=($views|Measure-Object WorkingSet64 -Sum).Sum; webviewPrivateBytes=($views|Measure-Object PrivateMemorySize64 -Sum).Sum} | ConvertTo-Json -Compress",
  ].join("; ");
  const { stdout } = await promisify(execFile)(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", script],
    { windowsHide: true, timeout: 30000 },
  );
  return JSON.parse(stdout);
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
  const debugBinary = new URL(
    "../target/debug/threattrace.exe",
    import.meta.url,
  );
  const hash = createHash("sha256");
  for await (const bytes of createReadStream(debugBinary)) hash.update(bytes);
  results.debugBinarySha256 = hash.digest("hex");
  results.revision = (
    await promisify(execFile)("git", ["rev-parse", "HEAD"], {
      cwd: fileURLToPath(new URL("..", import.meta.url)),
      windowsHide: true,
    })
  ).stdout.trim();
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
    const { usedSize, totalSize } = await rpc("Runtime.getHeapUsage");
    results.memory.push({
      stage,
      jsUsed: usedSize,
      jsTotal: totalSize,
      ...(await processMemory(app.pid)),
    });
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
