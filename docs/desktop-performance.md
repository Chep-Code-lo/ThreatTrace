# Windows desktop profiling

The opt-in profile uses the same isolated WebView2 debug launcher as native smoke. It creates its own empty workspace and selects a newly generated 1,000-record JSONL fixture through the native file picker. The records are synthetic. They contain sequential UTC timestamps, 30 synthetic hosts, 100 keyword matches and 50 high-severity matches. The fixture SHA-256 is `73b303a2c77e6d1da41edf8e5d82fdb20eb54dae297d8a8e4ceae5dc65813257`.

## Reproduction

From the repository root on Windows with WebView2 and an interactive session, run the following commands with the MSVC environment loaded. Use the debug executable built by the first command. The release executable has no workspace override and must never be substituted.

```powershell
npm run tauri build -- --debug --no-bundle
node scripts/desktop-smoke.mjs --profile
```

Each invocation launches and closes one test process. It prints the isolated directory path and writes aggregate results to `desktop-profile.json` there. The profile and ordinary desktop smoke run separately. Neither test requires an external API. Do not run two native dialog tests concurrently.

## What the profile measures

- Startup measures process launch through debugger attachment, the desktop shell, a healthy database and an empty dashboard response. The test then reloads the view once with a test-only React DevTools hook that counts whole-root commits. Counts can include independent work on the same React root. No event values or component props are collected by the hook.
- Three navigation passes visit all twelve routes. A visit waits for its heading, the absence of the main loading spinner and two animation frames. First-pass Imports is already open after ingestion. The sums include dispatch and browser paint delays. They exclude the memory sampler and are not a measure of all asynchronous work.
- The scroll test traverses a 100-row Explorer page in twenty steps and checks that the final row is reachable. Search measures the 13-character draft separately from submission and a subsequent severity filter. Submission and filtering wait for the expected server-side count and two frames. Timing includes CDP and display scheduling.
- IPC samples use actual commands in the isolated WebView and calculate the UTF-8 byte size of the serialized JSON result. These are payload sizes excluding transport overhead.
- Host working set, peak working set and private bytes are sampled using Windows process counters. WebView2 values are sums across descendants of the test process. Working-set sums can count shared pages more than once. Chromium heap usage is sampled without forcing garbage collection. The final display test resizes and repaints many viewport surfaces, so its memory observation is distinct from the three route passes.
- The display test emulates 1366×768, 1920×1080 and 2560×1600 at 100%, 125%, 150% and 175% using CSS viewport size and device pixel ratio. It checks document overflow on all routes, access to the last sidebar link, a rendered virtual table and the bounds of the event detail drawer. Physical monitor changes, Windows shell chrome and native dialog scaling require separate verification.

## Measurements

Results below were collected on the shared Windows development machine described in [performance.md](performance.md). Native Rust uses the debug profile and the UI uses the production Vite bundle. Concurrent compilation and benchmarks affected wall times. These results do not qualify release startup, establish a memory bound or demonstrate a persistent memory leak.

The baseline executable came from the P11 handoff at revision `11efe86`, with SHA-256 `867749721d913fa9a53023e188bab35eda4ff4229941e05c7ce0013ce2950416`. Three fresh launches used identical fixture bytes and timed actions. The first display pass checked Explorer only. The following two checked all twelve routes for each configuration. This difference occurs after the timed actions and navigation samples.

Three further launches of the working tree based on the same revision used debug executable SHA-256 `9d13ccb38acf27fcd026f4aad4028f7328159fc71d4666a6cae230faa52eb1cf`. This intermediate build evicted inactive pages immediately. The final three runs used SHA-256 `a62f117a0b1c5d7eefe24f50a9a058bd047721261eede59dc86a3c12cbedf2f3` and kept unfiltered landing pages for five seconds. All six passed the full 12-route × 12-configuration display check. Memory figures use decimal MB.

| Observation | Baseline median (range) | Immediate page eviction median (range) | Final, 5 s retention median (range) |
| --- | ---: | ---: | ---: |
| Startup, ms | 1,219 (1,141–1,347) | 1,563 (1,245–1,876) | 1,493 (1,341–1,613) |
| First 12-route pass, ms | 781.9 (573.7–865.6) | 930.0 (846.2–1,027.1) | 949.4 (710.1–956.6) |
| Third 12-route pass, ms | 344.3 (261.4–433.0) | 504.1 (496.4–536.4) | 395.0 (371.2–402.8) |
| Third pass, root commits | 22 (22–24) | 31 (30–31) | 24 (22–26) |
| Typing, root commits | 14 (13–15) | 0 (0–1) | 0 (0–0) |
| Typing, ms | 154.8 (74.4–218.1) | 69.0 (57.5–145.0) | 79.0 (67.6–122.2) |
| Submitted search, ms | 66.9 (31.9–72.1) | 55.2 (46.7–66.5) | 71.7 (56.0–88.7) |
| Severity filter, ms | 72.4 (34.3–82.5) | 48.5 (48.1–60.2) | 63.3 (62.2–78.1) |
| Scrolling, ms | 228.9 (182.2–231.8) | 181.6 (178.4–181.7) | 181.5 (177.2–187.1) |
| Maximum mounted Explorer rows | 27 (27–27) | 27 (27–27) | 27 (27–27) |
| WebView2 private memory at empty dashboard, MB | 204.9 (202.1–209.0) | 201.3 (201.3–201.7) | 202.1 (200.8–205.3) |
| WebView2 private memory after third pass, MB | 331.9 (331.1–342.1) | 333.5 (323.1–345.4) | 340.9 (325.6–351.2) |
| JS heap used after third pass, MB | 13.6 (13.5–14.4) | 14.1 (10.3–22.7) | 13.6 (10.2–13.9) |
| Host working set after third pass, MB | 91.2 (90.9–93.4) | 91.3 (91.3–91.6) | 90.1 (85.6–91.2) |
| Host private memory after third pass, MB | 21.4 (20.8–21.5) | 22.8 (21.4–22.8) | 21.0 (20.7–21.2) |

All nine runs returned identical payload sizes. The 100-row event response occupied 28,742 bytes, event detail 739 bytes, job history 338 bytes, dashboard 2,626 bytes and the ATT&CK matrix 161,706 bytes. Log length and record shape affect these sizes.

The consistent gain was fewer commits while typing. Startup and navigation were slower in the second series. On the third pass, immediate cache eviction meant the Explorer needed six commits compared with three or four previously. Detection, indicators, investigations and evidence each needed two instead of one. After restoring brief landing-page retention, third-pass commits fell from a median of 31 to 24 and the median third pass took 395.0 ms, still above the 344.3 ms baseline. All three final runs recorded zero commits while typing. The final startup, submitted search and first navigation medians were also above baseline. Varying host load and the small sample prevent attributing elapsed-time changes to a single cause. No reduction in overall process memory is established by these samples.

## Engineering changes

- Explorer holds the unsubmitted query inside its form. Changes to URL search parameters resynchronize the input without replacing the focused element. Submission still performs an explicit server-side query. The React Profiler regression test checks that typing alone causes no Explorer commit or additional query.
- The persistent import coordinator owns the 750 ms active-job poll. Import History observes the same cache. While records are arriving, the coordinator invalidates dependent pages at most once every five seconds, then immediately on terminal status, including cancellation and failure. Blocked queues do not keep idle polling alive. A newly started job supersedes any in-flight history request. The monitor regression test exercises both observers and cancellation.
- The first profiling pass exposed the cost of refetching even an unchanged landing page. Dashboard, Explorer, alerts, indicators, cases and evidence now keep their unfiltered first page for up to five seconds after the last observer leaves. Invalidation and explicit freshness policies still take effect immediately. Cursor, scope and file-grant projections are eligible for immediate collection once unobserved. Other inactive queries expire after 30 seconds. A fake-clock test exercises immediate invalidation and expiry. Another test abandons 200 page and preview keys, leaving only the observed page and reusable source list.
- Completed job history no longer triggers duplicate refreshes merely by opening the evidence, detection or local feed routes. Shared date and number formatters avoid rebuilding locale objects for each visible table cell. Detail queries stay lazy and both the existing table and ATT&CK virtualization remain in place.
