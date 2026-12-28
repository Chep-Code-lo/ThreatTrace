# Windows desktop profiling

## P23 and P25 · Workspace recovery and repeated operations

Run these separately on an interactive Windows desktop, after building `target/debug/threattrace.exe` with `npm run tauri build -- --debug --no-bundle`. Use the debug binary only. Each script starts a new temporary workspace and WebView2 profile. The launcher checks that the expected isolated database exists before driving any workflows. It closes the test app and prints the location of the synthetic workspace.

| Command | Workload |
| --- | --- |
| `node scripts/desktop-smoke.mjs` | End-to-end workflows, database-only recovery and full workspace recovery |
| `node scripts/desktop-smoke.mjs --soak` | Four cycles using database-only backups, compatible with the previous build |
| `node scripts/desktop-smoke.mjs --soak-workspace` | Same cycles with database plus managed evidence |
| `node scripts/desktop-smoke.mjs --profile-dialogs 64` | Repeat native file selection without imports or route changes. The default is 16, with optional multiples of 16 through 96. |
| `node scripts/desktop-smoke.mjs --profile-dialog-host 32` | Same picker control with host-only Windows thread, handle, USER and GDI counters. Uses the same limits. |

The ordinary smoke test saves a full backup after acquiring the synthetic EVTX file and linking it to a case. It then restores an empty database and moves just the isolated fixture's managed copy aside. Restoring the full snapshot must recover the event count, exact EVTX frame, rendered record, source hash, alert decision, rule version, IOC verdict, feed, case note and evidence link. The test requests a fresh SHA-256 verification of the recovered managed bytes. It also checks the source fixture and snapshot are unchanged and the Event Explorer displays the recovered total.

The repeated tests use one app process and start with the same ordinary smoke data through report export. Each cycle takes a snapshot, imports 1,000 synthetic JSONL records, submits three searches that each match 100 events, opens and closes a case, inspects evidence as a named test analyst, previews a report, cancels a separate 100,000-line import and restores the snapshot. The test checks committed rows after cancellation and requires nine records plus the original evidence metadata after each restore. The deterministic 1,000-line batch has SHA-256 `d4494ed77d82c654a52fde76dec0b4ba714b77a4c332db58ca7ce708fdbaad72`. The cancellation file repeats it 100 times. These small synthetic workspaces exercise lifecycle behavior and do not measure ingestion throughput.

### Measurement scope

`desktop-soak.json` contains counters sampled at the empty dashboard, populated dashboard, import completion, report preview and each post-restore dashboard. A final 32-second idle period exceeds the inactive-query retention interval. A separate diagnostic sample after forced renderer garbage collection helps distinguish reclaimable JS allocations. The measurements cover the Rust host and its Windows descendants, with WebView2 broken out. Process-tree working sets can count shared pages more than once. The sampled maximum is a lower bound on the actual peak. A separate host counter records peak working set since process launch. The sampler and node test driver run outside the measured tree.

The idle probe opens the isolated database read-only with no sharing and immediately closes it. A successful probe establishes a moment when no other process held the database file open. This cannot rule out brief connections between samples. The debugging protocol records only the names and counts of local IPC POST requests during idle windows. Before each window a control call checks that command traffic is visible. Chromium's event listener and node counts include objects eligible for garbage collection. Compare samples from the same page.

### Process-tree results

The measurements use the Windows development machine described in [performance.md](performance.md), native debug builds, production UI bundles and decimal MB. The working tree based on `106871c` produced debug executable SHA-256 `cee8a11dd22feaa69b075497efb10601c49814e431f500fae7a2195495ffdeb1`. The ordinary smoke test passed on this build, including recovery of managed evidence after its original workspace copy was moved aside. Launch through the first dashboard response took 2,769 ms in that run.

Each column represents one fresh launch with all four cycles passing. The sampled tree comprised the host, six WebView2 processes and a console host. The two database columns use the same operation sequence. The last column adds managed evidence verification and recovery, so it measures a different workload. The two final runs also count global window and document listeners. Every cancellation finished before inserting new rows. The cancellation file repeats data already imported with deduplication enabled. Interrupted transaction coverage is documented separately in [recovery testing](recovery-testing.md).

| Observation | Baseline `106871c` · database | Updated · database | Updated · full workspace |
| --- | ---: | ---: | ---: |
| Tree private memory, empty dashboard | 206.1 | 210.5 | 206.4 |
| Tree private memory, populated dashboard | 322.6 | 358.9 | 346.1 |
| Tree private memory, restores 1–4 | 362.0 / 376.5 / 389.3 / 406.7 | 384.3 / 364.5 / 384.3 / 402.9 | 401.4 / 403.4 / 358.2 / 373.6 |
| Tree private memory, settled / forced GC | 327.4 / 307.5 | 332.3 / 312.5 | 321.2 / 309.4 |
| Maximum sampled tree working set | 731.9 | 727.3 | 730.6 |
| Maximum sampled tree private memory | 406.7 | 402.9 | 403.4 |
| Host peak working set | 105.5 | 105.8 | 107.7 |
| Host private memory, settled | 27.9 | 27.1 | 27.3 |
| WebView2 private memory, settled | 297.5 | 303.2 | 292.0 |
| JS heap used, settled / forced GC | 14.1 / 11.4 | 18.9 / 11.4 | 14.0 / 11.4 |
| Host handles, populated / fourth restore / settled | 784 / 853 / 829 | 800 / 857 / 833 | 790 / 857 / 830 |
| Host threads, populated / fourth restore / settled | 45 / 45 / 39 | 51 / 46 / 40 | 46 / 45 / 39 |
| Documents / DOM nodes / JS listeners, forced GC | 2 / 842 / 1,490 | 2 / 842 / 1,490 | 2 / 842 / 1,490 |

The tree's private bytes fell during natural idle by 79.4 MB on baseline, 70.6 MB on the updated database run and 52.4 MB on the full workspace run. An earlier baseline pilot sampling only the host and six WebView2 processes saw 357.7 MB at restore 4 and 332.9 MB after idle. The small differences between launches do not establish an improvement or a fixed memory ceiling.

All three runs had seven successful idle database probes, no observed IPC calls in five 2.5-second idle windows, and one `get_database_status` POST in the 32-second idle window, consistent with the shell's 30-second timer. Neither final run showed a persistent job poll or growth in global subscriptions. Every populated dashboard had five window listeners and five document listeners. The import and report pages each had five and three respectively. On the updated database run Chromium reported 4,177 listeners at idle, falling to 1,490 after forced collection. All three runs reached the same 842 nodes and 1,490 listeners after forced GC. No application change was made on the basis of these short samples. The native picker control below isolates an increase in host handle counts.

### Final staged-evidence check

After adding an independent read of the restored files, `--soak-workspace` passed another four cycles on debug executable `375DB7A9E6017ADDA3E6298FF99C40C73E72C556740A61F639AD5CD64551CC97`. Startup in this session was 1,278 ms. The eight-process tree included six WebView2 processes. The maximum sampled working set was 746.5 MB and maximum sampled private memory was 416.6 MB. After the fourth restore the tree held 403.6 MB private. It settled to 336.5 MB after 32 seconds, including 304.3 MB in WebView2 and 30.2 MB in the host. The extra garbage collection probe reduced tree private memory to 319.8 MB. Only one scheduled database-status request was observed during the 32 seconds. Each cycle returned to nine events after cancellation of the duplicate input and restoration. The earlier table remains a separate run. These are debug measurements with a synthetic profile, not installed-release idle values.

### Native dialog control

On the baseline debug executable from `106871c` (SHA-256 `a62f117a0b1c5d7eefe24f50a9a058bd047721261eede59dc86a3c12cbedf2f3`), 64 successive database status calls kept the host handle count at 333. Selecting the same synthetic text file through the native evidence picker yielded 710, 729, 755, 773 and 794 handles after selection 1, 4, 8, 12 and 16 respectively. After 32 seconds of idle time the process had 763 handles and 40 threads, down from 794 and 47. The database handle probe succeeded throughout, and the idle window saw one scheduled `get_database_status` call.

This control uses the existing single-slot evidence grant, which replaces the previous selection without acquiring evidence. It reproduces some handle retention without navigation or an import. These observations do not identify the handle types or establish whether Windows shell resources plateau over longer sessions. The test writes `desktop-dialogs.json` alongside its synthetic fixture.

On the updated debug build the extended control completed 64 native selections in 349.557 seconds including sampling and idle windows. The initial 64 database status calls left the count at 335 handles. Each batch of 16 selections used the same isolated text fixture. Batch timings include automation and sampling. The first batch included additional warm-up samples after selections 1, 4, 8 and 12. A final 60-second idle observation followed the fourth 32-second window.

| Selections | Batch time, s | Host handles before / after idle | Threads after idle | Host private MB after idle | Tree private MB after idle |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 61.377 | 799 / 772 | 40 | 24.25 | 218.90 |
| 32 | 29.931 | 857 / 832 | 39 | 25.53 | 223.62 |
| 48 | 29.721 | 917 / 894 | 38 | 26.62 | 222.34 |
| 64 | 29.416 | 982 / 960 | 39 | 26.89 | 222.98 |
| 64, additional 60 seconds idle | — | 960 / 924 | 30 | 25.67 | 222.91 |

After warm-up, equal idle intervals left an additional 60, 62 and 66 handles per batch, about 3.9 per selection. No handle plateau appeared through 64 selections. The extra minute reclaimed 36 handles, leaving 152 more than after the first batch. Each 32-second window contained one database health request and the extra minute contained two. The database probe succeeded at all 15 samples. The control confirms retained handles on this Windows native picker path. It does not identify a leaking component or establish unbounded growth.

The separate 32-selection host control completed in 188.247 seconds on the same updated debug executable. It queries only the launched application's PID with Windows process counters and `GetGuiResources`. The control never enumerates other processes or inspects individual handles. GDI and USER object counts are independent Windows counters.

| Sample | Host handles | Live threads | GDI objects | USER objects | Host private MB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Before and after 64 database status calls | 333 | 31 | 13 | 29 | 11.03 |
| First selection | 713 | 43 | 76 | 50 | 19.56 |
| 16 selections, 32 seconds idle | 759 | 38 | 76 | 48 | 22.91 |
| 32 selections, 32 seconds idle | 827 | 39 | 76 | 49 | 24.49 |
| After 60 more seconds idle | 825 | 39 | 76 | 49 | 24.85 |

The second batch added 68 handles after equal idle periods. GDI stayed flat and USER objects and live threads each rose by one. These counts do not show a new live thread or GUI object retained per dialog. The extra minute reclaimed only two handles on this run.

Source review found that `tauri-plugin-dialog` 2.9.0 runs the callback on a waiter thread. The Windows backend of `rfd` 0.18.0 uses another thread for the dialog and initializes a single-threaded COM apartment. Its normal path releases the shell objects, frees path buffers and uninitializes COM. Tauri's blocking helper delegates to the same callback path. No unchecked application-owned file handle or persistent database connection was identified. A separate test linked the existing debug `rfd` 0.18.0 library directly with Rust 1.100.1. It selected only the same synthetic text file, without ThreatTrace, Tauri, React, WebView2 or SQLite. A PID-scoped helper selected the fixture 32 times. Each process reported handles after 32 seconds idle at 16 and 32 selections. Two series overlapped on this desktop and ran in distinct processes.

| Isolated picker | Series 1, 16 → 32 | Series 2, 16 → 32 |
| --- | ---: | ---: |
| `AsyncFileDialog`, separate waiter for each selection | 689 → 755 | 695 → 748 |
| `FileDialog`, same thread reused | 554 → 632 | 556 → 637 |

Both paths reproduced the increase. Reusing a thread alone did not eliminate it. The counters do not identify which resources remain live or whether the source is in the library, a shell extension or Windows itself. Before changing the application, repeat with a clean interactive guest and compare handle types and retention against the native Windows common dialog without third-party shell extensions.

## P18 · Historical navigation and rendering profile

The opt-in profile uses the same isolated WebView2 debug launcher as native smoke. It creates its own empty workspace and selects a newly generated 1,000-record JSONL fixture through the native file picker. The records are synthetic. They contain sequential UTC timestamps, 30 synthetic hosts, 100 keyword matches and 50 high-severity matches. The fixture SHA-256 is `73b303a2c77e6d1da41edf8e5d82fdb20eb54dae297d8a8e4ceae5dc65813257`.

### Reproduction

From the repository root on Windows with WebView2 and an interactive session, run the following commands with the MSVC environment loaded. Use the debug executable built by the first command. The release executable has no workspace override and must never be substituted.

```powershell
npm run tauri build -- --debug --no-bundle
node scripts/desktop-smoke.mjs --profile
```

Each invocation launches and closes one test process. It prints the isolated directory path and writes aggregate results to `desktop-profile.json` there. The profile and ordinary desktop smoke run separately. Neither test requires an external API. Do not run two native dialog tests concurrently.

### What the profile measures

- Startup measures process launch through debugger attachment, the desktop shell, a healthy database and an empty dashboard response. The test then reloads the view once with a test-only React DevTools hook that counts whole-root commits. Counts can include independent work on the same React root. No event values or component props are collected by the hook.
- Three navigation passes visit all twelve routes. A visit waits for its heading, the absence of the main loading spinner and two animation frames. First-pass Imports is already open after ingestion. The sums include dispatch and browser paint delays. They exclude the memory sampler and are not a measure of all asynchronous work.
- The scroll test traverses a 100-row Explorer page in twenty steps and checks that the final row is reachable. Search measures the 13-character draft separately from submission and a subsequent severity filter. Submission and filtering wait for the expected server-side count and two frames. Timing includes CDP and display scheduling.
- IPC samples use actual commands in the isolated WebView and calculate the UTF-8 byte size of the serialized JSON result. These are payload sizes excluding transport overhead.
- Host working set, peak working set and private bytes are sampled using Windows process counters. WebView2 values are sums across descendants of the test process. Working-set sums can count shared pages more than once. Chromium heap usage is sampled without forcing garbage collection. The final display test resizes and repaints many viewport surfaces, so its memory observation is distinct from the three route passes.
- The display test emulates 1366×768, 1920×1080 and 2560×1600 at 100%, 125%, 150% and 175% using CSS viewport size and device pixel ratio. It checks document overflow on all routes, access to the last sidebar link, a rendered virtual table and the bounds of the event detail drawer. Physical monitor changes, Windows shell chrome and native dialog scaling require separate verification.

### Measurements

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

### Engineering changes

- Explorer holds the unsubmitted query inside its form. Changes to URL search parameters resynchronize the input without replacing the focused element. Submission still performs an explicit server-side query. The React Profiler regression test checks that typing alone causes no Explorer commit or additional query.
- The persistent import coordinator owns the 750 ms active-job poll. Import History observes the same cache. While records are arriving, the coordinator invalidates dependent pages at most once every five seconds, then immediately on terminal status, including cancellation and failure. Blocked queues do not keep idle polling alive. A newly started job supersedes any in-flight history request. The monitor regression test exercises both observers and cancellation.
- The first profiling pass exposed the cost of refetching even an unchanged landing page. Dashboard, Explorer, alerts, indicators, cases and evidence now keep their unfiltered first page for up to five seconds after the last observer leaves. Invalidation and explicit freshness policies still take effect immediately. Cursor, scope and file-grant projections are eligible for immediate collection once unobserved. Other inactive queries expire after 30 seconds. A fake-clock test exercises immediate invalidation and expiry. Another test abandons 200 page and preview keys, leaving only the observed page and reusable source list.
- Completed job history no longer triggers duplicate refreshes merely by opening the evidence, detection or local feed routes. Shared date and number formatters avoid rebuilding locale objects for each visible table cell. Detail queries stay lazy and both the existing table and ATT&CK virtualization remain in place.
