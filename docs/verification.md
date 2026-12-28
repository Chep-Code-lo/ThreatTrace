# Desktop verification

## Windows continuation from 11efe86 · 2026-12-28

The clean baseline passed both format checks, Rust check, strict Clippy, the workspace tests (80), frontend lint, frontend tests (33), IPC verification and production frontend build. The baseline had 12 routes, schema 8 and 66 commands. The following checks apply to this working tree. Test data was isolated from the user's application data.

| Outcome | Command or check | Coverage |
| --- | --- | --- |
| Passed | `cargo fmt --all -- --check`, `cargo check --workspace`, `cargo clippy --workspace --all-targets -- -D warnings` | MSVC workspace and examples |
| Passed | `cargo clippy -p threattrace-core --all-targets --locked --features import-profile -- -D warnings` | Optional stage clocks and storage experiment |
| Passed | `cargo test --workspace` | 83 core units, 7 desktop units, 3 existing integrations and 2 new recovery integrations. The two opt-in cases below are excluded from the 95. |
| Passed | Isolated opt-in Windows ACL and large snapshot tests | See [recovery methodology and per-run sizes](recovery-testing.md). Controlled SQLITE_FULL and SQLITE_READONLY are separate from the Windows directory test. |
| Passed | `npm run format:check`, `npm run lint`, `npm test`, `npm run build` | 36 tests in 16 files. Concurrent native compilation and unbounded jsdom parallelism triggered 5-second timeouts in earlier runs. With two workers the unchanged timeouts pass. |
| Passed | `node scripts/verify-ipc.mjs` | 66 scoped command contracts and grants |
| Passed | `npm run tauri build -- --debug --no-bundle`, `node scripts/desktop-smoke.mjs` | Windows WebView2. The final ordinary run reached the isolated app in 2,788 ms. This is a debug automation measurement. |
| Passed | Native guard check | A second debug process encountering a locked temporary workspace displayed a warning and exited without opening a database. The host tests cover lock release on process exit. |
| Passed | `npm run tauri build -- --no-bundle`, `npm run tauri build` | Windows release compiler and both unsigned bundle targets. The second invocation rebuilt the application with the final source and UI. |
| Passed | `node scripts/desktop-smoke.mjs --profile` | Three final observations covering all 12 routes at 12 WebView2 viewport settings. [Timings, payloads and memory](desktop-performance.md). |
| Passed with limited scope | `scripts/Test-WindowsSandbox.ps1` separately for MSI and NSIS | Fresh offline guests with WebView2, headless SYSTEM, custom NSIS destination. Silent installation, removal, LocalAppData marker and installed binary digest on reinstall passed. No interactive app launch. |
| Passed | Manual release examples and storage inspection | See [benchmarks](performance.md) and the [stage and equivalence report](performance-audit.md). |

The native smoke exercised an empty dashboard, Settings backup, JSONL import and field mapping, event filtering and raw detail, CSV save, restore, XML and seven binary EVTX records, repeat deduplication, source SHA-256, original frames, rendered XML, alert review, rule versioning, reanalysis, IOC review and exchange, correlation, case links and activity, evidence hashing and export, ATT&CK filters, feed import and nine report previews with JSON export.

**Limitations.** Hosted CI and Linux/macOS builds were not run locally. The manual million-row and NTFS recovery exercises are skipped in the ordinary test runner. Physical disk exhaustion, power loss, physical monitors and true OS DPI changes were not tested. An interactive guest is needed for standard-user release workflows. No signing or publishing was attempted.

### Current local Windows artifacts

`scripts/Test-WindowsPackages.ps1` generated a local manifest under the ignored target directory. A separate invocation with `-ExpectedManifest target/qualification-current.json` verified the three hashes. The app is x64. The MSI is per-machine x64 with an embedded cabinet. NSIS uses an x86 launcher for the x64 application. Product version remains 0.1.0. All three files returned `NotSigned`. These digests identify the current local files and provide no publisher authentication.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `threattrace.exe` | 23,160,320 | `0F1AC6FD4AF4ED761FDAF15CE8AD3B8B3668ED11215ECC333B2A9EB031232C96` |
| `ThreatTrace_0.1.0_x64_en-US.msi` | 8,409,088 | `A88CC19161C2FD3A1B70D37E95B386840D29D279BF57324769EEE570BDC93049` |
| `ThreatTrace_0.1.0_x64-setup.exe` | 5,951,097 | `85326A5E2DCA71C7DE6525BC9EDE148A42FF81B02D37715609119F43128C20F4` |

See the [installer lifecycle log and standard-user checklist](release-checklist.md) for the exact scope of guest tests. Build output lives under `target/release` and was not published.

## Historical P0–P11 continuation on Windows · 2026-12-28

The clean e375a08 baseline passed 50 Rust and 17 frontend tests. The EVTX milestone passed 63 Rust and 19 frontend tests. The detection milestone passed 65 Rust and 21 frontend tests, including cancellation followed by another scan. All three passed workspace checks, strict Clippy, both format checks, ESLint and the TypeScript/Vite build. The initial EVTX release build succeeded. The [benchmark](performance.md) uses a separate optimized example.

```powershell
. .\scripts\Import-BuildEnvironment.ps1
cargo fmt --all -- --check
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
npm run format:check
npm run lint
npm test
npm run build
npm run tauri build -- --debug --no-bundle
node scripts/desktop-smoke.mjs
npm run tauri build -- --no-bundle
```

The native smoke script uses isolated debug data and process-specific Windows dialogs. It checks JSONL, Explorer, CSV, backup, confirmed restore, XML, EVTX auto and explicit selection, seven inserted and seven duplicates, precision-safe identifiers, full source SHA-256, rendered XML and original frame bytes. It also changes an alert to triage, disables a rule, verifies that the alert retains version one, then rescans nine events without duplicating alerts. SQLite quick and foreign key checks passed for the isolated detection dataset. No personal log file is required. The synthetic binary fixture also decoded as seven records in Windows Event Log Reader.

The local indicator milestone passed all 67 Rust and 23 frontend tests. The debug smoke test changed an observed indicator to suspicious, added it to the watchlist, checked related events and alerts and used native dialogs to export four source records for three indicators and read them back. No duplicate indicators or observations were created. The optimized Windows build for detections passed. A later overlapping build picked up the correlation module declaration before its implementation existed and failed on an unresolved import. The final verification below supersedes that intermediate attempt.

The correlation milestone passed the Rust suite (70 tests), frontend suite (25 tests) and the Windows debug smoke run. It verified a nine-event chronological timeline, unknown times last, seven matched host events, group focus and return to the full timeline. Core tests separately cover extreme timestamps, process ambiguity, distinct indicators sharing event IDs, sequence scope, cancellation and persisted pages.

The investigation milestone passed all 71 Rust tests, 27 frontend tests and the expanded debug smoke test. The native script follows a bookmark from EVTX inspection, creates a case, attaches the event, records a note, changes the status, checks four audit entries and reads the resulting timeline. The previously queued optimized build completed successfully once the correlation implementation was in place.

The evidence milestone passed format checks, workspace check, strict Clippy, 74 Rust and 29 frontend tests, ESLint, production frontend and debug Tauri builds, and the Windows smoke test. The script acquired the synthetic EVTX through a separate native grant, verified its case link, SHA-256 and custody, compared the exported .bin byte-for-byte, checked the original again and parsed the full JSON manifest. The isolated schema 7 workspace returned `ok` from SQLite quick_check and zero rows from foreign_key_check. Deferred foreign key failure tests exercise cleanup on commit failure.

The offline ATT&CK milestone passed 75 Rust and 30 frontend tests, strict Clippy, both format checks, lint, frontend build and debug desktop smoke. The 27-alert regression case changed the current rule mapping and verified two pages of historical matches and a single distinct case. Smoke checked the local dataset size, version-one observations after disabling version two and the severity filter. EXPLAIN QUERY PLAN showed the migration 008 covering index on the case join.

Local CSV feed testing passed all 76 Rust and 31 frontend tests and native smoke. It checked one new indicator, one existing indicator with a suspicious local verdict and one invalid row. The desktop exposed no endpoint and no enabled remote feed.

Reporting increased the suites to 78 Rust and 33 frontend tests. The first strict TypeScript build caught a missing job timestamp type and unchecked test array indices. Both were corrected. Workspace format, check, strict Clippy and tests, frontend format, lint, tests and production build then passed. Rust tests include a 110-event Unicode sample, 64 KiB preview bound, cancelled generation, scope validation, all four desktop renderers, and attempts to replace existing files. `node scripts/verify-ipc.mjs` verified 66 application commands across the Tauri build manifest, handler registry, generated allow files, main-window capability and typed calls. The only core permissions are event listen and unlisten. The P9 debug build and native smoke run previewed all nine report types, checked each serialized response against 64 KiB and verified a JSON report with nine event rows, application version and completed job.

### Final hardening checks on Windows

After statement caching, transaction-level metrics, cancellation registry changes and evidence failure handling, all 80 Rust tests passed, including a second run with `cargo test --workspace --locked --quiet`. The suite consisted of 72 portable units, 5 desktop units and 3 integration tests. Format checks, workspace check, strict all-target Clippy, lint, 33 frontend tests across 14 files, production frontend and debug Tauri builds, command verification and `git diff --check` passed. The Rust toolchain is standalone. No alternate toolchain was run.

The final debug smoke test passed every listed workflow on WebView2, from backup and import through the nine report previews and native save. A subsequent read-only database check found schema 8, nine events, seven exact EVTX frames, fourteen source occurrences, one case, one evidence record, one report audit entry and no enabled or endpoint-bearing feeds. Every background job was complete. SQLite `integrity_check` returned `ok` and `foreign_key_check` was empty. See [measurements](performance.md) for the debug launch observation and release example runs.

### Windows x64 packaging

```powershell
npm run tauri build -- --no-bundle
npm run tauri -- bundle --bundles nsis
npm run tauri -- bundle --bundles msi
```

The optimized build and both bundle commands passed. Tauri used the local NSIS tools and downloaded and hash-verified WiX 3.14.1 at build time. Windows version metadata shows ThreatTrace 0.1.0 for the executable and NSIS installer. Read-only Windows Installer database inspection found product ThreatTrace 0.1.0, an embedded app.cab and a 23,117,312-byte application entry. These files are local build artifacts under `target/release` and are excluded from Git.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `threattrace.exe` | 23,117,312 | `1ADC6D303E648A1E99C8B84F3A193B48393361688ACEA5BEB84C0272DD3030F2` |
| `bundle/nsis/ThreatTrace_0.1.0_x64-setup.exe` | 5,941,080 | `19330348765ABE176C05B108A5794ADD26CECA7B2CB17114502D2DECA2849ECC` |
| `bundle/msi/ThreatTrace_0.1.0_x64_en-US.msi` | 8,392,704 | `CEC7E978C96643171C2B85F77FA88ACF32989E3C6C6A7C02772AA48D71586854` |

All three Authenticode results were `NotSigned`. No installer was executed, distribution signed, Git change published or user workspace opened by the optimized build. Clean Windows install, upgrade, uninstall and release startup, non-Windows builds and a physical drag-and-drop gesture remain unverified. WebView2 is required. Installers may need to provision it on a machine where it is absent. The local Ubuntu WSL environment could see the workspace but lacked Cargo, GTK 3 and WebKitGTK 4.1 development files, so Linux desktop checks were environment-blocked. No system packages were installed.

## Verified initial MVP

This is the historical MVP baseline. The current code, test counts and executable are covered in [development status](DEVELOPMENT_STATUS.md).

Verified on Windows 11 Pro 64-bit (10.0.26300), Rust 1.100.1, Node 24.13.0 and npm 11.6.2 on 2026-12-27.

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed |
| `cargo clippy --workspace --all-targets -- -D warnings` | Passed |
| `cargo test --workspace` | 29 tests passed: 26 portable core unit tests, 2 integration workflows and 1 desktop service test |
| `npm run format:check` | Passed |
| `npm run lint` | Passed |
| `npm test` | 11 tests passed across 5 files |
| `npm run build` | Strict TypeScript and Vite production build passed |
| `npm audit --audit-level=high` | Zero reported vulnerabilities at test time |
| `npm run tauri build -- --debug --no-bundle` | Built `target/debug/threattrace.exe` |
| `npm run tauri build -- --no-bundle` | Built optimized `target/release/threattrace.exe` (13,381,632 bytes) |
| Native Windows/WebView2 workflow | Passed with isolated debug app data and labeled fixtures |
| 100,000-event release benchmark | Completed; methodology and observations in [performance.md](performance.md) |

Release executable SHA-256: `E674775349D6356942F5ECAFD3FF287E4B64DA0E710789D143830DC57733E685`.

The native workflow starts the desktop application, checks the empty SQLite-backed dashboard, chooses a JSONL fixture through the real native file dialog, reviews a parsing preview, queues the import through the React form, observes four committed records, searches to one event, opens its raw source panel, saves one matching event through the real native CSV dialog, and verifies the populated dashboard. Raw record number and CSV content are also checked. The script closes only its own test process; normal application data is not used. A screenshot is written to `target/desktop-smoke.png`.

Native testing found and corrected a real issue: copying preview suggestions into explicit mappings rejected mixed-shape records that omitted optional fields. Defaults now remain per-record auto detection; explicit user selections retain strict validation. A frontend regression test covers the four-record mixed-shape case.

Core tests include malformed and oversized records, invalid UTF-8, quoted CSV and TSV, partial imports, deduplication, cancellation/concurrency limits, truncated JSON arrays, timestamp normalization, query injection resistance, IPv4/IPv6 CIDR, stable cursors, FTS5, migration/reopen recovery, database rollback, cached aggregates, full-message export, formula neutralization, cancelled-export cleanup and audit scope retention.

Windows and Linux CI checks are configured. Linux/macOS compilation and native testing, installer packaging, code signing, backup/restore and the later product phases have not been validated in this session. The native end-to-end test uses a debug binary; the optimized release binary was built successfully. Runtime startup, idle memory and UI latency targets remain unmeasured.

History commands return the latest 100 jobs and up to 100 errors per job. All import errors remain persisted. Event pages contain at most 100 summaries; source lists and timeline buckets are also bounded as described in [query.md](query.md). The MVP implements local event analysis, not detection, IOC verdicts, investigation custody, intelligence providers or the full reporting suite.
