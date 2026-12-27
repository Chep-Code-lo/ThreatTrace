# Verified initial MVP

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
