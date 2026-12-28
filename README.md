# ThreatTrace

**ThreatTrace** là ứng dụng desktop **red-team** để điều tra log bảo mật trên máy cục bộ. Nhập Windows Event Log (EVTX), log JSON/JSONL/CSV/TSV/XML/Syslog/text → chuẩn hóa → tìm kiếm bằng ngôn ngữ truy vấn an toàn → phát hiện rule offline → đối chiếu IOC, correlation, case, evidence, MITRE ATT&CK, feed, báo cáo và backup/restore. Toàn bộ dữ liệu nằm trong SQLite cục bộ; trang **Red Team** cung cấp các primitive không giới hạn: raw SQL, filesystem, shell và HTTP.

[![Rust](https://img.shields.io/badge/Rust-1.94%2B-orange)]() [![Tauri](https://img.shields.io/badge/Tauri-2.13-blue)]() [![React](https://img.shields.io/badge/React-19-61dafb)]() [![SQLite](https://img.shields.io/badge/SQLite-FTS5%20%2B%20WAL-003b57)]()

> [!WARNING]
> **Chế độ red-team**: các rào cản bảo mật ban đầu đã bị phá bỏ có chủ đích và được phơi ra qua trang **Red Team** (`redteam_sql`, `redteam_read_file`, `redteam_write_file`, `redteam_list_dir`, `redteam_run_command`, `redteam_http`). CSP nới lỏng (`*`, `'unsafe-inline'`, `'unsafe-eval'`, remote `connect-src`), capability cho phép remote URL, validation/giới hạn của query, export, report, rule, IOC, feed, evidence và maintenance đều được nới lỏng. Chỉ chạy trong lab cô lập và coi mọi file/workspace là untrusted.

![ThreatTrace dashboard với thống kê event theo ngày, phân bố severity, event gần đây và tình trạng database](docs/screenshots/dashboard.png)

*Ảnh chụp từ Windows desktop app với [synthetic logs](test-data/README.md) trong workspace cô lập.*

## Mục lục

- [Ảnh chụp giao diện](#ảnh-chụp-giao-diện)
- [Tính năng theo module](#tính-năng-theo-module)
- [Chế độ red-team](#chế-độ-red-team)
- [Kiến trúc & công nghệ](#kiến-trúc--công-nghệ)
- [Dữ liệu & schema](#dữ-liệu--schema)
- [Bề mặt IPC (75 command)](#bề-mặt-ipc-75-command)
- [Cài đặt & phát triển](#cài-đặt--phát-triển)
- [Kiểm thử & xác minh](#kiểm-thử--xác-minh)
- [Hướng dẫn sử dụng chi tiết](docs/USER_GUIDE.md)
- [Tài liệu liên quan](#tài-liệu-liên-quan)

## Ảnh chụp giao diện

Toàn bộ ảnh là PNG chưa chỉnh sửa từ app Windows với fixture tổng hợp trong workspace cô lập.

### 1. Nhập log & Import History

![Hộp thoại preview EVTX với 7 record và suggested field mappings](docs/screenshots/evtx-preview.png)

*Preview EVTX: chọn file → **Preview & map** → xem format tự nhận, field mapping gợi ý → **Queue import**.*

![Import History hiển thị hai lần nhập cùng file EVTX và số lượng duplicate](docs/screenshots/imports.png)

*Import History: lần đầu 7 accepted, lần sau 7 duplicates. **Details** xem job và lỗi record. Cancel giữ nguyên các batch đã commit.*

### 2. Event Explorer & chi tiết event

![Event Explorer với filter đã xóa, hiển thị timestamp, severity, host, source và message từ ba định dạng log](docs/screenshots/events.png)

*Event Explorer: filter theo thời gian, severity, source và search expression; cursor theo ingestion ID.*

![EVTX fields đã decode với EventID tách riêng, EventRecordID, timestamp 7 chữ số thập phân và dữ liệu Unicode](docs/screenshots/event-fields.png)

*Chi tiết event: **Fields** (EventID `4104`, EventRecordID `9007199254740993`), **Rendered XML**, **Binary frame** (byte gốc chính xác).*

### 3. Detections (alert + rule)

![Alert review drawer với link tới triggering event, matched rule, supporting events, indicator và điều khiển review](docs/screenshots/alert-review.png)

*Alert review: link tới event, rule version đã khớp, supporting events, indicator đã link, chọn **Review status**, ghi notes, **Save review**. Sau khi đổi rule, dùng **Reanalysis**.*

### 4. IOC Intelligence, Correlation, MITRE ATT&CK

![IOC Intelligence với domain đang watchlist và local verdict](docs/screenshots/indicators.png)

*IOC Intelligence: local verdict, watchlist, import/export JSON cục bộ. Indicator mới bắt đầu ở verdict `unknown`.*

![Correlation results group theo host, indicator, process ID và user](docs/screenshots/correlation.png)

*Correlation: chọn window thời gian, các field cần so sánh và ordered sequence; mở group để đánh giá quan hệ.*

![PowerShell technique detail với hai rule đã map và hai historical alert](docs/screenshots/technique.png)

*MITRE ATT&CK: coverage hiện tại của rule tách khỏi historical alert (rule đã disable vẫn giữ alert cũ).*

### 5. Case & Evidence

![Case timeline với event đã bookmark, case creation và analyst note](docs/screenshots/investigation.png)

*Investigations: bookmark event/link alert → thêm analyst note → timeline gộp event time, evidence time, link time và note.*

![Evidence drawer với SHA-256 khớp, case đã link và ba custody entry](docs/screenshots/evidence.png)

*Evidence: **Verify SHA-256** kiểm tra managed copy với acquisition hash; export verified copy hoặc JSON manifest.*

### 6. Reports & Backup

![Event summary preview với report provenance, scope đã chọn và các record](docs/screenshots/report-preview.png)

*Reports: đặt scope, chọn format JSON/CSV/HTML/PDF, **Preview report** (tối đa 25 row/section), rồi **Save report**.*

![Settings hiển thị tùy chọn database-only và full workspace với xác nhận full workspace backup thành công](docs/screenshots/workspace-backup.png)

*Settings → Backup & restore: `.ttbackup` (database + raw event) và `.ttworkspace` (database + managed evidence đã verify SHA-256).*

## Tính năng theo module

| Module | Trang | Chức năng chính |
| --- | --- | --- |
| Dashboard | `/dashboard` | Tổng event/import, unique host, phân bố severity, timeline theo ngày, event gần đây, nguồn log, health SQLite, phân bố source, cache 3 giây. |
| Event Explorer | `/events` | Tìm kiếm AST → SQL tham số hóa; filter thời gian/severity/source; cursor ID; chi tiết raw + fields + EVTX frame (hex); CSV export streaming. |
| Detections | `/detection` | 15 built-in rule offline; rule versioning; alert + review status (`new`/`triage`/`resolved`/`false_positive`); aggregation; reanalysis theo scope. |
| IOC Intelligence | `/indicators` | Normalize IOC (`ipv4`, `ipv6`, `domain`, `url`, `email`, `md5`, `sha1`, `sha256`, `file_path`); local verdict; watchlist; bulk JSON import/export. |
| Correlation | `/correlation` | Shared value theo field (host, user, process ID, parent process ID, source/destination IP, IOC, event type, rule match), ordered sequence tối đa 16 bước, possible parent→child links. |
| Investigations | `/investigations` | Case CRUD, status workflow, tags, findings/conclusion/recommendations, analyst notes, typed artifact links (event/alert/IOC/evidence), timeline, graph, activity audit. |
| Evidence | `/evidence` | Acquire managed copy từ original read-only, SHA-256 acquisition, custody entries, verify lại managed bytes, export verified copy & JSON manifest. |
| MITRE ATT&CK | `/attack` | Enterprise v20.2 offline, 706 techniques/15 tactics; matrix coverage hiện tại của rule và historical alert; filter severity/tactic/coverage/search. |
| Local feeds | `/feeds` | Import CSV/JSON/STIX cục bộ; source history; record errors; giữ nguyên verdict/watchlist của analyst. |
| Reports | `/reports` | 9 loại report (event summary, alert summary, IOC inventory, investigation, incident summary, investigation timeline, evidence inventory, evidence custody, ATT&CK coverage); JSON/CSV/HTML/PDF; preview 25 row/section; giới hạn 1–1.000 record. |
| Import History | `/imports` | Chọn file qua native dialog hoặc drag-and-drop; preview & mapping; batch size, dedupe SHA-256; progress, cancel, lỗi record, details. |
| Settings | `/settings` | Health database, journal mode, schema version, storage usage; `.ttbackup` và `.ttworkspace` backup/restore với confirm dialog. |
| Red Team | `/redteam` | Raw SQL, filesystem read/write/list, shell command, HTTP request (TLS verify tắt, redirect follow). |

### Định dạng log được hỗ trợ

- **JSON**: một object hoặc array object, quét incremental.
- **JSONL / NDJSON**: một object mỗi dòng không rỗng.
- **CSV / TSV**: header có tên duy nhất, hỗ trợ quoted delimiter, escaped quote, multiline field.
- **Syslog**: RFC 5424 và RFC 3164; timestamp không có year/timezone được giữ ở dạng unknown.
- **XML**: Event root hoặc Events collection (Windows Event XML), UTF-8, giữ nguyên raw bytes từ mở đến đóng tag, decode entity/numeric reference/CDATA.
- **EVTX**: Windows binary event log, đọc từng physical chunk 64 KiB, giữ exact frame, render XML, source SHA-256 sau khi đọc đủ.
- **Text**: một event mỗi dòng không rỗng, timestamp unknown, severity info.

### Ngôn ngữ truy vấn (Event Explorer)

| Cú pháp | Ý nghĩa |
| --- | --- |
| `powershell` | FTS5 token search |
| `"failed login"` | FTS5 phrase search |
| `power*` | FTS5 token prefix |
| `powershell AND host:workstation` | AND |
| `(failed OR denied) AND NOT user:service` | Boolean + parentheses |
| `severity=high` | Exact typed field |
| `host:work*` | Wildcard `*` (zero hoặc nhiều), `?` (một ký tự) |
| `host:*` | Field tồn tại và không rỗng |
| `id>=100`, `timestamp>="2026-01-01T00:00:00Z"` | Numeric/time comparison |
| `source_ip:10.0.0.0/8` | IPv4 CIDR |
| `destination_ip:"2001:db8::/32"` | IPv6 CIDR |
| `payload.field=value` | Field JSON bất kỳ (`json_extract`, red-team mở rộng) |

Trong chế độ red-team: giới hạn độ dài query/token/term/nesting được mở rộng; mọi field không thuộc allowlist được ánh xạ thành JSON path `$.<field>` qua `json_extract` có bind tham số. Operator ordering cho phép trên mọi field.

### Rule detection (declarative JSON)

Rule mặc định: `tt-process-execution`, `tt-suspicious-powershell`, `tt-encoded-command`, `tt-parent-child`, `tt-persistence`, `tt-scheduled-task`, `tt-suspicious-service`, `tt-authentication-anomaly`, `tt-repeated-failed-login`, `tt-network-anomaly`, `tt-dns-anomaly`, `tt-known-malicious-ioc`, `tt-malicious-hash`, `tt-suspicious-file`, `tt-lateral-movement`.

Ví dụ rule JSON:

```json
{
  "id": "tt-demo-rule",
  "name": "Demo rule",
  "description": "Detects demo pattern",
  "enabled": true,
  "severity": "high",
  "confidence": 60,
  "logSource": null,
  "condition": {
    "op": "all",
    "conditions": [
      { "op": "field", "field": "message", "operator": "contains", "value": "demo" }
    ]
  },
  "aggregation": null,
  "tags": ["demo"],
  "attack": ["T1059"],
  "references": [],
  "version": 1
}
```

Operator field hỗ trợ: `contains`, `equals`, `starts_with`, `ends_with`, `exists`, `regex`, `gt`, `gte`, `lt`, `lte`. Aggregation: `groupBy` (`host`, `user`, `sourceIp`), `threshold` 2–1000, `windowMs` 1s–24h. Trong red-team mode validation được nới lỏng.

### IOC & feeds

- Indicator kinds: `ipv4`, `ipv6`, `domain`, `url`, `email`, `md5`, `sha1`, `sha256`, `file_path`.
- Verdicts: `unknown`, `needs_review`, `suspicious`, `malicious`, `benign`.
- IOC JSON interchange: array các object `{kind, value, verdict, reputation, confidence, tags, watchlist, source}`. Trong red-team mode giới hạn row/byte được nới lỏng.
- Local feed: CSV (`kind,value[,verdict,...]`), JSON array hoặc object có field `objects`/`indicators`/`attributes`/`data`/`response`; STIX subset cho single-value equality pattern `[ipv4-addr:value='...']`, `[domain-name:value='...']`, `[file:hashes.'SHA-256'='...']`, v.v.

### Evidence & chain of custody

- Acquisition đọc original theo 64 KiB chunks, tính SHA-256, kiểm tra size + modification time trước/sau.
- Managed copy đặt tên UUID `<id>.bin` trong `evidence/` của app data dir.
- Custody entries ghi `imported`, `verified_copy_exported`, `manifest_exported`, `integrity_verified`, `integrity_mismatch`, `integrity_missing`, `integrity_unverifiable`, `verified_copy_write_failed`, `attached_to_investigation`, `detached_from_investigation`, `evidence_viewed`.
- Restore database sẽ clear `integrity`/`last_verified_at` → phải verify lại.

### Backup & restore

- **`.ttbackup`**: standalone SQLite snapshot (rollback journal mode), gồm database + raw events + metadata + custody, không gồm managed evidence bytes. Không encrypt.
- **`.ttworkspace`**: archive `TTWORK01` gồm sealed database snapshot + tất cả managed evidence theo UUID order, kiểm tra SHA-256 từng file khi backup và khi restore (staged generation `ws-...`).
- Trong red-team mode: backup được phép overwrite destination hiện có (`persist` thay cho `persist_noclobber`), disk-space check bị bỏ qua, validation/schema/checksum được nới lỏng.

## Chế độ red-team

Thay đổi so với bản hardened ban đầu:

| Hạng mục | Trước | Chế độ red-team hiện tại |
| --- | --- | --- |
| Query | allowlist field, 4096 bytes, 256 token, 512 term, depth 16, numeric-only ordering | unknown field → bound `json_extract`; caps mở rộng (`1<<40` bytes/term, `1<<32` token/depth); numeric & real cho mọi field; CIDR cho mọi field; FTS wildcard `*` linh hoạt |
| CSV export | neutralized spreadsheet formula (`'` prefix) | xuất nguyên văn, không neutralize |
| HTML report | escape `& < > " '` | xuất nguyên văn untrusted HTML |
| Report validation | chặn title/analyst/limit/kind/scope/evidence UUID, extension, max 8 MiB text, 64 MiB output, preview 64 KiB | permissive: chỉ kiểm tra numeric parse tối thiểu; preview không cắt 25 row hay 64 KiB; publish overwrite được phép |
| Rule validation | giới hạn metadata/conditions/size/aggregation, regex size limit, 8 cached regex | permissive: regex không size limit, không giới hạn metadata/condition/aggregation, regex cache không giới hạn; `query_rules` trả full registry; `rule_versions` trả full history; duplicate version upsert; delete rule không cần confirm và không kiểm tra alert tham chiếu; import >100 rule được phép |
| IOC | validate confidence ≤100, verdict enum, source/rep/tags limits, type-specific format/len | chỉ normalize nhẹ: IP parse, domain lowercase, URL parse/bỏ fragment/user/pass, md5/sha1/sha256/email lowercase; không check confidence/verdict/tags/source; import JSON không giới hạn row/byte; export overwrite; empty file được phép; watchlist không giới hạn số lượng/duplicate/positive |
| Feeds | validate kind/name/timeout/cache/interval/endpoint; local-only; 16 MiB; 10k records; 250k nodes; 100 flush/batch; no-change check | permissive: không validate config/endpoint; structured feed không giới hạn size/records/nodes; `sync_local` không kiểm tra local-only, không check already running, không check file changed/meta; `local_feed_history` trả mọi feed; `delete_feed` không cần confirm |
| Remote/AI | disabled; HTTPS hoặc loopback HTTP; strict endpoint; redaction secret; 16 MiB cap; consent required | feature `remote` bật trong `threattrace-core`; endpoint parse bất kỳ scheme/host/credential/query; secret không bị redact trong response; consent không bắt buộc; AI config permissive; preview/send không cần enabled/expiry/config equality |
| Evidence | validate metadata/actor; strict managed name/UUID; regular file; hash verify size+modtime; missing → error; export no-clobber & integrity mismatch block; export manifest no-clobber | validate/actor no-op; managed name no-op; evidence_path không check directory/link; hash_file không check regular/symlink/size/modtime; export overwrite được phép; export_verified xuất kể cả mismatch; manifest overwrite được phép; import_copy cho phép size > i64::MAX check vẫn còn |
| Maintenance | require idle; sidecar reject; header validate; schema objects strict compare; integrity + FK + FTS check; backup no-clobber; restore strips AI/feeds; lock wait timeout BUSY | require_idle no-op; sidecar no-op; validate_header no-op; verify_schema chỉ check user_version + migration history; integrity only read; backup overwrite; restore giữ nguyên AI/feeds enabled; lock timeout vẫn BUSY, nhưng wait có thể block; workspace size/space check bỏ qua; archive magic/version vẫn kiểm tra, nhưng hash mismatch/size/path/extra bytes được chấp nhận; missing evidence khi backup được bù bằng zeros |
| Case/correlation | page limit 100, search 512 bytes, valid_input limits, link/artifact validation, confirmed delete/archive, cursor UUID format, details cap 100 links/notes, activity 50 rows, evidence actor required | page limit permissive, search unbounded, investigate fields unbounded, link/artifact không validate ID/UUID, delete/archive không confirm, details vẫn dùng `LIMIT 100` SQL (bound bằng integer), correlation validate permissive (window/maxEvents/fields/sequence), GROUP_CAP/LINK_CAP=1<<40, RESULT_BYTES=1<<40, correlation_page trả full timeline & groups |
| Jobs | RESULT_CHARS=4096, JOB_LIMIT=100, progress limits i64::MAX, error truncation safe, panic error generic | RESULT_CHARS/JOB_LIMIT=1<<40, progress permissive, error trả `error.to_string()`, list bounds mở rộng |
| Services/desktop | grant expiry 30 phút, max 128 selections, max 32 files, reject symlink/dir/data_dir, size/name limits, changed-file reject, export destination validation, no-clobber, single dialog, export control | service chưa được nới trong pass này (giữ nguyên) — grant vẫn còn; nhưng Red Team commands bypass hoàn toàn mọi grant |
| Tauri config | CSP local-only; capability không remote; `dangerousDisableAssetCspModification` off; 69 command | CSP `*`, `unsafe-inline`, `unsafe-eval`, remote `connect-src`/`frame-src`/`form-action`; capability `remote.urls` cho `http/https/ws/wss://*`; `dangerousDisableAssetCspModification: true`; thêm 6 command `redteam_*` (tổng 75) và permission autogenerated |
| Core feature | `remote` optional off | `threattrace-core` của host bật `features = ["remote"]` để `redteam_http` và AI/remote adapter hoạt động |

### Red Team page — primitive không giới hạn

| Command | Input | Kết quả |
| --- | --- | --- |
| `redteam_sql(sql)` | chuỗi SQL bất kỳ | JSON `{columns, rows}` hoặc `{ok, columns, rows}` khi không có projection |
| `redteam_read_file(path)` | đường dẫn tuyệt đối | `{path, size, text, hex}` |
| `redteam_write_file(path, content)` | đường dẫn + nội dung text | `{path, bytes}`; tự tạo parent dir |
| `redteam_list_dir(path)` | đường dẫn dir | `{path, entries:[{name,path,isDir,isFile,size}]}` |
| `redteam_run_command(command, cwd?)` | lệnh shell (`cmd /C` Windows, `sh -c` Unix) | `{status, stdout, stderr}` |
| `redteam_http(request)` | `{method,url,headers,body}` | `{status,url,headers,body}`; follow tối đa 20 redirect, `danger_accept_invalid_certs(true)` |

> [!NOTE]
> `redteam_http` yêu cầu runtime Tokio đang chạy bên trong `blocking` worker của desktop (host luôn gọi qua `DesktopService::blocking`). Không có timeout mặc định trên HTTP client — request có thể treo nếu server remote không trả lời.

## Kiến trúc & công nghệ

```
React 19 (strict TS) ──► src/services/ipc.ts ──► Tauri 2 IPC (75 command)
                                                │
                                    src-tauri/src/{commands,detection,indicators,
                                    correlation,investigations,evidence,attack,feeds,
                                    reports,maintenance,redteam}.rs
                                                │
                                    threattrace-core (portable Rust, không WebView)
                                    query / db / import / security / cases /
                                    intelligence / jobs / retention / redteam
                                                │
                                    SQLite (bundled) WAL + FK + FTS5 + migrations 1–9
```

- **Frontend**: React 19, React Router 7, TanStack Query/Table/Virtual, Zustand, Tailwind 4, Radix Dialog, Zod, React Hook Form, Recharts, Lucide. Strict TS; mọi data qua `src/services/ipc.ts`.
- **Host**: Tauri 2.13 + `tauri-plugin-dialog` 2.9; `DesktopService` giữ `Database`, `ImportService`, `AnalysisService`, `CorrelationService`, `EvidenceService`, `IntelligenceService`, job services và worker pool semaphore 4; native picker grants opaque (UUID + expiry 30 phút).
- **Core**: `threattrace-core` là crate portable, test độc lập không cần desktop runtime. Gồm: `query.rs` (lexer/parser/AST/compiler → SQL bind), `db.rs` + `db/maintenance{,/workspace}.rs` + `db/evtx_writer.rs`, `import/{mod,reader,normalize,xml,evtx}.rs`, `security/{rules,engine,ioc,exchange,repository,models}.rs`, `cases/{repository,evidence,correlation,models}.rs`, `intelligence/{attack,feeds,reports,remote,ai,models}.rs`, `jobs.rs`, `export.rs`, `redteam.rs`.
- **Worker/concurrency**: Import admission `Semaphore(2)` (red-team mở `1024`), channel parser→writer capacity 2; blocking workers semaphore 4; `JobService` single/multi worker; cooperative cancellation qua `CancellationToken` + SQLite progress handler.
- **Database**: SQLite bundled qua `rusqlite 0.44` (features: `functions`, `backup`, `hooks`, `limits`), WAL, `foreign_keys=ON`, `synchronous=NORMAL`, `trusted_schema=OFF` trong snapshot validation.
- **Parsing**: `evtx = 0.18.0` pinned, default features off (không CLI/Rayon/parallel), per-chunk arena allocation limit 32 MiB; `quick-xml 0.42` cho XML; `regex 1.13` cho rule/IOC extraction.
- **Reporting**: `printpdf 0.14` + bundled `NotoSans-Regular.ttf` cho PDF; CSV qua `csv 1.4`; HTML/JSON/Markdown tự render.
- **Remote/AI**: `reqwest 0.13` (optional, nay bật trong host) + `keyring 3` (OS credential store) cho AI và provider adapters.
- **Dependencies khác**: `sha2`, `chrono`, `uuid`, `tokio`, `tokio-util`, `tempfile`, `fs2`, `parking_lot`, `tracing`, `tracing-appender`, `url`, `thiserror`.

## Dữ liệu & schema

Application data directory (OS app-local-data): `threattrace.db`, `evidence/<uuid>.bin` hoặc `evidence/ws-<24 char>/<uuid>.bin`, `logs/threattrace-YYYY-MM-DD.log`, `threattrace.lock`.

Migrations (schema version 9, không đổi so với bản gốc):

| Version | Nội dung |
| --- | --- |
| 001 | `schema_migrations`, `import_jobs`, `events` + indexes + `events_fts` FTS5 external-content + triggers, `import_errors`, `audit_logs`, `settings` |
| 002 | `detection_rules`, `rule_versions`, `alerts`, `iocs`, `ioc_sources`, `ioc_observations`, `alert_iocs`, `background_jobs` |
| 003 | `investigations`, `investigation_notes`, `evidence`, `evidence_custody`, `investigation_{events,iocs,alerts,evidence}`, `evidence_import_jobs` |
| 004 | `attack_tactics`, `attack_techniques`, `threat_feeds`, `feed_errors`, `provider_cache` |
| 005 | `evtx_records(event_id, frame BLOB, parser)`, `evtx_occurrences(import_job_id, record_number, event_id, file_offset)`, thêm `source_sha256` + `source_modified_at` vào `import_jobs` |
| 006 | Index cho alert/correlation/IOC windows (`alerts_event`, `idx_events_source_ip_time`, `idx_events_user_time`) |
| 007 | `idx_audit_entity` cho activity paging |
| 008 | `idx_alert_cases` cho reverse case lookup từ alert |
| 009 | Drop hai index trùng (`idx_events_user_time`, `idx_events_source_ip_time`) |

## Bề mặt IPC (75 command)

Toàn bộ command được khai báo trong `src-tauri/build.rs`, đăng ký trong `src-tauri/src/lib.rs`, cấp quyền trong `src-tauri/capabilities/main.json` + `permissions/autogenerated/*.toml`, và gọi qua `src/services/ipc.ts`. `node scripts/verify-ipc.mjs` kiểm tra bốn nơi khớp nhau.

| Nhóm | Command |
| --- | --- |
| Dashboard / Explorer | `get_dashboard`, `query_events`, `get_event`, `list_sources`, `get_database_status` |
| Import | `select_import_files`, `preview_import`, `start_import`, `cancel_import`, `list_import_jobs`, `list_import_errors` |
| Export | `export_events`, `cancel_export` |
| Detection | `detection_overview`, `query_rules`, `rule_versions`, `save_detection_rule`, `query_alerts`, `get_alert`, `review_alert`, `start_analysis`, `analysis_status`, `cancel_analysis` |
| Indicators | `ioc_overview`, `query_iocs`, `get_ioc`, `save_ioc`, `set_watchlist`, `select_ioc_file`, `import_ioc_file`, `export_ioc_file` |
| Correlation | `start_correlation`, `correlation_status`, `cancel_correlation`, `correlation_page` |
| Investigations | `query_investigations`, `get_investigation`, `save_investigation`, `add_case_note`, `link_case_artifact`, `case_activity` |
| Evidence | `query_evidence`, `inspect_evidence`, `select_evidence_file`, `acquire_evidence`, `verify_evidence`, `evidence_jobs`, `cancel_evidence_job`, `export_evidence` |
| ATT&CK | `attack_matrix`, `attack_technique` |
| Feeds | `select_feed_file`, `import_local_feed`, `local_feeds`, `local_feed_errors`, `feed_jobs`, `cancel_feed_job` |
| Reports | `preview_report`, `export_report`, `report_jobs`, `cancel_report_job` |
| Maintenance | `backup_database`, `select_database_backup`, `restore_database`, `backup_workspace`, `select_workspace_backup`, `restore_workspace`, `get_database_job`, `cancel_database_job` |
| Red Team | `redteam_sql`, `redteam_read_file`, `redteam_write_file`, `redteam_list_dir`, `redteam_run_command`, `redteam_http` |

Chi tiết request/response nằm trong `src/types/*.ts` và `src-tauri/crates/threattrace-core/src/models.rs` / `security/models.rs` / `cases/models.rs` / `intelligence/models.rs`.

## Cài đặt & phát triển

Requirements: Rust 1.94 or newer, Node 22.12 or newer (Node 24 recommended), npm, and the [Tauri 2 platform prerequisites](https://v2.tauri.app/start/prerequisites/). Windows needs MSVC C++ build tools, a Windows SDK, and WebView2. Linux needs GTK 3 and WebKitGTK 4.1 development libraries. macOS needs Xcode command-line tools.

```powershell
npm ci
# Windows: needed if MSVC tools are not already on PATH
. .\scripts\Import-BuildEnvironment.ps1
npm run tauri dev
```

`npm run dev` serves the presentation in a browser, where it shows that the desktop runtime is required. It does not provide synthetic data or access local files.

```powershell
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
node scripts/verify-ipc.mjs
node scripts/verify-release-inputs.mjs
npm run format:check
npm run lint
npm test
npm run build
npm run tauri build -- --no-bundle
```

Native Windows smoke test (isolated debug data dir, loopback-only WebView2 debugging port, process-scoped native dialog controls):

```powershell
npm run tauri build -- --debug --no-bundle
node scripts\desktop-smoke.mjs
```

Refresh walkthrough screenshots (Windows, after debug build; candidates saved in `target/gallery/`):

```powershell
node scripts/desktop-smoke.mjs --gallery
```

## Kiểm thử & xác minh

Kết quả chạy cục bộ trên Windows sau pass red-team:

| Lệnh | Kết quả |
| --- | --- |
| `cargo fmt --all -- --check` | Pass |
| `cargo check --workspace --locked` | Pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass |
| `cargo test --workspace --locked` | Pass 111 test: 91 core unit, 7 host, 5 `evtx_writer`, 3 `mvp_workflow`, 5 `recovery` (3 ignored opt-in) |
| `node scripts/verify-ipc.mjs` | Verified 75 commands khớp build/handler/capability/permissions/TS |
| `node scripts/verify-release-inputs.mjs` | Pass (version/lockfile/digest) |
| `npm run format:check` | Pass |
| `npm run lint` | Pass |
| `npm run build` | Pass (tsc -b + vite) |
| `npm test` | 151/160 pass; 9 lỗi có sẵn trong bản sao fixture `target/ci-eol-*` (không liên quan thay đổi red-team) |
| `cargo test -p threattrace-core --lib redteam::` | Pass 1 test (raw SQL, read/write/list file, shell echo) |

Các lỗi frontend có sẵn khi chạy `npm test` nằm dưới thư mục `target/ci-eol-1771f5d5b1b940bfaf8ea41d77a38905/fresh-true` — đây là bản sao fixture dùng cho kiểm tra line-ending trong CI, không phải source trong `src/`.

## Hướng dẫn sử dụng chi tiết

Xem **[docs/USER_GUIDE.md](docs/USER_GUIDE.md)** — hướng dẫn từng bước cho người dùng cuối: nhập log, chuẩn hóa, search syntax, rule & alert, IOC, correlation, case, evidence, ATT&CK, feed, report, backup/restore và Red Team.

## Tài liệu liên quan

- [docs/USER_GUIDE.md](docs/USER_GUIDE.md) — hướng dẫn sử dụng tool chi tiết
- [docs/architecture.md](docs/architecture.md) — kiến trúc & boundaries
- [docs/imports.md](docs/imports.md) — định dạng nhập, EVTX reader, giới hạn parser
- [docs/query.md](docs/query.md) — ngôn ngữ truy vấn Event Explorer
- [docs/performance.md](docs/performance.md) — benchmark release trên synthetic EVTX
- [docs/desktop-performance.md](docs/desktop-performance.md) — đo WebView2, route changes, memory
- [docs/recovery-testing.md](docs/recovery-testing.md) — backup/restore, crash recovery
- [docs/release-checklist.md](docs/release-checklist.md) — Windows qualification
- [docs/verification.md](docs/verification.md) — kết quả kiểm thử đã ghi nhận
- [docs/DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md) — trạng thái phát triển theo phase
- [docs/roadmap.md](docs/roadmap.md) — milestone P0–P27
- [docs/dependencies.md](docs/dependencies.md) — dependency inventory
- [test-data/README.md](test-data/README.md) — fixture tổng hợp dùng trong ảnh và smoke test
