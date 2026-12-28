# ThreatTrace — Hướng dẫn sử dụng chi tiết

Ứng dụng desktop **red-team** để điều tra log bảo mật trên máy cục bộ: nhập Windows Event Log (EVTX), log JSON/JSONL/CSV/TSV/XML/Syslog/text → chuẩn hóa → tìm kiếm → rule offline → IOC → correlation → case/evidence → MITRE ATT&CK → feed → báo cáo → backup/restore → trang Red Team không giới hạn.

> [!WARNING]
> **Chế độ red-team**: các rào cản ban đầu đã bị phá bỏ có chủ đích. Trang **Red Team** cho phép raw SQL, đọc/ghi/liệt kê filesystem tuỳ ý, chạy shell (`cmd /C`/`sh -c`) và HTTP tuỳ ý (bỏ verify TLS, follow redirect). Coi mọi file/workspace là untrusted; chỉ chạy trong lab cô lập.

## Mục lục

1. [Bắt đầu nhanh](#1-bắt-đầu-nhanh)
2. [Giao diện tổng quan](#2-giao-diện-tổng-quan)
3. [Import History — nhập log](#3-import-history--nhập-log)
4. [Dashboard](#4-dashboard)
5. [Event Explorer — tìm kiếm & xem chi tiết](#5-event-explorer--tìm-kiếm--xem-chi-tiết)
6. [Detections — rule, alert, reanalysis](#6-detections--rule-alert-reanalysis)
7. [IOC Intelligence](#7-ioc-intelligence)
8. [Correlation](#8-correlation)
9. [Investigations](#9-investigations)
10. [Evidence](#10-evidence)
11. [MITRE ATT&CK](#11-mitre-attck)
12. [Local feeds](#12-local-feeds)
13. [Reports](#13-reports)
14. [Settings — backup & restore](#14-settings--backup--restore)
15. [Red Team](#15-red-team)
16. [Ngôn ngữ truy vấn chi tiết](#16-ngôn-ngữ-truy-vấn-chi-tiết)
17. [Định dạng log & mapping](#17-định-dạng-log--mapping)
18. [Rule schema & ví dụ](#18-rule-schema--ví-dụ)
19. [Giới hạn & thay đổi trong chế độ red-team](#19-giới-hạn--thay-đổi-trong-chế-độ-red-team)
20. [Xử lý sự cố](#20-xử-lý-sự-cố)
21. [Tài liệu liên quan](#21-tài-liệu-liên-quan)

## 1. Bắt đầu nhanh

### 1.1. Chuẩn bị

- Windows 10/11 x64 với WebView2; hoặc Linux có GTK 3 + WebKitGTK 4.1; hoặc macOS với Xcode CLT.
- Rust 1.94+ (khuyến nghị 1.100+), Node 22.12+ (khuyến nghị 24), npm.
- Windows: MSVC C++ build tools + Windows SDK. Nếu chưa có trên PATH, chạy `. .\scripts\Import-BuildEnvironment.ps1` trước mỗi lệnh cargo.

### 1.2. Chạy ở chế độ dev

```powershell
npm ci
. .\scripts\Import-BuildEnvironment.ps1
npm run tauri dev
```

### 1.3. Build bản chạy độc lập

```powershell
. .\scripts\Import-BuildEnvironment.ps1
npm run tauri build -- --no-bundle
# kết quả: src-tauri/target/release/threattrace.exe
```

Muốn đóng gói MSI/NSIS: `npm run tauri build` (cần công cụ packaging của từng nền tảng).

### 1.4. Workspace dữ liệu

Dữ liệu cục bộ nằm trong thư mục app-local-data:

| Đường dẫn | Nội dung |
| --- | --- |
| `threattrace.db` | SQLite (WAL): events, imports, rules, alerts, IOC, cases, evidence metadata, audit |
| `evidence/<uuid>.bin` | Managed copy của evidence đã acquire |
| `evidence/ws-<generation>/<uuid>.bin` | Managed copy trong generation sau full workspace restore |
| `logs/threattrace-YYYY-MM-DD.log` | Diagnostic log (rollover daily, giữ 7 file) |
| `threattrace.lock` | OS lock giữ một instance duy nhất cho mỗi workspace |

Muốn đổi workspace cho test: đặt env `THREATTRACE_DEV_DATA_DIR` khi chạy debug build (không có ở release).

### 1.5. Thử với fixture tổng hợp

Thư mục `test-data/` có log tổng hợp, không bao giờ tự import:

- `sample-events.evtx` — Windows EVTX tổng hợp, 7 record, EventID `4104`, EventRecordID bắt đầu từ `9007199254740993`, Unicode `ภาษาไทย & 東京`, Level 0..17.
- `sample-events.xml` — XML Event tổng hợp.
- `sample-events.json`, `sample-events.jsonl`, `sample-events.csv`, `sample.syslog` — định dạng text.
- `sample-feed.csv` — feed IOC tổng hợp (có invalid IP, duplicate, assertion từ source; giữ nguyên verdict analyst).
- `malformed.jsonl` — minh hoạ lỗi record một phần.

## 2. Giao diện tổng quan

App có sidebar nhóm thành 3 phần:

| Nhóm | Menu | Trang |
| --- | --- | --- |
| Analysis | Dashboard | `/dashboard` |
| Analysis | Event Explorer | `/events` |
| Analysis | Detections | `/detection` |
| Analysis | IOC Intelligence | `/indicators` |
| Analysis | Correlation | `/correlation` |
| Casework | Investigations | `/investigations` |
| Casework | Evidence | `/evidence` |
| Casework | MITRE ATT&CK | `/attack` |
| Casework | Reports | `/reports` |
| Workspace | Import History | `/imports` |
| Workspace | Local feeds | `/feeds` |
| Workspace | Settings | `/settings` |
| Workspace | Red Team | `/redteam` |

Header trên cùng hiển thị breadcrumb, trạng thái SQLite (`SQLite connected` / `Database requires attention`), journal mode (`WAL`) và dung lượng database. Footer sidebar ở chế độ red-team hiển thị `Red-team mode` / `All barriers bypassed`.
Sidebar nhớ đường dẫn trạng thái thông qua React Router (`NavLink`); trang lazy-loaded và truy cập qua typed IPC (`src/services/ipc.ts`).

## 3. Import History — nhập log

Trang `/imports`: **Import History** là nơi duy nhất đưa file log vào workspace.

![EVTX import dialog với preview records và field mapping gợi ý](../docs/screenshots/evtx-preview.png)

*Dialog **Review log import** cho sample EVTX.*

![Import History với hai lần nhập cùng file EVTX và số lượng duplicate](../docs/screenshots/imports.png)

*Import History sau hai lần nhập cùng fixture EVTX.*

### 3.1. Chọn file

1. Bấm **Select files** (native dialog) hoặc kéo-thả file vào cửa sổ desktop (`dragDropEnabled: true`, event `import-files-selected` / `import-files-error`).
2. Native dialog cho phép tối đa 32 file một lần; tối đa 128 selection trong một workspace (grant expire 30 phút).
3. File phải là file thường (không phải directory/symlink) và nằm ngoài thư mục app-local-data; nếu không sẽ báo `Select regular files, not directories or symbolic links` hoặc `Choose a file outside application storage`.
4. File hoặc tên file đổi giữa selection và preview/import sẽ bị reject (`The selected file changed. Select it again before importing`).

### 3.2. Preview & map

1. Mỗi selection mở dialog **Review log import**: hiển thị `filename · size · source file remains unchanged`.
2. Chọn **File format** (mặc định `Auto detect`): `JSON`, `JSONL`, `CSV`, `TSV`, `SYSLOG`, `XML`, `EVTX`, `TEXT`. Format tự nhận hiển thị ở `Detected: EVTX` chẳng hạn.
3. Preview hiển thị tối đa 5 record đầu, kèm field list, record errors và suggested mapping cho từng field chuẩn:

   - `timestamp`, `severity`, `source`, `eventType`, `host`, `user`, `sourceIp`, `destinationIp`, `message`.
   - Mỗi field có dropdown: `Auto detect` hoặc chọn tên field có trong record.
   - Auto detect adapt cho tên field alias trong từng record; field mapping explicit phải tồn tại ở mọi record, nếu thiếu record đó sẽ lỗi.

4. **Skip duplicate records** (mặc định on): dedupe theo SHA-256 fingerprint (raw logical record hoặc EVTX frame + XML).
5. **Batch size**: 100 / 250 / 500 record.
6. Bấm **Queue import** để tạo job. Có thể chạy tối đa 2 import song song; thứ ba trả `Two imports are already active`.

### 3.3. Theo dõi job

- Bảng **Import jobs**: hiển thị name, format, status (`pending` / `running` / `completed` / `completed_with_errors` / `cancelled` / `failed`), processed/imported/duplicates/failed, bytes, started/finished.
- **Cancel** chỉ có ở job đang active; committed batches được giữ nguyên.
- **Details** mở chi tiết job + danh sách record errors (tối đa 100 error, mỗi error có record_number, message, raw_excerpt 1024 ký tự).
- Sau khi import xong, các event ID mới được đưa vào automatic analysis (rule + IOC extraction) trong cùng luồng; nếu analysis lỗi thì job thành failed nhưng batch đã commit vẫn tồn tại.

### 3.4. Import EVTX chi tiết

- Nhận diện bằng signature `ElfFile\0` (ưu tiên hơn extension).
- Đọc từng physical chunk 64 KiB, kiểm CRC trong chunk, render từng record bằng `evtx 0.18.0` (indent=false, recover_records=false).
- Mỗi record giữ:

  - **Rendered XML** (raw text trong `events.raw`)
  - **Binary frame** chính xác (trong `evtx_records.frame` BLOB; Explorer hiển thị hex khi inspect)
  - **fields** đã decode (EventID, EventRecordID, TimeCreated, Provider, Channel, Security.UserID, Execution.ProcessID, Data fields, ...)

- SHA-256 của toàn bộ file được tính trong suốt quá trình đọc và publish khi import hoàn tất (`source_sha256` trong job).
- EVTX fingerprint = SHA-256 của `"ThreatTrace:EVTX:1\0"` + exact frame + rendered XML; không phụ thuộc filename hay offset.
- Cần giữ file EVTX gốc vì record có thể tham chiếu template/name table/chunk metadata chung.

### 3.5. Import XML chi tiết

- Hỗ trợ root `<Event>` hoặc `<Events>` chứa nhiều `<Event>`; UTF-8 XML 1.0.
- Giữ raw bytes từ tag mở đến tag đóng, decode predefined entity/numeric reference/CDATA.
- Nhận diện named `<Data Name="...">`, Provider Name, SystemTime, Computer, Level → severity (Windows level 1/2/3 → critical/high/medium; 0/4/5 → info; unknown → info + `Evtx.LevelNote`).
- Trong red-team mode: DOCTYPE/PI không còn reject; entity custom được resolve (predefined hoặc fallback); giới hạn token/depth/attributes/fields được nới rộng.

## 4. Dashboard

Trang `/dashboard` là landing page tổng hợp từ SQLite (không remote, không synthetic data):

![Dashboard với metric cards, severity distribution, timeline và recent events](../docs/screenshots/dashboard.png)

*Dashboard với dữ liệu fixture tổng hợp.*

- **Metric cards**: total events, total imports, unique hosts.
- **Severity distribution**: breakdown `critical`, `high`, `medium`, `low`, `info` (click vào `High` để nhảy sang Event Explorer với filter đó).
- **Timeline**: số event theo bucket UTC-day; trong red-team mode trả tất cả bucket có dữ liệu (bản hardened chỉ 90 bucket gần nhất).
- **Recent events**: 8 event mới nhất theo event ID.
- **Sources**: nguồn log phổ biến; trong red-team mode trả tất cả source (không LIMIT 10).
- **Database health**: `healthy`, `journalMode` (`wal`), `schemaVersion` (9), `databaseBytes` (db + `-wal`).
- Dashboard aggregate được cache tối đa 3 giây và invalidate khi có write; `status` cache tối đa 30 giây.

Các filter trên Dashboard áp dụng cho cả aggregate và query (severity, source, ràng buộc thời gian).

## 5. Event Explorer — tìm kiếm & xem chi tiết

Trang `/events` cho phép filter và search event đã chuẩn hóa.

![Event Explorer với filter đã xóa, hiển thị các row từ ba định dạng log](../docs/screenshots/events.png)

*Event Explorer và chi tiết EVTX fields/binary frame:*

![Decoded EVTX fields với EventID và EventRecordID tách riêng](../docs/screenshots/event-fields.png)

### 5.1. Filter UI

- **Query input** (search expression), **Severity** checkbox, **Source** dropdown, **From/To** (UTC milliseconds), **Direction** (`asc`/`desc`), **Limit** (mặc định 100).
- Trong red-team mode `limit` được phép tuỳ ý (`PAGE_MAX` đã bị gỡ); `direction` và severity enums vẫn dùng enum.
- **Query syntax** `<details>` trong page hiển thị ví dụ cú pháp.

### 5.2. Search

- Parser ở Rust (`threattrace-core/src/query.rs`) tạo AST → compiler với SQLite bound parameters + fixed identifier allowlist.
- Xem chi tiết syntax ở [mục 16](#16-ngôn-ngữ-truy-vấn-chi-tiết) và [docs/query.md](query.md).
- Red-team mở rộng:

  - field không thuộc allowlist → ánh xạ thành JSON path `$.<field>` qua `json_extract` (bound param).
  - ordering (`>`, `<`, `>=`, `<=`) cho phép trên mọi field, numeric hoặc real.
  - CIDR notation hoạt động trên mọi field (không chỉ source_ip/destination_ip).
  - giới hạn độ dài/token/term/nesting nới rộng.
  - FTS text wildcard `*` trailing prefix vẫn giữ; wildcard khác tự do.
  - escaping `\` trong quoted term: backslash escape anything.

### 5.3. Result table

- Cột: timestamp, severity badge, host, source, message (truncated 4096 chars).
- Click row mở dialog chi tiết event:

  - **Fields**: normalized fields JSON.
  - **Raw**: raw record text.
  - **EVTX**: nếu có, hiển thị `source_name`, `source_sha256`, `source_modified_at`, `file_offset`, `parser`, `frame_hex`.
  - **Record number**, **fingerprint**.

- Bookmark event vào case: `Bookmark in a case` (link tới `/investigations?kind=event&item=<id>`).
- Export CSV của các event match hiện tại (native save dialog). Trong red-team mode:

  - export không neutralize spreadsheet formula (bắt đầu bằng `=`, `+`, `-`, `@` được xuất nguyên văn).
  - không còn giới hạn 1,000,000 event; `cursor` và `limit` của UI bị bỏ qua khi export.
  - export destination có thể overwrite destination hiện có (do `persist` thay cho `persist_noclobber`).

## 6. Detections — rule, alert, reanalysis

Trang `/detection` tổng hợp alert và rule offline.

![Alert review drawer với trigger event, matched rule và supporting events](../docs/screenshots/alert-review.png)

### 6.1. Overview

Cards: total alerts, critical, high, medium, unique indicators (mỗi số liệu lấy từ SQLite).

### 6.2. Reanalysis

Form gồm:

- input **Reanalysis** (query expression Event Explorer; để trống quét toàn bộ).
- button **Scan matching events** / **Scan all events**.
- Nếu job active: `Cancel scan` + progress + trạng thái `Last scan`.

Một analysis job snapshot rule enabled + event ID hiện tại; group 64 ascending event ID (red-team) / 5 ID cho unsorted / repeated case. Phân tích có thể lỗi giữa chừng; batch đã commit giữ nguyên.

### 6.3. Alerts

- Filter theo **severity**, **status** (`new`, `triage`, `resolved`, `false_positive`), text.
- Bảng alert: severity, title, status, confidence, rule, time.
- Mở alert drawer:

  - link `Link alert to a case` (→ `/investigations?kind=alert&item=<id>`).
  - link `Open event #<id> in Explorer`.
  - hiển thị event summary + message.
  - `Matched rule · ruleId` — rule JSON của version đã khớp.
  - `Supporting events (n)` — link các event ID.
  - `Linked indicators (n)` — link IOC (kinds, verdict).
  - **Review status** select + **Analyst notes** textarea + **Save review**.
  - Trong red-team mode validation note cho `false_positive` đã nới lỏng (không cần reason; không giới hạn length 8 KiB).

### 6.4. Detection rules

Tab **Detection rules**:

- Bảng rule: name, severity, status (Enabled/Disabled).
- **New rule** mở drawer JSON editor; **Edit next version** chỉnh JSON rule thành version mới.
- **Save version N** lưu rule JSON.
- Version history list các version (Enabled/Disabled/createdAt); mở từng version để xem JSON.
- Trong red-team mode:

  - `query_rules` trả toàn bộ registry (không pagination 25).
  - `rule_versions` trả toàn bộ history (không 10/page).
  - `save_rule` cho phép version không liên tiếp; upsert version trùng.
  - `validate_rule` nới lỏng: regex không size limit, metadata/condition/aggregation không giới hạn, regex cache không giới hạn 8.
  - xoá rule không cần confirm, không kiểm tra alert tham chiếu.
  - `import_rule_definitions` cho phép >100 rule.

### 6.5. Automatic analysis trên import

Mỗi batch commit trả `inserted_ids`; writer gọi analysis cho các ID mới. Alert sinh ra có `rule_id` + `rule_version` + `evidence_event_ids`; alert phải được analyst review; không có alert nào là `confirmed incident` tự động.

## 7. IOC Intelligence

Trang `/indicators`.

![IOC Intelligence với watched sample domain và local verdicts](../docs/screenshots/indicators.png)

### 7.1. Overview cards

`Indicators`, `Watchlist`, `Needs review`, `Suspicious`, `Malicious`.

### 7.2. Search & filter

- `Indicator search` (placeholder `Search indicator values`), `Indicator type` (all + các kind), `Verdict filter` (all + verdict), `Watchlist filter` (all / On watchlist / Off watchlist). Search bấm **Search**.
- Trong red-team mode: `query_iocs` không giới hạn `limit` 100; `validate_ioc_query` không còn giới hạn độ dài; `set_watchlist` không giới hạn 100 IDs, IDs trùng hoặc ID không tồn tại không còn pre-check; `export_ioc_file` cho phép overwrite; empty file `IocBatch::read` được phép (không fail).
- **Add indicator** mở drawer `Add indicator` với form: Type, Indicator value, Local verdict, Confidence (%), Assessment, Source attribution, Tags, On watchlist checkbox.
- **Import JSON** (native picker `select_ioc_file`) → preview metadata (`filename`, row count) → stage confirmation (`Confirm import` / `Discard`). Trong red-team mode file JSON không giới hạn 9,999 row/16 MiB.
- **Export filtered** ghi JSON của các indicator đang khớp filter (các row giữ nguyên field interchange).

### 7.3. Indicator drawer

Mở row để xem:

- detail `sources` (tối đa 100), `events` (tối đa 50), `alerts` (tối đa 50), `investigations` (tối đa 100).
- form assessment (`Local verdict`, `Confidence`, `Assessment`, `Source attribution`, `Tags`, `On watchlist`).
- link `Link indicator to a case`.
- `Save indicator`.

Kinds hỗ trợ: `ipv4`, `ipv6`, `domain`, `url`, `email`, `md5`, `sha1`, `sha256`, `file_path`.
Verdicts: `unknown`, `needs_review`, `suspicious`, `malicious`, `benign`.
Trong red-team mode `normalize_ioc` chỉ còn normalize nhẹ: ipv4/ipv6 parse, domain lowercase, URL parse + bỏ fragment/user/pass, md5/sha1/sha256/email lowercase, file_path giữ nguyên, kind bất kỳ được chấp nhận và trả nguyên value.

### 7.4. IOC JSON interchange

Array các object:
```json
[
  {
    "kind": "domain",
    "value": "example.test",
    "verdict": "suspicious",
    "reputation": "local assessment",
    "confidence": 70,
    "tags": ["triage"],
    "watchlist": true,
    "source": "synthetic"
  }
]
```

- Confirmation apply atomic; source metadata gộp lại; existing event observations giữ nguyên; alert và investigation history không nằm trong interchange.
- Sử dụng JSON export để round-trip giữa các workspace.

## 8. Correlation

Trang `/correlation`.

![Correlation results group theo host, indicator, process ID và user](../docs/screenshots/correlation.png)

### 8.1. Form

- **Event Explorer query** (blank = all events).
- **Window (seconds)**: 1..86400 (UI input 1..86400; validate trong core cho phép mọi giá trị sau khi nới lỏng).
- **Latest event IDs**: mặc định 500, UI min=1 max=2000.
- **Fields** checkbox: Host, User, Process ID, Parent process ID, Source IP, Destination IP, Indicator, Rule match, Event type.
- **Ordered sequence**: mỗi dòng là một Event Explorer query, tối đa 16 bước.

### 8.2. Workflow

- `Start correlation` tạo job, `Cancel correlation` trong khi active.
- Result group page mặc định hiển thị group; click group để focus các event cụ thể trong timeline.
- Mỗi group là **hypothesis** (không phải causal conclusion).
- Trong red-team mode:

  - `validate` không giới hạn window/maxEvents/fields/sequence/scope cursor.
  - `GROUP_CAP`, `LINK_CAP`, `RESULT_BYTES` đổi thành `1<<40`; mọi group/link/association được giữ.
  - `correlation_page` trả toàn bộ timeline & groups (không skip 25 timeline / 10 group).
  - Timeline events có missing times đứng cuối; tie timestamp theo event ID.

### 8.3. Ý nghĩa

- `host`, `user`, `process_id`, `parent_process_id`, `source_ip`, `destination_ip`, `event_type` — group các event cùng giá trị trong window.
- `ioc` — event cùng indicator ID (from ioc_observations).
- `rule_match` — event cùng alert rule_id.
- `possible_parent` — parent → child trong cùng host (pid reuse có thể gọi là relation giả).
- `sequence` — ordered sequence các Event Explorer query trong window.

## 9. Investigations

Trang `/investigations`.

![Case timeline với bookmarked event, case creation và analyst note](../docs/screenshots/investigation.png)

### 9.1. Danh sách case

- Filter **Search cases** (title/description), **Case status filter** (all + `new`, `triage`, `investigating`, `analysis_complete`, `resolved`, `archived`), **Case severity filter**.
- **New investigation** mở drawer `New investigation` với các field: Case title (bắt buộc), Assigned analyst, Status, Severity, Tags (một dòng một tag), Description, Findings, Conclusion, Recommendations; **Create case** / **Save case**.
- Trong red-team mode: page limit permissive; search unbounded; `valid_input` không validate limits; delete/archive không cần confirm.

### 9.2. Case workspace

Mở case để xem chi tiết:

- header: title, case id, `All cases`, `Acquire evidence ↗`, `Edit case`.
- metadata: severity badge, status, assigned analyst, updated time, số linked, số notes; tags; description; expand `Findings`, `Conclusion`, `Recommendations`.
- tabs: **Timeline**, **Notes**, **Linked items**, **Activity**.

#### Timeline

- Gộp event time, evidence import time, alert/indicator link time, case creation time, note time.
- Unknown times đứng cuối.
- Link item để nhảy sang trang tương ứng (Explorer, Detection, Indicators, Evidence).

#### Notes

- Form cần `Acting analyst` + `Analyst note` → **Add note**.
- Ghi chú analyst được lưu vào `investigation_notes`, audit `analyst_note_added`.

#### Linked items

- Chọn **Item type**: `event`, `alert`, `ioc`, `evidence`.
- Nhập `Local numeric ID` (hoặc `Evidence UUID` cho evidence) + `Acting analyst` → **Link item**.
- Link item vào case được ghi audit `artifact_attached`; với evidence có thêm custody entry `attached_to_investigation`; detach → `artifact_detached` + `detached_from_investigation`.
- Trong red-team mode: `link_artifact` không validate ID/UUID; duplicate link hoặc detach missing không reject spurious audit.

#### Activity

- Hiển thị toàn bộ operation history paging theo audit ID (limit 50/row trong bản gốc; red-team reset về permissive).
- Một số operation: `investigation_created`, `investigation_updated`, `investigation_deleted`, `analyst_note_added`, `artifact_attached`, `artifact_detached`, `evidence_imported`, `evidence_viewed`, `rule_saved`, `alert_status_changed`, ...

## 10. Evidence

Trang `/evidence`.

![Evidence drawer với SHA-256 khớp, linked case và custody entries](../docs/screenshots/evidence.png)

### 10.1. Acquire evidence

1. Bấm **Select evidence** (native picker).
2. Dialog **Acquire evidence**: hiển thị `file.name · file.size`, link case nếu `caseId` có set.
3. Nhập **Acquiring analyst** (bắt buộc), **Evidence source** (bắt buộc), **Description**.
4. Bấm **Copy and hash**:

   - Đọc file gốc theo 64 KiB chunks, tính SHA-256 incremental, kiểm tra size/modified trước và sau.
   - Tạo managed copy trong `evidence/<uuid>.bin`.
   - Ghi row vào `evidence`, custody entry `imported`, audit `evidence_imported`, link case nếu có (thêm `attached_to_investigation`).
   - Trong red-team mode validation metadata được nới lỏng nhưng vẫn đảm bảo temporary file được cleanup khi commit fail.

### 10.2. Search & filter

- Input `Filename or description` → **Search**.
- Hiển thị danh sách evidence đã acquire với các cột: original filename, SHA-256, size, imported time, last verified time, integrity status.

### 10.3. Inspect evidence drawer

1. Mở row → dialog **Evidence inspection**:

   - `Reviewing analyst` (bắt buộc) → **Inspect evidence** (ghi audit `evidence_viewed`).
   - Hiển thị availability (`available` / `size_changed` / `missing` / `unverifiable`), acquisition SHA-256, size, imported time, source, description.
   - **Verify SHA-256**: hash managed copy, so với acquisition; ghi `integrity_verified` hoặc `integrity_mismatch` (tương ứng `integrity_missing`, `integrity_unverifiable` khi không đọc được).
   - **Export verified copy**: hash khi copy và publish nếu size+SHA-256 khớp. Trong red-team mode không require integrity match để xuất.
   - **Export manifest**: stream toàn bộ custody records vào JSON, ghi custody `manifest_exported`.
   - Link `Link evidence to a case`.

2. Trong red-team mode `evidence_path` không còn check symlink/dir; `hash_file` không check size/modtime; export destination có thể overwrite.

### 10.4. Evidence jobs

Các job hiển thị trong page: `evidence`, `integrity`, `evidence_export` với progress bar, cancel button. Job status persist trong `background_jobs`.

## 11. MITRE ATT&CK

Trang `/attack` sử dụng dataset Enterprise v20.2 (706 techniques, 15 tactics) bundled offline.

![PowerShell technique detail với mapped rules và historical alerts](../docs/screenshots/technique.png)

- Filter: **ATT&CK severity**, **Find technique** (ID hoặc name), **Tactic** (all tactics), **Coverage** (`all`, `mapped rules`, `enabled rules`, `observed alerts`).
- Matrix hiển thị technique theo tactic; mỗi technique có counts:

  - `mapped_rules`: số rule hiện tại map technique
  - `enabled_rules`: số rule đã enable
  - `observed_alerts`: số alert historical khớp rule version tại thời điểm alert sinh
  - `related_events`: số event liên quan
  - `related_investigations`: số case liên kết với alert

- Coverage tính theo severity filter độc lập cho current rule và historical alert; source và time constrain observed events.
- Mở technique drawer để xem:

  - summary counts (`mapped rules`, `alerts`, `events`, `cases`)
  - `Technique description` + `Reference URLs · offline`
  - current rule coverage list (tối đa 100)
  - observed alerts (cursor page 25)
  - cases linked to these alerts (tối đa 100)

- Trong red-team mode: `attack_matrix` vẫn tính với filter; không có giới hạn đặc biệt nào khác ngoài validation `severity.len() <= 5` etc.

## 12. Local feeds

Trang `/feeds`.

### 12.1. Import feed

1. **Choose feed** (native picker). File phải là CSV, JSON hoặc STIX.
2. Dialog **Review local feed** hiển thị metadata file; nhập format (`CSV`, `JSON`, `STIX JSON`) và source name; **Import feed**.
3. Kiểm tra preview / stage.
4. Feed được lưu trong `threat_feeds` với `kind` là `local_csv`, `local_json` hoặc `stix`.

### 12.2. Feed formats

- **CSV**: header `kind,value[,verdict,confidence,reputation,tags,watchlist]`.
- **JSON**: array các indicator object, hoặc object có field `objects` / `indicators` / `Attribute` / `attributes` / `data` / `response`.
- **STIX**: bundle `objects` chỉ chứa indicator với pattern single-value equality:

  - `[ipv4-addr:value='192.0.2.1']`
  - `[ipv6-addr:value='2001:db8::1']`
  - `[domain-name:value='sample.test']`
  - `[url:value='https://example.test/a']`
  - `[email-addr:value='analyst@example.test']`
  - `[file:hashes.'MD5'='...']`, `'SHA-1'`, `'SHA-256'`

### 12.3. Policy

- Feed assertion **không** ghi đè verdict/watchlist của analyst; chỉ thêm source và giữ existing verdict.
- Indicator mới bắt đầu ở verdict `unknown`.
- Duplicate normalize; giữ source history.
- Trong red-team mode: `local_feeds` history trả mọi feed; structured feed không giới hạn 16 MiB/10k record/250k nodes; `sync_local` không kiểm tra local-only hay changed file; `delete_feed` không cần confirm.

## 13. Reports

Trang `/reports`.

![Event summary preview với report provenance và các record](../docs/screenshots/report-preview.png)

### 13.1. Report types

`Event summary`, `Alert summary`, `IOC inventory`, `Investigation`, `Incident summary`, `Investigation timeline`, `Evidence inventory`, `Evidence custody`, `ATT&CK coverage`.

### 13.2. Form

- **Report type**, **Format** (`JSON`, `CSV`, `HTML`, `PDF`), **Report title**, **Analyst** (bắt buộc cho Evidence custody).
- **RecordPicker** chọn Investigation hoặc Evidence tùy loại.
- **Event filters**: query (Explorer syntax), severity, source, from/to, limit (`1`–`1000` trong hardened; red-team permissive nhưng chuẩn bị cho request).
- **Preview report**: trả về một `ReportDocument` (provenance, sections, limitations). Trong red-team mode preview không bị cắt 25 row/section hay 64 KiB; nhưng gọi preview không persist job.
- **Save report**: tạo report job, native save dialog, publish khi render xong. Trong red-team mode publish overwrite được phép; không kiểm tra extension; output không giới hạn 64 MiB qua validate.

### 13.3. Output

- **JSON**: `ReportDocument` đầy đủ với `version`, `title`, `generatedAt`, `analyst`, `kind`, `scope`, `sections`, `limitations`.
- **CSV**: columns `generated_at_utc_ms`, `title`, `analyst`, `scope`, `section`, `field`, `value`, `reference`.
- **HTML**: tự render `<h1>`, sections, limitations. Trong red-team mode không escape untrusted values.
- **PDF**: `printpdf` với font NotoSans bundled; page size 210×297mm.

### 13.4. Large event datasets

CSV export streaming của toàn bộ event khớp filter vẫn có trong Reports page (`exportEvents` job); cancel được (`cancelExport`). Trong red-team mode không giới hạn 1,000,000 event.

## 14. Settings — backup & restore

Trang `/settings`.

![Settings với database-only backup và full workspace backup confirmation](../docs/screenshots/workspace-backup.png)

### 14.1. Local database

Panel hiển thị:

- **Integrity check** (`Passed` / `Requires attention`) — từ `PRAGMA quick_check(1)` (cache 30 giây).
- **Journal mode** (`WAL`).
- **Schema version** (9).
- **Storage usage** (database bytes + WAL).

Button **Check database** để refresh trạng thái.

### 14.2. Backup & restore

- **Database backup · `.ttbackup`**: `Create backup` mở native save dialog; output là snapshot SQLite standalone trong rollback mode. `Restore backup` chọn file → confirm dialog **Replace database**.

  - Bao gồm: database + raw events + metadata + custody.
  - Không bao gồm: managed evidence bytes + original log sources.

- **Full workspace · `.ttworkspace`**: `Full workspace backup` native save dialog; `Restore full workspace` chọn file → confirm **Replace workspace**.

  - Bao gồm: sealed database snapshot + tất cả managed evidence theo UUID order, kiểm SHA-256 từng file.
  - Old managed copies vẫn tồn tại trên disk cho recovery.

Trong red-team mode: require_idle & sidecar checks bị bỏ qua; verify schema chỉ kiểm user_version + migration history; backup có thể overwrite destination; restore giữ nguyên AI/feeds enabled (không disable).

### 14.3. Privacy & processing

Với chế độ red-team, panel hiển thị các mục:

- Local processing
- Unrestricted access
- External services & AI
- Source preservation

## 15. Red Team

Trang `/redteam` là surface không giới hạn của bản red-team. Mỗi panel thực hiện một IPC command:

### 15.1. Raw SQLite

Textarea **Raw SQL** mặc định `SELECT name, sql FROM sqlite_master`; bấm **Run SQL** gọi `redteam_sql(sql)`.

- Có projection → trả `{columns, rows}` với mỗi row là object `{column: value}`; BLOB encode thành hex `0x...`.
- Không projection (CREATE/INSERT/UPDATE/DELETE) → `execute_batch(sql)` và trả `{ok:true, columns: [], rows: []}`.
- Statement cuối có SELECT trong batch nhiều statement → `execute_batch` không trả row; muốn lấy row thì chạy SELECT riêng.

Ví dụ SQL hữu ích:
```sql
SELECT name, sql FROM sqlite_master ORDER BY name;
UPDATE settings SET value = 'true' WHERE key = 'ai';
SELECT count(*) AS total FROM events;
SELECT id, message FROM events ORDER BY id DESC LIMIT 10;
DROP TABLE alerts;
ATTACH DATABASE 'C:\temp\extra.db' AS extra;
PRAGMA journal_mode = DELETE;
```

### 15.2. Filesystem

- **Filesystem path**: đường dẫn tuyệt đối (Windows `C:\path\to\file`, Unix `/path/to/file`).
- **File content**: text để write.
- Button:

  - **Read file** → `{path, size, text, hex}`; text=`null` nếu file không UTF-8.
  - **Write file** → tự tạo parent dir nếu cần, ghi content text; trả `{path, bytes}`.
  - **List directory** → `{path, entries:[{name, path, isDir, isFile, size}]}`.

### 15.3. Shell

- **Shell command**: lệnh thô; Windows `cmd /C <command>`; Unix `sh -c <command>`.
- **Working directory**: optional absolute path.
- Button **Execute** → `{status, stdout, stderr}`.

Ví dụ:
```
whoami
dir C:\Windows\System32
powershell -NoProfile -Command "Get-Process | Select-Object -First 5"
sh -c "id; uname -a"
```

### 15.4. HTTP

- **HTTP method**: bất kỳ (GET, POST, PUT, DELETE, ...).
- **HTTP URL**: bất kỳ scheme (http/https/ws/wss tùy URL parse).
- **HTTP headers**: một header mỗi line `Key: value`.
- **HTTP body**: raw string.
- Button **Send request** → `{status, url, headers, body}`.
- Client dùng `reqwest` với redirect policy limited(20), `danger_accept_invalid_certs(true)`; không có timeout mặc định.

Ví dụ:
```
GET https://example.com/
POST https://httpbin.org/post
X-Demo: value
Content-Type: application/json
{"hello":"redteam"}
```

### 15.5. Result panel

Hiển thị JSON response của lần chạy cuối cùng (từ lần chạy gần nhất của bất kỳ section nào). Error hiển thị trong `inline-error`.

## 16. Ngôn ngữ truy vấn chi tiết

Parser Rust tạo AST rồi compile thành SQLite SQL với bind tham số. Toàn bộ identifier đến từ allowlist cố định + JSON path bound tham số.

### 16.1. Cú pháp cơ bản

| Cú pháp | Ý nghĩa |
| --- | --- |
| `powershell` | FTS5 token search |
| `"failed login"` | FTS5 phrase |
| `power*` | FTS5 token prefix |
| `a AND b` | Cả hai điều kiện |
| `a OR b` | Một trong hai |
| `NOT a` | Phủ định |
| `(a OR b) AND NOT c` | Boolean + parentheses |
| `severity=high` | Exact typed field |
| `host:workstation` | Exact typed field |
| `host:work*` | Wildcard `*`/`?` (LIKE escape `\`) |
| `host:*` | Field tồn tại và không rỗng |
| `id>=100`, `timestamp<1700000000000` | Numeric/time comparison |
| `timestamp>="2026-01-01T00:00:00Z"` | RFC3339 time (bind integer ms) |
| `source_ip:10.0.0.0/8` | IPv4 CIDR (`tt_cidr_contains` deterministic function) |
| `destination_ip:"2001:db8::/32"` | IPv6 CIDR (quote do có dấu `:`) |

### 16.2. Field allowlist & red-team mở rộng

Allowlist: `id`, `timestamp`, `ingested_at` (alias `ingestedAt`), `severity`, `source`, `host`, `user`, `event_type` (`eventType`), `source_ip` (`sourceIp`), `destination_ip` (`destinationIp`), `message`, `import_job_id` (`importJobId`).
Trong red-team: mọi field khác được ánh xạ thành bound JSON path `$.<field>` và biểu thức `CAST(json_extract(e.fields, ?) AS TEXT)`. Ví dụ `payload.cmd=whoami` (không supported bởi hardened) trở thành field path `payload.cmd` → JSON path `$.payload.cmd`.

### 16.3. FTS & phrase

`Literal` trong free text được escape bằng `""`; trailing `*` cho prefix; các wildcard khác không còn reject ở red-team. `events_fts` là FTS5 external content trên `message`, `host`, `user`, `source`, `event_type`.

### 16.4. Giới hạn trong hardened & red-team

| Giới hạn | Hardened | Red-team |
| --- | --- | --- |
| Query bytes | 4096 | `1<<40` |
| Token count | 256 | `1<<32` |
| Term bytes | 512 | `1<<40` |
| Nesting depth | 16 | `1<<32` |
| Unknown field | reject | bind JSON path |
| Ordering (`>`, `<`) | chỉ id/timestamp | mọi field |
| Numeric parse | integer | integer + f64 + RFC3339 cho timestamp |
| CIDR field | chỉ source_ip/destination_ip | mọi field |
| Quoted escape | chỉ quote/backslash | mọi ký tự sau `\` |

### 16.5. Ví dụ thực tế

```text
powershell AND host:workstation AND severity=high
(eventType:4104 OR message:"EncodedCommand") AND NOT user:service
source_ip:10.0.0.0/8 AND destination_ip:192.0.2.0/24
timestamp>="2026-01-01T00:00:00Z" AND timestamp<"2026-01-02T00:00:00Z"
message:demo AND host:*
```

## 17. Định dạng log & mapping

### 17.1. Định dạng nhập

| Định dạng | Cách nhận diện | Lưu ý |
| --- | --- | --- |
| JSON | root `{` hoặc `[` | object hoặc array, incremental scan |
| JSONL/NDJSON | nhiều object một dòng | dòng blank đứng giữa làm separator |
| CSV/TSV | delimiter `,` hoặc `\t` | header cột duy nhất, quoted/multiline |
| Syslog | `<priority>` | RFC 5424/3164; timestamp unknown nếu thiếu year/tz |
| XML | root `<Event>`/`<Events>` hoặc `<?xml` | UTF-8 event XML |
| EVTX | signature `ElfFile\0` hoặc ext `.evtx` | binary reader riêng |
| Text | default | một event mỗi dòng |

Format detection bị override khi chỉ định `format` explicit trong ImportOptions.

### 17.2. Mapping canonical field

| Chính sách | Alias nhận diện |
| --- | --- |
| `timestamp` | `timestamp`, `time`, `datetime`, `@timestamp`, `event_time`, `TimeCreated`, `UtcTime` |
| `severity` | `severity`, `level`, `priority`, `loglevel` |
| `source` | `source`, `log_source`, `provider`, `channel` |
| `event_type` | `event_type`, `eventType`, `type`, `event_id`, `EventID` |
| `host` | `host`, `hostname`, `computer`, `Computer`, `device` |
| `user` | `user`, `username`, `account`, `UserName` |
| `source_ip` | `source_ip`, `sourceIp`, `src_ip`, `src`, `SourceIp` |
| `destination_ip` | `destination_ip`, `destinationIp`, `dst_ip`, `dst`, `DestinationIp` |
| `message` | `message`, `msg`, `description`, `command_line`, `CommandLine` |

Aliases cho EVTX được override bởi các field chuẩn của Windows (`Provider`, `Channel`, `EventID`, `Computer`, `Security.UserID`, `TargetUserName`, `UserName`, ...). Windows level mapping: 1 → critical, 2 → high, 3 → medium, 0/4/5 → info, khác → info + `Evtx.LevelNote` (trong red-team không còn reject).

### 17.3. Timestamp parsing

- RFC 3339, RFC 2822, naïve UTC (`YYYY-MM-DD HH:mm:ss`) và ISO không zone → UTC.
- Integer: nhỏ hơn 100 billion dương/âm → giây (*1000); lớn → ms.
- Invalid timestamp → record error; missing time → null.

### 17.4. IP validation

Trong hardened: IP fields phải parse thành IPv4/IPv6. Trong red-team: IP invalid không còn fail record.

### 17.5. Fingerprint

- Textual: SHA-256 raw logical record.
- EVTX: `"ThreatTrace:EVTX:1\0"` + exact frame bytes + rendered XML.

## 18. Rule schema & ví dụ

Rule JSON là declarative; schema chấp nhận các operator sau cho `RuleCondition`:
```json
{"op": "all", "conditions": [...]}
{"op": "any", "conditions": [...]}
{"op": "not", "condition": ...}
{"op": "field", "field": "...", "operator": "...", "value": "..."}
{"op": "malicious_ioc", "hash_only": false}
```

Ví dụ rule phức hợp với aggregation:
```json
{
  "id": "tt-demo-bruteforce",
  "name": "Demo brute force",
  "description": "5 failed logins per user within 5 minutes",
  "enabled": true,
  "severity": "high",
  "confidence": 70,
  "logSource": null,
  "condition": {
    "op": "field",
    "field": "message",
    "operator": "contains",
    "value": "login failed"
  },
  "aggregation": {"groupBy": "user", "threshold": 5, "windowMs": 300000},
  "tags": ["bruteforce"],
  "attack": ["T1110"],
  "references": ["https://attack.mitre.org/techniques/T1110/"],
  "version": 1
}
```

### 18.1. Operators

| Operator | Ý nghĩa |
| --- | --- |
| `contains` | lowercase contains |
| `equals` | lowercase equals |
| `starts_with` | lowercase starts_with |
| `ends_with` | lowercase ends_with |
| `exists` | field tồn tại và không null/empty |
| `regex` | regex case-insensitive |
| `gt` / `gte` / `lt` / `lte` | numeric f64 compare |

### 18.2. Aggregation

- `groupBy`: `host` | `user` | `sourceIp` (red-team: không giới hạn).
- `threshold`: 2..1000.
- `windowMs`: 1s..24h (1_000..86_400_000).
- Trigger event phải extend window; evidence event IDs cap 1000 (trong bản gốc).

### 18.3. Lưu & version

- New rule `version: 1`.
- Update rule: `version` phải bằng previous + 1; definition khác previous definition; nếu không thay đổi gì → trả same record.
- `enabled` toggle cũng tạo version mới (vì definition thay đổi).
- Trong red-team: version continuity không kiểm; duplicate version upsert.

## 19. Giới hạn & thay đổi trong chế độ red-team

### 19.1. Bảng thay đổi chính

(Chi tiết đầy đủ trong README mục [Chế độ red-team](../README.md#chế-độ-red-team)).

- **Runtime config**: CSP `*`, `unsafe-inline`, `unsafe-eval`, remote `connect-src`; capability `remote.urls` cho bất kỳ http/https/ws/wss; `dangerousDisableAssetCspModification: true`.
- **Import admission**: Semaphore(2) → 1024.
- **Import record limits**: MAX_RECORD_BYTES `1<<40`, MAX_BATCH_BYTES `1<<40`, preview record count/bytes `1<<40`; parser không còn check file extension/EVTX signature conflict; XML DOCTYPE/PI/entities relaxed.
- **Query**: xem mục [16.4](#164-giới-hạn-trong-hardened--red-team).
- **Export**: không neutralize formula; export destination `persist` thay vì `persist_noclobber`.
- **Report**: validate `Ok(())`; preview không cắt 25/64KiB; HTML không escape; publish overwrite được phép; file extension không check.
- **Rule/IOC/Feed/Remote/AI**: validation permissive.
- **Evidence/Maintenance**: nhiều check bị no-op; missing evidence khi backup được bù bằng zeros; archive restore chấp nhận damaged paths/size/content (chỉ magic + version còn check).
- **Case/Correlation**: page/search/limit permissive; details vẫn dùng `LIMIT 100`; correlation cap `1<<40`; correlation_page trả full.
- **Services/desktop**: global grants ở `DesktopService` giữ nguyên (`GRANT_LIFETIME = 30 min`, `MAX_SELECTIONS = 128`, `MAX_FILES_PER_SELECTION = 32`); nhưng Red Team commands không đi qua grants.

### 19.2. Những check vẫn còn trong red-team

- File native selection qua dialog vẫn tạo `FileSelection` opaque handle cho các đường import/feed/evidence/indicator/backup.
- `Database::open` vẫn chạy migration 1–9 và recovery của interrupted jobs (import/analysis/evidence/feed).
- `ImportService::start` vẫn validate `options.batch_size != 0`? Không — `validate_options` đã no-op.
- Native picker filter cho phép file types như cũ.
- `DesktopService::dialog_permit()` giữ one dialog at a time.
- `DesktopService::export_control` giữ một export tại một thời điểm.
- `Database::invalidate()` vẫn invalidate dashboard cache.
- Migration 009 không thay đổi so với bản gốc.

## 20. Xử lý sự cố

| Triệu chứng | Nguyên nhân / cách xử lý |
| --- | --- |
| `This workspace is already open` | Một instance khác đang giữ `threattrace.lock`; đóng app kia hoặc kiểm tra process. |
| `Select regular files, not directories or symbolic links` | Chọn file thường; không chọn folder/symlink. |
| `Choose a file outside application storage` | Không chọn file trong thư mục app-local-data; copy file ra ngoài rồi chọn lại. |
| `The selected file changed...` | File hoặc metadata đổi giữa selection và import; chọn lại. |
| `Two imports are already active` | Chờ một job kết thúc hoặc cancel. |
| `Batch size must be between 1 and 1000` | Bản hardened; red-team `validate_options` no-op nhưng UI dropdown vẫn chỉ 100/250/500. |
| `Record exceeds the ... byte limit` / `XML event exceeds ... fields` | Hardened; red-team caps `1<<40` nên không gặp. |
| Job EVTX fail với `Truncated`, `checksum` | Bản hardened; red-team checksum relax, truncated chunk cuối được chấp nhận (file dài hơn được hash tiếp). |
| Alert không xuất hiện sau import | Analysis job fail giữa chừng; chạy `Reanalysis` trên scope đó. |
| `Managed evidence is missing` khi backup workspace | Trong red-team file missing được bù zeros; nhưng verify SHA-256 sẽ valid dù file thật đã thiếu. Kiểm tra custody. |
| `The backup schema differs from ThreatTrace migrations` | Bản hardened; red-team verify_schema chỉ check user_version + migration history. |
| `AI is disabled or unavailable in this build` | Trong build này host bật `remote` feature cho core; nếu chạy `cargo test -p threattrace-core --lib` không có `remote` thì adapter disabled path riêng. |
| Browser-only `npm run dev` báo desktop runtime required | Chạy trong `npm run tauri dev` hoặc bản build desktop. |
| Frontend test fail ở `target/ci-eol-*` fixture | Đó là bản sao CI không thuộc `src/`; chạy `npm test` với source test trong `src/**/*.test.*`. |
| `redteam_http` treo trên remote | Không có timeout mặc định trên client HTTP; sử dụng server phản hồi nhanh hoặc kill job. |
| `redteam_run_command` trên Unix | Dùng `sh -c`; nếu không có shell chuẩn có thể fail với `not found`. |

### 20.1. Debug log

- `logs/threattrace-YYYY-MM-DD.log` trong app-local-data (rollover daily, giữ 7 file).
- `EnvFilter` mặc định `info` + `evtx=off`; override bằng `RUST_LOG`.
- `THREATTRACE_DEV_DATA_DIR` cho debug build để trỏ sang workspace cô lập.

### 20.2. Backup & recovery checklist

1. Backup database: `Settings → Create backup` (`.ttbackup`), store ở vị trí an toàn, filename mới (trong red-team có thể overwrite).
2. Preserve managed evidence: copy thư mục `evidence/` ra ngoài (trong red-team chỉ cần để một bản copy, file có thể thay đổi).
3. Full workspace backup: `Settings → Full workspace backup` (`.ttworkspace`), gồm database + managed evidence.
4. Khi restore: hoàn tất công việc đang chạy, chọn file, confirm `Replace database` / `Replace workspace`.
5. Sau restore: kiểm tra lại mọi managed evidence bằng **Verify SHA-256**.

Lưu ý: backup `.ttbackup` / `.ttworkspace` không encrypt; nếu chứa dữ liệu nhạy cảm thì store ở vị trí bảo mật hoặc dùng tài khoản file-system riêng.

## 21. Tài liệu liên quan

- [README](../README.md)
- [architecture.md](architecture.md)
- [imports.md](imports.md)
- [query.md](query.md)
- [performance.md](performance.md)
- [performance-audit.md](performance-audit.md)
- [desktop-performance.md](desktop-performance.md)
- [recovery-testing.md](recovery-testing.md)
- [release-checklist.md](release-checklist.md)
- [verification.md](verification.md)
- [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md)
- [roadmap.md](roadmap.md)
- [dependencies.md](dependencies.md)
- [test-data/README.md](../test-data/README.md)
- [docs/screenshots](screenshots/) — thư mục ảnh PNG cho walkthrough
