# Local ingestion

Select one or more local files with the native file dialog. The frontend receives opaque selection handles, not filesystem paths. Preview up to five logical records, review detected format and top-level field mapping, then start an import. Two files can be processed concurrently; additional starts return a clear busy error. Imports persist history, per-record errors, counters and committed records. Cancellation retains completed database batches; interrupted imports become failed history entries on the next application startup.

## Supported formats

- JSON: one object or an array of objects, scanned incrementally. Top-level objects and each array element are limited to 1 MiB. An invalid element is recorded as an error when structural boundaries can be recovered. A structurally incomplete array marks the job failed without deleting committed events.
- JSONL / NDJSON: one object per nonblank UTF-8 line; malformed lines do not prevent subsequent lines from importing.
- CSV / TSV: a unique named header followed by records. Quoted delimiters, escaped quotes, and multiline fields are supported. Headers are limited to 256 columns with names up to 128 bytes. A row with a different column count is reported explicitly.
- Syslog: RFC 5424 and RFC 3164. RFC 3164 lacks a year and time zone, so its timestamp text is preserved and normalized event time remains unknown. Priority is converted to the standard severity category.
- XML supports a UTF-8 XML 1.0 `Event` root or an `Events` collection of `Event` elements, including Windows Event XML exports. The importer keeps the original bytes from the opening to closing event tag, preserves repeated fields as arrays, and decodes predefined entities, numeric references and CDATA. It recognizes named `Data` elements, provider names, system timestamps and computer names. Windows System levels 1, 2 and 3 map to critical, high and medium. Levels 0, 4 and 5 map to info. The original Level stays available.
- Text: one event per nonblank line with unknown timestamp and informational severity.

Extensions determine format first. Otherwise a bounded 8 KiB prefix distinguishes JSON, JSONL, common XML headers, Syslog and TSV. Ambiguous text defaults to text. Select an explicit format before import where needed. Binary EVTX files require a separate reader.

XML rejects document types, processing instructions, custom entities, oversized tokens and unclosed structures. Each event is limited to 1 MiB, 32 levels, 2,048 elements, 64 attributes per element and 256 distinct fields. A structural error ends the import and retains previously committed batches. An empty event or invalid typed field produces a record error and allows the following event to be read. See [the XML fixture](../test-data/sample-events.xml).

Event rows, search index updates, record errors and history counters commit together for each batch. Detection and indicator extraction run on the newly committed event IDs. If this second step fails, the import records a failure and retains the committed records.

## Normalization and provenance

Automatic field aliases recognize common timestamp, severity, source, host, user, event type, IP and message fields. Explicit mappings refer to top-level keys, and missing mapped keys are reported per record. Timestamps accept RFC 3339, RFC 2822, integer Unix seconds/milliseconds, and documented UTC date-time forms (`YYYY-MM-DD HH:mm:ss` and ISO forms without a zone). Integers with absolute value below 100 billion are interpreted as seconds; larger integers as milliseconds. Date-times without a zone are interpreted as UTC. Invalid provided timestamps are errors; missing times stay unknown.

Severity normalizes standard critical/high/medium/low/info names, common log levels and Syslog values 0–7. This is imported event severity, not a confirmed threat verdict. Typed fields are bounded and IP fields must validate as IPv4 or IPv6. Unknown fields are retained as JSON. Original raw record text, source import identifier and logical record number are retained in SQLite. Blank physical lines are separators; JSONL/text record numbers still reflect their original line positions.

Deduplication is optional and enabled by default. It compares the SHA-256 of raw logical record text globally across imports. JSON whitespace or different CSV formatting therefore produces distinct fingerprints. Fingerprints are deduplication identities, not evidence integrity or maliciousness claims. Original source files are opened read-only and are never modified.

## Resource bounds

A logical record is at most 1 MiB, batches contain at most 1000 records and approximately 4 MiB of queued raw event content, and the parser-to-writer channel contains at most two batches. Oversized records are skipped to the next recoverable boundary and reported with a bounded raw excerpt. Invalid UTF-8 is reported instead of silently transformed into an accepted event. Preview returns at most 64 KiB of source-field data, and oversized preview records show a clear limitation. Error messages and raw excerpts are bounded. Parsing and SQLite writes run on background workers; no content is executed and no data is transmitted externally.
