# Event query language

Search is parsed in Rust and compiled to parameterized SQLite. Event pages use immutable ID cursors, newest or oldest ingestion order. Every response contains at most 100 summaries; full raw records are fetched separately.

| Syntax | Meaning |
| --- | --- |
| `powershell` | FTS5 token search |
| `"failed login"` | FTS5 phrase search |
| `power*` | FTS5 token prefix |
| `powershell AND host:workstation` | Both conditions |
| `(failed OR denied) AND NOT user:service` | Boolean expressions |
| `severity=high` | Exact typed field value |
| `host:work*` | Field wildcard; `*` matches zero or more, `?` one character |
| `host:*` | Field exists and is nonempty |
| `id>=100` | Numeric comparison |
| `timestamp>="2026-01-01T00:00:00Z"` | UTC time range; integer Unix milliseconds also accepted |
| `source_ip:10.0.0.0/8` | IPv4 CIDR membership |
| `destination_ip:"2001:db8::/32"` | IPv6 CIDR membership; colons require quoting |

Operators are case insensitive. Field values and exact matches are case sensitive; wildcard matching follows SQLite's ASCII case-insensitive LIKE behavior. Adjacent terms imply AND. Precedence is NOT, AND, OR. A missing nullable field does not match a positive condition; NOT also matches missing values. Unknown fields are rejected.

Allowlisted fields: `id`, `timestamp`, `ingested_at`, `severity`, `source`, `host`, `user`, `event_type`, `source_ip`, `destination_ip`, `message`, `import_job_id`. Camel-case aliases are accepted for fields with underscores. Any other name is treated as a JSON field path (`$.<field>`) and queried through `json_extract`.

In red-team mode search length, token, term and nesting caps are permissive; the AST is still compiled with bound parameters and fixed identifiers.

Search is limited to very large permissive bounds (query bytes and terms scaled up for red-team mode). Ordering comparisons are allowed on any field. Free text uses FTS5 literal phrases. SQL identifiers come from a fixed allowlist plus a bound JSON path. Values are always bound parameters. CIDR evaluation is a deterministic local function; it performs no network lookup.

Timeline aggregates show all occupied UTC-day buckets. Missing event timestamps are omitted from the timeline and time filters, while their separate import timestamps remain visible. Source lists are unbounded. Dashboard aggregates are cached for up to three seconds and invalidated by writes; integrity checks are cached for up to thirty seconds. Export streams a single consistent database snapshot with full messages, ignores UI pagination, and has no scope limit.
