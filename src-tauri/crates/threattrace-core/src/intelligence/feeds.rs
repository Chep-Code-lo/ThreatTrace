use super::models::*;
use crate::{jobs::JobContext, security::models::IocInput, CoreError, Database, Result};
use rusqlite::{params, OptionalExtension};
use serde_json::Value;
use std::{fs::File, io::Read, path::Path};
pub(super) fn validate(input: &FeedInput) -> Result<()> {
    let local = matches!(input.kind.as_str(), "local_csv" | "local_json" | "stix");
    if input.name.trim().is_empty()
        || input.name.len() > 128
        || !matches!(
            input.kind.as_str(),
            "local_csv"
                | "local_json"
                | "stix"
                | "taxii"
                | "misp"
                | "open_cti"
                | "virus_total"
                | "abuse_ip_db"
                | "urlhaus"
                | "threatfox"
        )
        || !(1..=60).contains(&input.timeout_seconds)
        || !(1..=1440).contains(&input.cache_minutes)
        || input.sync_interval_minutes > 1440
    {
        return Err(CoreError::Validation(
            "Invalid intelligence provider configuration".into(),
        ));
    }
    if !local {
        if input.enabled && !cfg!(feature = "remote") {
            return Err(CoreError::Validation(
                "External adapters are unavailable in this build".into(),
            ));
        }
        let endpoint = input.endpoint.as_deref().ok_or_else(|| {
            CoreError::Validation("External providers require an endpoint".into())
        })?;
        validate_endpoint(endpoint)?;
    }
    Ok(())
}
pub fn validate_endpoint(endpoint: &str) -> Result<url::Url> {
    let url = url::Url::parse(endpoint)
        .map_err(|_| CoreError::Validation("Invalid provider endpoint".into()))?;
    let local = url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    if endpoint.len() > 2048
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == "https" || url.scheme() == "http" && local)
    {
        return Err(CoreError::Validation("Use HTTPS or a loopback HTTP endpoint; credentials and queries belong outside the endpoint URL".into()));
    }
    Ok(url)
}
fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Feed> {
    Ok(Feed {
        id: r.get(0)?,
        config: FeedInput {
            name: r.get(1)?,
            kind: r.get(2)?,
            enabled: r.get(3)?,
            endpoint: r.get(4)?,
            timeout_seconds: r.get(5)?,
            cache_minutes: r.get(6)?,
            sync_interval_minutes: r.get(7)?,
        },
        status: r.get(8)?,
        records: r.get::<_, i64>(9)?.max(0) as u64,
        last_synced_at: r.get(10)?,
        error: r.get(11)?,
        credential_configured: false,
    })
}
const COLS:&str="id,name,kind,enabled,endpoint,timeout_seconds,cache_minutes,sync_interval_minutes,status,records,last_synced_at,error";
impl Database {
    pub fn save_feed(&self, id: Option<&str>, input: &FeedInput) -> Result<Feed> {
        validate(input)?;
        let id = id
            .map(str::to_owned)
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        uuid::Uuid::parse_str(&id)
            .map_err(|_| CoreError::Validation("Invalid provider ID".into()))?;
        self.connect()?.execute("INSERT INTO threat_feeds(id,name,kind,enabled,endpoint,timeout_seconds,cache_minutes,sync_interval_minutes) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,kind=excluded.kind,enabled=excluded.enabled,endpoint=excluded.endpoint,timeout_seconds=excluded.timeout_seconds,cache_minutes=excluded.cache_minutes,sync_interval_minutes=excluded.sync_interval_minutes",params![id,input.name,input.kind,input.enabled,input.endpoint,input.timeout_seconds,input.cache_minutes,input.sync_interval_minutes])?;
        self.record_platform_audit(
            "provider_configured",
            "provider",
            serde_json::json!({"id":id,"enabled":input.enabled,"kind":input.kind}),
        )?;
        self.feed(&id)
    }
    pub fn feed(&self, id: &str) -> Result<Feed> {
        let feed = self
            .connect()?
            .query_row(
                &format!("SELECT {COLS} FROM threat_feeds WHERE id=?"),
                [id],
                row,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound("Provider does not exist".into()))?;
        #[cfg(feature = "remote")]
        let feed = Feed {
            credential_configured: super::remote::credential_configured(id),
            ..feed
        };
        Ok(feed)
    }
    pub fn local_feed_history(&self) -> Result<Vec<Feed>> {
        let connection = self.connect()?;
        let mut stmt=connection.prepare(&format!("SELECT {COLS} FROM threat_feeds
            WHERE kind IN ('local_csv','local_json','stix') AND endpoint IS NULL ORDER BY rowid DESC LIMIT 100"))?;
        let items = stmt
            .query_map([], row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(items)
    }
    pub fn list_feeds(&self) -> Result<Vec<Feed>> {
        let connection = self.connect()?;
        let mut stmt = connection.prepare(
            &format!("SELECT {COLS} FROM threat_feeds ORDER BY name,id LIMIT100")
                .replace("LIMIT100", "LIMIT 100"),
        )?;
        let feeds = stmt
            .query_map([], row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        #[cfg(feature = "remote")]
        let feeds = {
            let mut feeds = feeds;
            for feed in &mut feeds {
                feed.credential_configured = super::remote::credential_configured(&feed.id);
            }
            feeds
        };
        Ok(feeds)
    }
    pub fn delete_feed(&self, id: &str, confirmed: bool) -> Result<()> {
        if !confirmed {
            return Err(CoreError::Validation(
                "Confirm deleting the provider configuration".into(),
            ));
        }
        if self
            .connect()?
            .execute("DELETE FROM threat_feeds WHERE id=?", [id])?
            == 0
        {
            return Err(CoreError::NotFound("Provider does not exist".into()));
        }
        self.record_platform_audit("provider_deleted", "provider", serde_json::json!({"id":id}))
    }
    pub fn feed_errors(&self, id: &str) -> Result<Vec<FeedError>> {
        let connection = self.connect()?;
        let mut stmt=connection.prepare("SELECT record_number,message,raw_excerpt FROM feed_errors WHERE feed_id=? ORDER BY id DESC LIMIT100".replace("LIMIT100","LIMIT 100").as_str())?;
        let result = stmt
            .query_map([id], |r| {
                Ok(FeedError {
                    record_number: r.get::<_, i64>(0)?.max(0) as u64,
                    message: r.get(1)?,
                    raw_excerpt: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(result)
    }
}
fn scalar(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        value.get(*key).filter(|v| !v.is_null()).map(|v| {
            v.as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| v.to_string())
        })
    })
}
fn kind(value: &str) -> String {
    match value.to_lowercase().replace('-', "").as_str() {
        "ip" | "ipdst" | "ipsrc" | "ipv4addr" => "ipv4".into(),
        "ipv6addr" => "ipv6".into(),
        "domainname" | "hostname" => "domain".into(),
        "emailaddr" | "emailsrc" | "emaildst" => "email".into(),
        "filename" | "filepath" => "file_path".into(),
        "sha1" => "sha1".into(),
        "sha256" => "sha256".into(),
        other => other.into(),
    }
}
pub(super) fn parse_item(value: &Value, source: &str) -> Result<IocInput> {
    if value.get("type").and_then(Value::as_str) == Some("indicator") {
        let pattern = value
            .get("pattern")
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::Validation("STIX indicator has no pattern".into()))?;
        static STIX: std::sync::OnceLock<std::result::Result<regex::Regex, regex::Error>> =
            std::sync::OnceLock::new();
        let regex=STIX.get_or_init(||regex::Regex::new(r#"^\[(ipv4-addr:value|ipv6-addr:value|domain-name:value|url:value|email-addr:value|file:hashes\.'MD5'|file:hashes\.'SHA-1'|file:hashes\.'SHA-256')\s*=\s*'([^']+)'\]$"#)).as_ref().map_err(|_|CoreError::Worker("STIX pattern parser failed".into()))?;
        let captures=regex.captures(pattern).ok_or_else(||CoreError::Validation("Only single-value equality STIX patterns are supported; this pattern was retained as an import error".into()))?;
        let field = captures.get(1).map(|v| v.as_str()).unwrap_or("");
        let indicator = captures.get(2).map(|v| v.as_str()).unwrap_or("");
        let kind = match field {
            "ipv4-addr:value" => "ipv4",
            "ipv6-addr:value" => "ipv6",
            "domain-name:value" => "domain",
            "url:value" => "url",
            "email-addr:value" => "email",
            "file:hashes.'MD5'" => "md5",
            "file:hashes.'SHA-1'" => "sha1",
            _ => "sha256",
        };
        return Ok(IocInput {
            kind: kind.into(),
            value: indicator.into(),
            verdict: "unknown".into(),
            reputation: "STIX source assertion; not locally verified".into(),
            confidence: value
                .get("confidence")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0),
            tags: vec!["stix".into()],
            watchlist: false,
            source: source.into(),
        });
    }
    let type_name = scalar(value, &["kind", "ioc_type", "type"]).unwrap_or_else(|| "domain".into());
    let kind = kind(&type_name);
    let indicator = scalar(value, &["value", "indicator", "ioc", "url"])
        .ok_or_else(|| CoreError::Validation("Feed record has no indicator value".into()))?;
    let confidence = scalar(value, &["confidence"])
        .map(|v| {
            v.parse::<u32>()
                .map_err(|_| CoreError::Validation("Invalid IOC confidence".into()))
        })
        .transpose()?
        .unwrap_or(0);
    let tags = value
        .get("tags")
        .and_then(Value::as_array)
        .map(|v| {
            v.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_else(|| {
            scalar(value, &["tags"])
                .map(|v| {
                    v.split([';', ','])
                        .filter(|v| !v.trim().is_empty())
                        .map(|v| v.trim().to_owned())
                        .collect()
                })
                .unwrap_or_default()
        });
    Ok(IocInput {
        kind,
        value: indicator,
        verdict: scalar(value, &["verdict"])
            .unwrap_or_else(|| "unknown".into())
            .to_lowercase()
            .replace(' ', "_"),
        reputation: scalar(value, &["reputation"])
            .unwrap_or_else(|| "Imported source assertion; not locally verified".into()),
        confidence,
        tags,
        watchlist: value
            .get("watchlist")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        source: source.into(),
    })
}
#[cfg(feature = "remote")]
pub(super) fn record(
    db: &Database,
    feed: &Feed,
    value: &Value,
    number: u64,
    result: &mut FeedSyncResult,
) -> Result<()> {
    result.processed += 1;
    let parsed = parse_item(value, &feed.config.name);
    let imported = parsed.and_then(|input| db.upsert_ioc(&input));
    match imported {
        Ok(_) => result.imported += 1,
        Err(error) => {
            result.failed += 1;
            let message = match error {
                CoreError::Validation(message) => message,
                _ => "Feed record could not be stored".into(),
            };
            let raw = value.to_string().chars().take(1024).collect::<String>();
            db.connect()?.execute("INSERT INTO feed_errors(feed_id,record_number,message,raw_excerpt,created_at) VALUES(?,?,?,?,?)",params![feed.id,number.min(i64::MAX as u64) as i64,message,raw,chrono::Utc::now().timestamp_millis()])?;
        }
    }
    Ok(())
}
pub(super) fn finish(db: &Database, id: &str, result: &FeedSyncResult) -> Result<()> {
    db.connect()?.execute(
        "UPDATE threat_feeds SET status=?,records=?,last_synced_at=?,error=? WHERE id=?",
        params![
            if result.failed > 0 {
                "completed_with_errors"
            } else {
                "completed"
            },
            result.imported as i64,
            chrono::Utc::now().timestamp_millis(),
            if result.failed > 0 {
                Some(format!(
                    "{} malformed records were retained in import errors",
                    result.failed
                ))
            } else {
                None
            },
            id
        ],
    )?;
    db.record_platform_audit(
        "feed_synchronized",
        "provider",
        serde_json::json!({"id":id,"result":result}),
    )
}
#[cfg(feature = "remote")]
pub(super) fn sync_values(
    db: &Database,
    id: &str,
    values: Vec<Value>,
    context: &JobContext,
) -> Result<FeedSyncResult> {
    if values.len() > 10000 {
        return Err(CoreError::Validation(
            "A structured feed is limited to10000 records; split it into batches".into(),
        ));
    }
    let feed = db.feed(id)?;
    let mut result = FeedSyncResult {
        processed: 0,
        imported: 0,
        failed: 0,
        related_alerts: 0,
    };
    let total = values.len() as u64;
    for (index, value) in values.iter().enumerate() {
        context.check()?;
        record(db, &feed, value, index as u64 + 1, &mut result)?;
        if index % 25 == 0 {
            context.progress(index as u64 + 1, total)?;
        }
    }
    finish(db, id, &result)?;
    Ok(result)
}
pub(super) fn structured(value: Value) -> Result<Vec<Value>> {
    match value {
        Value::Array(values) => Ok(values),
        Value::Object(mut object) => {
            for name in [
                "objects",
                "indicators",
                "Attribute",
                "attributes",
                "data",
                "response",
            ] {
                if let Some(value) = object.remove(name) {
                    if value.is_array() || value.is_object() {
                        return structured(value);
                    }
                }
            }
            Ok(vec![Value::Object(object)])
        }
        _ => Err(CoreError::Validation(
            "A JSON feed requires an object or an array".into(),
        )),
    }
}
struct LocalBatch<'a> {
    db: &'a Database,
    feed: &'a Feed,
    ctx: &'a JobContext,
    accepted: Vec<IocInput>,
    errors: Vec<(i64, String)>,
    result: FeedSyncResult,
}
impl LocalBatch<'_> {
    fn push(&mut self, number: u64, value: Result<Value>) -> Result<()> {
        self.ctx.check()?;
        self.result.processed += 1;
        let parsed = value.and_then(|v| {
            if self.feed.config.kind == "stix"
                && v.get("type").and_then(Value::as_str) != Some("indicator")
            {
                return Err(CoreError::Validation(
                    "Only STIX indicator objects are supported.".into(),
                ));
            }
            let mut input = parse_item(&v, &self.feed.config.name)?;
            input.value = crate::security::validate_ioc_input(&input)?;
            Ok(input)
        });
        match parsed {
            Ok(input) => self.accepted.push(input),
            Err(CoreError::Validation(message)) => self.errors.push((number as i64, message)),
            Err(error) => return Err(error),
        }
        if self.accepted.len() + self.errors.len() >= 100 {
            self.flush()?;
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        self.ctx.check()?;
        if self.accepted.is_empty() && self.errors.is_empty() {
            return Ok(());
        }
        let mut conn = self.db.connect()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = chrono::Utc::now().timestamp_millis();
        let mut added = 0;
        {
            // Feed assertions have no authority to overwrite an analyst's verdict
            // or watchlist. Retain the source even for an existing normalized IOC.
            let mut insert=tx.prepare_cached("INSERT INTO iocs(kind,value,verdict,reputation,confidence,tags,watchlist,first_seen,last_seen)
                VALUES(?,?,'unknown',?,?,?,0,?,?) ON CONFLICT(kind,value) DO NOTHING")?;
            let mut observe = tx.prepare_cached(
                "INSERT INTO ioc_sources(ioc_id,source,observed_at)
                SELECT id,?,? FROM iocs WHERE kind=? AND value=?
                ON CONFLICT(ioc_id,source) DO UPDATE SET observed_at=excluded.observed_at",
            )?;
            for item in &self.accepted {
                self.ctx.check()?;
                let note = format!("Feed assessment ({}) · {}", item.verdict, item.reputation);
                let note = crate::import::truncate_utf8(&note, 1024);
                added += insert.execute(params![
                    item.kind,
                    item.value,
                    note,
                    item.confidence,
                    serde_json::to_string(&item.tags)?,
                    now,
                    now
                ])? as u64;
                observe.execute(params![item.source, now, item.kind, item.value])?;
            }
        }
        for (number, message) in &self.errors {
            tx.execute("INSERT INTO feed_errors(feed_id,record_number,message,raw_excerpt,created_at) VALUES(?,?,?,'',?)",params![self.feed.id,number,message,now])?;
        }
        let imported = self.result.imported + added;
        tx.execute(
            "UPDATE threat_feeds SET records=? WHERE id=?",
            params![imported as i64, self.feed.id],
        )?;
        self.ctx.check()?;
        tx.commit()?;
        self.result.imported = imported;
        self.result.failed += self.errors.len() as u64;
        self.accepted.clear();
        self.errors.clear();
        self.db.invalidate()
    }
}

// Reject pathological node counts before constructing a structured feed tree.
// JSON syntax and string escaping are validated by serde_json.
fn check_structure(input: &[u8], context: &JobContext) -> Result<()> {
    let (mut quoted, mut escape, mut nodes) = (false, false, 0usize);
    for (index, &b) in input.iter().enumerate() {
        if index % 65536 == 0 {
            context.check()?;
        }
        if escape {
            escape = false;
            continue;
        }
        if quoted && b == b'\\' {
            escape = true;
            continue;
        }
        if b == b'"' {
            quoted = !quoted;
        }
        if !quoted && matches!(b, b'[' | b'{' | b',' | b':') {
            nodes += 1;
            if nodes > 250_000 {
                return Err(CoreError::Validation(
                    "Structured feed is too complex. Split it into smaller files.".into(),
                ));
            }
        }
    }
    Ok(())
}
pub(super) fn sync_local(
    db: &Database,
    id: &str,
    path: &Path,
    context: &JobContext,
) -> Result<FeedSyncResult> {
    let feed = db.feed(id)?;
    if !matches!(
        feed.config.kind.as_str(),
        "local_csv" | "local_json" | "stix"
    ) || feed.config.endpoint.is_some()
    {
        return Err(CoreError::Validation(
            "Only local feeds can be imported.".into(),
        ));
    }
    let changed=db.connect()?.execute("UPDATE threat_feeds SET status='running',error=NULL,records=0 WHERE id=? AND status<>'running'",[id])?;
    if changed == 0 {
        return Err(CoreError::Validation(
            "This feed is already running.".into(),
        ));
    }
    let result = (|| {
        context.check()?;
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(CoreError::Validation("Select a regular feed file.".into()));
        }
        let total = meta.len();
        let mut batch = LocalBatch {
            db,
            feed: &feed,
            ctx: context,
            accepted: Vec::new(),
            errors: Vec::new(),
            result: FeedSyncResult {
                processed: 0,
                imported: 0,
                failed: 0,
                related_alerts: 0,
            },
        };
        if feed.config.kind == "local_csv" {
            context.progress(0, total)?;
            crate::import::reader::walk_records(
                path,
                crate::models::ImportFormat::Csv,
                &context.cancellation,
                |row| {
                    let value = if row.error.is_some() {
                        Err(CoreError::Validation(
                            "Malformed or oversized CSV record.".into(),
                        ))
                    } else {
                        row.fields
                            .ok_or_else(|| CoreError::Validation("Missing CSV fields.".into()))
                    };
                    batch.push(row.record_number, value)?;
                    if batch.result.processed.is_multiple_of(100) {
                        context.progress(row.bytes_read, total)?;
                    }
                    Ok(true)
                },
            )?;
        } else {
            const MAX: u64 = 16 * 1024 * 1024;
            if total > MAX {
                return Err(CoreError::Validation(
                    "JSON and STIX feeds are limited to 16 MiB.".into(),
                ));
            }
            let mut bytes = Vec::new();
            File::open(path)?.take(MAX + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != total {
                return Err(CoreError::Validation("Feed changed while reading.".into()));
            }
            check_structure(&bytes, context)?;
            let data = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
            let root = serde_json::from_slice(data).map_err(|e| {
                CoreError::Validation(format!(
                    "Invalid JSON at line {}, column {}.",
                    e.line(),
                    e.column()
                ))
            })?;
            let values = structured(root)?;
            if values.len() > 10000 {
                return Err(CoreError::Validation(
                    "Split structured feeds into at most 10,000 records.".into(),
                ));
            }
            let count = values.len() as u64;
            context.progress(0, count)?;
            for (index, item) in values.into_iter().enumerate() {
                batch.push(index as u64 + 1, Ok(item))?;
                if batch.result.processed.is_multiple_of(100) {
                    context.progress(batch.result.processed, count)?;
                }
            }
        }
        if batch.result.processed == 0 {
            return Err(CoreError::Validation("No feed records were found.".into()));
        }
        let final_meta = std::fs::symlink_metadata(path)?;
        if !final_meta.is_file()
            || final_meta.len() != total
            || final_meta.modified().ok() != meta.modified().ok()
        {
            return Err(CoreError::Validation(
                "Feed changed while reading. Earlier committed batches are retained.".into(),
            ));
        }
        batch.flush()?;
        let end = if feed.config.kind == "local_csv" {
            total
        } else {
            batch.result.processed
        };
        context.progress(end, end)?;
        finish(db, id, &batch.result)?;
        Ok(batch.result)
    })();
    if let Err(error) = &result {
        let (state, message) = match error {
            CoreError::Cancelled => (
                "cancelled",
                "Cancelled. Earlier committed batches are retained.",
            ),
            CoreError::Validation(m) => ("failed", m.as_str()),
            _ => ("failed", "Local file or database operation failed."),
        };
        db.connect()?.execute(
            "UPDATE threat_feeds SET status=?,error=?,last_synced_at=? WHERE id=?",
            params![state, message, chrono::Utc::now().timestamp_millis(), id],
        )?;
        db.record_platform_audit(
            "local_feed_stopped",
            "provider",
            serde_json::json!({"id":id,"status":state}),
        )?;
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn feed_types_and_endpoint_validation() {
        assert!(validate_endpoint("http://127.0.0.1:8080").is_ok());
        assert!(validate_endpoint("http://example.com").is_err());
        assert!(validate_endpoint("https://u:secret@example.com").is_err());
        let input = parse_item(
            &serde_json::json!({"kind":"sha-256","value":"a".repeat(64)}),
            "fixture",
        )
        .unwrap();
        assert_eq!(input.kind, "sha256");
        assert_eq!(input.verdict, "unknown");
        assert!(parse_item(&serde_json::json!({"type":"indicator","pattern":"[ipv4-addr:value='192.0.2.1' OR ipv4-addr:value='192.0.2.2']"}),"fixture").is_err());
    }
}

#[cfg(test)]
mod local_tests {
    use super::*;
    fn feed(db: &Database, kind: &str) -> Result<Feed> {
        db.save_feed(
            None,
            &FeedInput {
                name: "local test".into(),
                kind: kind.into(),
                enabled: false,
                endpoint: None,
                timeout_seconds: 10,
                cache_minutes: 60,
                sync_interval_minutes: 0,
            },
        )
    }
    #[test]
    fn local_feeds_preserve_verdict_and_record_errors_failures_and_cancellation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("synthetic.csv");
        let db = Database::open(dir.path().join("db"))?;
        let ioc = db.upsert_ioc(&IocInput {
            kind: "domain".into(),
            value: "example.test".into(),
            source: "Analyst".into(),
            verdict: "benign".into(),
            confidence: 95,
            watchlist: true,
            tags: vec![],
            reputation: "Reviewed".into(),
        })?;
        std::fs::write(&path,"kind,value,verdict\ndomain,Example.test,malicious\nipv4,192.0.2.1,malicious\nipv4,192.0.2.1,malicious\nipv4,invalid,unknown\n")?;
        let csv = feed(&db, "local_csv")?;
        let result = sync_local(&db, &csv.id, &path, &crate::jobs::test_context(&db))?;
        assert_eq!(
            (result.processed, result.imported, result.failed),
            (4, 1, 1)
        );
        assert_eq!(db.feed(&csv.id)?.status, "completed_with_errors");
        assert_eq!(db.feed_errors(&csv.id)?.len(), 1);
        let original = db.get_ioc(ioc.id)?;
        assert_eq!(original.ioc.verdict, "benign");
        assert!(original.ioc.watchlist);
        assert_eq!(original.sources.len(), 2);
        assert_eq!(db.ioc_overview()?.malicious, 0);
        let stix = feed(&db, "stix")?;
        std::fs::write(
            &path,
            r#"{"objects":[{"type":"indicator","pattern":"[domain-name:value='sample.test']"}]}"#,
        )?;
        assert_eq!(
            sync_local(&db, &stix.id, &path, &crate::jobs::test_context(&db))?.imported,
            1
        );
        let json = feed(&db, "local_json")?;
        std::fs::write(&path, "{bad")?;
        assert!(sync_local(&db, &json.id, &path, &crate::jobs::test_context(&db)).is_err());
        assert_eq!(db.feed(&json.id)?.status, "failed");
        let ctx = crate::jobs::test_context(&db);
        ctx.cancellation.cancel();
        assert!(matches!(
            sync_local(&db, &csv.id, &path, &ctx),
            Err(CoreError::Cancelled)
        ));
        assert_eq!(db.feed(&csv.id)?.status, "cancelled");
        assert_eq!(db.local_feed_history()?.len(), 3);
        Ok(())
    }
}
