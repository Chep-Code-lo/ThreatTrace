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
        let regex=regex::Regex::new(r#"^\[(ipv4-addr:value|ipv6-addr:value|domain-name:value|url:value|email-addr:value|file:hashes\.'MD5'|file:hashes\.'SHA-1'|file:hashes\.'SHA-256')\s*=\s*'([^']+)'\]$"#).map_err(|_|CoreError::Worker("STIX pattern parser failed".into()))?;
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
pub(super) fn sync_local(
    db: &Database,
    id: &str,
    path: &Path,
    context: &JobContext,
) -> Result<FeedSyncResult> {
    let feed = db.feed(id)?;
    db.connect()?.execute(
        "UPDATE threat_feeds SET status='running',error=NULL WHERE id=?",
        [id],
    )?;
    match feed.config.kind.as_str() {
        "local_csv" => {
            let total = std::fs::metadata(path)?.len();
            let mut result = FeedSyncResult {
                processed: 0,
                imported: 0,
                failed: 0,
                related_alerts: 0,
            };
            crate::import::reader::walk_records(
                path,
                crate::models::ImportFormat::Csv,
                &context.cancellation,
                |row| {
                    context.check()?;
                    let value = if let Some(error) = row.error {
                        serde_json::json!({"parseError":error})
                    } else {
                        row.fields.unwrap_or(Value::Null)
                    };
                    record(db, &feed, &value, row.record_number, &mut result)?;
                    if result.processed.is_multiple_of(25) {
                        context.progress(row.bytes_read, total)?;
                    }
                    Ok(true)
                },
            )?;
            finish(db, id, &result)?;
            Ok(result)
        }
        "local_json" | "stix" => {
            if std::fs::metadata(path)?.len() > 16 * 1024 * 1024 {
                return Err(CoreError::Validation("JSON/STIX feeds are limited to16MiB; larger feeds must be split or converted to CSV".into()));
            }
            let mut bytes = Vec::new();
            File::open(path)?
                .take(16 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| CoreError::Validation("Feed must be UTF-8".into()))?;
            let value = serde_json::from_str(text.trim_start_matches('\u{feff}'))?;
            sync_values(db, id, structured(value)?, context)
        }
        _ => Err(CoreError::Validation(
            "Use optional provider synchronization for this feed type".into(),
        )),
    }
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
