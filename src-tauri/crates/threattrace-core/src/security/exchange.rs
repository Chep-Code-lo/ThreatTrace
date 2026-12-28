//! Offline indicator interchange. A document contains one input row per attributed source.
use super::{
    ioc::validate_input,
    models::*,
    repository::{audit, ioc_row, IOC_FILTER},
};
use crate::{CoreError, Database, Result};
use rusqlite::params;
use serde::de::{Deserializer, SeqAccess, Visitor};
use std::{
    fmt,
    fs::File,
    io::{Read, Write},
    path::Path,
};

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_ROWS: usize = 9_999;
fn too_large() -> CoreError {
    CoreError::Validation(
        "Narrow the selection to at most 9,999 indicator sources and 16 MiB of JSON.".into(),
    )
}

/// Staged once in the host. Only a name, row count and an opaque grant cross IPC.
pub struct IocBatch(Vec<IocInput>);
impl IocBatch {
    pub fn read(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        if file.metadata()?.len() > MAX_BYTES as u64 {
            return Err(too_large());
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_BYTES {
            return Err(too_large());
        }
        let mut json = serde_json::Deserializer::from_slice(&bytes);
        let batch = json.deserialize_seq(Rows).and_then(|batch| {json.end()?; Ok(batch)})
            .map_err(|e|CoreError::Validation(format!("Expected an array of up to 9,999 indicator source rows. Check line {}, column {}.",e.line(),e.column())))?;
        if batch.0.is_empty() {
            return Err(CoreError::Validation("The indicator file is empty.".into()));
        }
        Ok(batch)
    }
    pub fn count(&self) -> usize {
        self.0.len()
    }
    pub fn apply(self, db: &Database) -> Result<u64> {
        db.apply_indicators(&self.0)?;
        Ok(self.0.len() as u64)
    }
}
struct Rows;
impl<'de> Visitor<'de> for Rows {
    type Value = IocBatch;
    fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.write_str("an array of indicators")
    }
    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        use serde::de::Error;
        let mut rows = Vec::new();
        while let Some(row) = seq.next_element::<IocInput>()? {
            if rows.len() >= MAX_ROWS {
                return Err(A::Error::custom("too many source rows"));
            }
            validate_input(&row).map_err(A::Error::custom)?;
            rows.push(row);
        }
        Ok(IocBatch(rows))
    }
}

impl Database {
    pub fn ioc_overview(&self) -> Result<IocOverview> {
        Ok(self.connect()?.query_row(
            "SELECT count(*),count(*) FILTER(WHERE watchlist=1),
            count(*) FILTER(WHERE verdict='malicious'),count(*) FILTER(WHERE verdict='suspicious'),
            count(*) FILTER(WHERE verdict='needs_review') FROM iocs",
            [],
            |r| {
                Ok(IocOverview {
                    total: r.get::<_, i64>(0)? as u64,
                    watchlist: r.get::<_, i64>(1)? as u64,
                    malicious: r.get::<_, i64>(2)? as u64,
                    suspicious: r.get::<_, i64>(3)? as u64,
                    needs_review: r.get::<_, i64>(4)? as u64,
                })
            },
        )?)
    }

    pub fn set_watchlist(&self, ids: &[i64], enabled: bool) -> Result<u64> {
        if ids.is_empty()
            || ids.len() > 100
            || ids.iter().any(|v| *v <= 0)
            || ids.iter().collect::<std::collections::HashSet<_>>().len() != ids.len()
        {
            return Err(CoreError::Validation(
                "Choose 1 to 100 distinct indicators.".into(),
            ));
        }
        let mut connection = self.connect()?;
        let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for id in ids {
            if tx.execute(
                "UPDATE iocs SET watchlist=? WHERE id=?",
                params![enabled, id],
            )? != 1
            {
                return Err(CoreError::NotFound(
                    "An indicator no longer exists. Refresh and retry.".into(),
                ));
            }
            audit(
                &tx,
                "watchlist_updated",
                "ioc",
                &id.to_string(),
                serde_json::json!({"enabled":enabled}),
            )?;
        }
        tx.commit()?;
        self.invalidate()?;
        Ok(ids.len() as u64)
    }

    fn ioc_document(&self, request: &IocQuery) -> Result<(String, u64)> {
        Self::validate_ioc_query(request)?;
        let conn = self.connect()?;
        // One read snapshot. Missing source metadata must not silently drop an indicator.
        let mut stmt=conn.prepare(&format!("SELECT i.id,i.kind,i.value,i.verdict,i.reputation,i.confidence,
            i.tags,i.watchlist,i.first_seen,i.last_seen,s.source FROM iocs i
            LEFT JOIN ioc_sources s ON s.ioc_id=i.id {IOC_FILTER} ORDER BY i.id DESC,s.source LIMIT 10000"))?;
        let mut rows = stmt.query(params![
            format!("%{}%", request.query),
            request.kind,
            request.verdict,
            request.watchlist
        ])?;
        let mut output = "[".to_string();
        let mut count = 0;
        while let Some(row) = rows.next()? {
            if count >= MAX_ROWS {
                return Err(too_large());
            }
            let i = ioc_row(row)?;
            let input = IocInput {
                kind: i.kind,
                value: i.value,
                verdict: i.verdict,
                reputation: i.reputation,
                confidence: i.confidence,
                tags: i.tags,
                watchlist: i.watchlist,
                source: row.get::<_, Option<String>>(10)?.ok_or_else(|| {
                    CoreError::Validation("Indicator source metadata is missing.".into())
                })?,
            };
            if validate_input(&input)? != input.value {
                return Err(CoreError::Validation(
                    "An indicator cannot round-trip without normalization.".into(),
                ));
            }
            let item = serde_json::to_string(&input)?;
            if output.len() + item.len() + 2 > MAX_BYTES {
                return Err(too_large());
            }
            if count > 0 {
                output.push(',');
            }
            output.push_str(&item);
            count += 1;
        }
        output.push(']');
        Ok((output, count as u64))
    }
    pub fn export_iocs_json(&self, request: &IocQuery) -> Result<String> {
        self.ioc_document(request).map(|(body, _)| body)
    }
    pub fn export_ioc_file(&self, request: &IocQuery, path: &Path) -> Result<u64> {
        let (body, count) = self.ioc_document(request)?;
        if count == 0 {
            return Err(CoreError::Validation(
                "No indicators match the export filters.".into(),
            ));
        }
        let mut out = tempfile::NamedTempFile::new_in(
            path.parent()
                .ok_or_else(|| CoreError::Validation("Choose a directory.".into()))?,
        )?;
        out.write_all(body.as_bytes())?;
        out.as_file().sync_all()?;
        out.persist_noclobber(path).map_err(|e| {
            if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                CoreError::Validation("Choose a new filename. Existing files are preserved.".into())
            } else {
                CoreError::Io(e.error)
            }
        })?;
        Ok(count)
    }
}

pub(super) fn read_tags<'de, D: Deserializer<'de>>(
    json: D,
) -> std::result::Result<Vec<String>, D::Error> {
    struct Tags;
    impl<'de> Visitor<'de> for Tags {
        type Value = Vec<String>;
        fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt.write_str("up to 32 tags")
        }
        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            use serde::de::Error;
            let mut tags = Vec::new();
            while let Some(tag) = seq.next_element::<String>()? {
                if tags.len() >= 32 || tag.is_empty() || tag.len() > 128 {
                    return Err(A::Error::custom("invalid indicator tags"));
                }
                tags.push(tag);
            }
            Ok(tags)
        }
    }
    json.deserialize_seq(Tags)
}
