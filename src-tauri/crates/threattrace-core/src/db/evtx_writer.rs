//! Amortize SQLite statement and FTS5 savepoint work for small, ordered EVTX
//! records. The original batch transaction and per-row triggers stay intact.
use super::{sql_integer, validation};
use crate::{models::NewEvent, CoreError, Result};
use rusqlite::{params, OptionalExtension, Statement, Transaction};
use std::sync::LazyLock;
use tokio_util::sync::CancellationToken;

pub(super) const WIDTH: usize = 10;
const MAX_GROUP_PAYLOAD: usize = 128 * 1024;
const COLUMNS: &str = "INSERT INTO events(timestamp,ingested_at,severity,source,event_type,host,user,source_ip,destination_ip,message,raw,fields,fingerprint,record_number,import_job_id) VALUES";
const VALUES: &str = "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
pub(super) static SINGLE: LazyLock<String> = LazyLock::new(|| format!("{COLUMNS}{VALUES}"));
static GROUP: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{COLUMNS}{} RETURNING record_number,id",
        [VALUES; WIDTH].join(",")
    )
});

pub(super) fn bind(
    insert: &mut Statement<'_>,
    index: usize,
    event: &NewEvent,
    fields: &str,
    job_id: &str,
    now: i64,
) -> Result<()> {
    let values = params![
        event.timestamp,
        now,
        event.severity.as_str(),
        event.source,
        event.event_type,
        event.host,
        event.user,
        event.source_ip,
        event.destination_ip,
        event.message,
        event.raw,
        fields,
        event.fingerprint,
        sql_integer(event.record_number)?,
        job_id
    ];
    for (i, value) in values.iter().enumerate() {
        insert.raw_bind_parameter(index * values.len() + i + 1, *value)?;
    }
    Ok(())
}

/// Return None before any write for large, partial or duplicate-containing
/// groups. The single-row path then applies the original first-occurrence rules.
pub(super) fn try_group(
    tx: &Transaction<'_>,
    lookup: &mut Statement<'_>,
    events: &[NewEvent],
    job_id: &str,
    now: i64,
    dedup: bool,
    token: &CancellationToken,
) -> Result<Option<[i64; WIDTH]>> {
    if events.len() != WIDTH
        || events.iter().any(|e| e.evtx.is_none())
        || events
            .windows(2)
            .any(|w| w[0].record_number >= w[1].record_number)
    {
        return Ok(None);
    }
    let mut bytes = events
        .iter()
        .map(|e| e.raw.len() + e.message.len())
        .sum::<usize>();
    if bytes > MAX_GROUP_PAYLOAD {
        return Ok(None);
    }
    let mut insert = tx.prepare_cached(&GROUP)?;
    for (i, event) in events.iter().enumerate() {
        if token.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        if dedup
            && (events[..i]
                .iter()
                .any(|e| e.fingerprint == event.fingerprint)
                || crate::timed!(
                    DuplicateCheck,
                    lookup
                        .query_row([&event.fingerprint], |row| row.get::<_, i64>(0))
                        .optional()
                )?
                .is_some())
        {
            return Ok(None);
        }
        let fields = crate::timed!(FieldsEncode, serde_json::to_string(&event.fields))?;
        bytes += fields.len();
        if bytes > MAX_GROUP_PAYLOAD {
            return Ok(None);
        }
        crate::timed!(
            InsertWithIndexesAndFts,
            bind(&mut insert, i, event, &fields, job_id, now)
        )?;
    }
    // SQLite does not guarantee RETURNING order or contiguous row IDs. Associate
    // the returned keys explicitly before writing original frames and occurrences.
    #[cfg(feature = "import-profile")]
    let _timer = crate::profile::Stage::InsertWithIndexesAndFts.start();
    let mut rows = insert.raw_query();
    let mut ids = [0_i64; WIDTH];
    while let Some(row) = rows.next()? {
        let number: i64 = row.get(0)?;
        let i = events
            .binary_search_by_key(&(number as u64), |e| e.record_number)
            .map_err(|_| validation("Unexpected inserted record number"))?;
        if ids[i] != 0 {
            return Err(validation("Repeated inserted record number"));
        }
        ids[i] = row.get(1)?;
    }
    if ids.iter().any(|&id| id <= 0) {
        return Err(validation("Missing inserted event ID"));
    }
    Ok(Some(ids))
}
