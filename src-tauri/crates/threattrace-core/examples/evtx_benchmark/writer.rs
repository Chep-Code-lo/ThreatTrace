//! Scratch-only attribution. No writes to the timed import database, no file arguments.
use rusqlite::{params_from_iter, types::ValueRef, Connection, OpenFlags, TransactionBehavior};
use serde_json::{json, Value};
use std::{path::Path, time::Instant};
use threattrace_core::models::ImportOptions;

const INITIAL: &str = include_str!("../../../../migrations/001_initial.sql");
const FIELDS: &str = "timestamp,ingested_at,severity,source,event_type,host,user,source_ip,destination_ip,message,raw,fields,fingerprint,record_number,import_job_id";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Use successive prefixes of trusted DDL only. The timed workload retains its
/// real indexes, foreign keys, analysis and FTS triggers in every run.
fn variant(source: &Connection, count: usize, end: &str) -> Result<(f64, f64)> {
    let folder = tempfile::tempdir()?;
    let mut scratch = Connection::open(folder.path().join("scratch.db"))?;
    scratch.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;",
    )?;
    scratch.execute_batch(INITIAL.split_once(end).ok_or("Missing schema boundary")?.0)?;
    let job = source.query_row("SELECT id FROM import_jobs", [], |r| r.get::<_, String>(0))?;
    scratch.execute(
        "INSERT INTO import_jobs(id,name,format,status,total_bytes,started_at) VALUES(?,'synthetic','evtx','running',0,1)",
        [job],
    )?;
    let mut select = source.prepare(&format!("SELECT {FIELDS} FROM events ORDER BY id LIMIT ?"))?;
    let mut rows = select.query([count as i64])?;
    let sql = format!("INSERT INTO events({FIELDS}) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    let batch = ImportOptions::default().batch_size;
    let mut insert_ms = 0.;
    let mut commit_ms = 0.;
    for first in (0..count).step_by(batch) {
        let tx = scratch.transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut insert = tx.prepare_cached(&sql)?;
            for _ in first..(first + batch).min(count) {
                let row = rows.next()?.ok_or("Short replay source")?;
                let mut values = [ValueRef::Null; 15];
                for (i, value) in values.iter_mut().enumerate() {
                    *value = row.get_ref(i)?;
                }
                let start = Instant::now();
                let n = insert.execute(params_from_iter(values))?;
                insert_ms += super::ms(start);
                assert_eq!(n, 1);
            }
        }
        let start = Instant::now();
        tx.commit()?;
        commit_ms += super::ms(start);
    }
    assert!(rows.next()?.is_none());
    assert_eq!(
        scratch.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))?,
        count as i64
    );
    assert!(!scratch.prepare("PRAGMA foreign_key_check")?.exists([])?);
    if end == "CREATE TABLE import_errors" {
        scratch.execute(
            "INSERT INTO events_fts(events_fts,rank) VALUES('integrity-check',1)",
            [],
        )?;
    }
    Ok((insert_ms, commit_ms))
}

pub(super) fn replay(path: &Path, count: usize) -> Result<Value> {
    let source = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let count = count.min(10_000);
    let variants = [
        "CREATE INDEX idx_events_timestamp",
        "CREATE VIRTUAL TABLE events_fts",
        "CREATE TABLE import_errors",
    ];
    let mut passes = Vec::new();
    // Bracket each variant with the opposite order to expose drift. Deltas
    // can be negative and are never subtracted from the real import clock.
    for order in [[0, 1, 2], [2, 1, 0]] {
        let mut timings = [(0., 0.); 3];
        for i in order {
            timings[i] = variant(&source, count, variants[i])?;
        }
        let [(base, a), (indexed, b), (fts, c)] = timings;
        passes.push(json!({
            "order":order, "table_insert_ms":base, "table_and_indexes_ms":indexed,
            "table_indexes_and_fts_ms":fts, "secondary_index_delta_ms":indexed-base,
            "fts_trigger_delta_ms":fts-indexed, "commit_ms":[a,b,c]
        }));
    }
    Ok(json!({"rows":count, "group_size":ImportOptions::default().batch_size, "passes":passes}))
}
