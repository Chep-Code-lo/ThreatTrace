//! Read-only inspection after the timed workload. Never export record contents.
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Instant};

pub(super) fn inspect(path: &Path, count: usize) -> Result<Value, Box<dyn std::error::Error>> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut pages = serde_json::Map::new();
    let mut statement = db.prepare("SELECT name,sum(pgsize) FROM dbstat GROUP BY name")?;
    for item in statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })? {
        let (name, size) = item?;
        pages.insert(name, json!(size));
    }
    let (raw, fields): (i64, i64) = db.query_row(
        "SELECT sum(length(CAST(raw AS BLOB))), sum(length(CAST(fields AS BLOB))) FROM events",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let frames: i64 = db.query_row("SELECT sum(length(frame)) FROM evtx_records", [], |r| {
        r.get(0)
    })?;
    let mut rows = serde_json::Map::new();
    for table in [
        "events",
        "evtx_occurrences",
        "alerts",
        "alert_iocs",
        "iocs",
        "ioc_observations",
        "audit_logs",
    ] {
        let total: i64 =
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
        rows.insert(table.into(), json!(total));
    }
    assert_eq!(rows["events"], count);
    assert_eq!(rows["evtx_occurrences"], count);
    // Compare logical output independent of random job IDs and wall-clock creation times.
    let mut digest = Sha256::new();
    for sql in [
        "SELECT source_sha256 FROM import_jobs",
        "SELECT json_array(e.id,e.timestamp,e.severity,e.source,e.host,e.event_type,e.user,e.source_ip,e.destination_ip,e.message,e.raw,e.fields,e.fingerprint,e.record_number,hex(r.frame),o.file_offset) FROM events e JOIN evtx_records r ON e.id=r.event_id JOIN evtx_occurrences o ON e.id=o.event_id ORDER BY e.id",
        "SELECT json_array(id,event_id,rule_id,rule_version,severity,confidence,status,evidence_event_ids) FROM alerts ORDER BY id",
        "SELECT json_array(id,kind,value,verdict) FROM iocs ORDER BY id",
        "SELECT json_array(event_id,ioc_id,observed_at) FROM ioc_observations ORDER BY event_id,ioc_id",
        "SELECT json_array(alert_id,ioc_id) FROM alert_iocs ORDER BY alert_id,ioc_id",
    ] {
        let mut statement=db.prepare(sql)?;
        let mut result=statement.query([])?;
        while let Some(row)=result.next()? {
            let bytes=row.get_ref(0)?.as_str()?.as_bytes();
            digest.update((bytes.len() as u64).to_le_bytes());
            digest.update(bytes);
        }
    }
    let mut plans = serde_json::Map::new();
    for (name,query) in [
        ("dedup","SELECT id FROM events WHERE fingerprint='sample' ORDER BY id LIMIT 1"),
        ("page","SELECT id,source,severity FROM events WHERE id<500 ORDER BY id DESC LIMIT 101"),
        ("filtered","SELECT id FROM events WHERE severity='high' AND source='demo' ORDER BY id DESC LIMIT 101"),
        ("ioc","SELECT i.id FROM ioc_observations o JOIN iocs i ON o.ioc_id=i.id WHERE o.event_id=42"),
        ("fts","SELECT rowid FROM events_fts WHERE events_fts MATCH 'synthetic'"),
        ("count","SELECT count(*) FROM events WHERE 1=1"),
        ("exact_count","SELECT count(*) FROM events"),
    ] {
        let mut s=db.prepare(&format!("EXPLAIN QUERY PLAN {query}"))?;
        let plan=s.query_map([],|r|r.get::<_,String>(3))?.collect::<rusqlite::Result<Vec<_>>>()?;
        plans.insert(name.into(),json!(plan));
        if matches!(name,"count"|"exact_count") {
            let mut bytecode=db.prepare(&format!("EXPLAIN {query}"))?;
            let ops=bytecode.query_map([],|r|r.get::<_,String>(1))?.collect::<rusqlite::Result<Vec<_>>>()?;
            plans.insert(format!("{name}_opcodes"),json!(ops));
        }
    }
    // FTS5 runs inside the mandatory INSERT trigger. Estimate a separate replay
    // in a temporary FTS table. Do not subtract this from the import timer.
    db.execute_batch("CREATE VIRTUAL TABLE temp.probe USING fts5(message,host,user,source,event_type,content='',tokenize='unicode61')")?;
    let start = Instant::now();
    let n=db.execute("INSERT INTO temp.probe(rowid,message,host,user,source,event_type) SELECT id,message,host,user,source,event_type FROM events",[])?;
    let replay_ms = start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(n, count);
    let temp_bytes: i64 = db.query_row(
        "SELECT page_size*page_count FROM pragma_page_size('temp'),pragma_page_count('temp')",
        [],
        |r| r.get(0),
    )?;
    let compression = probe_xml_layout(&db)?;
    let wal = match path.with_extension("db-wal").metadata() {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e.into()),
    };
    Ok(
        json!({"xml_layout_probe":compression,"rows":rows,"table_and_index_bytes":pages,"raw_bytes":raw,"fields_bytes":fields,"frame_bytes":frames,"wal_snapshot_bytes":wal,"logical_sha256":format!("{:x}",digest.finalize()),"plans":plans,"separate_fts_replay_ms":replay_ms,"probe_temp_pages_bytes":temp_bytes}),
    )
}

/// Compare event b-tree page counts with all non-XML values held constant.
/// Only temporary tables are writable. No compressor ships with the desktop.
fn probe_xml_layout(db: &Connection) -> Result<Value, Box<dyn std::error::Error>> {
    use miniz_oxide::{deflate::compress_to_vec, inflate::decompress_to_vec_with_limit};
    let tx = db.unchecked_transaction()?;
    tx.execute_batch(
        "CREATE TEMP TABLE plain AS SELECT * FROM events WHERE 0;
                      CREATE TEMP TABLE packed AS SELECT * FROM events WHERE 0;
                      INSERT INTO plain SELECT * FROM events ORDER BY id LIMIT 10000;",
    )?;
    let mut input = 0;
    let mut output = 0;
    let mut count = 0;
    {
        let mut select = tx.prepare("SELECT rowid,raw FROM plain ORDER BY rowid")?;
        let mut rows = select.query([])?;
        let mut store=tx.prepare("INSERT INTO packed SELECT id,timestamp,ingested_at,severity,source,event_type,host,user,source_ip,destination_ip,message,?1,fields,fingerprint,record_number,import_job_id FROM plain WHERE rowid=?2")?;
        while let Some(row) = rows.next()? {
            let bytes = row.get_ref(1)?.as_str()?.as_bytes();
            assert!(bytes.len() <= 1024 * 1024);
            let compressed = compress_to_vec(bytes, 1);
            let restored = decompress_to_vec_with_limit(&compressed, bytes.len())
                .map_err(|_| "Bounded decompression failed")?;
            assert_eq!(restored.as_slice(), bytes);
            input += bytes.len();
            output += compressed.len();
            count += 1;
            store.execute(rusqlite::params![compressed, row.get::<_, i64>(0)?])?;
        }
    }
    let pages = |name: &str| {
        tx.query_row(
            "SELECT sum(pgsize) FROM dbstat('temp') WHERE name=?1",
            [name],
            |row| row.get::<_, i64>(0),
        )
    };
    let result = json!({"rows":count,"xml_bytes":input,"deflate_bytes":output,
        "plain_table_bytes":pages("plain")?,"packed_table_bytes":pages("packed")?});
    tx.rollback()?;
    Ok(result)
}
