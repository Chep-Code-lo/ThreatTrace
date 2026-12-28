//! End-to-end comparison with the original one-record write path. Isolated
//! synthetic files only, including a final group shorter than the SQL group.
#[path = "../examples/evtx_benchmark/fixture.rs"]
mod fixture;
#[path = "../examples/evtx_benchmark/stats.rs"]
mod stats;

use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::{fs, path::Path, time::Duration};
use threattrace_core::{import::ImportService, models::*, Database};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

async fn ingest(
    db: &Database,
    path: &Path,
    batch_size: usize,
    deduplicate: bool,
) -> Result<ImportJob> {
    let importer = ImportService::new(db.clone());
    let job = importer
        .start(
            path.to_owned(),
            "synthetic.evtx".into(),
            ImportOptions {
                batch_size,
                deduplicate,
                ..ImportOptions::default()
            },
        )
        .await?;
    let result = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let row = db.get_import_job(&job.id)?;
            if row.finished_at.is_some() {
                return Ok::<_, threattrace_core::CoreError>(row);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    Ok(result)
}

fn consistent(path: &Path, expected: i64) -> Result<()> {
    let db = Connection::open(path)?;
    assert_eq!(
        db.query_row("PRAGMA integrity_check(1)", [], |row| row
            .get::<_, String>(0))?,
        "ok"
    );
    assert!(!db.prepare("PRAGMA foreign_key_check")?.exists([])?);
    db.execute(
        "INSERT INTO events_fts(events_fts,rank) VALUES('integrity-check',1)",
        [],
    )?;
    for table in ["events", "evtx_records"] {
        assert_eq!(
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                .get::<_, i64>(0))?,
            expected
        );
    }
    Ok(())
}

#[tokio::test]
async fn grouped_writes_match_single_rows_and_record_every_occurrence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("synthetic.evtx");
    fixture::dataset(&input, 23, true)?;
    let binary = fs::read(&input)?;
    let sha = format!("{:x}", Sha256::digest(&binary));
    let mut expected = None;
    for batch in [1, 23] {
        let path = dir.path().join(format!("batch-{batch}.db"));
        let db = Database::open(&path)?;
        let job = ingest(&db, &input, batch, true).await?;
        assert_eq!(job.status, ImportStatus::Completed, "{:?}", job.error);
        assert_eq!((job.imported, job.duplicates), (23, 0));
        assert_eq!(job.source_sha256.as_ref(), Some(&sha));
        let result = stats::inspect(&path, 23)?;
        let digest = result["logical_sha256"].as_str().expect("digest");
        assert_eq!(expected.get_or_insert_with(|| digest.to_owned()), digest);
        for id in 1..=23 {
            let detail = db.inspect_event(id)?;
            assert_eq!(detail.record_number, id as u64);
            let evidence = detail.evtx.expect("source and frame");
            let start = evidence.file_offset.parse::<usize>()?;
            let length = u32::from_le_bytes(binary[start + 4..start + 8].try_into()?) as usize;
            let original = binary[start..start + length]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>();
            assert_eq!(evidence.frame_hex, original);
            assert_eq!(evidence.source_sha256.as_ref(), Some(&sha));
        }
        if batch == 23 {
            let retry = ingest(&db, &input, batch, true).await?;
            assert_eq!((retry.imported, retry.duplicates), (0, 23));
            let conn = Connection::open(&path)?;
            for table in ["alerts", "ioc_observations", "alert_iocs"] {
                let n = conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get::<_, i64>(0)
                })?;
                assert_eq!(result["rows"][table], n);
            }
            let keep = ingest(&db, &input, batch, false).await?;
            assert_eq!((keep.imported, keep.duplicates), (23, 0));
            assert_eq!(
                conn.query_row("SELECT count(*) FROM evtx_occurrences", [], |row| row
                    .get::<_, i64>(0))?,
                69
            );
            consistent(&path, 46)?;
        } else {
            consistent(&path, 23)?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn failed_provenance_rolls_back_the_group_and_retry_fills_the_gap() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("synthetic.evtx");
    fixture::dataset(&input, 23, false)?;
    let path = dir.path().join("test.db");
    let db = Database::open(&path)?;
    let conn = Connection::open(&path)?;
    conn.execute_batch("CREATE TRIGGER fail_frame AFTER INSERT ON evtx_records WHEN new.event_id=14 BEGIN SELECT RAISE(ABORT,'test frame failure'); END;")?;
    let failed = ingest(&db, &input, 10, true).await?;
    assert_eq!(failed.status, ImportStatus::Failed);
    assert_eq!((failed.processed, failed.imported), (10, 10));
    assert!(failed.source_sha256.is_none());
    consistent(&path, 10)?;
    conn.execute_batch("DROP TRIGGER fail_frame")?;
    let retry = ingest(&db, &input, 10, true).await?;
    assert_eq!(retry.status, ImportStatus::Completed);
    assert_eq!((retry.duplicates, retry.imported), (10, 13));
    consistent(&path, 23)?;
    Ok(())
}

#[tokio::test]
async fn identical_frames_in_one_group_use_first_event_for_every_occurrence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("synthetic.evtx");
    // Repeat the fixture chunk so positions 8–10 duplicate 1–3 in the same group.
    let sample = include_bytes!("../../../../test-data/sample-events.evtx");
    fs::write(&input, [sample.as_slice(), &sample[4096..]].concat())?;
    let path = dir.path().join("test.db");
    let db = Database::open(&path)?;
    let job = ingest(&db, &input, 14, true).await?;
    assert_eq!(job.status, ImportStatus::Completed);
    assert_eq!((job.imported, job.duplicates), (7, 7));
    let conn = Connection::open(&path)?;
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM evtx_occurrences WHERE event_id=((record_number-1)%7)+1",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        14
    );
    consistent(&path, 7)?;
    Ok(())
}

#[tokio::test]
async fn group_provenance_uses_returned_keys_even_when_ids_have_gaps() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("synthetic.evtx");
    fixture::dataset(&input, 10, false)?;
    let path = dir.path().join("test.db");
    let db = Database::open(&path)?;
    let conn = Connection::open(&path)?;
    // A test-only trigger interleaves unrelated, non-EVTX rows in one INSERT.
    // Any attempt to infer a consecutive range from last_insert_rowid would
    // associate the original frames with these synthetic sentinel rows.
    conn.execute_batch(
        "CREATE TRIGGER interleave AFTER INSERT ON events WHEN new.source <> 'sentinel' BEGIN
             INSERT INTO events(ingested_at,severity,source,message,raw,fields,fingerprint,record_number,import_job_id)
             VALUES(0,'info','sentinel','sentinel','sentinel','{}',hex(zeroblob(32)),1,new.import_job_id);
         END;",
    )?;
    let job = ingest(&db, &input, 10, true).await?;
    assert_eq!(job.status, ImportStatus::Completed);
    assert_eq!(job.imported, 10);
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM evtx_occurrences o JOIN events e ON e.id=o.event_id
             WHERE e.source <> 'sentinel' AND o.record_number=e.record_number AND e.id=2*o.record_number-1",
            [],
            |row| row.get::<_,i64>(0)
        )?,
        10
    );
    assert!(!conn.prepare("PRAGMA foreign_key_check")?.exists([])?);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_under_load_keeps_whole_committed_batches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("synthetic.evtx");
    fixture::dataset(&input, 2500, false)?;
    let path = dir.path().join("test.db");
    let db = Database::open(&path)?;
    let service = ImportService::new(db.clone());
    let started = service
        .start(
            input,
            "synthetic.evtx".into(),
            ImportOptions {
                batch_size: 20,
                ..ImportOptions::default()
            },
        )
        .await?;
    let mut requested = false;
    let job = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let job = db.get_import_job(&started.id)?;
            if job.finished_at.is_some() {
                break Ok::<_, threattrace_core::CoreError>(job);
            }
            if !requested && job.imported >= 20 {
                service.cancel(&started.id)?;
                requested = true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await??;
    assert!(requested);
    assert_eq!(job.status, ImportStatus::Cancelled);
    assert!((20..2500).contains(&job.imported));
    assert_eq!(job.imported % 20, 0);
    assert!(job.source_sha256.is_none());
    consistent(&path, job.imported as i64)?;
    let conn = Connection::open(path)?;
    assert_eq!(
        conn.query_row("SELECT count(*) FROM evtx_occurrences", [], |r| r
            .get::<_, i64>(0))?,
        job.imported as i64
    );
    Ok(())
}
