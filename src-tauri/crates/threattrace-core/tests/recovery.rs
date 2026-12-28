//! Recovery and snapshot tests. All paths are disposable test data.
#[path = "recovery/termination.rs"]
mod termination;
#[cfg(windows)]
#[path = "recovery/windows_acl.rs"]
mod windows_acl;
#[path = "recovery/workspace_cancel.rs"]
mod workspace_cancel;
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use threattrace_core::{
    cases::{models::*, EvidenceService},
    import::ImportService,
    intelligence::IntelligenceService,
    jobs::{BackgroundJob, JobService},
    models::*,
    security::models::{AlertQuery, IocQuery},
    Database, Result,
};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../test-data")
        .join(name)
}

fn file_hash(path: &Path) -> io::Result<String> {
    let mut hash = Sha256::new();
    io::copy(&mut File::open(path)?, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

fn check_sqlite(path: &Path) -> Result<()> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    assert_eq!(
        db.query_row("PRAGMA integrity_check(1)", [], |r| r.get::<_, String>(0))?,
        "ok"
    );
    assert!(!db.prepare("PRAGMA foreign_key_check")?.exists([])?);
    Ok(())
}

async fn done(db: &Database, job: BackgroundJob) -> Result<BackgroundJob> {
    tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            let state = db.get_job(&job.id)?;
            if state.finished_at.is_some() {
                assert_eq!(state.status, "completed", "{:?}", state.error);
                return Ok(state);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("fixture job timed out")
}

// Use the real single-worker job infrastructure. During a restore the old
// database job row disappears with the previous workspace until finalization.
async fn maintenance(db: &Database, path: &Path, restore: bool) -> Result<Duration> {
    let service = JobService::single_worker(db.clone());
    let full = path.extension().is_some_and(|ext| ext == "ttworkspace");
    let kind = match (full, restore) {
        (false, false) => "backup",
        (false, true) => "restore",
        (true, false) => "workspace_backup",
        (true, true) => "workspace_restore",
    };
    let db = db.clone();
    let path = path.to_owned();
    let started = Instant::now();
    let job = service
        .start(kind, kind.into(), 0, move |ctx| {
            if full && restore {
                db.restore_workspace(&path, &ctx)?;
            } else if full {
                db.backup_workspace(&path, &ctx)?;
            } else if restore {
                db.restore_from(&path, &ctx)?;
            } else {
                db.backup_to(&path, &ctx)?;
            }
            Ok(String::new())
        })
        .await?;
    loop {
        let state = service.status(&job.id)?;
        if state.finished_at.is_some() {
            assert_eq!(state.status, "completed", "{:?}", state.error);
            return Ok(started.elapsed());
        }
        assert!(
            started.elapsed() < Duration::from_secs(3600),
            "maintenance timed out"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn seed_rows(db: &Database, n: usize, prefix: &str) -> Result<()> {
    if n == 0 {
        return Ok(());
    }
    db.create_import_job(&ImportJob {
        id: "synthetic".into(),
        name: "Generated snapshot workload".into(),
        format: ImportFormat::Jsonl,
        status: ImportStatus::Completed,
        processed: n as u64,
        imported: n as u64,
        duplicates: 0,
        failed: 0,
        started_at: 1,
        finished_at: Some(2),
        bytes_read: 0,
        total_bytes: 0,
        error: None,
        source_sha256: None,
        source_modified_at: None,
    })?;
    // Direct insertion is fixture preparation, never a measure of import throughput.
    for first in (0..n).step_by(1000) {
        let batch = (first..(first + 1000).min(n))
            .map(|i| {
                let message = format!("{prefix}synthetic recovery record {i} from 192.0.2.1");
                let raw = serde_json::json!({"message":message}).to_string();
                NewEvent {
                    evtx: None,
                    timestamp: Some(1700000000000 + i as i64),
                    severity: Severity::Info,
                    source: "test".into(),
                    host: None,
                    user: None,
                    event_type: None,
                    source_ip: None,
                    destination_ip: None,
                    fields: serde_json::json!({"message":message}),
                    message,
                    fingerprint: format!("{:x}", Sha256::digest(raw.as_bytes())),
                    raw,
                    record_number: i as u64 + 1,
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(
            db.insert_events("synthetic", &batch, true)?.inserted,
            batch.len() as u64
        );
    }
    Ok(())
}

async fn snapshot_round_trip(count: usize, full: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let original = dir.path().join("original.db");
    let live = Database::open(&original)?;
    let file = fixture("sample-events.evtx");
    let hash = file_hash(&file)?;
    let importer = ImportService::new(live.clone());
    let job = importer
        .start(
            file.clone(),
            "sample-events.evtx".into(),
            ImportOptions::default(),
        )
        .await?;
    let imported = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let row = live.get_import_job(&job.id)?;
            if row.finished_at.is_some() {
                break Ok::<_, threattrace_core::CoreError>(row);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("EVTX import timed out")?;
    assert_eq!(imported.status, ImportStatus::Completed);
    assert_eq!(imported.imported, 7);
    assert_eq!(imported.source_sha256.as_ref(), Some(&hash));
    let alert = live
        .query_alerts(&AlertQuery::default())?
        .items
        .into_iter()
        .find(|a| a.rule_id == "tt-encoded-command")
        .expect("synthetic alert");
    let indicator = live
        .query_iocs(&IocQuery {
            query: "192.0.2.44".into(),
            ..Default::default()
        })?
        .items[0]
        .id;
    let mut rule = live.get_rule(&alert.rule_id)?;
    rule.version += 1;
    rule.enabled = false;
    live.save_rule(&rule)?;
    let case = live.create_investigation(&InvestigationInput {
        title: "Synthetic recovery test".into(),
        description: String::new(),
        severity: Severity::Medium,
        status: InvestigationStatus::Investigating,
        assigned_analyst: "test".into(),
        findings: String::new(),
        recommendations: String::new(),
        conclusion: String::new(),
        tags: vec![],
    })?;
    live.add_note(&NoteInput {
        investigation_id: case.id.clone(),
        analyst: "test".into(),
        text: "Round-trip note".into(),
    })?;
    for (kind, id) in [
        (ArtifactKind::Event, alert.event_id),
        (ArtifactKind::Alert, alert.id),
        (ArtifactKind::Ioc, indicator),
    ] {
        live.link_artifact(
            &ArtifactLink {
                investigation_id: case.id.clone(),
                actor: "test".into(),
                kind,
                artifact_id: id.to_string(),
            },
            false,
        )?;
    }
    let managed = dir.path().join("evidence");
    let evidence = EvidenceService::new(live.clone(), managed.clone());
    let acquire = evidence
        .start(
            file.clone(),
            "sample-events.evtx".into(),
            EvidenceInput {
                source: "synthetic".into(),
                actor: "test".into(),
                description: String::new(),
                investigation_id: Some(case.id.clone()),
            },
        )
        .await?;
    let evidence_id = done(&live, acquire)
        .await?
        .result
        .expect("managed evidence id");
    assert!(evidence.verify(&evidence_id, "test")?.valid);
    let feeds = IntelligenceService::new(live.clone());
    let feed = feeds
        .import_feed(
            fixture("sample-feed.csv"),
            "local_csv".into(),
            "Synthetic fixture".into(),
        )
        .await?;
    done(&live, feed).await?;
    let history = live.local_feed_history()?;
    assert_eq!(history.len(), 1);
    seed_rows(&live, count - 7, "")?;
    let archive = dir.path().join(if full {
        "snapshot.ttworkspace"
    } else {
        "snapshot.ttbackup"
    });
    let backup_time = maintenance(&live, &archive, false).await?;
    if !full {
        check_sqlite(&archive)?;
    }
    let snapshot_hash = file_hash(&archive)?;
    let restored_root = dir.path().join("destination");
    let restored_path = restored_root.join("restored.db");
    let dst = Database::open(&restored_path)?;
    let restore_time = maintenance(&dst, &archive, true).await?;
    assert_eq!(file_hash(&archive)?, snapshot_hash);
    drop(dst);
    let restored = Database::open(&restored_path)?;
    check_sqlite(&restored_path)?;
    assert_eq!(
        restored.query_events(&EventQuery::default())?.total,
        count as u64
    );
    assert_eq!(
        restored
            .query_events(&EventQuery {
                query: "recovery".into(),
                ..Default::default()
            })?
            .total,
        count as u64 - 7
    );
    for id in 1..=7 {
        let event = live.inspect_event(id)?;
        let provenance = event.evtx.as_ref().expect("EVTX frame and source");
        assert!(!provenance.frame_hex.is_empty());
        assert_eq!(provenance.source_sha256.as_ref(), Some(&hash));
        assert_eq!(
            serde_json::to_vec(&restored.inspect_event(id)?)?,
            serde_json::to_vec(&event)?
        );
    }
    assert_eq!(
        restored.get_alert(alert.id)?.rule.version,
        alert.rule_version
    );
    assert_eq!(restored.rule_versions(&rule.id, None)?.items.len(), 2);
    assert!(!restored.get_rule(&rule.id)?.enabled);
    let observations = restored.get_ioc(indicator)?;
    assert_eq!(observations.events.len(), 7);
    assert_eq!(
        serde_json::to_vec(&observations)?,
        serde_json::to_vec(&live.get_ioc(indicator)?)?
    );
    let detail = restored.investigation_detail(&case.id)?;
    assert_eq!(detail.notes[0].text, "Round-trip note");
    assert_eq!(detail.artifacts_total, 4);
    let coverage = restored.attack_matrix(&DashboardFilter::default())?;
    let technique = coverage
        .techniques
        .iter()
        .find(|v| v.technique.id == "T1059.001")
        .expect("historical technique");
    assert!(technique.observed_alerts > 0 && technique.related_investigations == 1);
    let feed = restored.feed(&history[0].id)?;
    assert!(!feed.config.enabled && feed.config.endpoint.is_none());
    assert_eq!(feed.records, history[0].records);
    let metadata = restored.evidence_record(&evidence_id)?;
    assert_eq!(metadata.sha256, hash);
    if full {
        assert_eq!(metadata.integrity, Some(true));
        assert!(metadata.last_verified_at.is_some());
        let managed_root = restored_root.join("evidence");
        let service = EvidenceService::new(restored.clone(), managed_root.clone());
        let inspection = service.inspect(&evidence_id, "test")?;
        assert_eq!(inspection.cases, [case.id]);
        assert_eq!(
            inspection.detail.custody_total,
            live.evidence_detail(&evidence_id, "test")?.custody_total
        );
        assert!(service.verify(&evidence_id, "test")?.valid);
        let conn = Connection::open(&restored_path)?;
        let name = conn.query_row(
            "SELECT managed_filename FROM evidence WHERE id=?",
            [&evidence_id],
            |r| r.get::<_, String>(0),
        )?;
        assert_eq!(file_hash(&managed_root.join(name))?, hash);
        assert_eq!(file_hash(&file)?, hash);
        assert!(conn
            .prepare("SELECT 1 FROM audit_logs WHERE action='workspace_restore'")?
            .exists([])?);
        drop(conn);
        if count < 1000 {
            // Database-only recovery must also resolve a verified generation
            // while clearing its previous verification result.
            let legacy = dir.path().join("after-full.ttbackup");
            maintenance(&restored, &legacy, false).await?;
            maintenance(&restored, &legacy, true).await?;
            assert_eq!(restored.evidence_record(&evidence_id)?.integrity, None);
            assert!(service.verify(&evidence_id, "test")?.valid);
            // Newly published generations are also valid inputs to a later backup.
            let next = dir.path().join("next.ttworkspace");
            maintenance(&restored, &next, false).await?;
            maintenance(&restored, &next, true).await?;
            assert!(service.verify(&evidence_id, "test")?.valid);
        }
        println!(
            "Full workspace events={count} bytes={} backup_ms={} restore_ms={} SHA-256 unchanged",
            fs::metadata(archive)?.len(),
            backup_time.as_millis(),
            restore_time.as_millis()
        );
        return Ok(());
    }
    assert_eq!(
        (metadata.integrity, metadata.last_verified_at),
        (None, None)
    );
    let root = dir.path().join("restored-copies");
    fs::create_dir(&root)?;
    let service = EvidenceService::new(restored, root.clone());
    let inspection = service.inspect(&evidence_id, "test")?;
    let prior = live.evidence_detail(&evidence_id, "test")?;
    assert_eq!(inspection.availability, "missing");
    assert_eq!(inspection.cases, [case.id]);
    assert!(prior.custody_total > 0);
    assert_eq!(inspection.detail.custody_total, prior.custody_total);
    assert_eq!(
        serde_json::to_vec(&inspection.detail.custody)?,
        serde_json::to_vec(&prior.custody)?
    );
    let name = format!("{evidence_id}.bin");
    let original_copy = managed.join(&name);
    assert_eq!(file_hash(&original_copy)?, hash);
    let recovered = root.join(name);
    fs::copy(&original_copy, &recovered)?;
    // A different file of the same length must never inherit a prior integrity result.
    {
        use std::io::Write;
        let mut altered = fs::OpenOptions::new().write(true).open(&recovered)?;
        altered.write_all(b"BAD!")?;
    }
    assert!(!service.verify(&evidence_id, "test")?.valid);
    fs::copy(&original_copy, &recovered)?;
    assert!(service.verify(&evidence_id, "test")?.valid);
    assert_eq!(file_hash(&file)?, hash);
    println!(
        "snapshot test: events={count} bytes={} backup_ms={} restore_ms={} SHA-256 unchanged",
        fs::metadata(archive)?.len(),
        backup_time.as_millis(),
        restore_time.as_millis()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_restores_linked_records_without_managed_bytes() -> Result<()> {
    snapshot_round_trip(7, false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "manual large snapshot exercise with temporary database files"]
async fn large_snapshot_round_trip() -> Result<()> {
    snapshot_round_trip(snapshot_size(), false).await
}

fn snapshot_size() -> usize {
    match std::env::var("THREATTRACE_SNAPSHOT_EVENTS").as_deref() {
        Ok("1000000") => 1_000_000,
        Ok("100000") | Err(std::env::VarError::NotPresent) => 100_000,
        _ => panic!("choose 100000 or 1000000"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_workspace_round_trip_restores_relationships_and_managed_bytes() -> Result<()> {
    snapshot_round_trip(7, true).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "manual full-workspace snapshot with synthetic records"]
async fn large_full_workspace_round_trip() -> Result<()> {
    snapshot_round_trip(snapshot_size(), true).await
}

#[tokio::test]
async fn full_workspace_empty_inventory_leaves_unrelated_files_alone() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let source = Database::open(temp.path().join("empty.db"))?;
    let root = temp.path().join("evidence");
    fs::create_dir(&root)?;
    let unrelated = root.join("unrelated.txt");
    fs::write(&unrelated, b"leave here")?;
    let archive = temp.path().join("empty.ttworkspace");
    maintenance(&source, &archive, false).await?;
    let destination = temp.path().join("destination");
    let path = destination.join("workspace.db");
    let target = Database::open(&path)?;
    let existing = destination.join("evidence");
    fs::create_dir(&existing)?;
    let sentinel = existing.join("unrelated.txt");
    fs::write(&sentinel, b"preserve")?;
    seed_rows(&target, 4, "")?;
    maintenance(&target, &archive, true).await?;
    assert_eq!(target.query_events(&EventQuery::default())?.total, 0);
    assert_eq!(fs::read(unrelated)?, b"leave here");
    assert_eq!(fs::read(sentinel)?, b"preserve");
    assert_eq!(fs::read_dir(&existing)?.count(), 1);
    check_sqlite(&path)
}
