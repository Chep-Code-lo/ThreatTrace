//! Exercise cancellation after evidence bytes have started flowing in each direction.
use super::*;

async fn cancel_during_evidence(
    db: &Database,
    archive: &Path,
    restore: bool,
    threshold: u64,
) -> Result<()> {
    let jobs = JobService::single_worker(db.clone());
    let live = db.clone();
    let target = archive.to_owned();
    let kind = if restore {
        "workspace_restore"
    } else {
        "workspace_backup"
    };
    let job = jobs
        .start(kind, kind.into(), 0, move |ctx| {
            if restore {
                live.restore_workspace(&target, &ctx)?;
            } else {
                live.backup_workspace(&target, &ctx)?;
            }
            Ok(String::new())
        })
        .await?;
    let mut cancelled = false;
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < Duration::from_secs(60));
        let state = jobs.status(&job.id)?;
        if state.finished_at.is_some() {
            assert!(cancelled, "job finished before cancellation: {state:?}");
            assert_eq!(state.status, "cancelled", "{state:?}");
            return Ok(());
        }
        if !cancelled && state.processed >= threshold {
            assert_eq!(state.total, 100);
            jobs.cancel(&job.id)?;
            cancelled = true;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[tokio::test]
async fn cancellation_during_evidence_transfer_preserves_both_workspaces() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let db = Database::open(temp.path().join("live.db"))?;
    let root = temp.path().join("evidence");
    let evidence = EvidenceService::new(db.clone(), root.clone());
    let source = temp.path().join("fixture.bin");
    File::create_new(&source)?.set_len(16 * 1024 * 1024)?;
    let job = evidence
        .start(
            source.clone(),
            "fixture.bin".into(),
            EvidenceInput {
                source: "synthetic".into(),
                actor: "test".into(),
                description: String::new(),
                investigation_id: None,
            },
        )
        .await?;
    let id = done(&db, job).await?.result.expect("evidence id");
    let archive = temp.path().join("cancel.ttworkspace");
    cancel_during_evidence(&db, &archive, false, 40).await?;
    assert!(!archive.exists());
    maintenance(&db, &archive, false).await?;
    let hash = file_hash(&archive)?;
    let destination = temp.path().join("destination");
    let path = destination.join("live.db");
    let live = Database::open(&path)?;
    live.save_settings("preserve", &Default::default())?;
    // The database is well under 10% of this 16 MiB archive. Stop in the
    // middle of extraction and then in the independent destination hash pass.
    for threshold in [20, 60] {
        cancel_during_evidence(&live, &archive, true, threshold).await?;
        assert_eq!(live.settings()?.analyst, "preserve");
        assert_eq!(fs::read_dir(destination.join("evidence"))?.count(), 0);
    }
    assert_eq!(fs::read_dir(root)?.count(), 1);
    assert_eq!(db.evidence_record(&id)?.sha256, file_hash(&source)?);
    assert!(evidence.verify(&id, "test")?.valid);
    assert_eq!(file_hash(&archive)?, hash);
    check_sqlite(&path)
}
