use super::{models::*, EvidenceService};
use crate::{models::*, Database};
use std::time::Duration;
fn input() -> InvestigationInput {
    InvestigationInput {
        title: "DEMO investigation".into(),
        description: "Recorded observations".into(),
        severity: Severity::High,
        status: InvestigationStatus::Investigating,
        assigned_analyst: "test analyst".into(),
        tags: vec!["fixture".into()],
        findings: String::new(),
        conclusion: String::new(),
        recommendations: String::new(),
    }
}
#[test]
fn case_notes_confirmation_and_artifact_validation() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path().join("test.db")).unwrap();
    let case = db.create_investigation(&input()).unwrap();
    db.add_note(&NoteInput {
        investigation_id: case.id.clone(),
        analyst: "analyst".into(),
        text: "<script>recorded as text</script>".into(),
    })
    .unwrap();
    let detail = db.investigation_detail(&case.id).unwrap();
    assert_eq!(detail.notes.len(), 1);
    assert_eq!(detail.graph.nodes.len(), 1);
    assert!(db.delete_investigation(&case.id, false).is_err());
    assert!(db
        .link_artifact(
            &ArtifactLink {
                investigation_id: case.id.clone(),
                kind: ArtifactKind::Event,
                artifact_id: "1 OR1=1".into(),
                actor: "analyst".into()
            },
            false
        )
        .is_err());
    db.archive_investigation(&case.id, true).unwrap();
    assert_eq!(
        db.investigation(&case.id).unwrap().fields.status,
        InvestigationStatus::Archived
    );
    db.delete_investigation(&case.id, true).unwrap();
    assert_eq!(
        db.query_investigations(&InvestigationQuery::default())
            .unwrap()
            .total,
        0
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evidence_workflow_hashes_preserves_original_and_detects_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path().join("test.db")).unwrap();
    let managed = dir.path().join("evidence");
    let service = EvidenceService::new(db.clone(), managed.clone());
    let case = db.create_investigation(&input()).unwrap();
    let source = dir.path().join("sample.bin");
    let original = b"DEMO forensic bytes\x00\xff";
    std::fs::write(&source, original).unwrap();
    let job = service
        .start(
            source.clone(),
            "sample.bin".into(),
            EvidenceInput {
                source: "fixture".into(),
                description: "Test evidence".into(),
                actor: "analyst".into(),
                investigation_id: Some(case.id.clone()),
            },
        )
        .await
        .unwrap();
    let done = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let job = db.get_job(&job.id).unwrap();
            if !matches!(job.status.as_str(), "pending" | "running") {
                break job;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(done.status, "completed", "{:?}", done.error);
    let id = done.result.unwrap();
    assert_eq!(std::fs::read(&source).unwrap(), original);
    assert!(service.verify(&id, "analyst").unwrap().valid);
    assert_eq!(
        db.investigation_detail(&case.id).unwrap().artifacts.len(),
        1
    );
    std::fs::write(managed.join(format!("{id}.bin")), b"changed").unwrap();
    assert!(!service.verify(&id, "analyst").unwrap().valid);
    assert!(db.evidence_detail(&id, "analyst").unwrap().custody_total >= 3);
    let output = dir.path().join("manifest.json");
    service.export_manifest(&id, "analyst", &output).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
    assert_eq!(value["evidence"]["id"], id);
    db.connect()
        .unwrap()
        .execute(
            "UPDATE evidence SET managed_filename='../../outside' WHERE id=?",
            [&id],
        )
        .unwrap();
    assert!(service.verify(&id, "analyst").is_err());
}
#[test]
fn correlation_rejects_oversized_scopes() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path().join("test.db")).unwrap();
    assert!(db
        .correlate_events(&CorrelationRequest {
            scope: EventQuery::default(),
            fields: vec![CorrelationField::Host],
            window_ms: 300000,
            sequence: vec![],
            max_events: 2001
        })
        .is_err());
}

fn correlation_fixture(db: &Database) -> crate::Result<CorrelationRequest> {
    let mut conn = db.connect()?;
    let tx = conn.transaction()?;
    tx.execute_batch("INSERT INTO import_jobs(id,name,format,status,total_bytes,started_at) VALUES('test','synthetic','jsonl','completed',1,1)")?;
    {
        let mut insert=tx.prepare("INSERT INTO events(timestamp,ingested_at,severity,source,host,message,raw,fields,fingerprint,record_number,import_job_id) VALUES(?,1,'info','synthetic',?,?,'not projected',?,?,?,'test')")?;
        for id in 1..=80i64 {
            let time = match id {
                1 => Some(i64::MIN),
                2 => Some(i64::MAX),
                3 => None,
                _ => Some(id * 1000),
            };
            let host = if id == 6 { "other" } else { "test-host" };
            let (message, fields) = match id {
                4 => ("alpha", r#"{"process_id":"0x2A"}"#),
                5 | 6 => ("beta", r#"{"ParentProcessId":42}"#),
                _ => ("noise", "{}"),
            };
            insert.execute(rusqlite::params![
                time,
                host,
                message,
                fields,
                format!("{id:064x}"),
                id
            ])?;
        }
    }
    tx.commit()?;
    Ok(CorrelationRequest {
        scope: EventQuery::default(),
        fields: vec![
            CorrelationField::Host,
            CorrelationField::Host,
            CorrelationField::ProcessId,
            CorrelationField::ParentProcessId,
            CorrelationField::RuleMatch,
            CorrelationField::Ioc,
        ],
        window_ms: 100_000,
        sequence: vec!["alpha".into(), "beta".into()],
        max_events: 100,
    })
}

#[test]
fn correlation_time_extremes_sequences_and_same_host_parent_links() -> crate::Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("db"))?;
    let mut r = correlation_fixture(&db)?;
    let result = db.correlate_events(&r)?;
    assert_eq!(result.events_examined, 80);
    assert_eq!(result.groups.len(), 3);
    for kind in ["possible_parent", "sequence"] {
        let g = result
            .groups
            .iter()
            .find(|g| g.relationship == kind)
            .expect("matching group");
        assert_eq!(g.event_ids, vec![4, 5]);
        assert!(g.hypothesis);
    }
    assert!(!result
        .groups
        .iter()
        .any(|g| g.event_ids.iter().any(|id| *id <= 3)));
    r.max_events = 10;
    let recent = db.correlate_events(&r)?;
    assert_eq!(recent.events_examined, 10);
    assert!(recent.truncated);
    assert_eq!(recent.groups.len(), 1);
    assert_eq!(recent.groups[0].event_ids, (71..=80).collect::<Vec<_>>());
    r.scope.query = "host=other".into();
    let subset = db.correlate_events(&r)?;
    assert_eq!(subset.events_examined, 1);
    assert!(subset.groups.is_empty());
    Ok(())
}

#[tokio::test]
async fn correlation_job_persists_paged_timelines_and_honors_cancellation() -> crate::Result<()> {
    use super::CorrelationService;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("db");
    let db = Database::open(&path)?;
    let r = correlation_fixture(&db)?;
    let service = CorrelationService::new(db.clone());
    let job = service.start(r.clone()).await?;
    let done = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let current = service.latest()?.expect("registered job");
            if current.finished_at.is_some() {
                break crate::Result::Ok(current);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("correlation timeout")?;
    assert_eq!(done.status, "completed", "{:?}", done.error);
    assert!(done.result.is_none());
    let reopened = Database::open(&path)?;
    let page = reopened.correlation_page(&job.id, 0, 0, None)?;
    assert_eq!(page.timeline.len(), 25);
    assert_eq!(page.timeline[0].id, 1);
    let seq = &page.result.groups[0];
    assert_eq!(seq.relationship, "sequence");
    let focus = reopened.correlation_page(&job.id, 0, 0, Some(&seq.id))?;
    assert_eq!(
        focus.timeline.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![4, 5]
    );
    let tail = reopened.correlation_page(&job.id, 0, 75, None)?;
    assert_eq!(tail.timeline.len(), 5);
    assert_eq!(tail.timeline[4].timestamp, None);
    assert!(reopened
        .correlation_page(&job.id, 0, 0, Some("unknown"))
        .is_err());
    let ctx = crate::jobs::test_context(&db);
    ctx.cancellation.cancel();
    assert!(matches!(
        db.correlation_snapshot(&r, Some(&ctx)),
        Err(crate::CoreError::Cancelled)
    ));
    Ok(())
}

#[test]
fn shared_indicator_values_remain_distinct_for_the_same_event_pair() -> crate::Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("same-pair"))?;
    let mut r = correlation_fixture(&db)?;
    r.fields = vec![CorrelationField::Ioc, CorrelationField::Ioc];
    r.sequence.clear();
    for value in ["one.test", "two.test"] {
        let ioc = db.upsert_ioc(&crate::security::models::IocInput {
            kind: "domain".into(),
            value: value.into(),
            source: "synthetic".into(),
            verdict: "unknown".into(),
            confidence: 0,
            tags: vec![],
            reputation: String::new(),
            watchlist: false,
        })?;
        for id in [4, 5] {
            db.observe_ioc(ioc.id, id, "synthetic")?;
        }
    }
    let groups = db.correlate_events(&r)?.groups;
    assert_eq!(groups.len(), 2);
    assert_ne!(groups[0].value, groups[1].value);
    assert_eq!(groups[0].event_ids, groups[1].event_ids);
    Ok(())
}

#[test]
fn case_summary_bookmarks_activity_and_notes_survive_reopen() -> crate::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("case.db");
    let db = Database::open(&path)?;
    correlation_fixture(&db)?;
    let case = db.create_investigation(&input())?;
    let link = ArtifactLink {
        investigation_id: case.id.clone(),
        kind: ArtifactKind::Event,
        artifact_id: "4".into(),
        actor: "test analyst".into(),
    };
    db.link_artifact(&link, false)?;
    assert!(db.link_artifact(&link, false).is_err());
    assert_eq!(db.case_activity(&case.id, None)?.items.len(), 2);
    let mut edit = input();
    edit.status = InvestigationStatus::AnalysisComplete;
    db.update_investigation(&case.id, &edit)?;
    db.add_note(&NoteInput {
        investigation_id: case.id.clone(),
        analyst: "test analyst".into(),
        text: "Examined event".into(),
    })?;
    let reopened = Database::open(&path)?;
    let list = reopened.case_summaries(&InvestigationQuery {
        query: "DEMO".into(),
        status: Some(edit.status),
        ..Default::default()
    })?;
    assert_eq!(list.total, 1);
    assert_eq!(list.items[0].id, case.id);
    let detail = reopened.investigation_detail(&case.id)?;
    assert_eq!(detail.artifacts_total, 1);
    assert_eq!(detail.notes_total, 1);
    assert_eq!(detail.timeline[0].title, "alpha");
    assert_eq!(detail.timeline[0].timestamp, Some(4000));
    assert_eq!(detail.graph.edges.len(), 1);
    let page = reopened.case_activity(&case.id, None)?;
    assert_eq!(page.items.len(), 4);
    assert_eq!(page.items[2].artifact_id.as_deref(), Some("4"));
    assert_eq!(
        reopened
            .case_activity(&case.id, Some(page.items[1].id))?
            .items
            .len(),
        2
    );
    reopened.link_artifact(&link, true)?;
    assert!(reopened.link_artifact(&link, true).is_err());
    assert_eq!(reopened.case_activity(&case.id, None)?.items.len(), 5);
    assert_eq!(reopened.event_detail(4)?.event.message, "alpha");
    Ok(())
}

#[test]
fn evidence_export_requires_matching_bytes_and_never_overwrites() -> crate::Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("db"))?;
    let root = dir.path().join("managed");
    let service = EvidenceService::new(db.clone(), root.clone());
    let ctx = crate::jobs::test_context(&db);
    let source = dir.path().join("source.bin");
    std::fs::write(&source, b"synthetic bytes")?;
    let input = EvidenceInput {
        source: "synthetic".into(),
        description: String::new(),
        actor: "analyst".into(),
        investigation_id: None,
    };
    let id = service.import_copy(&source, "source.bin", &input, &ctx)?;
    let copy = dir.path().join("copy.bin");
    service.export_verified(&id, "analyst", &copy, &ctx)?;
    assert_eq!(std::fs::read(&copy)?, b"synthetic bytes");
    let before = db.evidence_record(&id)?;
    assert_eq!(before.integrity, Some(true));
    // A zero-length output slice fails with WriteZero, like a full destination.
    let mut full = &mut [][..];
    assert!(matches!(
        service.verify_with(&id, "analyst", Some(&ctx), &mut full),
        Err(crate::CoreError::Output(_))
    ));
    let after = db.evidence_record(&id)?;
    assert_eq!(
        (after.integrity, after.last_verified_at),
        (before.integrity, before.last_verified_at)
    );
    assert!(db
        .evidence_detail(&id, "analyst")?
        .custody
        .iter()
        .any(|v| v.operation == "verified_copy_write_failed"));
    assert!(service
        .export_verified(&id, "analyst", &copy, &ctx)
        .is_err());
    assert!(service.export_manifest(&id, "analyst", &source).is_err());
    let path = root.join(format!("{id}.bin"));
    std::fs::write(&path, b"different bytes")?;
    let refused = dir.path().join("refused.bin");
    assert!(service
        .export_verified(&id, "analyst", &refused, &ctx)
        .is_err());
    assert!(!refused.exists());
    assert_eq!(db.evidence_record(&id)?.integrity, Some(false));
    std::fs::remove_file(&path)?;
    assert!(service.verify(&id, "analyst").is_err());
    let missing = service.inspect(&id, "analyst")?;
    assert_eq!(missing.availability, "missing");
    assert_eq!(missing.detail.evidence.integrity, None);
    assert!(missing
        .detail
        .custody
        .iter()
        .any(|c| c.operation == "integrity_missing"));
    assert_eq!(std::fs::read(&source)?, b"synthetic bytes");
    let cancelled = crate::jobs::test_context(&db);
    cancelled.cancellation.cancel();
    std::fs::write(&path, b"synthetic bytes")?;
    assert!(matches!(
        service.export_verified(&id, "analyst", &refused, &cancelled),
        Err(crate::CoreError::Cancelled)
    ));
    assert!(!refused.exists());
    Ok(())
}

#[test]
fn failed_evidence_commit_releases_published_copy() -> crate::Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("db"))?;
    db.connect()?.execute_batch("CREATE TABLE fail_at_commit(id TEXT REFERENCES evidence(id) DEFERRABLE INITIALLY DEFERRED);
      CREATE TRIGGER fail_copy AFTER INSERT ON evidence BEGIN INSERT INTO fail_at_commit VALUES('missing'); END;")?;
    let root = dir.path().join("managed");
    let service = EvidenceService::new(db.clone(), root.clone());
    let source = dir.path().join("source.bin");
    std::fs::write(&source, b"synthetic")?;
    let input = EvidenceInput {
        source: "synthetic".into(),
        description: String::new(),
        actor: "analyst".into(),
        investigation_id: None,
    };
    assert!(service
        .import_copy(
            &source,
            "source.bin",
            &input,
            &crate::jobs::test_context(&db)
        )
        .is_err());
    assert_eq!(std::fs::read_dir(root)?.count(), 0);
    assert_eq!(db.query_evidence(&EvidenceQuery::default())?.total, 0);
    assert_eq!(std::fs::read(source)?, b"synthetic");
    Ok(())
}
