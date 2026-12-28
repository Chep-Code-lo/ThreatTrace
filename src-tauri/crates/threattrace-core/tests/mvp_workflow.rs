//! Real offline workflow: ingest, search, inspect, aggregate, export and reopen.
use std::{path::PathBuf, time::Duration};
use threattrace_core::{
    export::export_events_csv,
    import::{preview, ImportService},
    models::*,
    Database,
};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../test-data")
        .join(name)
}

async fn finished(database: &Database, id: &str) -> ImportJob {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let job = database.get_import_job(id).unwrap();
            if matches!(
                job.status,
                ImportStatus::Completed
                    | ImportStatus::CompletedWithErrors
                    | ImportStatus::Cancelled
                    | ImportStatus::Failed
            ) {
                return job;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Fixture import should finish")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_analysis_workflow_persists_and_exports_the_actual_records() {
    let directory = tempfile::tempdir().unwrap();
    let db_path = directory.path().join("workflow.db");
    let database = Database::open(&db_path).unwrap();
    let importer = ImportService::new(database.clone());
    assert_eq!(
        database
            .dashboard(&DashboardFilter::default())
            .unwrap()
            .total_events,
        0
    );
    let mut count = 0;
    let fixtures = [
        "sample-events.json",
        "sample-events.jsonl",
        "sample-events.csv",
        "sample-events.xml",
    ];
    for name in fixtures {
        let path = fixture(name);
        let original = std::fs::read(&path).unwrap();
        let parsed = preview(&path, &ImportOptions::default()).unwrap();
        assert!(!parsed.records.is_empty(), "{name}");
        let options = ImportOptions {
            deduplicate: false,
            batch_size: 1,
            ..Default::default()
        };
        let started = importer
            .start(path.clone(), name.into(), options)
            .await
            .unwrap();
        let done = finished(&database, &started.id).await;
        assert_eq!(
            done.status,
            ImportStatus::Completed,
            "{name}: {:?}",
            done.error
        );
        assert!(done.imported > 0);
        count += done.imported;
        assert_eq!(std::fs::read(path).unwrap(), original);
    }
    let page = database
        .query_events(&EventQuery {
            query: "host:* AND NOT message:__absent__".into(),
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    assert!(!page.items.is_empty());
    let detail = database.event_detail(page.items[0].id).unwrap();
    assert!(!detail.raw.is_empty());
    assert_eq!(detail.fingerprint.len(), 64);
    assert!(detail.fields.is_object());
    let dashboard = database.dashboard(&DashboardFilter::default()).unwrap();
    assert_eq!(dashboard.total_events, count);
    assert_eq!(
        dashboard
            .severity_counts
            .iter()
            .map(|item| item.count)
            .sum::<u64>(),
        count
    );
    assert!(dashboard.database.healthy);
    assert_eq!(dashboard.database.journal_mode, "wal");
    let output = directory.path().join("events.csv");
    assert_eq!(
        export_events_csv(&database, &EventQuery::default(), &output).unwrap(),
        count
    );
    let mut csv = csv::Reader::from_path(output).unwrap();
    assert!(csv
        .headers()
        .unwrap()
        .iter()
        .any(|field| field == "sha256_fingerprint"));
    assert_eq!(csv.records().count() as u64, count);
    drop(importer);
    drop(database);
    let reopened = Database::open(&db_path).unwrap();
    assert_eq!(
        reopened.query_events(&EventQuery::default()).unwrap().total,
        count
    );
    assert_eq!(
        reopened.list_import_jobs(100).unwrap().len(),
        fixtures.len()
    );
}

#[test]
fn export_keeps_full_messages_and_escapes_spreadsheet_cells() {
    use sha2::{Digest, Sha256};
    let directory = tempfile::tempdir().unwrap();
    let database = Database::open(directory.path().join("export.db")).unwrap();
    let job = ImportJob {
        source_sha256: None,
        source_modified_at: None,
        id: "export-fixture".into(),
        name: "DEMO export".into(),
        format: ImportFormat::Jsonl,
        status: ImportStatus::Completed,
        processed: 1,
        imported: 1,
        duplicates: 0,
        failed: 0,
        bytes_read: 0,
        total_bytes: 0,
        started_at: 0,
        finished_at: Some(0),
        error: None,
    };
    database.create_import_job(&job).unwrap();
    let message = format!("=SUM(A1){}", "x".repeat(5000));
    let raw = serde_json::json!({"message": message}).to_string();
    let event = NewEvent {
        evtx: None,
        timestamp: None,
        severity: Severity::Info,
        source: "DEMO source".into(),
        event_type: None,
        host: None,
        user: None,
        source_ip: None,
        destination_ip: None,
        message: message.clone(),
        raw: raw.clone(),
        fields: serde_json::json!({"message": message}),
        fingerprint: format!("{:x}", Sha256::digest(raw.as_bytes())),
        record_number: 1,
    };
    database.insert_events(&job.id, &[event], false).unwrap();
    let path = directory.path().join("export.csv");
    export_events_csv(&database, &EventQuery::default(), &path).unwrap();
    let record = csv::Reader::from_path(path)
        .unwrap()
        .records()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(record.get(10), Some(format!("'{message}").as_str()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_log_search_and_xml_export_remain_distinct() -> threattrace_core::Result<()> {
    let dir = tempfile::tempdir()?;
    let database = Database::open(dir.path().join("evtx.db"))?;
    let importer = ImportService::new(database.clone());
    let source = fixture("sample-events.evtx");
    let job = importer
        .start(
            source,
            "sample-events.evtx".into(),
            ImportOptions::default(),
        )
        .await?;
    let done = finished(&database, &job.id).await;
    assert_eq!(done.imported, 7);
    let page = database.query_events(&EventQuery {
        query: "Synthetic".into(),
        severity: vec![Severity::High],
        source: Some("ThreatTrace-Demo".into()),
        ..Default::default()
    })?;
    assert_eq!(page.total, 1);
    let detail = database.inspect_event(page.items[0].id)?;
    let source = detail.evtx.unwrap();
    assert_eq!(source.source_sha256, done.source_sha256);
    assert_ne!(source.source_sha256.as_ref(), Some(&detail.fingerprint));
    let xml = dir.path().join("rendered.xml");
    std::fs::write(&xml, &detail.raw)?;
    let job = importer
        .start(xml, "rendered.xml".into(), ImportOptions::default())
        .await?;
    let done = finished(&database, &job.id).await;
    assert_eq!(done.format, ImportFormat::Xml);
    assert_eq!((done.imported, done.duplicates), (1, 0));
    let xml = database.inspect_event(8)?;
    assert_eq!(xml.event.severity, detail.event.severity);
    assert!(xml.evtx.is_none());
    assert_ne!(xml.fingerprint, detail.fingerprint);
    Ok(())
}
