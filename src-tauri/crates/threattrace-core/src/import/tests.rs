use super::*;
mod evtx_tests;
use crate::models::EventQuery;
use std::{fs, time::Duration};

fn fixture_file(directory: &tempfile::TempDir, name: &str, contents: &[u8]) -> PathBuf {
    let path = directory.path().join(name);
    fs::write(&path, contents).unwrap();
    path
}

async fn wait_for_job(database: &Database, id: &str) -> ImportJob {
    for _ in 0..1000 {
        let job = database.get_import_job(id).unwrap();
        if matches!(
            job.status,
            ImportStatus::Completed
                | ImportStatus::CompletedWithErrors
                | ImportStatus::Failed
                | ImportStatus::Cancelled
        ) {
            return job;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("Import did not finish within ten seconds");
}

#[test]
fn xml_bounds_tokens_depth_and_preview_and_rejects_active_content() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (text, expected) in [
        (
            "<!DOCTYPE Event [<!ENTITY custom 'test'>]><Event>&custom;</Event>".to_string(),
            "document types",
        ),
        (
            "<Event><message>&custom;</message></Event>".into(),
            "entities",
        ),
        (
            "<?xml-stylesheet href='ignore'?><Event>log</Event>".into(),
            "processing instructions",
        ),
        (
            "<?xml version='1.0' encoding='UTF-16'?><Event>x</Event>".into(),
            "UTF-8",
        ),
        (
            format!("<Event>{}</Event>", "<tag>".repeat(40)),
            "32 levels",
        ),
        (
            format!(
                "<Event><message>{}</message></Event>",
                "x".repeat(MAX_RECORD_BYTES + 1)
            ),
            "1 MiB",
        ),
        ("<Event><host>x</bad></Event>".into(), "Malformed"),
        ("<Events><Event>ok</Event>".into(), "closing tag"),
    ] {
        let path = fixture_file(&dir, "bad.xml", text.as_bytes());
        let preview = preview(&path, &ImportOptions::default())?;
        assert!(
            preview.errors.iter().any(|s| s.contains(expected)),
            "{expected}: {:?}",
            preview.errors
        );
    }
    let five = format!("<Events>{}<truncated", "<Event>ok</Event>".repeat(5));
    let path = fixture_file(&dir, "preview.xml", five.as_bytes());
    let result = preview(&path, &ImportOptions::default())?;
    assert_eq!(result.records.len(), 5);
    assert!(result.errors.is_empty());
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        walk_records(&path, ImportFormat::Xml, &cancelled, |_| Ok(true)),
        Err(CoreError::Cancelled)
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xml_preserves_record_bytes_normalizes_windows_fields_and_reports_errors() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("test.db"))?;
    let service = ImportService::new(db.clone());
    let first = r#"<e:Event xmlns:e="urn:demo"><e:System><Provider Name="demo"/><EventID>42</EventID><TimeCreated SystemTime="2026-01-01T00:00:00Z"/><Computer>host-one</Computer><Level>2</Level></e:System><!-- keep --><EventData><Data Name="UserName">analyst</Data><Data Name="message">audit &amp; &#x72;eview</Data></EventData></e:Event>"#;
    let source = format!("\u{feff}<?xml version='1.0'?>\r\n<Events>\r\n {first}\n<Event/><Event><message><![CDATA[<visible>]]></message></Event>\n</Events>");
    let path = fixture_file(&dir, "records.log", source.as_bytes());
    let result = preview(&path, &ImportOptions::default())?;
    assert_eq!(result.format, ImportFormat::Xml);
    assert_eq!(result.records.len(), 2);
    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.records[0]["message"], "audit & review");
    let started = service
        .start(path.clone(), "records.log".into(), ImportOptions::default())
        .await?;
    let done = wait_for_job(&db, &started.id).await;
    assert_eq!(
        done.status,
        ImportStatus::CompletedWithErrors,
        "{:?}",
        done.error
    );
    assert_eq!((done.processed, done.imported, done.failed), (3, 2, 1));
    let detail = db.event_detail(1)?;
    assert_eq!(detail.raw, first);
    assert_eq!(detail.event.source, "demo");
    assert_eq!(detail.event.severity, Severity::High);
    assert_eq!(detail.event.timestamp, Some(1767225600000));
    assert_eq!(detail.event.host.as_deref(), Some("host-one"));
    assert_eq!(detail.event.event_type.as_deref(), Some("42"));
    assert_eq!(detail.event.user.as_deref(), Some("analyst"));
    assert_eq!(db.list_import_errors(&started.id, 10)?[0].record_number, 2);
    assert_eq!(db.event_detail(2)?.event.message, "<visible>");
    assert_eq!(db.event_detail(2)?.record_number, 3);
    assert_eq!(fs::read_to_string(path)?, source);
    Ok(())
}
#[test]
fn previews_json_array_csv_multiline_and_tsv_without_loading_remainder() {
    let directory = tempfile::tempdir().unwrap();
    let array = fixture_file(
        &directory,
        "sample.json",
        br#"[ {"message":"one","host":"pc1"}, {"message":"two","source_ip":"2001:db8::1"} ]"#,
    );
    let result = preview(&array, &ImportOptions::default()).unwrap();
    assert_eq!(result.format, ImportFormat::Json);
    assert_eq!(result.records.len(), 2);
    assert!(result.errors.is_empty());
    assert_eq!(result.mapping.message.as_deref(), Some("message"));
    let csv = fixture_file(
        &directory,
        "sample.csv",
        b"timestamp,host,message\r\n2025-01-01T00:00:00Z,pc1,\"quoted, message\nsecond line\"\r\n",
    );
    let result = preview(&csv, &ImportOptions::default()).unwrap();
    assert_eq!(result.records[0]["message"], "quoted, message\nsecond line");
    assert!(result.errors.is_empty());
    let tsv = fixture_file(
        &directory,
        "sample.tsv",
        b"host\tmessage\nserver\tconnection denied\n",
    );
    assert_eq!(
        preview(&tsv, &ImportOptions::default()).unwrap().records[0]["host"],
        "server"
    );
    let truncated_after_preview = fixture_file(&directory, "many.json", br#"[{"message":"1"},{"message":"2"},{"message":"3"},{"message":"4"},{"message":"5"},{BROKEN"#);
    let result = preview(&truncated_after_preview, &ImportOptions::default()).unwrap();
    assert_eq!(result.records.len(), 5);
    assert!(result.errors.is_empty());
}

#[test]
fn previews_report_invalid_utf8_oversize_and_bad_timestamps() {
    let directory = tempfile::tempdir().unwrap();
    let mut data = br#"{"message":""#.to_vec();
    data.extend(vec![b'x'; MAX_RECORD_BYTES + 100]);
    data.extend_from_slice(b"\"}\n{\"timestamp\":\"bad\"}\n{\"message\":\"valid\"}\n");
    data.extend_from_slice(b"{\"message\":\"\xff\"}\n");
    let path = fixture_file(&directory, "oversized.jsonl", &data);
    let result = preview(&path, &ImportOptions::default()).unwrap();
    assert_eq!(result.records.len(), 1);
    assert_eq!(result.errors.len(), 3);
    assert!(result.errors[0].contains("exceeds"));
    assert!(result.errors[1].contains("Timestamp"));
    assert!(result.errors[2].contains("UTF-8"));
    assert_eq!(fs::read(path).unwrap(), data);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_import_batches_preserve_matching_aggregation_evidence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("test.db"))?;
    let service = ImportService::new(db.clone());
    let mut lines = String::new();
    for index in 1..=7 {
        let user = if index == 2 { "different" } else { "demo" };
        let message = if index == 4 {
            "ordinary event"
        } else {
            "login failed"
        };
        let event = serde_json::json!({"user":user,"message":message,"timestamp":1700000000+index});
        lines.push_str(&event.to_string());
        lines.push('\n');
    }
    let path = fixture_file(&dir, "aggregate.jsonl", lines.as_bytes());
    let job = service
        .start(
            path,
            "aggregate.jsonl".into(),
            ImportOptions {
                batch_size: 2,
                ..Default::default()
            },
        )
        .await?;
    let done = wait_for_job(&db, &job.id).await;
    assert_eq!(done.status, ImportStatus::Completed, "{:?}", done.error);
    let alerts = db.query_alerts(&crate::security::models::AlertQuery::default())?;
    let matches: Vec<_> = alerts
        .items
        .iter()
        .filter(|alert| alert.rule_id == "tt-repeated-failed-login")
        .collect();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].event_id, 7);
    assert_eq!(matches[0].evidence_event_ids, vec![1, 3, 5, 6, 7]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn imports_partial_failures_deduplicates_and_preserves_raw_provenance() {
    let directory = tempfile::tempdir().unwrap();
    let database = Database::open(directory.path().join("test.db")).unwrap();
    let service = ImportService::new(database.clone());
    let original = b"{\"timestamp\":\"2025-01-01T00:00:00Z\",\"message\":\"login failed\",\"host\":\"pc1\",\"severity\":\"high\"}\nmalformed\n{\"message\":\"second event\"}\n";
    let path = fixture_file(&directory, "sample.jsonl", original);
    let started = service
        .start(
            path.clone(),
            "sample.jsonl".into(),
            ImportOptions::default(),
        )
        .await
        .unwrap();
    let job = wait_for_job(&database, &started.id).await;
    assert_eq!(job.status, ImportStatus::CompletedWithErrors);
    assert_eq!((job.processed, job.imported, job.failed), (3, 2, 1));
    assert_eq!(
        database.list_import_errors(&job.id, 100).unwrap()[0].record_number,
        2
    );
    let events = database
        .query_events(&EventQuery {
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(events.total, 2);
    let first = events
        .items
        .iter()
        .find(|event| event.message == "login failed")
        .unwrap();
    let detail = database.event_detail(first.id).unwrap();
    assert_eq!(detail.record_number, 1);
    assert_eq!(
        detail.raw,
        std::str::from_utf8(original)
            .unwrap()
            .lines()
            .next()
            .unwrap()
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    let second = service
        .start(
            path.clone(),
            "sample.jsonl".into(),
            ImportOptions::default(),
        )
        .await
        .unwrap();
    let second = wait_for_job(&database, &second.id).await;
    assert_eq!(
        (second.imported, second.duplicates, second.failed),
        (0, 2, 1)
    );
    let third = service
        .start(
            path,
            "sample.jsonl".into(),
            ImportOptions {
                deduplicate: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(wait_for_job(&database, &third.id).await.imported, 2);
    assert_eq!(
        database
            .query_events(&EventQuery {
                limit: 100,
                ..Default::default()
            })
            .unwrap()
            .total,
        4
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn truncated_json_array_is_failed_and_committed_records_are_retained() {
    let directory = tempfile::tempdir().unwrap();
    let database = Database::open(directory.path().join("test.db")).unwrap();
    let service = ImportService::new(database.clone());
    let path = fixture_file(
        &directory,
        "truncated.json",
        br#"[{"message":"first"},{"message":"second"}"#,
    );
    let job = service
        .start(
            path,
            "truncated.json".into(),
            ImportOptions {
                batch_size: 1,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let job = wait_for_job(&database, &job.id).await;
    assert_eq!(job.status, ImportStatus::Failed);
    assert_eq!(job.imported, 2);
    assert!(job.error.unwrap().contains("closing bracket"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_and_concurrency_are_bounded() {
    let directory = tempfile::tempdir().unwrap();
    let database = Database::open(directory.path().join("test.db")).unwrap();
    let service = ImportService::new(database.clone());
    let path = fixture_file(
        &directory,
        "large.jsonl",
        "{\"message\":\"event\"}\n".repeat(200_000).as_bytes(),
    );
    let first = service
        .start(
            path.clone(),
            "first.jsonl".into(),
            ImportOptions {
                batch_size: 1,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let second = service
        .start(
            path.clone(),
            "second.jsonl".into(),
            ImportOptions {
                batch_size: 1,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(service
        .start(path, "third.jsonl".into(), ImportOptions::default())
        .await
        .is_err());
    service.cancel(&first.id).unwrap();
    service.cancel(&second.id).unwrap();
    assert_eq!(
        wait_for_job(&database, &first.id).await.status,
        ImportStatus::Cancelled
    );
    assert_eq!(
        wait_for_job(&database, &second.id).await.status,
        ImportStatus::Cancelled
    );
    assert!(service.cancel("unknown-id").is_err());
}

#[test]
fn validates_options_paths_duplicate_headers_and_bounded_preview() {
    let directory = tempfile::tempdir().unwrap();
    assert!(preview(directory.path(), &ImportOptions::default()).is_err());
    let path = fixture_file(&directory, "sample.csv", b"host,host\na,b\n");
    assert!(!preview(&path, &ImportOptions::default())
        .unwrap()
        .errors
        .is_empty());
    assert!(preview(
        &path,
        &ImportOptions {
            batch_size: 0,
            ..Default::default()
        }
    )
    .is_err());
    let path = fixture_file(
        &directory,
        "big.jsonl",
        format!("{{\"message\":\"{}\"}}\n", "x".repeat(100_000)).as_bytes(),
    );
    let result = preview(&path, &ImportOptions::default()).unwrap();
    assert!(result.records.is_empty());
    assert!(result.errors[0].contains("preview limit"));
}
