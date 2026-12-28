use super::*;
use crate::jobs::test_context;
use sha2::{Digest, Sha256};
use std::io::Write;

const SAMPLE: &[u8] = include_bytes!("../../../../../../test-data/sample-events.evtx");
const FIRST: usize = 4096 + 512;
fn options() -> ImportOptions {
    ImportOptions {
        format: Some(ImportFormat::Evtx),
        ..Default::default()
    }
}
fn length(data: &[u8], offset: usize) -> usize {
    u32::from_le_bytes(data[offset + 4..offset + 8].try_into().unwrap()) as usize
}
fn fix_checksums(data: &mut [u8]) {
    let c = &mut data[4096..];
    let end = u32::from_le_bytes(c[48..52].try_into().unwrap()) as usize;
    let checksum = ::evtx::checksum_ieee(&c[512..end]);
    c[52..56].copy_from_slice(&checksum.to_le_bytes());
    let checksum = ::evtx::checksum_ieee(&[&c[..120], &c[128..512]].concat());
    c[124..128].copy_from_slice(&checksum.to_le_bytes());
}
#[test]
fn binary_signature_preview_precision_and_mapping() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = fixture_file(&dir, "misleading.xml", SAMPLE);
    let result = preview(&path, &ImportOptions::default())?;
    assert_eq!(result.format, ImportFormat::Evtx);
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(result.records.len(), 5);
    let first = &result.records[0];
    assert_eq!(first["EventID"], "4104");
    assert_eq!(first["EventRecordID"], "9007199254740993");
    assert_eq!(first["Evtx.HeaderRecordID"], "9007199254740993");
    assert_eq!(first["TimeCreated"], "2026-01-01T00:00:00.1234567Z");
    assert_eq!(first["Label"], "ภาษาไทย & 東京");
    assert_eq!(first["Note"], "synthetic");
    assert_eq!(first["Channel"], "Demo/Operational");
    assert_eq!(first["Security.UserID"], "S-1-5-18");
    assert_eq!(first["Execution.ProcessID"], "314");
    assert_eq!(first["Execution.ThreadID"], "42");
    assert_eq!(first["Task"], "12");
    assert_eq!(first["Opcode"], "1");
    assert_eq!(first["Keywords"], "0x8000000000000000");
    for key in [
        "Provider.Guid",
        "Correlation.ActivityID",
        "Correlation.RelatedActivityID",
    ] {
        assert!(first[key].as_str().unwrap().starts_with("{00000000-"));
    }
    assert!(preview(
        &path,
        &ImportOptions {
            format: Some(ImportFormat::Xml),
            ..Default::default()
        }
    )
    .is_err());
    let mut mapped = options();
    mapped.mapping.message = Some("Label".into());
    mapped.mapping.severity = Some("Level".into());
    let mut n = 0;
    walk_records(
        &path,
        ImportFormat::Evtx,
        &CancellationToken::new(),
        |record| {
            let event =
                normalize_record(record, "test", &mapped.mapping, ImportFormat::Evtx).unwrap();
            assert_eq!(event.message, "ภาษาไทย & 東京");
            assert_eq!(
                event.severity,
                [
                    Severity::High,
                    Severity::Critical,
                    Severity::Medium,
                    Severity::Info,
                    Severity::Info,
                    Severity::Info,
                    Severity::Info
                ][n]
            );
            if n == 6 {
                assert_eq!(event.fields["Level"], "17");
                assert!(event.fields["Evtx.LevelNote"].is_string());
            }
            n += 1;
            Ok(true)
        },
    )?;
    assert_eq!(n, 7);
    Ok(())
}
#[test]
fn rejects_bad_signatures_and_truncated_or_corrupt_chunks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for data in [&b""[..], b"<Event>text</Event>", b"ElfFileX"] {
        let path = fixture_file(&dir, "wrong.evtx", data);
        assert!(preview(&path, &options()).is_err());
        assert!(preview(&path, &ImportOptions::default()).is_err());
    }
    for n in [8, 128, 4096, 5000, SAMPLE.len() - 1] {
        let path = fixture_file(&dir, "short.evtx", &SAMPLE[..n]);
        assert!(!preview(&path, &options())?.errors.is_empty());
    }
    let mut data = SAMPLE.to_vec();
    data[FIRST + 34] ^= 16;
    let path = fixture_file(&dir, "bad.evtx", &data);
    assert!(preview(&path, &options())?.errors[0].contains("checksum"));
    let mut empty = SAMPLE[..4096].to_vec();
    empty[42] = 0;
    let crc = ::evtx::checksum_ieee(&empty[..120]);
    empty[124..128].copy_from_slice(&crc.to_le_bytes());
    let path = fixture_file(&dir, "empty.evtx", &empty);
    let result = preview(&path, &options())?;
    assert!(result.errors.is_empty() && result.records.is_empty());
    Ok(())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evtx_persistence_provenance_detection_dedup_and_backup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = fixture_file(&dir, "fixture.evtx", SAMPLE);
    let db_path = dir.path().join("data.db");
    let db = Database::open(&db_path)?;
    let service = ImportService::new(db.clone());
    let digest = format!("{:x}", Sha256::digest(SAMPLE));
    for i in 0..2 {
        let job = service
            .start(path.clone(), "fixture.evtx".into(), options())
            .await?;
        let job = wait_for_job(&db, &job.id).await;
        assert_eq!(job.status, ImportStatus::Completed, "{:?}", job.error);
        assert_eq!(job.processed, 7);
        assert_eq!(job.imported, if i == 0 { 7 } else { 0 });
        assert_eq!(job.duplicates, if i == 0 { 0 } else { 7 });
        assert_eq!(job.source_sha256.as_deref(), Some(digest.as_str()));
        let connection = db.connect()?;
        for (sql, expected) in [
            ("SELECT count(*) FROM alerts WHERE rule_id='tt-encoded-command'",2),
            ("SELECT count(*) FROM ioc_observations o JOIN iocs i ON i.id=o.ioc_id WHERE i.value='192.0.2.44'",7),
            ("SELECT count(*) FROM evtx_occurrences",7*(i+1)),
            ("SELECT count(*) FROM evtx_records",7),
        ] {
            let count: i64 = connection.query_row(sql,[],|r|r.get(0))?;
            assert_eq!(count, expected, "{sql}");
        }
    }
    drop(service);
    drop(db);
    let db = Database::open(&db_path)?;
    let detail = db.inspect_event(1)?;
    assert_eq!(detail.event.host.as_deref(), Some("demo.example.test"));
    assert_eq!(detail.event.source, "ThreatTrace-Demo");
    assert_eq!(detail.event.timestamp, Some(1767225600123));
    assert_eq!(detail.event.event_type.as_deref(), Some("4104"));
    assert_eq!(detail.event.user.as_deref(), Some("S-1-5-18"));
    assert_eq!(detail.record_number, 1);
    assert!(detail
        .raw
        .contains("<EventRecordID>9007199254740993</EventRecordID>"));
    assert!(detail.raw.contains("ภาษาไทย &amp; 東京"));
    let source = detail.evtx.unwrap();
    assert_eq!(source.file_offset, "4608");
    assert_eq!(source.source_name, "fixture.evtx");
    assert_eq!(source.source_sha256, Some(digest));
    let frame = &SAMPLE[FIRST..FIRST + length(SAMPLE, FIRST)];
    assert_eq!(
        source.frame_hex,
        frame.iter().map(|b| format!("{b:02X}")).collect::<String>()
    );
    assert_ne!(detail.fingerprint, db.event_detail(2)?.fingerprint);
    assert_eq!(fs::read(&path)?, SAMPLE);
    let backup = dir.path().join("snapshot.ttbackup");
    db.backup_to(&backup, &test_context(&db))?;
    db.restore_from(&backup, &test_context(&db))?;
    assert_eq!(
        db.inspect_event(1)?.evtx.unwrap().frame_hex,
        source.frame_hex
    );
    Ok(())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn damaged_records_and_partial_file_keep_committed_rows() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("data.db"))?;
    let service = ImportService::new(db.clone());
    let mut bytes = SAMPLE.to_vec();
    let second = FIRST + length(SAMPLE, FIRST);
    bytes[second + 24] = 0xff;
    fix_checksums(&mut bytes);
    let path = fixture_file(&dir, "damaged.evtx", &bytes);
    let job = service
        .start(path, "damaged.evtx".into(), options())
        .await?;
    let job = wait_for_job(&db, &job.id).await;
    assert_eq!(job.status, ImportStatus::CompletedWithErrors);
    assert_eq!((job.failed, job.imported), (1, 6));
    assert_eq!(db.list_import_errors(&job.id, 10)?[0].record_number, 2);
    let path = fixture_file(&dir, "partial.evtx", SAMPLE);
    fs::OpenOptions::new()
        .append(true)
        .open(&path)?
        .write_all(b"ElfChnk")?;
    let job = service
        .start(
            path,
            "partial.evtx".into(),
            ImportOptions {
                batch_size: 1,
                ..options()
            },
        )
        .await?;
    let job = wait_for_job(&db, &job.id).await;
    assert_eq!(job.status, ImportStatus::Failed);
    assert!(job.error.unwrap().contains("Truncated"));
    assert_eq!((job.imported, job.duplicates), (1, 6));
    assert!(job.source_sha256.is_none());
    Ok(())
}

// Retain the first frame, grow its UTF-16 substitution and reference it
// repeatedly from the template. A small valid chunk can expand past 1 MiB.
fn expanded_fixture(copies: usize) -> Vec<u8> {
    let mut data = SAMPLE.to_vec();
    let definition = FIRST + 24 + 4 + 10;
    let size_at = definition + 20;
    let template_size = u32::from_le_bytes(data[size_at..size_at + 4].try_into().unwrap()) as usize;
    let token = [13, 4, 0, 1];
    // Append just before the last leaf closes, after all inline names,
    // so every shared offset in the template is still valid.
    let at = size_at + 4 + template_size - 5;
    let count = token.len() * (copies - 1);
    data.splice(at..at, token.repeat(copies - 1));
    let new_size = template_size + count;
    data[size_at..size_at + 4].copy_from_slice(&(new_size as u32).to_le_bytes());
    let descriptors = size_at + 4 + new_size + 4;
    let value = descriptors + 20 + 4 + 8 + 1 + 8;
    let text = [b'X', 0].repeat(24000);
    data[descriptors + 16..descriptors + 18]
        .copy_from_slice(&((text.len() + 2) as u16).to_le_bytes());
    data[value..value + text.len()].copy_from_slice(&text);
    let end = (value + text.len() + 7).next_multiple_of(8);
    data[value + text.len()..end].fill(0);
    let size = ((end - FIRST) as u32).to_le_bytes();
    data[FIRST + 4..FIRST + 8].copy_from_slice(&size);
    data[end - 4..end].copy_from_slice(&size);
    data[4096 + 48..4096 + 52].copy_from_slice(&((end - 4096) as u32).to_le_bytes());
    data[4096 + 44..4096 + 48].copy_from_slice(&512u32.to_le_bytes());
    data.copy_within(4104..4112, 4112);
    data.copy_within(4120..4128, 4128);
    data.truncate(SAMPLE.len());
    fix_checksums(&mut data);
    data
}
#[test]
fn preview_and_rendered_record_budgets_apply_after_expansion() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (copies, reason) in [(4, "64 KiB"), (50, "1 MiB")] {
        let path = fixture_file(&dir, "expanded.evtx", &expanded_fixture(copies));
        let p = preview(&path, &options())?;
        assert!(p.records.is_empty());
        assert!(
            p.errors.iter().any(|e| e.contains(reason)),
            "{:?}",
            p.errors
        );
        assert!(serde_json::to_vec(&p)?.len() <= MAX_PREVIEW_BYTES);
    }
    Ok(())
}
#[test]
fn cancellation_source_changes_and_sparse_preview_are_bounded() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = fixture_file(&dir, "growing.evtx", SAMPLE);
    let file = fs::OpenOptions::new().write(true).open(&path)?;
    let token = CancellationToken::new();
    let mut seen = 0;
    let result = walk_records(&path, ImportFormat::Evtx, &token, |_| {
        seen += 1;
        token.cancel();
        Ok(true)
    });
    assert!(matches!(result, Err(CoreError::Cancelled)));
    assert_eq!(seen, 1);
    let expected = (file.metadata()?.len(), file.metadata()?.modified().ok());
    let change = reader::read_source(
        &path,
        ImportFormat::Evtx,
        &CancellationToken::new(),
        Some(expected),
        |_| {
            file.set_len(SAMPLE.len() as u64 + 1)?;
            Ok(true)
        },
    );
    assert!(
        matches!(&change,Err(CoreError::Validation(s)) if s.contains("changed")),
        "{change:?}"
    );
    file.set_len(4096)?;
    file.set_len(4096 + 64 * 1024 * 512)?;
    let p = preview(&path, &options())?;
    assert!(p.errors[0].contains("16 chunks"));
    Ok(())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_evtx_cancellation_retains_commits_and_releases_handles() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Database::open(dir.path().join("data.db"))?;
    let service = ImportService::new(db.clone());
    let path = fixture_file(&dir, "many.evtx", &SAMPLE[..4096]);
    {
        let mut file = fs::File::options().append(true).open(&path)?;
        for _ in 0..256 {
            file.write_all(&SAMPLE[4096..])?;
        }
    }
    let opts = ImportOptions {
        batch_size: 1,
        deduplicate: false,
        ..options()
    };
    let one = service
        .start(path.clone(), "many.evtx".into(), opts.clone())
        .await?;
    let two = service
        .start(path.clone(), "many.evtx".into(), opts.clone())
        .await?;
    assert!(service
        .start(path.clone(), "third.evtx".into(), opts)
        .await
        .is_err());
    for _ in 0..500 {
        if db.get_import_job(&one.id)?.imported > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    service.cancel(&one.id)?;
    service.cancel(&two.id)?;
    let first = wait_for_job(&db, &one.id).await;
    assert!(first.imported > 0 && first.imported < 256 * 7);
    let second = wait_for_job(&db, &two.id).await;
    for job in [&first, &second] {
        assert_eq!(job.status, ImportStatus::Cancelled);
        assert!(job.source_sha256.is_none());
    }
    assert_eq!(
        db.query_events(&EventQuery::default())?.total,
        first.imported + second.imported
    );
    fs::rename(path, dir.path().join("released.evtx"))?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_unblocks_a_full_batch_channel() -> Result<()> {
    let (sender, _receiver) = mpsc::channel(1);
    sender.try_send(Batch::default()).unwrap();
    let token = CancellationToken::new();
    let parser_token = token.clone();
    let parser =
        tokio::task::spawn_blocking(move || send_batch(&sender, &parser_token, Batch::default()));
    tokio::time::sleep(Duration::from_millis(15)).await;
    token.cancel();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), parser)
            .await
            .unwrap()
            .unwrap(),
        Err(CoreError::Cancelled)
    ));
    Ok(())
}
#[test]
fn frame_identity_includes_shared_template_and_excludes_file_position() {
    let mut frame = EvtxFrame {
        file_offset: 4608,
        bytes: SAMPLE[FIRST..FIRST + length(SAMPLE, FIRST)].to_vec(),
    };
    let original = evtx::fingerprint(&frame, "<Event>A</Event>");
    frame.file_offset += 65536;
    assert_eq!(original, evtx::fingerprint(&frame, "<Event>A</Event>"));
    assert_ne!(original, evtx::fingerprint(&frame, "<Event>B</Event>"));
    frame.bytes[8] ^= 1;
    assert_ne!(original, evtx::fingerprint(&frame, "<Event>A</Event>"));
}

#[test]
fn version_four_upgrade_keeps_existing_events_and_marks_interrupted_evtx_failed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("v4.db");
    {
        let conn = rusqlite::Connection::open(&path)?;
        for sql in [
            include_str!("../../../../../migrations/001_initial.sql"),
            include_str!("../../../../../migrations/002_security.sql"),
            include_str!("../../../../../migrations/003_cases.sql"),
            include_str!("../../../../../migrations/004_intelligence.sql"),
        ] {
            conn.execute_batch(sql)?;
        }
        conn.execute_batch("INSERT INTO import_jobs(id,name,format,status,total_bytes,started_at) VALUES('legacy','legacy.log','text','completed',6,1);
            INSERT INTO events(ingested_at,severity,source,message,raw,fields,fingerprint,record_number,import_job_id) VALUES(1,'info','test','legacy','legacy','{}',hex(zeroblob(32)),1,'legacy');")?;
    }
    let db = Database::open(&path)?;
    assert_eq!(db.status()?.schema_version, crate::db::SCHEMA_VERSION);
    assert_eq!(db.inspect_event(1)?.raw, "legacy");
    assert!(db.inspect_event(1)?.evtx.is_none());
    assert_eq!(
        db.query_events(&EventQuery {
            query: "legacy".into(),
            ..Default::default()
        })?
        .total,
        1
    );
    let mut job = db.get_import_job("legacy")?;
    job.id = "interrupted".into();
    job.status = ImportStatus::Running;
    job.format = ImportFormat::Evtx;
    db.create_import_job(&job)?;
    drop(db);
    let db = Database::open(&path)?;
    assert_eq!(db.get_import_job(&job.id)?.status, ImportStatus::Failed);
    assert!(db.get_import_job(&job.id)?.source_sha256.is_none());
    Ok(())
}
#[test]
fn batches_cancel_before_commit_and_never_schedule_analysis() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = fixture_file(&dir, "test.evtx", SAMPLE);
    let db = Database::open(dir.path().join("db"))?;
    let mut job = ImportJob {
        id: "test".into(),
        name: "test.evtx".into(),
        format: ImportFormat::Evtx,
        status: ImportStatus::Running,
        processed: 0,
        imported: 0,
        duplicates: 0,
        failed: 0,
        bytes_read: 0,
        total_bytes: SAMPLE.len() as u64,
        started_at: 1,
        finished_at: None,
        error: None,
        source_sha256: None,
        source_modified_at: None,
    };
    db.create_import_job(&job)?;
    let mut batch = Vec::new();
    walk_records(
        &path,
        ImportFormat::Evtx,
        &CancellationToken::new(),
        |row| {
            batch.push(
                normalize_record(row, "file", &FieldMapping::default(), ImportFormat::Evtx)
                    .unwrap(),
            );
            Ok(true)
        },
    )?;
    let token = CancellationToken::new();
    token.cancel();
    assert!(matches!(
        db.import_writer()?
            .commit_import_batch(&mut job, &batch, &[], 100, true, &token),
        Err(CoreError::Cancelled)
    ));
    assert_eq!(db.query_events(&EventQuery::default())?.total, 0);
    assert!(matches!(
        db.analyze_import_ids(&mut *db.connect()?, &[1], &token),
        Err(CoreError::Cancelled)
    ));
    Ok(())
}

#[test]
fn rendered_fields_and_large_binxml_keep_original_allocation_and_bounds() -> Result<()> {
    let token = CancellationToken::new();
    let dir = tempfile::tempdir()?;
    let path = fixture_file(&dir, "large-field.evtx", &expanded_fixture(32));
    let mut seen = 0;
    walk_records(&path, ImportFormat::Evtx, &token, |record| {
        let original = record.raw.as_ptr();
        let event = normalize_record(
            record,
            "fixture",
            &FieldMapping::default(),
            ImportFormat::Evtx,
        )
        .unwrap();
        assert_eq!(event.raw.as_ptr(), original);
        assert!(event.raw.len() > 700_000 && event.raw.len() <= MAX_RECORD_BYTES);
        assert!(event.evtx.as_ref().unwrap().bytes.len() < 65536);
        assert_eq!(event.fields["EventRecordID"], "9007199254740993");
        seen += 1;
        Ok(true)
    })?;
    assert_eq!(seen, 1);
    let too_large = format!(
        "<Event><Data>{}</Data></Event>",
        "x".repeat(MAX_RECORD_BYTES)
    );
    assert!(xml::rendered_fields(&too_large, &token).is_err());
    let nested = format!(
        "<Event>{}data{}</Event>",
        "<Data>".repeat(32),
        "</Data>".repeat(32)
    );
    assert!(xml::rendered_fields(&nested, &token).is_err());
    token.cancel();
    assert!(matches!(
        xml::rendered_fields("<Event/>", &token),
        Err(CoreError::Cancelled)
    ));
    Ok(())
}

#[test]
fn invalid_evtx_time_and_utf16_do_not_silently_change_evidence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let message = "Synthetic -EncodedCommand indicator"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let at = SAMPLE
        .windows(message.len())
        .position(|w| w == message)
        .unwrap();
    // The synthetic template places its FILETIME immediately before Message.
    let mut invalid_time = SAMPLE.to_vec();
    invalid_time[at - 8..at].fill(255);
    fix_checksums(&mut invalid_time);
    let path = fixture_file(&dir, "bad-time.evtx", &invalid_time);
    let preview = preview(&path, &options())?;
    assert!(!preview.errors.is_empty());
    assert!(preview
        .records
        .iter()
        .all(|v| v["EventRecordID"] != "9007199254740993"));

    let mut invalid_text = SAMPLE.to_vec();
    invalid_text[at..at + 2].copy_from_slice(&0xd800_u16.to_le_bytes());
    fix_checksums(&mut invalid_text);
    let path = fixture_file(&dir, "bad-text.evtx", &invalid_text);
    let mut seen = 0;
    walk_records(
        &path,
        ImportFormat::Evtx,
        &CancellationToken::new(),
        |record| {
            seen += 1;
            if record.record_number == 1 {
                assert!(record.error.is_none());
                // evtx 0.18 renders an unpaired surrogate as an underscore.
                // Only the stored frame can recover the original code unit.
                assert_eq!(
                    record.fields.as_ref().unwrap()["Message"],
                    "_ynthetic -EncodedCommand indicator"
                );
                let frame = record.evtx.unwrap();
                assert_eq!(
                    frame.bytes,
                    invalid_text[FIRST..FIRST + length(&invalid_text, FIRST)]
                );
            }
            Ok(true)
        },
    )?;
    assert_eq!(seen, 7);
    Ok(())
}
