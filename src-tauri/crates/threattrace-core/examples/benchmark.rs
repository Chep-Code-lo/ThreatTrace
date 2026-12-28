//! Reproducible local hot-cache query benchmark. Does not measure desktop startup or UI latency.
use sha2::{Digest, Sha256};
use std::time::Instant;
use threattrace_core::{models::*, Database};

fn percentile(mut values: Vec<f64>, fraction: f64) -> f64 {
    values.sort_by(f64::total_cmp);
    values[((values.len() as f64 * fraction).ceil() as usize).saturating_sub(1)]
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let count = std::env::args()
        .nth(1)
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(100_000);
    if !(1_000..=1_000_000).contains(&count) {
        return Err("Dataset size must be between 1000 and 1000000".into());
    }
    let mode = std::env::args().nth(2);
    if let Some(value) = mode.as_deref() {
        if !matches!(value, "rules" | "ioc") {
            return Err("Use either rules or ioc for analysis measurements".into());
        }
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("benchmark.db");
    let database = Database::open(&path)?;
    if mode.as_deref() == Some("ioc") {
        for item in database.list_rules()? {
            let mut rule = item.definition;
            if rule.enabled {
                rule.version += 1;
                rule.enabled = false;
                database.save_rule(&rule)?;
            }
        }
    }
    let job = ImportJob {
        source_sha256: None,
        source_modified_at: None,
        id: "benchmark".into(),
        name: "DEMO generated benchmark".into(),
        format: ImportFormat::Jsonl,
        status: ImportStatus::Completed,
        processed: count as u64,
        imported: count as u64,
        duplicates: 0,
        failed: 0,
        bytes_read: 0,
        total_bytes: 0,
        started_at: 0,
        finished_at: Some(0),
        error: None,
    };
    database.create_import_job(&job)?;
    let mut analysis_time = std::time::Duration::ZERO;
    let mut extract_time = std::time::Duration::ZERO;
    let mut extracted = 0;
    let mut totals = threattrace_core::security::models::AnalysisCounts::default();
    let started = Instant::now();
    for first in (0..count).step_by(1000) {
        let events = (first..(first + 1000).min(count))
            .map(|index| {
                let mut message = format!(
                    "DEMO authentication attempt {} on host {}",
                    index,
                    index % 100
                );
                if mode.is_some() {
                    message.push_str(&format!(
                        " from 192.0.2.{} via example.org",
                        index % 250 + 1
                    ));
                    if index.is_multiple_of(10) {
                        message.push_str(" powershell.exe -EncodedCommand synthetic");
                    }
                }
                let raw = serde_json::json!({"message":message,"index":index}).to_string();
                NewEvent {
                    evtx: None,
                    timestamp: Some(1_735_689_600_000 + index as i64 * 1000),
                    severity: if index.is_multiple_of(5) {
                        Severity::High
                    } else {
                        Severity::Info
                    },
                    source: format!("DEMO-source-{}", index % 10),
                    event_type: Some("authentication".into()),
                    host: Some(format!("DEMO-host-{}", index % 100)),
                    user: Some(format!("DEMO-user-{}", index % 50)),
                    source_ip: Some(format!("192.0.2.{}", index % 250 + 1)),
                    destination_ip: None,
                    message,
                    fingerprint: format!("{:x}", Sha256::digest(raw.as_bytes())),
                    fields: serde_json::json!({"index":index}),
                    raw,
                    record_number: index as u64 + 1,
                }
            })
            .collect::<Vec<_>>();
        let batch = database.insert_events(&job.id, &events, true)?;
        if mode.is_some() {
            // This fixture has no additional string-valued fields. The standalone
            // extractor therefore sees the same input as automatic analysis.
            let start = Instant::now();
            for event in &events {
                extracted +=
                    std::hint::black_box(threattrace_core::security::extract_iocs(&event.message))
                        .len();
            }
            extract_time += start.elapsed();
            let start = Instant::now();
            let outcome = database.analyze_event_ids(&batch.inserted_ids)?;
            analysis_time += start.elapsed();
            totals.events += outcome.events;
            totals.alerts += outcome.alerts;
            totals.iocs += outcome.iocs;
        }
    }
    if let Some(mode) = mode {
        assert_eq!(totals.events, count as u64);
        let rules = database.list_rules()?;
        let executions: u64 = rules.iter().map(|r| r.executions).sum();
        let enabled = rules.iter().filter(|r| r.definition.enabled).count();
        assert_eq!(executions, (count * enabled) as u64);
        assert!(extracted > 0 && totals.iocs > 0);
        if mode == "ioc" {
            assert_eq!(totals.alerts, 0);
        } else {
            assert!(totals.alerts > 0);
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "mode":mode,"release":!cfg!(debug_assertions),"counts":totals,"enabled_rules":enabled,
                "rule_evaluations":executions,"extractor_matches":extracted,
                "extract_only_ms":extract_time.as_secs_f64()*1000.0,
                "analysis_including_extraction_and_persistence_ms":analysis_time.as_secs_f64()*1000.0,
                "database_bytes":database.status()?.database_bytes,
            }))?
        );
        return Ok(());
    }
    let insert_ms = started.elapsed().as_secs_f64() * 1000.0;
    let started = Instant::now();
    let reopened = Database::open(&path)?;
    let open_ms = started.elapsed().as_secs_f64() * 1000.0;
    let cases = [
        (
            "simple_page",
            EventQuery {
                limit: 100,
                ..Default::default()
            },
        ),
        (
            "severity_source_filter",
            EventQuery {
                limit: 100,
                severity: vec![Severity::High],
                source: Some("DEMO-source-0".into()),
                ..Default::default()
            },
        ),
        (
            "fts_boolean_filter",
            EventQuery {
                limit: 100,
                query: "authentication AND host:DEMO-host-0".into(),
                ..Default::default()
            },
        ),
    ];
    let mut measurements = serde_json::Map::new();
    for (name, query) in cases {
        for _ in 0..3 {
            std::hint::black_box(reopened.query_events(&query)?);
        }
        let mut samples = Vec::with_capacity(30);
        for _ in 0..30 {
            let started = Instant::now();
            std::hint::black_box(reopened.query_events(&query)?);
            samples.push(started.elapsed().as_secs_f64() * 1000.0);
        }
        measurements.insert(name.into(), serde_json::json!({"p50_ms":percentile(samples.clone(),0.5),"p95_ms":percentile(samples,0.95),"samples":30}));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "dataset_events":count,"build_profile":if cfg!(debug_assertions) {"debug"} else {"release"},
            "methodology":"Deterministic synthetic records, 1000-record prepared transaction batches, 3 warmups then 30 samples, hot filesystem cache, new connection per query, page100 plus exact count, no concurrent import, no IPC/UI timing",
            "core_database_reopen_ms":open_ms,"batch_insert_ms":insert_ms,"database_bytes":reopened.status()?.database_bytes,"queries":measurements,
            "limitations":"Does not measure parsing throughput, idle memory, desktop startup, UI latency, cold cache, or cross-platform performance"
        }))?
    );
    Ok(())
}
