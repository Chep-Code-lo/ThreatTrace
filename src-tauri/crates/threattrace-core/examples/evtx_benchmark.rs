//! Synthetic EVTX benchmark. Never opens the user's logs or database.
#[path = "evtx_benchmark/fixture.rs"]
mod fixture;
#[path = "evtx_benchmark/stats.rs"]
mod stats;
#[cfg(feature = "import-profile")]
#[path = "evtx_benchmark/writer.rs"]
mod writer;
use std::time::{Duration, Instant};
use threattrace_core::{
    import::{preview, ImportService},
    models::*,
    Database,
};

fn ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let count = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "10000".into())
        .parse::<usize>()?;
    if !(1000..=1_000_000).contains(&count) {
        return Err("Specify 1000 to 1000000 events".into());
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("synthetic.evtx");
    let distribution = std::env::args().nth(2).unwrap_or_else(|| "mixed".into());
    if !matches!(distribution.as_str(), "mixed" | "distinct") {
        return Err("Use mixed or distinct".into());
    }
    let mode = std::env::args().nth(3);
    let inspect = matches!(mode.as_deref(), Some("storage" | "writer"));
    if mode.as_deref() == Some("writer") && !cfg!(feature = "import-profile") {
        return Err("The writer probe requires the import-profile feature".into());
    }
    fixture::dataset(&path, count, distribution == "distinct")?;
    let start = Instant::now();
    let db = Database::open(dir.path().join("bench.db"))?;
    let open_ms = ms(start);
    let service = ImportService::new(db.clone());
    let start = Instant::now();
    let p = preview(&path, &ImportOptions::default())?;
    let preview_ms = ms(start);
    assert_eq!(p.records.len(), 5);
    assert!(p.errors.is_empty());
    #[cfg(feature = "import-profile")]
    threattrace_core::profile::reset();
    let start = Instant::now();
    let job = service
        .start(
            path.clone(),
            "synthetic.evtx".into(),
            ImportOptions::default(),
        )
        .await?;
    let job = loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let current = db.get_import_job(&job.id)?;
        if current.finished_at.is_some() {
            break current;
        }
    };
    let elapsed = ms(start);
    #[cfg(feature = "import-profile")]
    let profile = threattrace_core::profile::snapshot(elapsed);
    #[cfg(not(feature = "import-profile"))]
    let profile = serde_json::Value::Null;
    assert_eq!(job.status, ImportStatus::Completed, "{:?}", job.error);
    assert_eq!(job.imported, count as u64);
    let size = db.status()?.database_bytes;
    let mut timings = Vec::new();
    for _ in 0..30 {
        let start = Instant::now();
        let page = db.query_events(&EventQuery {
            limit: 100,
            ..Default::default()
        })?;
        assert_eq!(page.total, count as u64);
        timings.push(ms(start));
    }
    timings.sort_by(f64::total_cmp);
    let storage = if inspect {
        stats::inspect(&dir.path().join("bench.db"), count)?
    } else {
        serde_json::Value::Null
    };
    #[cfg(feature = "import-profile")]
    let storage = if mode.as_deref() == Some("writer") {
        let mut storage = storage;
        storage["writer_replay"] = writer::replay(&dir.path().join("bench.db"), count)?;
        storage
    } else {
        storage
    };
    let retry = service
        .start(path, "synthetic.evtx".into(), ImportOptions::default())
        .await?;
    while db.get_import_job(&retry.id)?.processed < 250 {
        let status = db.get_import_job(&retry.id)?;
        if status.finished_at.is_some() {
            return Err("Reimport ended before cancellation".into());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let start = Instant::now();
    service.cancel(&retry.id)?;
    loop {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let status = db.get_import_job(&retry.id)?;
        if status.finished_at.is_some() {
            assert_eq!(status.status, ImportStatus::Cancelled);
            break;
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "distribution":distribution, "stages":profile,"storage":storage,"release": !cfg!(debug_assertions), "events":count, "source_bytes":job.total_bytes,
            "database_bytes":size,"open_new_database_ms":open_ms,"preview_ms":preview_ms,
            "import_including_analysis_ms":elapsed,"events_per_second":count as f64*1000.0/elapsed,
            "query_p50_ms":timings[14],"query_p95_ms":timings[28],"cancel_reimport_ms":ms(start)
        }))?
    );
    Ok(())
}
