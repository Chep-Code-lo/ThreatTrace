//! Synthetic EVTX benchmark. Never opens the user's logs or database.
#[path = "evtx_benchmark/stats.rs"]
mod stats;
use evtx::{checksum_ieee, EVTX_FILE_HEADER_SIZE};
use std::{
    fs::File,
    io::Write,
    path::Path,
    time::{Duration, Instant},
};
use threattrace_core::{
    import::{preview, ImportService},
    models::*,
    Database,
};

const SOURCE: &[u8] = include_bytes!("../../../../test-data/sample-events.evtx");
const PER_CHUNK: usize = 250;

fn dataset(path: &Path, n: usize, distinct: bool) -> std::io::Result<()> {
    let mut file = File::create(path)?;
    let (head, sample) = SOURCE.split_at(EVTX_FILE_HEADER_SIZE);
    let mut header = head.to_vec();
    let chunks = n.div_ceil(PER_CHUNK);
    header[16..24].copy_from_slice(&((chunks - 1) as u64).to_le_bytes());
    header[24..32].copy_from_slice(&(n as u64 + 1).to_le_bytes());
    header[42..44].copy_from_slice(&(chunks as u16).to_le_bytes());
    let crc = checksum_ieee(&header[..120]);
    header[124..128].copy_from_slice(&crc.to_le_bytes());
    file.write_all(&header)?;
    let mut frames = Vec::new();
    let mut start = 512;
    for _ in 0..7 {
        let size = u32::from_le_bytes(
            sample[start + 4..start + 8]
                .try_into()
                .expect("fixture record length"),
        ) as usize;
        let frame = &sample[start..start + size];
        let id = frame
            .windows(8)
            .rposition(|v| v == &frame[8..16])
            .expect("fixture id");
        assert!(id > 24);
        let marker: Vec<u8> = "Synthetic audit"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let message = frame.windows(marker.len()).position(|part| part == marker);
        frames.push((frame, id, message));
        start += size;
    }
    for first in (0..n).step_by(PER_CHUNK) {
        let mut data = sample.to_vec();
        let last = (first + PER_CHUNK).min(n);
        let mut offset = 512;
        let mut last_start = offset;
        for index in first..last {
            let local = index - first;
            // First frame installs shared names and template. Subsequent
            // frames reference it, cycling through the fixture's six variants.
            let (frame, field, message) = frames[if local == 0 { 0 } else { 1 + (local - 1) % 6 }];
            let id = (index as u64 + 1).to_le_bytes();
            data[offset..offset + frame.len()].copy_from_slice(frame);
            for at in [offset + 8, offset + field] {
                data[at..at + 8].copy_from_slice(&id);
            }
            if let (true, Some(at)) = (distinct, message) {
                // A unique .test domain replaces the short message at equal UTF-16 length.
                let label = format!("h{index:09}.test");
                for (pair, ch) in data[offset + at..offset + at + 30]
                    .as_chunks_mut::<2>()
                    .0
                    .iter_mut()
                    .zip(label.encode_utf16())
                {
                    pair.copy_from_slice(&ch.to_le_bytes());
                }
            }
            last_start = offset;
            offset += frame.len();
        }
        data[offset..].fill(0);
        for at in [8, 24] {
            data[at..at + 8].copy_from_slice(&(first as u64 + 1).to_le_bytes());
            data[at + 8..at + 16].copy_from_slice(&(last as u64).to_le_bytes());
        }
        data[44..48].copy_from_slice(&(last_start as u32).to_le_bytes());
        data[48..52].copy_from_slice(&(offset as u32).to_le_bytes());
        let crc = checksum_ieee(&data[512..offset]);
        data[52..56].copy_from_slice(&crc.to_le_bytes());
        let crc = checksum_ieee(&[&data[..120], &data[128..512]].concat());
        data[124..128].copy_from_slice(&crc.to_le_bytes());
        file.write_all(&data)?;
    }
    file.sync_all()
}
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
    let inspect = std::env::args().nth(3).as_deref() == Some("storage");
    dataset(&path, count, distribution == "distinct")?;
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
