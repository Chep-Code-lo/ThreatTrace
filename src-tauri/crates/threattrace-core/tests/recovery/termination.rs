//! A child process exits without unwinding only after observing committed
//! progress. No fault trigger or special data path is compiled into the app.
use super::*;
use std::{
    io::{BufWriter, Write},
    process::Command,
};
use threattrace_core::{export::export_events_csv, security::AnalysisService};

const MODE: &str = "THREATTRACE_ISOLATED_CRASH_TEST";
const INTERRUPTED: i32 = 73;
const LIVE: &str = "live.db";
const ARCHIVE: &str = "test.ttbackup";

async fn interrupted_import(db: &Database) -> Result<()> {
    let path = std::env::current_dir()?.join("synthetic.jsonl");
    let mut fixture = BufWriter::new(File::create_new(&path)?);
    for i in 0..2000 {
        writeln!(
            fixture,
            r#"{{"message":"synthetic import {i} from 192.0.2.7"}}"#
        )?;
    }
    fixture.flush()?;
    drop(fixture);
    let service = ImportService::new(db.clone());
    let job = service
        .start(
            path,
            "synthetic.jsonl".into(),
            ImportOptions {
                batch_size: 10,
                ..Default::default()
            },
        )
        .await?;
    let started = Instant::now();
    loop {
        assert!(started.elapsed() < Duration::from_secs(60));
        let progress = db.get_import_job(&job.id)?;
        assert!(progress.finished_at.is_none(), "{progress:?}");
        if progress.imported > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let request = EventQuery {
        query: "synthetic".into(),
        ..Default::default()
    };
    let page = db.query_events(&request)?;
    assert!(page.total > 0);
    let destination = std::env::current_dir()?.join("concurrent.csv");
    let exported = export_events_csv(db, &request, &destination)?;
    assert!(exported >= page.total);
    assert_eq!(
        csv::Reader::from_path(destination)?
            .records()
            .collect::<std::result::Result<Vec<_>, _>>()?
            .len() as u64,
        exported
    );
    assert!(db.get_import_job(&job.id)?.finished_at.is_none());
    std::process::exit(INTERRUPTED);
}

async fn interrupted_analysis(db: &Database) -> Result<()> {
    seed_rows(db, 1000, "powershell.exe -EncodedCommand ")?;
    let service = AnalysisService::new(db.clone());
    let job = service.start(EventQuery::default()).await?;
    let started = Instant::now();
    loop {
        assert!(started.elapsed() < Duration::from_secs(60));
        let state = db.get_job(&job.id)?;
        assert!(state.finished_at.is_none(), "{state:?}");
        if state.processed > 0 && state.processed < state.total {
            std::process::exit(INTERRUPTED);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn interrupted_copy(db: &Database, kind: &str) -> Result<()> {
    // Pad the disposable workspace to span multiple SQLite backup steps.
    let archive = std::env::current_dir()?.join(ARCHIVE);
    Connection::open(LIVE)?.execute(
        "INSERT INTO settings VALUES('padding',json_quote(hex(zeroblob(2097152))))",
        [],
    )?;
    let full = kind == "workspace_restore";
    let restore = kind == "restore" || full;
    if full {
        let root = std::env::current_dir()?.join("evidence");
        let acquisition = EvidenceService::new(db.clone(), root);
        let job = acquisition
            .start(
                fixture("sample-events.evtx"),
                "sample-events.evtx".into(),
                EvidenceInput {
                    source: "test".into(),
                    actor: "test".into(),
                    description: String::new(),
                    investigation_id: None,
                },
            )
            .await?;
        done(db, job).await?;
        maintenance(db, &archive.with_extension("ttworkspace"), false).await?;
    } else if restore {
        maintenance(db, &archive, false).await?;
    }
    Connection::open(LIVE)?.execute("INSERT INTO settings VALUES('sentinel','true')", [])?;
    let service = JobService::single_worker(db.clone());
    let source = db.clone();
    let job = service
        .start(kind, kind.into(), 0, move |ctx| {
            if full {
                source.restore_workspace(&archive.with_extension("ttworkspace"), &ctx)?;
            } else if restore {
                source.restore_from(&archive, &ctx)?;
            } else {
                source.backup_to(&archive, &ctx)?;
            }
            Ok(String::new())
        })
        .await?;
    let started = Instant::now();
    // Live progress is updated after every partial page copy without writing
    // the database that is being copied. Do not rely on a fixed sleep.
    loop {
        assert!(started.elapsed() < Duration::from_secs(60));
        let state = service.status(&job.id)?;
        assert!(state.finished_at.is_none(), "{state:?}");
        let publish_start = if full { 80 } else { 0 };
        if state.processed > publish_start && state.processed < state.total {
            std::process::exit(INTERRUPTED);
        }
        std::thread::yield_now();
    }
}

async fn check_restart(dir: &Path, kind: &str) -> Result<()> {
    let path = dir.join(LIVE);
    let db = Database::open(&path)?;
    check_sqlite(&path)?;
    if kind == "import" {
        let job = &db.list_import_jobs(1)?[0];
        assert_eq!(job.status, ImportStatus::Failed);
        assert!(job.finished_at.is_some() && job.error.is_some());
        let page = db.query_events(&EventQuery {
            query: "synthetic".into(),
            ..Default::default()
        })?;
        assert_eq!(job.imported, page.total);
        assert!(page.total > 0 && page.total < 2000);
    } else {
        let job = &db.list_jobs(Some(kind))?[0];
        assert_eq!(job.status, "failed");
        assert!(job.finished_at.is_some() && job.error.is_some());
        if kind == "analysis" {
            let service = AnalysisService::new(db.clone());
            let initial = db.query_alerts(&AlertQuery::default())?.total;
            assert!(initial > 0);
            for _ in 0..2 {
                let scan = service.start(EventQuery::default()).await?;
                assert_eq!(done(&db, scan).await?.processed, 1000);
                let conn = Connection::open(&path)?;
                for sql in [
                    "SELECT count(*) FROM alerts WHERE rule_id='tt-encoded-command' AND rule_version=1",
                    "SELECT count(*) FROM ioc_observations o JOIN iocs i ON i.id=o.ioc_id WHERE i.value='192.0.2.1'",
                ]{
                    assert_eq!(conn.query_row(sql,[],|r|r.get::<_,i64>(0))?,1000);
                }
            }
        } else {
            assert_eq!(dir.join(ARCHIVE).exists(), kind == "restore");
            let conn = Connection::open(&path)?;
            if kind == "workspace_restore" {
                let (id, name): (String, String) =
                    conn.query_row("SELECT id,managed_filename FROM evidence", [], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })?;
                assert_eq!(name, format!("{id}.bin"));
                let service = EvidenceService::new(db.clone(), dir.join("evidence"));
                assert!(service.verify(&id, "test")?.valid);
                assert!(!conn
                    .prepare("SELECT 1 FROM audit_logs WHERE action='workspace_restore'")?
                    .exists([])?);
            }
            assert!(conn
                .prepare("SELECT 1 FROM settings WHERE key='sentinel'")?
                .exists([])?);
            assert!(!conn
                .prepare("SELECT 1 FROM audit_logs WHERE action='database_restore'")?
                .exists([])?);
        }
    }
    check_sqlite(&path)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_workers_recover_committed_state() -> Result<()> {
    if let Ok(mode) = std::env::var(MODE) {
        // Only operate in a fresh test workspace supplied by the parent.
        let path = std::env::current_dir()?;
        assert!(path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("tt-restart-")));
        File::create_new(LIVE)?;
        let db = Database::open(path.join(LIVE))?;
        return match mode.as_str() {
            "import" => interrupted_import(&db).await,
            "analysis" => interrupted_analysis(&db).await,
            "backup" | "restore" | "workspace_restore" => interrupted_copy(&db, &mode).await,
            _ => panic!("unknown test mode"),
        };
    }
    for kind in [
        "import",
        "analysis",
        "backup",
        "restore",
        "workspace_restore",
    ] {
        let dir = tempfile::Builder::new().prefix("tt-restart-").tempdir()?;
        let status = Command::new(std::env::current_exe()?)
            .current_dir(dir.path())
            .env(MODE, kind)
            .args([
                "--exact",
                "termination::interrupted_workers_recover_committed_state",
                "--nocapture",
            ])
            .status()?;
        assert_eq!(status.code(), Some(INTERRUPTED), "{kind}");
        check_restart(dir.path(), kind).await?;
    }
    Ok(())
}
