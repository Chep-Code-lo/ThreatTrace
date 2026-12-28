//! Bounded, persisted and cancellable background work shared by offline services.
use crate::{CoreError, Database, Result};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const RESULT_CHARS: usize = 4096;
const JOB_LIMIT: usize = 100;
struct ActiveJob {
    kind: String,
    token: CancellationToken,
    state: Arc<Mutex<BackgroundJob>>,
}
type ActiveJobs = HashMap<String, ActiveJob>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundJob {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub status: String,
    pub processed: u64,
    pub total: u64,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub result: Option<String>,
    pub error: Option<String>,
    #[serde(default)]
    pub result_truncated: bool,
}
#[derive(Clone)]
pub struct JobService {
    db: Database,
    permits: Arc<Semaphore>,
    active: Arc<Mutex<ActiveJobs>>,
}
#[derive(Clone)]
pub struct JobContext {
    db: Database,
    job: Arc<Mutex<BackgroundJob>>,
    pub cancellation: CancellationToken,
}
impl JobContext {
    /// Update live progress without changing a database being copied by the backup API.
    pub fn progress_memory(&self, processed: u64, total: u64) -> Result<()> {
        self.update_progress(processed, total, false)
    }
    pub(crate) fn page_progress(&self, copied: u64, total: u64) -> Result<()> {
        let job = self
            .job
            .lock()
            .map_err(|_| CoreError::Worker("Job state unavailable".into()))?;
        let progress = match job.kind.as_str() {
            "workspace_backup" => Some(20 * copied / total.max(1)),
            "workspace_restore" => Some(80 + 19 * copied / total.max(1)),
            _ => None,
        };
        drop(job);
        match progress {
            Some(p) => self.progress_memory(p, 100),
            None => self.progress_memory(copied, total),
        }
    }
    pub(crate) fn id(&self) -> Result<String> {
        Ok(self
            .job
            .lock()
            .map_err(|_| CoreError::Worker("Job state unavailable".into()))?
            .id
            .clone())
    }
    pub fn check(&self) -> Result<()> {
        if self.cancellation.is_cancelled() {
            Err(CoreError::Cancelled)
        } else {
            Ok(())
        }
    }
    pub fn progress(&self, processed: u64, total: u64) -> Result<()> {
        self.update_progress(processed, total, true)
    }
    fn update_progress(&self, processed: u64, total: u64, persist: bool) -> Result<()> {
        self.check()?;
        if processed > i64::MAX as u64 || total > i64::MAX as u64 {
            return Err(CoreError::Validation("Job progress exceeds limits".into()));
        }
        let mut job = self
            .job
            .lock()
            .map_err(|_| CoreError::Worker("Job state unavailable".into()))?;
        job.processed = processed;
        job.total = total.max(processed);
        if persist {
            self.db.save_job(&job)?;
        }
        Ok(())
    }
}
impl JobService {
    pub fn new(db: Database) -> Self {
        Self::with_workers(db, 2)
    }
    pub fn single_worker(db: Database) -> Self {
        Self::with_workers(db, 1)
    }
    fn with_workers(db: Database, count: usize) -> Self {
        Self {
            db,
            permits: Arc::new(Semaphore::new(count)),
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }
    /// Read active progress without waiting for an exclusive database restore.
    pub fn status(&self, id: &str) -> Result<BackgroundJob> {
        let live = self
            .active
            .lock()
            .map_err(|_| CoreError::Worker("Job registry unavailable".into()))?
            .get(id)
            .map(|entry| entry.state.clone());
        if let Some(job) = live {
            return Ok(job
                .lock()
                .map_err(|_| CoreError::Worker("Job state unavailable".into()))?
                .clone());
        }
        self.db.get_job(id)
    }
    pub fn active_count(&self) -> Result<usize> {
        Ok(self
            .active
            .lock()
            .map_err(|_| CoreError::Worker("Job registry unavailable".into()))?
            .len())
    }
    pub fn list(&self, kind: Option<&str>) -> Result<Vec<BackgroundJob>> {
        let mut jobs = self.db.list_jobs(kind)?;
        let active = self
            .active
            .lock()
            .map_err(|_| CoreError::Worker("Job registry unavailable".into()))?;
        // Release the registry before acquiring job locks. A progress writer
        // can be waiting for SQLite while another request needs to cancel.
        let states: Vec<_> = active
            .values()
            .filter(|entry| kind.is_none_or(|k| k == entry.kind))
            .map(|entry| entry.state.clone())
            .collect();
        drop(active);
        for state in states {
            let mut live = state
                .lock()
                .map_err(|_| CoreError::Worker("Job state unavailable".into()))?
                .clone();
            if let Some(value) = &mut live.result {
                if let Some((end, _)) = value.char_indices().nth(RESULT_CHARS) {
                    value.truncate(end);
                    live.result_truncated = true;
                }
            }
            jobs.retain(|j| j.id != live.id);
            jobs.insert(0, live);
        }
        jobs.truncate(JOB_LIMIT);
        Ok(jobs)
    }
    pub(crate) fn cancel_kind(&self, id: &str, kind: &str) -> Result<()> {
        self.cancel_active(id, Some(kind))
    }
    pub fn cancel(&self, id: &str) -> Result<()> {
        self.cancel_active(id, None)
    }
    fn cancel_active(&self, id: &str, kind: Option<&str>) -> Result<()> {
        let active = self
            .active
            .lock()
            .map_err(|_| CoreError::Worker("Job registry unavailable".into()))?;
        let entry = active
            .get(id)
            .filter(|job| kind.is_none_or(|k| k == job.kind))
            .ok_or_else(|| {
                CoreError::NotFound("No matching active job with this identifier".into())
            })?;
        let token = entry.token.clone();
        drop(active);
        token.cancel();
        Ok(())
    }
    pub async fn start<F>(
        &self,
        kind: &str,
        name: String,
        total: u64,
        operation: F,
    ) -> Result<BackgroundJob>
    where
        F: FnOnce(JobContext) -> Result<String> + Send + 'static,
    {
        if name.len() > 255 || kind.len() > 32 || total > i64::MAX as u64 {
            return Err(CoreError::Validation("Job metadata exceeds limits".into()));
        }
        let permit = self.permits.clone().try_acquire_owned().map_err(|_| {
            CoreError::Validation(
                "A background operation is already running. Wait for it to finish.".into(),
            )
        })?;
        let job = BackgroundJob {
            id: uuid::Uuid::new_v4().to_string(),
            kind: kind.into(),
            name,
            status: "pending".into(),
            processed: 0,
            total,
            started_at: chrono::Utc::now().timestamp_millis(),
            finished_at: None,
            result: None,
            error: None,
            result_truncated: false,
        };
        let db = self.db.clone();
        let persisted = job.clone();
        tokio::task::spawn_blocking(move || db.save_job(&persisted))
            .await
            .map_err(|e| CoreError::Worker(e.to_string()))??;
        let token = CancellationToken::new();
        let shared = Arc::new(Mutex::new(job.clone()));
        self.active
            .lock()
            .map_err(|_| CoreError::Worker("Job registry unavailable".into()))?
            .insert(
                job.id.clone(),
                ActiveJob {
                    kind: job.kind.clone(),
                    token: token.clone(),
                    state: shared.clone(),
                },
            );
        let service = self.clone();
        let context = JobContext {
            db: self.db.clone(),
            job: shared.clone(),
            cancellation: token,
        };
        let id = job.id.clone();
        tokio::spawn(async move {
            let db = service.db.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                {
                    let mut running = shared
                        .lock()
                        .map_err(|_| CoreError::Worker("Job state unavailable".into()))?;
                    running.status = "running".into();
                    db.save_job(&running)?;
                }
                // An unwinding operation drops its uncommitted transaction. Finish
                // the persisted job and do not expose its panic payload to IPC.
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| operation(context)))
                    .unwrap_or_else(|_|Err(CoreError::Worker("Background operation panicked".into())));
                let mut final_job = shared
                    .lock()
                    .map_err(|_| CoreError::Worker("Job state unavailable".into()))?;
                final_job.finished_at = Some(chrono::Utc::now().timestamp_millis());
                match result {
                    Ok(value) => {
                        final_job.status = "completed".into();
                        final_job.result = Some(value);
                    }
                    Err(CoreError::Cancelled) => final_job.status = "cancelled".into(),
                    Err(error) => {
                        tracing::error!(category=error.category(),job_id=%final_job.id,"Background operation failed");
                        final_job.status = "failed".into();
                        final_job.error = Some(match error {
                            CoreError::Validation(message) => message,
                            CoreError::Output(_) => "Could not write the destination. Check disk space and permissions.".into(),
                            _ => "Background operation failed; see local diagnostics".into(),
                        });
                    }
                }
                let saved = db.save_job(&final_job);
                // A reader observing terminal state must be able to start the
                // next job, even before the async registry cleanup runs.
                drop(permit);
                saved
            })
            .await;
            match outcome {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::error!(
                        category = error.category(),
                        "Could not persist final background status"
                    )
                }
                Err(error) => {
                    tracing::error!(panicked = error.is_panic(), "Background worker join failed")
                }
            }
            match service.active.lock() {
                Ok(mut active) => {
                    active.remove(&id);
                }
                Err(error) => tracing::error!(%error,"Job registry unavailable"),
            }
        });
        Ok(job)
    }
}

fn counter(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(column)?;
    u64::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}
fn read_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<BackgroundJob> {
    Ok(BackgroundJob {
        id: row.get(0)?,
        kind: row.get(1)?,
        name: row.get(2)?,
        status: row.get(3)?,
        processed: counter(row, 4)?,
        total: counter(row, 5)?,
        started_at: row.get(6)?,
        finished_at: row.get(7)?,
        result: row.get(8)?,
        error: row.get(9)?,
        result_truncated: row.get(10)?,
    })
}
impl Database {
    pub fn save_job(&self, job: &BackgroundJob) -> Result<()> {
        let connection = self.connect()?;
        connection.execute("INSERT INTO background_jobs(id,kind,name,status,processed,total,started_at,finished_at,result,error) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,processed=excluded.processed,total=excluded.total,finished_at=excluded.finished_at,result=excluded.result,error=excluded.error",params![job.id,job.kind,job.name,job.status,job.processed as i64,job.total as i64,job.started_at,job.finished_at,job.result,job.error])?;
        Ok(())
    }
    pub fn list_jobs(&self, kind: Option<&str>) -> Result<Vec<BackgroundJob>> {
        let connection = self.connect()?;
        let mut statement=connection.prepare("SELECT id,kind,name,status,processed,total,started_at,finished_at,
            substr(result,1,?2),substr(error,1,1024),coalesce(length(result)>?2,0)
            FROM background_jobs WHERE (?1 IS NULL OR kind=?1) ORDER BY started_at DESC,id DESC LIMIT ?3")?;
        let result = statement
            .query_map(
                params![kind, RESULT_CHARS as i64, JOB_LIMIT as i64],
                read_job,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(result)
    }
    pub fn get_job(&self, id: &str) -> Result<BackgroundJob> {
        self.connect()?.query_row("SELECT id,kind,name,status,processed,total,started_at,finished_at,result,error,0 FROM background_jobs WHERE id=?",[id],read_job).optional()?.ok_or_else(||CoreError::NotFound("Job does not exist".into()))
    }
}

#[cfg(test)]
pub(crate) fn test_context(db: &Database) -> JobContext {
    JobContext {
        db: db.clone(),
        job: Arc::new(Mutex::new(BackgroundJob {
            id: uuid::Uuid::new_v4().to_string(),
            kind: "database".into(),
            name: "Test".into(),
            status: "running".into(),
            processed: 0,
            total: 0,
            started_at: 1,
            finished_at: None,
            result: None,
            error: None,
            result_truncated: false,
        })),
        cancellation: CancellationToken::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancellation_is_scoped_and_panics_finish_as_failures() -> Result<()> {
        use tokio::time::{sleep, timeout, Duration};
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("state.db"))?;
        let jobs = JobService::single_worker(db.clone());
        let finish = |id: String| {
            let db = db.clone();
            async move {
                timeout(Duration::from_secs(10), async {
                    loop {
                        let job = db.get_job(&id)?;
                        if job.finished_at.is_some() {
                            break Ok::<_, CoreError>(job);
                        }
                        sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("worker must terminate")
            }
        };
        let job = jobs
            .start("report", "test".into(), 0, |ctx| {
                for _ in 0..500 {
                    ctx.check()?;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(String::new())
            })
            .await?;
        assert!(jobs.cancel_kind(&job.id, "feed").is_err());
        jobs.cancel_kind(&job.id, "report")?;
        assert_eq!(finish(job.id).await?.status, "cancelled");
        let job = jobs
            .start("report", "test".into(), 0, |_| {
                panic!("fixture panic payload")
            })
            .await?;
        let failed = finish(job.id).await?;
        assert_eq!(failed.status, "failed");
        assert!(!failed
            .error
            .expect("failure description")
            .contains("payload"));
        Ok(())
    }

    #[test]
    fn list_bounds_unicode_results_without_losing_details() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("jobs.db"))?;
        let context = test_context(&db);
        let mut job = context.job.lock().unwrap().clone();
        let value = "λ".repeat(RESULT_CHARS + 1);
        job.result = Some(value.clone());
        job.status = "completed".into();
        db.save_job(&job)?;
        let listed = db.list_jobs(Some("database"))?;
        assert_eq!(
            listed[0].result.as_deref(),
            Some("λ".repeat(RESULT_CHARS).as_str())
        );
        assert!(listed[0].result_truncated);
        assert!(db.list_jobs(Some("other"))?.is_empty());
        let detail = db.get_job(&job.id)?;
        assert_eq!(detail.result, Some(value));
        assert!(!detail.result_truncated);
        Ok(())
    }
}
