//! Local ATT&CK, feed adapters and safe scoped reporting; remote adapters are optional.
pub mod ai;
mod attack;
mod feeds;
pub mod models;
#[cfg(feature = "remote")]
pub mod remote;
mod reports;
use crate::{
    jobs::{BackgroundJob, JobService},
    CoreError, Database, Result,
};
use models::*;
pub use reports::{build_report, render_report};
use std::path::PathBuf;
#[derive(Clone)]
pub struct IntelligenceService {
    db: Database,
    jobs: JobService,
}
impl IntelligenceService {
    pub fn new(db: Database) -> Self {
        Self {
            jobs: JobService::new(db.clone()),
            db,
        }
    }
    pub fn active_count(&self) -> Result<usize> {
        self.jobs.active_count()
    }
    pub fn cancel(&self, id: &str) -> Result<()> {
        self.jobs.cancel(id)
    }
    pub fn jobs(&self) -> Result<Vec<BackgroundJob>> {
        Ok(self
            .db
            .list_jobs(None)?
            .into_iter()
            .filter(|v| matches!(v.kind.as_str(), "report" | "feed" | "provider" | "ai"))
            .collect())
    }
    pub async fn start_report(
        &self,
        request: ReportRequest,
        path: PathBuf,
    ) -> Result<BackgroundJob> {
        let db = self.db.clone();
        self.jobs.start("report",request.title.clone(),0,move|context|{let document=build_report(&db,&request,&context)?;context.check()?;let bytes=render_report(&document,&request.format)?;context.check()?;let parent=path.parent().ok_or_else(||CoreError::Validation("Choose a report directory".into()))?;let mut file=tempfile::NamedTempFile::new_in(parent)?;std::io::Write::write_all(&mut file,&bytes)?;file.as_file().sync_all()?;context.check()?;file.persist(path).map_err(|e|CoreError::Io(e.error))?;db.record_platform_audit("report_exported","report",serde_json::json!({"kind":request.kind,"scope":request.scope,"analyst":request.analyst,"limitations":document.limitations}))?;Ok("Report generated with recorded scope, references and limitations.".into())}).await
    }
    pub async fn sync_local(&self, id: String, path: PathBuf) -> Result<BackgroundJob> {
        let db = self.db.clone();
        self.jobs
            .start(
                "feed",
                "Import local intelligence feed".into(),
                0,
                move |context| {
                    let result = feeds::sync_local(&db, &id, &path, &context)?;
                    Ok(serde_json::to_string(&result)?)
                },
            )
            .await
    }
    pub async fn sync_remote(&self, id: String, consent: bool) -> Result<BackgroundJob> {
        if !consent {
            return Err(CoreError::Validation(
                "Confirm contacting the configured intelligence provider".into(),
            ));
        }
        let db = self.db.clone();
        self.jobs
            .start(
                "feed",
                "Synchronize optional intelligence provider".into(),
                0,
                move |context| {
                    #[cfg(feature = "remote")]
                    {
                        let value = remote::sync(&db, &id, &context)?;
                        Ok(serde_json::to_string(&value)?)
                    }
                    #[cfg(not(feature = "remote"))]
                    {
                        let _ = (db, id, context);
                        Err(CoreError::Validation(
                            "External adapters are unavailable in this build".into(),
                        ))
                    }
                },
            )
            .await
    }
    pub async fn query_provider(
        &self,
        id: String,
        ioc_id: i64,
        consent: bool,
    ) -> Result<BackgroundJob> {
        if !consent {
            return Err(CoreError::Validation(
                "Confirm sending the selected indicator to this provider".into(),
            ));
        }
        let db = self.db.clone();
        self.jobs
            .start(
                "provider",
                "Query selected indicator".into(),
                0,
                move |context| {
                    #[cfg(feature = "remote")]
                    {
                        Ok(serde_json::to_string(&remote::query(
                            &db, &id, ioc_id, &context,
                        )?)?)
                    }
                    #[cfg(not(feature = "remote"))]
                    {
                        let _ = (db, id, ioc_id, context);
                        Err(CoreError::Validation(
                            "External adapters are unavailable in this build".into(),
                        ))
                    }
                },
            )
            .await
    }
}
impl Database {
    pub fn record_platform_audit(
        &self,
        action: &str,
        kind: &str,
        details: serde_json::Value,
    ) -> Result<()> {
        self.connect()?.execute("INSERT INTO audit_logs(timestamp,action,entity_type,entity_id,details) VALUES(?,?,?,'',?)",rusqlite::params![chrono::Utc::now().timestamp_millis(),action,kind,details.to_string()])?;
        Ok(())
    }
    pub fn settings(&self) -> Result<PlatformSettings> {
        let connection = self.connect()?;
        let analyst = connection
            .query_row("SELECT value FROM settings WHERE key='analyst'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .map(|v| serde_json::from_str(&v))
            .transpose()?
            .unwrap_or_default();
        let ai = connection
            .query_row("SELECT value FROM settings WHERE key='ai'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .map(|v| serde_json::from_str(&v))
            .transpose()?
            .unwrap_or_default();
        Ok(PlatformSettings {
            analyst,
            ai,
            remote_available: cfg!(feature = "remote"),
            ai_credential_configured: ai::credential_configured(),
        })
    }
    pub fn save_settings(&self, analyst: &str, ai: &AiConfig) -> Result<PlatformSettings> {
        if analyst.len() > 256 {
            return Err(CoreError::Validation(
                "Analyst name is limited to256 bytes".into(),
            ));
        }
        ai::validate_config(ai)?;
        let mut connection = self.connect()?;
        let tx = connection.transaction()?;
        for (key, value) in [
            ("analyst", serde_json::to_string(analyst)?),
            ("ai", serde_json::to_string(ai)?),
        ] {
            tx.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",rusqlite::params![key,value])?;
        }
        tx.commit()?;
        self.record_platform_audit(
            "settings_updated",
            "settings",
            serde_json::json!({"aiEnabled":ai.enabled,"analyst":analyst}),
        )?;
        self.settings()
    }
}
use rusqlite::OptionalExtension;
