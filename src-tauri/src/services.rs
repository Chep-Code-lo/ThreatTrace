//! Desktop application boundary: selected-file grants and bounded blocking database jobs.
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime},
};

use serde::Serialize;
use threattrace_core::{
    import::{preview, ImportService},
    jobs::{BackgroundJob, JobService},
    models::*,
    security::IocBatch,
    CoreError, Database, Result,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_SELECTIONS: usize = 128;
const MAX_FILES_PER_SELECTION: usize = 32;
const GRANT_LIFETIME: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileSelection {
    pub id: String,
    pub name: String,
    pub size: u64,
}

#[derive(Clone)]
struct FileGrant {
    path: PathBuf,
    selection: FileSelection,
    modified: Option<SystemTime>,
    created: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackupScope {
    Database,
    Workspace,
}

#[derive(Clone)]
pub struct DesktopService {
    database: Database,
    importer: ImportService,
    pub(crate) intelligence: threattrace_core::intelligence::IntelligenceService,
    feed_grant: Arc<Mutex<Option<FileGrant>>>,
    pub(crate) evidence: threattrace_core::cases::EvidenceService,
    evidence_grant: Arc<Mutex<Option<FileGrant>>>,
    pub(crate) correlation: threattrace_core::cases::CorrelationService,
    pub(crate) analysis: threattrace_core::security::AnalysisService,
    grants: Arc<Mutex<HashMap<String, FileGrant>>>,
    restore_grant: Arc<Mutex<Option<(FileGrant, BackupScope)>>>,
    indicator_grant: Arc<Mutex<Option<(FileGrant, IocBatch)>>>,
    database_jobs: JobService,
    last_database_job: Arc<Mutex<Option<String>>>,
    workers: Arc<Semaphore>,
    dialogs: Arc<Semaphore>,
    export_control: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    data_directory: PathBuf,
}

impl DesktopService {
    pub fn new(database: Database, data_directory: PathBuf) -> Self {
        Self {
            importer: ImportService::new(database.clone()),
            analysis: threattrace_core::security::AnalysisService::new(database.clone()),
            correlation: threattrace_core::cases::CorrelationService::new(database.clone()),
            intelligence: threattrace_core::intelligence::IntelligenceService::new(
                database.clone(),
            ),
            feed_grant: Arc::new(Mutex::new(None)),
            evidence: threattrace_core::cases::EvidenceService::new(
                database.clone(),
                data_directory.join("evidence"),
            ),
            evidence_grant: Arc::new(Mutex::new(None)),
            database_jobs: JobService::single_worker(database.clone()),
            last_database_job: Arc::new(Mutex::new(None)),
            restore_grant: Arc::new(Mutex::new(None)),
            indicator_grant: Arc::new(Mutex::new(None)),
            database,
            grants: Arc::new(Mutex::new(HashMap::new())),
            workers: Arc::new(Semaphore::new(4)),
            dialogs: Arc::new(Semaphore::new(1)),
            export_control: Arc::new(Mutex::new(None)),
            data_directory,
        }
    }

    fn file_grant(&self, path: PathBuf) -> Result<FileGrant> {
        let original_metadata = std::fs::symlink_metadata(&path)?;
        if original_metadata.file_type().is_symlink() || !original_metadata.is_file() {
            return Err(CoreError::Validation(
                "Select regular files, not directories or symbolic links.".into(),
            ));
        }
        let path = path.canonicalize()?;
        if path.starts_with(&self.data_directory) {
            return Err(CoreError::Validation(
                "Choose a file outside application storage.".into(),
            ));
        }
        let metadata = std::fs::metadata(&path)?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| CoreError::Validation("The filename is not valid Unicode.".into()))?
            .to_owned();
        if name.len() > 255 {
            return Err(CoreError::Validation("The filename is too long.".into()));
        }
        let selection = FileSelection {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            size: metadata.len(),
        };
        Ok(FileGrant {
            path,
            selection,
            modified: metadata.modified().ok(),
            created: Instant::now(),
        })
    }

    pub fn register_files(&self, paths: Vec<PathBuf>) -> Result<Vec<FileSelection>> {
        if paths.len() > MAX_FILES_PER_SELECTION {
            return Err(CoreError::Validation(
                "Select at most 32 files at a time.".into(),
            ));
        }
        let candidates = paths
            .into_iter()
            .map(|path| self.file_grant(path))
            .collect::<Result<Vec<_>>>()?;
        let mut grants = self
            .grants
            .lock()
            .map_err(|_| CoreError::Worker("File selection state unavailable".into()))?;
        grants.retain(|_, grant| grant.created.elapsed() < GRANT_LIFETIME);
        if grants.len() + candidates.len() > MAX_SELECTIONS {
            return Err(CoreError::Validation("Too many selected files. Restart the application or allow unused selections to expire.".into()));
        }
        let mut selections = Vec::with_capacity(candidates.len());
        for grant in candidates {
            selections.push(grant.selection.clone());
            grants.insert(grant.selection.id.clone(), grant);
        }
        Ok(selections)
    }

    fn resolve_selection(&self, id: &str) -> Result<FileGrant> {
        let grant = self
            .grants
            .lock()
            .map_err(|_| CoreError::Worker("File selection state unavailable".into()))?
            .get(id)
            .cloned()
            .ok_or_else(|| {
                CoreError::Validation(
                    "Select the file again; this selection is unavailable.".into(),
                )
            })?;
        self.validate_grant(grant)
    }
    fn validate_grant(&self, grant: FileGrant) -> Result<FileGrant> {
        if grant.created.elapsed() >= GRANT_LIFETIME {
            return Err(CoreError::Validation(
                "The file selection expired. Select the file again.".into(),
            ));
        }
        let metadata = std::fs::symlink_metadata(&grant.path)?;
        if grant.path.canonicalize()? != grant.path
            || metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() != grant.selection.size
            || metadata.modified().ok() != grant.modified
        {
            return Err(CoreError::Validation(
                "The selected file changed. Select it again before importing.".into(),
            ));
        }
        Ok(grant)
    }

    pub async fn preview_import(
        &self,
        selection_id: String,
        options: ImportOptions,
    ) -> Result<ImportPreview> {
        let service = self.clone();
        self.blocking(move |_| {
            let (path, _) = service.selected_file(&selection_id)?;
            preview(&path, &options)
        })
        .await
    }

    pub async fn start_import(
        &self,
        selection_id: String,
        options: ImportOptions,
    ) -> Result<ImportJob> {
        self.ensure_database_available()?;
        let service = self.clone();
        let grant = self
            .blocking(move |_| service.resolve_selection(&selection_id))
            .await?;
        self.importer
            .start(grant.path, grant.selection.name, options)
            .await
    }

    pub fn cancel_import(&self, id: &str) -> Result<()> {
        self.importer.cancel(id)
    }

    /// Resolve a native file grant for host services; paths are never returned through IPC.
    pub(crate) fn selected_file(&self, selection_id: &str) -> Result<(PathBuf, String)> {
        let grant = self.resolve_selection(selection_id)?;
        Ok((grant.path, grant.selection.name))
    }

    pub(crate) fn data_directory(&self) -> &Path {
        &self.data_directory
    }

    pub(crate) fn ensure_database_available(&self) -> Result<()> {
        if self.database_jobs.active_count()? > 0 {
            return Err(CoreError::Validation(
                "Wait for database maintenance to finish.".into(),
            ));
        }
        Ok(())
    }

    pub fn select_indicators(&self, path: PathBuf) -> Result<(FileSelection, usize)> {
        let grant = self.file_grant(path)?;
        let batch = IocBatch::read(&grant.path)?;
        let grant = self.validate_grant(grant)?;
        let result = (grant.selection.clone(), batch.count());
        *self
            .indicator_grant
            .lock()
            .map_err(|_| CoreError::Worker("Indicator selection unavailable".into()))? =
            Some((grant, batch));
        Ok(result)
    }

    pub fn import_indicators(&self, id: &str, confirmed: bool) -> Result<u64> {
        self.ensure_database_available()?;
        let (grant, batch) = self
            .indicator_grant
            .lock()
            .map_err(|_| CoreError::Worker("Indicator selection unavailable".into()))?
            .take_if(|(grant, _)| grant.selection.id == id)
            .ok_or_else(|| CoreError::Validation("Select the indicator file again.".into()))?;
        if !confirmed {
            return Ok(0);
        }
        self.validate_grant(grant)?;
        batch.apply(&self.database)
    }

    pub fn select_feed(&self, path: PathBuf) -> Result<FileSelection> {
        let grant = self.file_grant(path)?;
        let selection = grant.selection.clone();
        *self
            .feed_grant
            .lock()
            .map_err(|_| CoreError::Worker("Feed selection unavailable".into()))? = Some(grant);
        Ok(selection)
    }
    pub async fn import_feed(
        &self,
        id: String,
        kind: String,
        name: String,
    ) -> Result<BackgroundJob> {
        self.ensure_database_available()?;
        let grant = self
            .feed_grant
            .lock()
            .map_err(|_| CoreError::Worker("Feed selection unavailable".into()))?
            .take_if(|g| g.selection.id == id)
            .ok_or_else(|| CoreError::Validation("Select the feed file again.".into()))?;
        let service = self.clone();
        let grant = self
            .blocking(move |_| service.validate_grant(grant))
            .await?;
        self.intelligence.import_feed(grant.path, kind, name).await
    }

    pub fn select_evidence(&self, path: PathBuf) -> Result<FileSelection> {
        let grant = self.file_grant(path)?;
        let selection = grant.selection.clone();
        *self
            .evidence_grant
            .lock()
            .map_err(|_| CoreError::Worker("Evidence selection unavailable".into()))? = Some(grant);
        Ok(selection)
    }
    pub async fn acquire_evidence(
        &self,
        id: String,
        input: threattrace_core::cases::models::EvidenceInput,
    ) -> Result<BackgroundJob> {
        self.ensure_database_available()?;
        let grant = self
            .evidence_grant
            .lock()
            .map_err(|_| CoreError::Worker("Evidence selection unavailable".into()))?
            .take_if(|g| g.selection.id == id)
            .ok_or_else(|| {
                CoreError::Validation("Choose the original evidence file again.".into())
            })?;
        let service = self.clone();
        let grant = self
            .blocking(move |_| service.validate_grant(grant))
            .await?;
        self.evidence
            .start(grant.path, grant.selection.name, input)
            .await
    }

    pub(crate) fn select_backup(&self, path: PathBuf, scope: BackupScope) -> Result<FileSelection> {
        let grant = self.file_grant(path)?;
        let selection = grant.selection.clone();
        *self
            .restore_grant
            .lock()
            .map_err(|_| CoreError::Worker("Backup selection unavailable".into()))? =
            Some((grant, scope));
        Ok(selection)
    }

    pub(crate) async fn start_restore(
        &self,
        scope: BackupScope,
        selection_id: String,
        confirmed: bool,
    ) -> Result<BackgroundJob> {
        if !confirmed {
            return Err(CoreError::Validation(
                "Confirm replacing the current database first.".into(),
            ));
        }
        let grant = self
            .restore_grant
            .lock()
            .map_err(|_| CoreError::Worker("Backup selection unavailable".into()))?
            .take_if(|(grant, kind)| *kind == scope && grant.selection.id == selection_id)
            .map(|(grant, _)| grant)
            .ok_or_else(|| {
                CoreError::Validation("Choose the backup again before restoring.".into())
            })?;
        let service = self.clone();
        let path = self
            .blocking(move |_| Ok(service.validate_grant(grant)?.path))
            .await?;
        self.start_database_job(path, scope, true).await
    }

    pub(crate) async fn start_backup(
        &self,
        path: PathBuf,
        scope: BackupScope,
    ) -> Result<BackgroundJob> {
        let service = self.clone();
        let path = self
            .blocking(move |_| {
                service.validate_export_destination(&path)?;
                if path.try_exists()? {
                    return Err(CoreError::Validation(
                        "Choose a new filename. Existing backups are preserved.".into(),
                    ));
                }
                Ok(path)
            })
            .await?;
        self.start_database_job(path, scope, false).await
    }

    async fn start_database_job(
        &self,
        path: PathBuf,
        scope: BackupScope,
        restore: bool,
    ) -> Result<BackgroundJob> {
        if self
            .export_control
            .lock()
            .map_err(|_| CoreError::Worker("Export state unavailable".into()))?
            .is_some()
        {
            return Err(CoreError::Validation(
                "Wait for the CSV export to finish.".into(),
            ));
        }
        let db = self.database.clone();
        let kind = match (scope, restore) {
            (BackupScope::Database, false) => "backup",
            (BackupScope::Database, true) => "restore",
            (BackupScope::Workspace, false) => "workspace_backup",
            (BackupScope::Workspace, true) => "workspace_restore",
        };
        let job = self
            .database_jobs
            .start(kind, format!("Database {kind}"), 0, move |context| {
                match (scope, restore) {
                    (BackupScope::Database, false) => db.backup_to(&path, &context)?,
                    (BackupScope::Database, true) => db.restore_from(&path, &context)?,
                    (BackupScope::Workspace, false) => db.backup_workspace(&path, &context)?,
                    (BackupScope::Workspace, true) => db.restore_workspace(&path, &context)?,
                }
                Ok(String::new())
            })
            .await?;
        *self
            .last_database_job
            .lock()
            .map_err(|_| CoreError::Worker("Database job unavailable".into()))? =
            Some(job.id.clone());
        Ok(job)
    }

    pub fn database_job(&self) -> Result<Option<BackgroundJob>> {
        let last = self
            .last_database_job
            .lock()
            .map_err(|_| CoreError::Worker("Database job unavailable".into()))?
            .clone();
        last.map(|id| self.database_jobs.status(&id)).transpose()
    }

    pub fn cancel_database_job(&self, id: &str) -> Result<()> {
        self.database_jobs.cancel(id)
    }

    pub fn dialog_permit(&self) -> Result<OwnedSemaphorePermit> {
        self.dialogs.clone().try_acquire_owned().map_err(|_| {
            CoreError::Validation("Another native file dialog is already open.".into())
        })
    }

    pub fn cancel_export(&self) -> Result<()> {
        let active = self
            .export_control
            .lock()
            .map_err(|_| CoreError::Worker("Export state unavailable".into()))?;
        if let Some(flag) = active.as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    pub fn export_csv(
        &self,
        database: &Database,
        filter: &EventQuery,
        destination: &Path,
    ) -> Result<u64> {
        self.ensure_database_available()?;
        self.validate_export_destination(destination)?;
        let flag = Arc::new(AtomicBool::new(false));
        {
            let mut active = self
                .export_control
                .lock()
                .map_err(|_| CoreError::Worker("Export state unavailable".into()))?;
            if active.is_some() {
                return Err(CoreError::Validation(
                    "An export is already running.".into(),
                ));
            }
            *active = Some(flag.clone());
        }
        let _lease = ExportLease {
            control: self.export_control.clone(),
        };
        let outcome = threattrace_core::export::export_events_csv_cancellable(
            database,
            filter,
            destination,
            &flag,
        );
        match outcome {
            Ok(exported) => {
                database.record_export_audit(filter, exported, false).map_err(|error| {
                    tracing::error!(category=error.category(), "Export saved but audit write failed");
                    CoreError::Validation("The CSV was saved, but its audit entry could not be stored. Check the local database before exporting again.".into())
                })?;
                Ok(exported)
            }
            Err(CoreError::Cancelled) => {
                database.record_export_audit(filter, 0, true)?;
                Err(CoreError::Cancelled)
            }
            Err(error) => Err(error),
        }
    }

    pub fn validate_export_destination(&self, path: &Path) -> Result<()> {
        validate_export_path(path)?;
        let parent = path
            .parent()
            .ok_or_else(|| CoreError::Validation("Choose an export directory.".into()))?
            .canonicalize()?;
        let name = path
            .file_name()
            .ok_or_else(|| CoreError::Validation("Choose an export filename.".into()))?;
        let resolved = parent.join(name);
        if resolved.starts_with(self.data_directory()) {
            return Err(CoreError::Validation(
                "Choose an export directory outside application storage.".into(),
            ));
        }
        let grants = self
            .grants
            .lock()
            .map_err(|_| CoreError::Worker("File selection state unavailable".into()))?;
        if grants.values().any(|grant| grant.path == resolved) {
            return Err(CoreError::Validation(
                "Choose a different output filename to preserve the selected source log.".into(),
            ));
        }
        Ok(())
    }

    pub async fn blocking<T, F>(&self, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(Database) -> Result<T> + Send + 'static,
    {
        let permit = self.workers.clone().try_acquire_owned().map_err(|_| {
            CoreError::Validation("The local worker pool is busy. Try again shortly.".into())
        })?;
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            operation(database)
        })
        .await
        .map_err(|error| CoreError::Worker(error.to_string()))?
    }
}

pub fn dialog_path(path: tauri_plugin_dialog::FilePath) -> Result<PathBuf> {
    path.into_path()
        .map_err(|_| CoreError::Validation("Only local filesystem files are supported.".into()))
}

struct ExportLease {
    control: Arc<Mutex<Option<Arc<AtomicBool>>>>,
}
impl Drop for ExportLease {
    fn drop(&mut self) {
        match self.control.lock() {
            Ok(mut active) => {
                *active = None;
            }
            Err(error) => {
                tracing::error!(%error, "Export state unavailable after worker completion")
            }
        }
    }
}

/// Files chosen for export are user authorized; no path is accepted from the WebView.
pub fn validate_export_path(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| CoreError::Validation("Choose an export directory.".into()))?;
    if !parent.is_dir() {
        return Err(CoreError::Validation(
            "The export directory does not exist.".into(),
        ));
    }
    if path.exists() && std::fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(CoreError::Validation(
            "Export destination cannot be a symbolic link.".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn backup_and_restore_require_separate_single_use_grants() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let data = temporary.path().join("data");
        let database = Database::open(data.join("test.db"))?;
        let service = DesktopService::new(database.clone(), data.canonicalize()?);
        async fn finish(service: &DesktopService) -> Result<()> {
            tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    let job = service.database_job()?.expect("Job should exist");
                    if !matches!(job.status.as_str(), "pending" | "running") {
                        assert_eq!(job.status, "completed", "{:?}", job.error);
                        return Ok(());
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            })
            .await
            .expect("Database job timed out")
        }
        assert!(service
            .start_backup(data.join("blocked.ttbackup"), BackupScope::Database)
            .await
            .is_err());
        let path = temporary.path().join("saved.ttbackup");
        service
            .start_backup(path.clone(), BackupScope::Database)
            .await?;
        finish(&service).await?;
        assert!(service
            .start_backup(path.clone(), BackupScope::Database)
            .await
            .is_err());
        let log = service.register_files(vec![path.clone()])?;
        assert!(service
            .start_restore(BackupScope::Database, log[0].id.clone(), true)
            .await
            .is_err());
        let selected = service.select_backup(path.clone(), BackupScope::Database)?;
        assert!(service.resolve_selection(&selected.id).is_err());
        assert!(service
            .start_restore(BackupScope::Database, selected.id.clone(), false)
            .await
            .is_err());
        database.save_settings("later change", &Default::default())?;
        service
            .start_restore(BackupScope::Database, selected.id.clone(), true)
            .await?;
        finish(&service).await?;
        assert_eq!(database.settings()?.analyst, "");
        assert!(service
            .start_restore(BackupScope::Database, selected.id, true)
            .await
            .is_err());
        let changed = service.select_backup(path.clone(), BackupScope::Database)?;
        std::fs::write(path, "changed")?;
        assert!(service
            .start_restore(BackupScope::Database, changed.id, true)
            .await
            .is_err());
        let path = temporary.path().join("all.ttworkspace");
        service
            .start_backup(path.clone(), BackupScope::Workspace)
            .await?;
        finish(&service).await?;
        let grant = service.select_backup(path, BackupScope::Workspace)?;
        assert!(service
            .start_restore(BackupScope::Database, grant.id.clone(), true)
            .await
            .is_err());
        assert!(service
            .start_restore(BackupScope::Workspace, grant.id.clone(), false)
            .await
            .is_err());
        service
            .start_restore(BackupScope::Workspace, grant.id.clone(), true)
            .await?;
        finish(&service).await?;
        assert!(service
            .start_restore(BackupScope::Workspace, grant.id, true)
            .await
            .is_err());
        Ok(())
    }
    #[tokio::test]
    async fn evidence_grants_are_isolated_and_rechecked() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let data = dir.path().join("data");
        let db = Database::open(data.join("test.db"))?;
        let service = DesktopService::new(db.clone(), data);
        let file = dir.path().join("sample.bin");
        std::fs::write(&file, b"synthetic evidence")?;
        let selection = service.select_evidence(file.clone())?;
        assert!(service.selected_file(&selection.id).is_err());
        std::fs::write(&file, b"changed")?;
        let input = threattrace_core::cases::models::EvidenceInput {
            actor: "analyst".into(),
            source: "test".into(),
            description: String::new(),
            investigation_id: None,
        };
        assert!(service
            .acquire_evidence(selection.id.clone(), input.clone())
            .await
            .is_err());
        assert!(service.acquire_evidence(selection.id, input).await.is_err());
        assert_eq!(db.query_evidence(&Default::default())?.total, 0);
        Ok(())
    }

    #[test]
    fn indicator_grants_are_isolated_and_single_use() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let data = dir.path().join("data");
        let db = Database::open(data.join("test.db"))?;
        let service = DesktopService::new(db.clone(), data);
        let path = dir.path().join("sample.json");
        std::fs::write(
            &path,
            r#"[{"kind":"domain","value":"example.test","source":"synthetic","confidence":25,"verdict":"unknown","tags":[],"reputation":"","watchlist":true}]"#,
        )?;
        let (selection, rows) = service.select_indicators(path.clone())?;
        assert_eq!(rows, 1);
        assert!(service.selected_file(&selection.id).is_err());
        assert_eq!(service.import_indicators(&selection.id, false)?, 0);
        assert!(service.import_indicators(&selection.id, true).is_err());
        assert_eq!(db.ioc_overview()?.total, 0);
        let (selection, _) = service.select_indicators(path.clone())?;
        assert_eq!(service.import_indicators(&selection.id, true)?, 1);
        assert!(service.import_indicators(&selection.id, true).is_err());
        assert_eq!(db.ioc_overview()?.watchlist, 1);
        let (selection, _) = service.select_indicators(path.clone())?;
        std::fs::write(path, "[]")?;
        assert!(service.import_indicators(&selection.id, true).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn evtx_drop_grant_rechecks_content_and_never_exposes_paths() -> Result<()> {
        use threattrace_core::models::ImportFormat;
        let dir = tempfile::tempdir()?;
        let data = dir.path().join("data");
        let db = Database::open(data.join("local.db"))?;
        let service = DesktopService::new(db, data.canonicalize()?);
        let path = dir.path().join("renamed.log");
        std::fs::write(&path, include_bytes!("../../test-data/sample-events.evtx"))?;
        let selected = service.register_files(vec![path.clone()])?.remove(0);
        assert_eq!(selected.name, "renamed.log");
        let preview = service
            .preview_import(selected.id.clone(), Default::default())
            .await?;
        assert_eq!(preview.format, ImportFormat::Evtx);
        assert_eq!(preview.records.len(), 5);
        std::fs::write(path, "changed after preview")?;
        assert!(service
            .start_import(selected.id, Default::default())
            .await
            .is_err());
        Ok(())
    }

    #[test]
    fn selections_are_opaque_and_changed_files_are_rejected() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let data = temporary.path().join("data");
        std::fs::create_dir(&data)?;
        let service =
            DesktopService::new(Database::open(data.join("test.db"))?, data.canonicalize()?);
        let input = temporary.path().join("events.jsonl");
        std::fs::write(&input, "{}\n")?;
        let selected = service.register_files(vec![input.clone()])?;
        assert_eq!(selected.len(), 1);
        assert!(!selected[0].id.contains("events"));
        assert!(service.resolve_selection("../../test.db").is_err());
        std::fs::write(input, "{\"changed\":true}\n")?;
        assert!(service.resolve_selection(&selected[0].id).is_err());
        assert!(service
            .register_files(vec![temporary.path().to_path_buf()])
            .is_err());
        assert!(service
            .validate_export_destination(&service.data_directory.join("test.db"))
            .is_err());
        assert!(service
            .validate_export_destination(&temporary.path().join("events.jsonl"))
            .is_err());
        assert!(service
            .validate_export_destination(&temporary.path().join("export.csv"))
            .is_ok());
        Ok(())
    }
}
