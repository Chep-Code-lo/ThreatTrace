//! Bounded, read-only ingestion of untrusted local log files.
mod normalize;
pub(crate) mod reader;
mod xml;

use crate::{models::*, CoreError, Database, Result};
use chrono::Utc;
use reader::{detect_format, walk_records, RawRecord};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;

/// A single logical record is capped; larger files are streamed without a file-size cap.
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;
const MAX_PREVIEW_RECORDS: usize = 5;
const MAX_PREVIEW_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct ImportService {
    database: Database,
    active: Arc<Mutex<HashMap<String, CancellationToken>>>,
    workers: Arc<Semaphore>,
}

impl ImportService {
    pub fn new(database: Database) -> Self {
        Self {
            database,
            active: Arc::new(Mutex::new(HashMap::new())),
            workers: Arc::new(Semaphore::new(2)),
        }
    }

    /// Start a background import. Only two jobs can be active; callers can retry later.
    pub async fn start(
        &self,
        path: PathBuf,
        name: String,
        options: ImportOptions,
    ) -> Result<ImportJob> {
        validate_options(&options)?;
        validate_name(&name)?;
        let permit = self.workers.clone().try_acquire_owned().map_err(|_| {
            CoreError::Validation("Two imports are already active. Wait for one to finish.".into())
        })?;
        let options_for_check = options.clone();
        let path_for_check = path.clone();
        let (total_bytes, format) = tokio::task::spawn_blocking(move || {
            validate_file(&path_for_check)?;
            let total_bytes = std::fs::metadata(&path_for_check)?.len();
            let format = match options_for_check.format {
                Some(format) => format,
                None => detect_format(&path_for_check)?,
            };
            Ok::<_, CoreError>((total_bytes, format))
        })
        .await
        .map_err(|e| CoreError::Worker(e.to_string()))??;
        let job = ImportJob {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            format,
            status: ImportStatus::Pending,
            processed: 0,
            imported: 0,
            duplicates: 0,
            failed: 0,
            bytes_read: 0,
            total_bytes,
            started_at: Utc::now().timestamp_millis(),
            finished_at: None,
            error: None,
        };
        let database = self.database.clone();
        let job_to_create = job.clone();
        tokio::task::spawn_blocking(move || database.create_import_job(&job_to_create))
            .await
            .map_err(|e| CoreError::Worker(e.to_string()))??;
        let cancellation = CancellationToken::new();
        self.active
            .lock()
            .map_err(|_| CoreError::Worker("Import registry unavailable".into()))?
            .insert(job.id.clone(), cancellation.clone());
        let service = self.clone();
        let job_to_run = job.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let id = job_to_run.id.clone();
            service.run(path, options, job_to_run, cancellation).await;
            match service.active.lock() {
                Ok(mut active) => {
                    active.remove(&id);
                }
                Err(error) => tracing::error!(%error, "import registry poisoned"),
            }
        });
        Ok(job)
    }

    /// Cooperatively cancel parsing. Already committed records are retained.
    pub fn cancel(&self, job_id: &str) -> Result<()> {
        let active = self
            .active
            .lock()
            .map_err(|_| CoreError::Worker("Import registry unavailable".into()))?;
        let token = active
            .get(job_id)
            .ok_or_else(|| CoreError::NotFound("No active import with this identifier".into()))?;
        token.cancel();
        Ok(())
    }

    async fn run(
        &self,
        path: PathBuf,
        options: ImportOptions,
        initial_job: ImportJob,
        token: CancellationToken,
    ) {
        let (sender, receiver) = mpsc::channel::<Batch>(2);
        let format = initial_job.format;
        let source = initial_job.name.clone();
        let mapping = options.mapping.clone();
        let batch_size = options.batch_size;
        let parsing_token = token.clone();
        let parser = tokio::task::spawn_blocking(move || {
            let mut batch = Batch::default();
            let result = walk_records(&path, format, &parsing_token, |record| {
                batch.bytes_read = record.bytes_read;
                batch.processed += 1;
                match normalize_record(record, &source, &mapping, format) {
                    Ok(event) => {
                        batch.memory_bytes += event.raw.len() * 3;
                        batch.events.push(event);
                    }
                    Err(error) => batch.errors.push(error),
                }
                if batch.processed as usize >= batch_size || batch.memory_bytes >= MAX_BATCH_BYTES {
                    sender
                        .blocking_send(std::mem::take(&mut batch))
                        .map_err(|_| CoreError::Worker("Import writer stopped".into()))?;
                }
                Ok(true)
            });
            if batch.processed > 0 {
                sender
                    .blocking_send(batch)
                    .map_err(|_| CoreError::Worker("Import writer stopped".into()))?;
            }
            result
        });
        let database = self.database.clone();
        let writer_job = initial_job.clone();
        let deduplicate = options.deduplicate;
        let writer = tokio::task::spawn_blocking(move || {
            consume_batches(database, writer_job, receiver, deduplicate)
        });
        let parser_result = parser
            .await
            .map_err(|e| CoreError::Worker(e.to_string()))
            .and_then(|result| result);
        let writer_result = writer.await;
        let (mut job, failure) = match writer_result {
            Ok(WriterOutcome { job, error }) => (job, error.or_else(|| parser_result.err())),
            Err(error) => {
                let database = self.database.clone();
                let job_id = initial_job.id.clone();
                let saved =
                    tokio::task::spawn_blocking(move || database.get_import_job(&job_id)).await;
                let job = match saved {
                    Ok(Ok(job)) => job,
                    _ => initial_job,
                };
                (job, Some(CoreError::Worker(error.to_string())))
            }
        };
        job.finished_at = Some(Utc::now().timestamp_millis());
        if token.is_cancelled()
            && failure
                .as_ref()
                .is_none_or(|error| matches!(error, CoreError::Cancelled))
        {
            job.status = ImportStatus::Cancelled;
        } else if let Some(error) = failure {
            tracing::error!(job_id = %job.id, error = ?error, "import failed");
            job.status = ImportStatus::Failed;
            job.error = Some(safe_job_error(&error));
        } else {
            job.bytes_read = job.total_bytes;
            job.status = if job.failed > 0 {
                ImportStatus::CompletedWithErrors
            } else {
                ImportStatus::Completed
            };
        }
        let database = self.database.clone();
        let id = job.id.clone();
        match tokio::task::spawn_blocking(move || database.update_import_job(&job)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::error!(job_id = %id, error = ?error, "failed to persist final import status")
            }
            Err(error) => {
                tracing::error!(job_id = %id, %error, "failed to join final import status worker")
            }
        }
    }
}

#[derive(Default)]
struct Batch {
    events: Vec<NewEvent>,
    errors: Vec<ImportRecordError>,
    processed: u64,
    bytes_read: u64,
    memory_bytes: usize,
}

struct WriterOutcome {
    job: ImportJob,
    error: Option<CoreError>,
}

fn consume_batches(
    database: Database,
    mut job: ImportJob,
    mut receiver: mpsc::Receiver<Batch>,
    deduplicate: bool,
) -> WriterOutcome {
    job.status = ImportStatus::Running;
    if let Err(error) = database.update_import_job(&job) {
        return WriterOutcome {
            job,
            error: Some(error),
        };
    }
    while let Some(batch) = receiver.blocking_recv() {
        let inserted = match database.commit_import_batch(
            &mut job,
            &batch.events,
            &batch.errors,
            batch.bytes_read,
            deduplicate,
        ) {
            Ok(inserted) => inserted,
            Err(error) => {
                return WriterOutcome {
                    job,
                    error: Some(error),
                }
            }
        };
        if let Err(error) = database.analyze_event_ids(&inserted.inserted_ids) {
            return WriterOutcome {
                job,
                error: Some(error),
            };
        }
    }
    WriterOutcome { job, error: None }
}

fn normalize_record(
    record: RawRecord,
    source: &str,
    mapping: &FieldMapping,
    format: ImportFormat,
) -> std::result::Result<NewEvent, ImportRecordError> {
    let number = record.record_number;
    let raw = record.raw;
    let result = match record.error {
        Some(message) => Err(CoreError::Validation(message)),
        None => normalize::normalize(&raw, number, source, mapping, format, record.fields),
    };
    result.map_err(|error| ImportRecordError {
        record_number: number,
        message: match error {
            CoreError::Validation(message) => message,
            CoreError::Json(error) => format!("Invalid JSON: {error}"),
            CoreError::Csv(error) => format!("Invalid CSV: {error}"),
            _ => "Record could not be parsed".into(),
        },
        raw_excerpt: truncate_utf8(&raw, 1024).to_owned(),
    })
}

/// Preview at most five logical records and at most 64 KiB of returned raw data.
pub fn preview(path: &Path, options: &ImportOptions) -> Result<ImportPreview> {
    validate_options(options)?;
    validate_file(path)?;
    let format = match options.format {
        Some(format) => format,
        None => detect_format(path)?,
    };
    let source = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("selected file");
    let token = CancellationToken::new();
    let mut records = Vec::new();
    let mut errors = Vec::new();
    let mut fields = std::collections::BTreeSet::new();
    let mut bytes = 0;
    let mut seen = 0;
    let result = walk_records(path, format, &token, |record| {
        seen += 1;
        match normalize_record(record, source, &options.mapping, format) {
            Ok(event) => {
                if let Some(object) = event.fields.as_object() {
                    fields.extend(
                        object
                            .keys()
                            .filter(|name| name.len() <= 128 && !name.chars().any(char::is_control))
                            .cloned(),
                    );
                }
                let encoded_size = serde_json::to_vec(&event.fields)?.len();
                if encoded_size <= MAX_PREVIEW_BYTES.saturating_sub(bytes) {
                    bytes += encoded_size;
                    records.push(event.fields);
                } else {
                    errors.push("A preview record exceeds the 64 KiB preview limit; its complete raw data is retained during import.".into());
                }
            }
            Err(error) => errors.push(format!("Record {}: {}", error.record_number, error.message)),
        }
        Ok(seen < MAX_PREVIEW_RECORDS)
    });
    if let Err(error) = result {
        errors.push(safe_job_error(&error));
    }
    let fields: Vec<String> = fields.into_iter().take(256).collect();
    let mapping = normalize::suggest_mapping(&fields, &options.mapping);
    Ok(ImportPreview {
        format,
        fields,
        records,
        errors,
        mapping,
    })
}

fn validate_options(options: &ImportOptions) -> Result<()> {
    if !(1..=1000).contains(&options.batch_size) {
        return Err(CoreError::Validation(
            "Batch size must be between 1 and 1000".into(),
        ));
    }
    let mapping = &options.mapping;
    for field in [
        &mapping.timestamp,
        &mapping.severity,
        &mapping.source,
        &mapping.event_type,
        &mapping.host,
        &mapping.user,
        &mapping.source_ip,
        &mapping.destination_ip,
        &mapping.message,
    ]
    .into_iter()
    .flatten()
    {
        if field.is_empty() || field.len() > 128 || field.chars().any(char::is_control) {
            return Err(CoreError::Validation(
                "Field mapping names must contain 1–128 printable bytes".into(),
            ));
        }
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 255 || name.chars().any(char::is_control) {
        return Err(CoreError::Validation(
            "Source name must contain 1–255 printable bytes".into(),
        ));
    }
    Ok(())
}

fn validate_file(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(CoreError::Validation(
            "Select a regular log file; directories and symbolic links are not supported".into(),
        ));
    }
    Ok(())
}

fn safe_job_error(error: &CoreError) -> String {
    match error {
        CoreError::Validation(message) => message.clone(),
        CoreError::Cancelled => "Import cancelled".into(),
        CoreError::Io(_) => "The selected file could not be read completely".into(),
        CoreError::Database(_) => "The local database could not store the import".into(),
        CoreError::Json(error) => format!("Invalid JSON: {error}"),
        CoreError::Csv(_) => "The file contains invalid CSV".into(),
        _ => "A background import worker stopped unexpectedly".into(),
    }
}

pub(crate) fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
    let mut end = value.len().min(max_bytes);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

#[cfg(test)]
mod tests;
