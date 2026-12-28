//! Original evidence is read-only; managed copies use UUID names and recorded SHA-256.
use super::{
    models::*,
    repository::{audit, custody_row},
};
use crate::{
    jobs::{BackgroundJob, JobContext, JobService},
    CoreError, Database, Result,
};
use rusqlite::params;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};
#[derive(Clone)]
pub struct EvidenceService {
    db: Database,
    root: PathBuf,
    jobs: JobService,
}
fn validate(input: &EvidenceInput, name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 255
        || input.source.len() > 1024
        || input.description.len() > 32768
        || input.actor.trim().is_empty()
        || input.actor.len() > 256
    {
        return Err(CoreError::Validation("Invalid evidence metadata".into()));
    }
    Ok(())
}
fn validate_actor(actor: &str) -> Result<()> {
    if actor.trim().is_empty() || actor.len() > 256 {
        return Err(CoreError::Validation(
            "An analyst is required for evidence operations.".into(),
        ));
    }
    Ok(())
}
fn publish(file: tempfile::NamedTempFile, destination: &Path) -> Result<()> {
    file.as_file().sync_all()?;
    file.persist_noclobber(destination).map_err(|e| {
        if e.error.kind() == std::io::ErrorKind::AlreadyExists {
            CoreError::Validation(
                "Choose a new filename. Evidence exports never overwrite existing files.".into(),
            )
        } else {
            CoreError::Io(e.error)
        }
    })?;
    Ok(())
}
fn hash_file(
    path: &Path,
    context: Option<&JobContext>,
    output: &mut dyn Write,
) -> Result<(String, u64)> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(CoreError::Validation(
            "Evidence must be a regular file, not a symbolic link".into(),
        ));
    }
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 65536];
    let mut bytes = 0_u64;
    loop {
        if let Some(context) = context {
            context.check()?;
        }
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        output
            .write_all(&buffer[..read])
            .map_err(CoreError::Output)?;
        digest.update(&buffer[..read]);
        bytes += read as u64;
        if bytes.is_multiple_of(4 * 1024 * 1024) {
            if let Some(context) = context {
                context.progress(bytes, metadata.len())?;
            }
        }
    }
    let after = std::fs::symlink_metadata(path)?;
    if bytes != metadata.len()
        || after.len() != bytes
        || after.modified().ok() != metadata.modified().ok()
        || !after.is_file()
        || after.file_type().is_symlink()
    {
        return Err(CoreError::Validation(
            "Managed evidence changed while reading.".into(),
        ));
    }
    if let Some(ctx) = context {
        ctx.progress(bytes, bytes)?;
    }
    Ok((format!("{:x}", digest.finalize()), bytes))
}
/// Existing acquisitions use a flat UUID name. A full restore references a new
/// immutable generation so replacing SQLite is the sole visibility boundary.
pub(crate) fn validate_managed_name(id: &str, filename: &str) -> Result<()> {
    let invalid = || CoreError::Validation("Invalid managed evidence path".into());
    let uuid = uuid::Uuid::parse_str(id).map_err(|_| invalid())?;
    if uuid.to_string() != id {
        return Err(invalid());
    }
    let leaf = if let Some((generation, leaf)) = filename.split_once('/') {
        let suffix = generation.strip_prefix("ws-").ok_or_else(invalid)?;
        if suffix.len() != 24 || !suffix.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(invalid());
        }
        leaf
    } else {
        filename
    };
    if leaf != format!("{id}.bin") {
        return Err(invalid());
    }
    Ok(())
}

fn is_link(m: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    m.file_type().is_symlink()
}

pub(crate) fn check_evidence_directory(root: &Path) -> Result<()> {
    let m = std::fs::symlink_metadata(root)?;
    if !m.is_dir() || is_link(&m) {
        return Err(CoreError::Validation(
            "Evidence storage must be a regular directory.".into(),
        ));
    }
    Ok(())
}

pub(crate) fn evidence_path(root: &Path, id: &str, filename: &str) -> Result<PathBuf> {
    validate_managed_name(id, filename)?;
    check_evidence_directory(root)?;
    if let Some((generation, _)) = filename.split_once('/') {
        check_evidence_directory(&root.join(generation))?;
    }
    let path = root.join(filename);
    let metadata = std::fs::symlink_metadata(&path)?;
    if !metadata.is_file() || is_link(&metadata) {
        return Err(CoreError::Validation(
            "Managed evidence is missing or is not a regular file".into(),
        ));
    }
    Ok(path)
}

impl EvidenceService {
    pub fn new(db: Database, root: PathBuf) -> Self {
        Self {
            jobs: JobService::new(db.clone()),
            db,
            root,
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
            .jobs
            .list(None)?
            .into_iter()
            .filter(|j| {
                matches!(
                    j.kind.as_str(),
                    "evidence" | "integrity" | "evidence_export"
                )
            })
            .collect())
    }
    pub async fn start(
        &self,
        path: PathBuf,
        name: String,
        input: EvidenceInput,
    ) -> Result<BackgroundJob> {
        validate(&input, &name)?;
        let service = self.clone();
        self.jobs
            .start("evidence", name.clone(), 0, move |context| {
                service.import_copy(&path, &name, &input, &context)
            })
            .await
    }
    pub fn import_copy(
        &self,
        path: &Path,
        name: &str,
        input: &EvidenceInput,
        context: &JobContext,
    ) -> Result<String> {
        validate(input, name)?;
        if let Some(id) = &input.investigation_id {
            self.db.investigation(id)?;
        }
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() > i64::MAX as u64
        {
            return Err(CoreError::Validation(
                "Select a regular evidence file".into(),
            ));
        }
        std::fs::create_dir_all(&self.root)?;
        check_evidence_directory(&self.root)?;
        let root = self.root.canonicalize()?;
        let id = uuid::Uuid::new_v4().to_string();
        let managed = format!("{id}.bin");
        let destination = root.join(&managed);
        let mut source = File::open(path)?;
        let mut temporary = tempfile::NamedTempFile::new_in(&root)?;
        let mut buffer = [0_u8; 65536];
        let mut sha = Sha256::new();
        let mut bytes = 0_u64;
        loop {
            context.check()?;
            let read = source.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            temporary.write_all(&buffer[..read])?;
            sha.update(&buffer[..read]);
            bytes += read as u64;
            if bytes.is_multiple_of(4 * 1024 * 1024) {
                context.progress(bytes, metadata.len())?;
            }
        }
        let final_metadata = std::fs::symlink_metadata(path)?;
        if bytes != metadata.len()
            || final_metadata.len() != metadata.len()
            || final_metadata.modified().ok() != metadata.modified().ok()
            || final_metadata.file_type().is_symlink()
        {
            return Err(CoreError::Validation(
                "The original evidence changed while copying; import it again".into(),
            ));
        }
        context.progress(bytes, bytes)?;
        temporary.as_file().sync_all()?;
        let sha256 = format!("{:x}", sha.finalize());
        let now = chrono::Utc::now().timestamp_millis();
        let mut connection = self.db.connect()?;
        let tx = connection.transaction()?;
        tx.execute("INSERT INTO evidence(id,original_filename,size,sha256,managed_filename,imported_at,source,description) VALUES(?,?,?,?,?,?,?,?)",params![id,name,bytes as i64,sha256,managed,now,input.source,input.description])?;
        tx.execute("INSERT INTO evidence_custody(id,evidence_id,timestamp,actor,operation,details) VALUES(?,?,?,?,?,?)",params![uuid::Uuid::new_v4().to_string(),id,now,input.actor,"imported",serde_json::json!({"sha256":sha256,"size":bytes,"source":input.source}).to_string()])?;
        if let Some(case) = &input.investigation_id {
            tx.execute("INSERT INTO investigation_evidence(investigation_id,evidence_id,attached_at) VALUES(?,?,?)",params![case,id,now])?;
            tx.execute(
                "UPDATE investigations SET updated_at=? WHERE id=?",
                params![now, case],
            )?;
            audit(
                &tx,
                "artifact_attached",
                "investigation",
                case,
                serde_json::json!({"actor":input.actor,"kind":"evidence","artifactId":id}),
            )?;
            Database::record_custody(
                &tx,
                &id,
                &input.actor,
                "attached_to_investigation",
                serde_json::json!({"investigationId":case}),
            )?;
        }
        audit(
            &tx,
            "evidence_imported",
            "evidence",
            &id,
            serde_json::json!({"actor":input.actor,"sha256":sha256,"size":bytes}),
        )?;
        context.check()?;
        temporary
            .persist_noclobber(&destination)
            .map_err(|e| CoreError::Io(e.error))?;
        if let Err(error) = tx.commit() {
            std::fs::remove_file(&destination)?;
            return Err(error.into());
        }
        self.db.invalidate()?;
        Ok(id)
    }
    fn managed_path(&self, id: &str) -> Result<PathBuf> {
        uuid::Uuid::parse_str(id)
            .map_err(|_| CoreError::Validation("Invalid evidence identifier".into()))?;
        let connection = self.db.connect()?;
        let filename: String = connection.query_row(
            "SELECT managed_filename FROM evidence WHERE id=?",
            [id],
            |r| r.get(0),
        )?;
        evidence_path(&self.root, id, &filename)
    }
    pub(super) fn verify_with(
        &self,
        id: &str,
        actor: &str,
        context: Option<&JobContext>,
        output: &mut dyn Write,
    ) -> Result<IntegrityResult> {
        validate_actor(actor)?;
        let evidence = self.db.evidence_record(id)?;
        let result = self
            .managed_path(id)
            .and_then(|path| hash_file(&path, context, output));
        let (sha, size) = match result {
            Ok(data) => data,
            // Destination or progress failures say nothing about the source bytes.
            Err(error @ CoreError::Output(_)) => {
                self.db.evidence_custody(
                    id,
                    actor,
                    "verified_copy_write_failed",
                    serde_json::json!({}),
                )?;
                return Err(error);
            }
            Err(error @ (CoreError::Cancelled | CoreError::Database(_) | CoreError::Worker(_))) => {
                return Err(error)
            }
            Err(error) => {
                let missing =
                    matches!(&error,CoreError::Io(e) if e.kind()==std::io::ErrorKind::NotFound);
                self.record_check(
                    id,
                    actor,
                    None,
                    if missing {
                        "integrity_missing"
                    } else {
                        "integrity_unverifiable"
                    },
                )?;
                return Err(CoreError::Validation(if missing{"Managed evidence is missing."}else{"Evidence could not be verified. Check file access, storage and whether the file changed."}.into()));
            }
        };
        let valid = sha == evidence.sha256 && size == evidence.size;
        let result = IntegrityResult {
            evidence_id: id.into(),
            expected_sha256: evidence.sha256,
            actual_sha256: sha,
            expected_size: evidence.size,
            actual_size: size,
            valid,
            checked_at: chrono::Utc::now().timestamp_millis(),
        };
        self.record_check(
            id,
            actor,
            Some(&result),
            if valid {
                "integrity_verified"
            } else {
                "integrity_mismatch"
            },
        )?;
        Ok(result)
    }

    fn record_check(
        &self,
        id: &str,
        actor: &str,
        result: Option<&IntegrityResult>,
        operation: &str,
    ) -> Result<()> {
        let mut conn = self.db.connect()?;
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE evidence SET last_verified_at=?,integrity=? WHERE id=?",
            params![result.map(|r| r.checked_at), result.map(|r| r.valid), id],
        )?;
        Database::record_custody(&tx, id, actor, operation, serde_json::to_value(result)?)?;
        tx.commit()?;
        Ok(())
    }
    pub fn inspect(&self, id: &str, actor: &str) -> Result<EvidenceInspection> {
        let detail = self.db.evidence_detail(id, actor)?;
        let availability = match self
            .managed_path(id)
            .and_then(|p| Ok(std::fs::metadata(p)?.len()))
        {
            Ok(size) if size == detail.evidence.size => "available",
            Ok(_) => "size_changed",
            Err(CoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => "missing",
            Err(CoreError::Io(_) | CoreError::Validation(_)) => "unverifiable",
            Err(e) => return Err(e),
        };
        let conn = self.db.connect()?;
        let mut stmt=conn.prepare("SELECT investigation_id FROM investigation_evidence WHERE evidence_id=? ORDER BY attached_at DESC LIMIT 100")?;
        let cases = stmt
            .query_map([id], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(EvidenceInspection {
            detail,
            availability: availability.to_string(),
            cases,
        })
    }
    pub async fn start_export(
        &self,
        id: String,
        actor: String,
        destination: PathBuf,
        manifest: bool,
    ) -> Result<BackgroundJob> {
        validate_actor(&actor)?;
        let service = self.clone();
        self.jobs
            .start(
                "evidence_export",
                if manifest {
                    "Export custody manifest"
                } else {
                    "Export verified evidence"
                }
                .into(),
                0,
                move |ctx| {
                    if manifest {
                        service.write_manifest(&id, &actor, &destination, Some(&ctx))?;
                    } else {
                        service.export_verified(&id, &actor, &destination, &ctx)?;
                    }
                    Ok(id)
                },
            )
            .await
    }
    pub fn export_verified(
        &self,
        id: &str,
        actor: &str,
        destination: &Path,
        ctx: &JobContext,
    ) -> Result<()> {
        validate_actor(actor)?;
        if destination.try_exists()? {
            return Err(CoreError::Validation(
                "Choose a new evidence export filename.".into(),
            ));
        }
        let mut out = tempfile::NamedTempFile::new_in(
            destination
                .parent()
                .ok_or_else(|| CoreError::Validation("Choose a directory.".into()))?,
        )?;
        let result = self.verify_with(id, actor, Some(ctx), &mut out)?;
        if !result.valid {
            return Err(CoreError::Validation(
                "Integrity mismatch. No copy was exported.".into(),
            ));
        }
        ctx.check()?;
        publish(out, destination)?;
        self.db.evidence_custody(
            id,
            actor,
            "verified_copy_exported",
            serde_json::json!({"sha256":result.actual_sha256,"size":result.actual_size}),
        )
    }
    pub fn verify(&self, id: &str, actor: &str) -> Result<IntegrityResult> {
        self.verify_with(id, actor, None, &mut std::io::sink())
    }
    pub async fn start_verify(&self, id: String, actor: String) -> Result<BackgroundJob> {
        let service = self.clone();
        self.jobs
            .start(
                "integrity",
                format!("Verify evidence {id}"),
                0,
                move |context| {
                    Ok(serde_json::to_string(&service.verify_with(
                        &id,
                        &actor,
                        Some(&context),
                        &mut std::io::sink(),
                    )?)?)
                },
            )
            .await
    }
    pub fn manifest(&self, id: &str, actor: &str) -> Result<EvidenceManifest> {
        self.db
            .evidence_custody(id, actor, "manifest_prepared", serde_json::json!({}))?;
        let evidence = self.db.evidence_detail(id, actor)?;
        Ok(EvidenceManifest{version:1,exported_at:chrono::Utc::now().timestamp_millis(),evidence,limitations:vec!["A manifest does not make storage tamper-proof. Original evidence was not modified.".into(),"Metadata preview contains at most100 custody records; full manifest export streams all custody entries.".into()]})
    }
    pub fn export_manifest(&self, id: &str, actor: &str, destination: &Path) -> Result<u64> {
        self.write_manifest(id, actor, destination, None)
    }
    fn write_manifest(
        &self,
        id: &str,
        actor: &str,
        destination: &Path,
        context: Option<&JobContext>,
    ) -> Result<u64> {
        validate_actor(actor)?;
        let evidence = self.db.evidence_record(id)?;
        let parent = destination
            .parent()
            .ok_or_else(|| CoreError::Validation("Choose an export directory".into()))?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        let header=serde_json::json!({"version":1,"exportedAt":chrono::Utc::now().timestamp_millis(),"evidence":evidence,"limitations":["Custody describes recorded application operations; operating-system tamper resistance is not claimed."]}).to_string();
        file.write_all(header.trim_end_matches('}').as_bytes())?;
        file.write_all(b",\"custody\":[")?;
        let connection = self.db.connect()?;
        let tx = connection.unchecked_transaction()?;
        let mut stmt=tx.prepare("SELECT id,evidence_id,timestamp,actor,operation,details FROM evidence_custody WHERE evidence_id=? ORDER BY timestamp,id")?;
        let mut count = 0_u64;
        for entry in stmt.query_map([id], custody_row)? {
            if let Some(ctx) = context {
                ctx.check()?;
            }
            if count > 0 {
                file.write_all(b",")?;
            }
            serde_json::to_writer(&mut file, &entry?)?;
            count += 1;
        }
        file.write_all(b"]}")?;
        file.as_file().sync_all()?;
        drop(stmt);
        tx.commit()?;
        if let Some(ctx) = context {
            ctx.check()?;
        }
        publish(file, destination)?;
        self.db.evidence_custody(
            id,
            actor,
            "manifest_exported",
            serde_json::json!({"records":count}),
        )?;
        Ok(count)
    }
}
