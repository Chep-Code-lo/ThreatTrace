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
fn hash_file(path: &Path, context: Option<&JobContext>) -> Result<(String, u64)> {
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
        digest.update(&buffer[..read]);
        bytes += read as u64;
        if bytes.is_multiple_of(4 * 1024 * 1024) {
            if let Some(context) = context {
                context.progress(bytes, metadata.len())?;
            }
        }
    }
    Ok((format!("{:x}", digest.finalize()), bytes))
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
            .db
            .list_jobs(None)?
            .into_iter()
            .filter(|j| matches!(j.kind.as_str(), "evidence" | "integrity"))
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
        if std::fs::symlink_metadata(&self.root)?
            .file_type()
            .is_symlink()
        {
            return Err(CoreError::Validation(
                "Evidence storage cannot be a symbolic link".into(),
            ));
        }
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
        temporary
            .persist_noclobber(&destination)
            .map_err(|e| CoreError::Io(e.error))?;
        let now = chrono::Utc::now().timestamp_millis();
        let mut connection = self.db.connect()?;
        let tx = connection.transaction()?;
        let outcome = (|| {
            tx.execute("INSERT INTO evidence(id,original_filename,size,sha256,managed_filename,imported_at,source,description) VALUES(?,?,?,?,?,?,?,?)",params![id,name,bytes as i64,sha256,managed,now,input.source,input.description])?;
            tx.execute("INSERT INTO evidence_custody(id,evidence_id,timestamp,actor,operation,details) VALUES(?,?,?,?,?,?)",params![uuid::Uuid::new_v4().to_string(),id,now,input.actor,"imported",serde_json::json!({"sha256":sha256,"size":bytes,"source":input.source}).to_string()])?;
            if let Some(case) = &input.investigation_id {
                tx.execute("INSERT INTO investigation_evidence(investigation_id,evidence_id,attached_at) VALUES(?,?,?)",params![case,id,now])?;
            }
            audit(
                &tx,
                "evidence_imported",
                "evidence",
                &id,
                serde_json::json!({"actor":input.actor,"sha256":sha256,"size":bytes}),
            )?;
            Ok::<_, CoreError>(())
        })();
        if let Err(error) = outcome {
            drop(tx);
            std::fs::remove_file(&destination)?;
            return Err(error);
        }
        tx.commit()?;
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
        if filename != format!("{id}.bin") {
            return Err(CoreError::Validation(
                "Invalid managed evidence path".into(),
            ));
        }
        let root = self.root.canonicalize()?;
        let path = root.join(filename);
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(CoreError::Validation(
                "Managed evidence is missing or is not a regular file".into(),
            ));
        }
        Ok(path)
    }
    fn verify_with(
        &self,
        id: &str,
        actor: &str,
        context: Option<&JobContext>,
    ) -> Result<IntegrityResult> {
        let evidence = self.db.evidence_record(id)?;
        let path = self.managed_path(id)?;
        let (sha, size) = hash_file(&path, context)?;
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
        self.db.connect()?.execute(
            "UPDATE evidence SET last_verified_at=?,integrity=? WHERE id=?",
            params![result.checked_at, result.valid, id],
        )?;
        self.db.evidence_custody(
            id,
            actor,
            if valid {
                "integrity_verified"
            } else {
                "integrity_mismatch"
            },
            serde_json::to_value(&result)?,
        )?;
        Ok(result)
    }
    pub fn verify(&self, id: &str, actor: &str) -> Result<IntegrityResult> {
        self.verify_with(id, actor, None)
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
        self.db
            .evidence_custody(id, actor, "manifest_exported", serde_json::json!({}))?;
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
        file.persist(destination)
            .map_err(|e| CoreError::Io(e.error))?;
        Ok(count)
    }
}
