//! Full workspace snapshots and atomic publication.
//! TTWORK01 uses a length-delimited JSON manifest, SQLite and its SHA-256,
//! followed by the exact evidence inventory in UUID order. No arbitrary names,
//! compression, link entries or paths from the stream are used for extraction.
use super::{
    audit, cancellable_sql, require_idle, validate_header, validation, Database, JobContext,
    SCHEMA_VERSION,
};
use crate::{
    cases::{check_evidence_directory, evidence_path, validate_managed_name},
    CoreError, Result,
};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};
use tempfile::{Builder, NamedTempFile};

const MAGIC: &[u8; 8] = b"TTWORK01";
const MAX_MANIFEST: usize = 1024;
const PATH_BYTES: usize = 49;
const INVALID: &str = "Invalid or damaged full workspace backup. No workspace data was replaced.";
const BAD_EVIDENCE: &str =
    "Managed evidence is missing, unreadable or changed. Verify it before backing up.";
const MARGIN: u64 = 8 * 1024 * 1024;
fn invalid() -> CoreError {
    validation(INVALID)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Manifest {
    version: u32,
    schema_version: u32,
    encrypted: bool,
    database_bytes: u64,
    evidence_count: u64,
    evidence_bytes: u64,
    digest: String,
}

fn sizes(db: &mut Connection, context: &JobContext) -> Result<(u64, u64)> {
    // Validate lengths in SQLite before fetching strings from an untrusted snapshot.
    let (count, bytes, bad): (i64, i64, bool) = cancellable_sql(db, context, |db| {
        db.query_row(
        "SELECT count(*),coalesce(sum(size),0),coalesce(max(
        typeof(id)<>'text' OR length(CAST(id AS BLOB))<>36 OR
        typeof(managed_filename)<>'text' OR length(CAST(managed_filename AS BLOB)) NOT IN (40,68)
        OR typeof(size)<>'integer' OR size<0 OR typeof(sha256)<>'text' OR length(CAST(sha256 AS BLOB))<>64),0) FROM evidence",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    })?;
    if bad || bytes < 0 {
        return Err(invalid());
    }
    Ok((count as u64, bytes as u64))
}

fn required(parts: &[u64]) -> Result<u64> {
    parts
        .iter()
        .try_fold(0u64, |sum, part| sum.checked_add(*part).ok_or_else(invalid))
}
fn check_space(available: u64, needed: u64) -> Result<()> {
    if available < required(&[needed, MARGIN])? {
        return Err(validation(
            "Insufficient free disk space to stage this workspace safely.",
        ));
    }
    Ok(())
}
fn free_space(dir: &Path) -> Result<u64> {
    fs2::available_space(dir)
        .map_err(|_| validation("Cannot determine available disk space for this operation."))
}
impl Manifest {
    fn length(&self, json_len: usize) -> Result<u64> {
        let names = self
            .evidence_count
            .checked_mul(PATH_BYTES as u64)
            .ok_or_else(invalid)?;
        required(&[
            12,
            json_len as u64,
            32,
            self.database_bytes,
            names,
            self.evidence_bytes,
        ])
    }
    fn read(file: &mut File) -> Result<(Self, Vec<u8>)> {
        let mut prefix = [0u8; 12];
        file.read_exact(&mut prefix).map_err(|_| invalid())?;
        if &prefix[..8] != MAGIC {
            return Err(invalid());
        }
        let length = u32::from_le_bytes(prefix[8..].try_into().map_err(|_| invalid())?) as usize;
        if !(1..=MAX_MANIFEST).contains(&length) {
            return Err(invalid());
        }
        let mut json = vec![0; length];
        file.read_exact(&mut json).map_err(|_| invalid())?;
        let manifest: Self = serde_json::from_slice(&json).map_err(|_| invalid())?;
        if manifest.version != 1
            || manifest.schema_version != SCHEMA_VERSION
            || manifest.encrypted
            || manifest.database_bytes < 512
            || manifest.digest != "SHA-256"
            || manifest.length(length)? != file.metadata()?.len()
        {
            return Err(invalid());
        }
        Ok((manifest, json))
    }
}

struct Transfer<'a> {
    context: &'a JobContext,
    buffer: Vec<u8>,
    total: u64,
    done: u64,
    backup: bool,
}
impl<'a> Transfer<'a> {
    fn new(context: &'a JobContext, manifest: &Manifest, backup: bool) -> Result<Self> {
        Ok(Self {
            context,
            buffer: vec![0; 256 * 1024],
            total: required(&[
                manifest.database_bytes,
                manifest.evidence_bytes,
                if backup { 0 } else { manifest.evidence_bytes },
            ])?,
            done: 0,
            backup,
        })
    }
    fn copy(
        &mut self,
        source: &mut File,
        out: &mut impl Write,
        size: u64,
        mut hash: Sha256,
    ) -> Result<[u8; 32]> {
        self.context.check()?;
        let mut left = size;
        while left > 0 {
            self.context.check()?;
            let n = left.min(self.buffer.len() as u64) as usize;
            let data = &mut self.buffer[..n];
            source.read_exact(data).map_err(|_| {
                if self.backup {
                    validation(BAD_EVIDENCE)
                } else {
                    invalid()
                }
            })?;
            hash.update(&*data);
            out.write_all(data).map_err(CoreError::Output)?;
            self.done += n as u64;
            left -= n as u64;
            let (base, weight) = if self.backup { (20, 79) } else { (0, 80) };
            let percent = (u128::from(self.done) * weight / u128::from(self.total)) as u64;
            self.context.progress_memory(base + percent, 100)?;
        }
        Ok(hash.finalize().into())
    }
}

struct Entry {
    id: String,
    filename: String,
    size: u64,
    hash: String,
}
impl Entry {
    fn archive_name(&self) -> String {
        format!("evidence/{}.bin", self.id)
    }
    fn matches(&self, digest: [u8; 32]) -> bool {
        format!("{:x}", sha2::digest::Output::<Sha256>::from(digest)) == self.hash
    }
}

fn visit_entries(
    db: &Connection,
    context: &JobContext,
    mut visit: impl FnMut(Entry) -> Result<()>,
) -> Result<()> {
    let mut statement =
        db.prepare("SELECT id,managed_filename,size,sha256 FROM evidence ORDER BY id")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        context.check()?;
        let entry = Entry {
            id: row.get(0)?,
            filename: row.get(1)?,
            size: row.get::<_, i64>(2)?.try_into().map_err(|_| invalid())?,
            hash: row.get(3)?,
        };
        validate_managed_name(&entry.id, &entry.filename)?;
        if !entry.hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        visit(entry)?;
    }
    Ok(())
}

// Reopen each synced copy after the last entry was extracted. A digest of
// the input stream alone cannot attest to the bytes in the staged files.
fn verify_generation(
    db: &Connection,
    generation: &Path,
    transfer: &mut Transfer<'_>,
) -> Result<()> {
    let changed = || validation("Staged evidence is missing or failed SHA-256 verification.");
    visit_entries(db, transfer.context, |entry| {
        let name = format!("{}.bin", entry.id);
        let path = evidence_path(generation, &entry.id, &name).map_err(|_| changed())?;
        let mut source = File::open(&path).map_err(|_| changed())?;
        let before = source.metadata()?;
        if before.len() != entry.size {
            return Err(changed());
        }
        let digest = transfer.copy(&mut source, &mut std::io::sink(), entry.size, Sha256::new())?;
        if !entry.matches(digest) || !stable(&before, &path, &source)? {
            return Err(changed());
        }
        Ok(())
    })
}

fn start_digest(json: &[u8]) -> Sha256 {
    let mut hash = Sha256::new();
    hash.update(MAGIC);
    hash.update((json.len() as u32).to_le_bytes());
    hash.update(json);
    hash
}
fn stable(before: &fs::Metadata, path: &Path, file: &File) -> Result<bool> {
    for m in [fs::symlink_metadata(path)?, file.metadata()?] {
        if !m.is_file() || m.len() != before.len() || m.modified()? != before.modified()? {
            return Ok(false);
        }
    }
    Ok(true)
}

impl Database {
    /// The sealed SQLite copy defines the membership of this backup. A later
    /// acquisition is excluded. A missing or altered member fails the whole job.
    pub fn backup_workspace(&self, destination: &Path, context: &JobContext) -> Result<()> {
        context.check()?;
        let root = self.path.parent().ok_or_else(invalid)?;
        let parent = destination.parent().ok_or_else(invalid)?;
        if destination.try_exists()? {
            return Err(validation("Choose a new workspace backup filename."));
        }
        let id = context.id()?;
        {
            let live = self.connect()?;
            require_idle(&live, &id)?;
            let db_size: u64 = live
                .query_row(
                    "SELECT page_count*page_size FROM pragma_page_count,pragma_page_size",
                    [],
                    |r| r.get::<_, i64>(0),
                )?
                .try_into()
                .map_err(|_| invalid())?;
            check_space(free_space(root)?, db_size)?;
        }
        let stage = tempfile::tempdir_in(root)?;
        let db_path = stage.path().join("snapshot.db");
        self.snapshot_to(&db_path, context, "workspace_backup")?;
        let mut db = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let (evidence_count, evidence_bytes) = sizes(&mut db, context)?;
        let mut data = File::open(&db_path)?;
        let manifest = Manifest {
            version: 1,
            schema_version: SCHEMA_VERSION,
            encrypted: false,
            database_bytes: data.metadata()?.len(),
            evidence_count,
            evidence_bytes,
            digest: "SHA-256".into(),
        };
        let json = serde_json::to_vec(&manifest)?;
        let expected = manifest.length(json.len())?;
        check_space(free_space(parent)?, expected)?;
        let mut temporary = NamedTempFile::new_in(parent)?;
        let out = temporary.as_file_mut();
        out.write_all(MAGIC)?;
        out.write_all(&(json.len() as u32).to_le_bytes())?;
        out.write_all(&json)?;
        let mut stream = Transfer::new(context, &manifest, true)?;
        let digest = stream.copy(&mut data, out, manifest.database_bytes, start_digest(&json))?;
        out.write_all(&digest)?;
        let evidence = root.join("evidence");
        visit_entries(&db, context, |entry| {
            let path = evidence_path(&evidence, &entry.id, &entry.filename)
                .map_err(|_| validation(BAD_EVIDENCE))?;
            let mut source = File::open(&path).map_err(|_| validation(BAD_EVIDENCE))?;
            let before = source.metadata()?;
            if before.len() != entry.size {
                return Err(validation(BAD_EVIDENCE));
            }
            out.write_all(entry.archive_name().as_bytes())
                .map_err(CoreError::Output)?;
            let hash = stream.copy(&mut source, out, entry.size, Sha256::new())?;
            if !entry.matches(hash) || !stable(&before, &path, &source)? {
                return Err(validation(BAD_EVIDENCE));
            }
            Ok(())
        })?;
        out.sync_all().map_err(CoreError::Output)?;
        if out.metadata()?.len() != expected {
            return Err(invalid());
        }
        context.check()?;
        temporary
            .persist_noclobber(destination)
            .map_err(|e| CoreError::Output(e.error))?;
        let connection = self.connect()?;
        audit(&connection, "workspace_backup", &id).map_err(|_| {
            validation("Workspace backup saved, but the audit entry could not be recorded.")
        })?;
        Ok(())
    }
}

impl Database {
    pub fn restore_workspace(&self, path: &Path, context: &JobContext) -> Result<()> {
        self.restore_workspace_with_space(path, context, free_space)
    }

    fn restore_workspace_with_space(
        &self,
        path: &Path,
        context: &JobContext,
        available: impl Fn(&Path) -> Result<u64>,
    ) -> Result<()> {
        context.check()?;
        let id = context.id()?;
        {
            let live = self.connect()?;
            require_idle(&live, &id)?;
        }
        let root = self.path.parent().ok_or_else(invalid)?;
        let before = fs::symlink_metadata(path)?;
        if !before.is_file() {
            return Err(invalid());
        }
        let mut input = File::open(path)?;
        let (manifest, json) = Manifest::read(&mut input)?;
        // Allow for staging, the live WAL and database growth at checkpoint.
        check_space(
            available(root)?,
            required(&[
                manifest.database_bytes,
                manifest.database_bytes,
                manifest.database_bytes,
                manifest.evidence_bytes,
            ])?,
        )?;
        let stage = tempfile::tempdir_in(root)?;
        let db_path = stage.path().join("snapshot.db");
        let mut transfer = Transfer::new(context, &manifest, false)?;
        {
            let mut output = File::create_new(&db_path)?;
            let actual = transfer.copy(
                &mut input,
                &mut output,
                manifest.database_bytes,
                start_digest(&json),
            )?;
            let mut expected = [0; 32];
            input.read_exact(&mut expected).map_err(|_| invalid())?;
            if actual != expected {
                return Err(invalid());
            }
            output.sync_all().map_err(CoreError::Output)?;
        }
        let mut header = [0; 100];
        File::open(&db_path)?.read_exact(&mut header)?;
        validate_header(&header, manifest.database_bytes)?;
        if u32::from_be_bytes(header[60..64].try_into().map_err(|_| invalid())?)
            != manifest.schema_version
        {
            return Err(invalid());
        }
        let prepared = Self::prepare_restore(&db_path, context)?;
        let mut candidate = prepared.connect()?;
        if sizes(&mut candidate, context)? != (manifest.evidence_count, manifest.evidence_bytes) {
            return Err(invalid());
        }
        let evidence = root.join("evidence");
        let generation = if manifest.evidence_count > 0 {
            fs::create_dir_all(&evidence)?;
            check_evidence_directory(&evidence)?;
            check_space(available(&evidence)?, manifest.evidence_bytes)?;
            let generation = Builder::new()
                .prefix("ws-")
                .rand_bytes(24)
                .tempdir_in(&evidence)?;
            visit_entries(&candidate, context, |entry| {
                let mut name = [0; PATH_BYTES];
                input.read_exact(&mut name).map_err(|_| invalid())?;
                // Strict order against the validated UNIQUE inventory rejects
                // duplicate paths, traversal, absolute names and extra members.
                if name.as_slice() != entry.archive_name().as_bytes() {
                    return Err(invalid());
                }
                let mut file =
                    File::create_new(generation.path().join(format!("{}.bin", entry.id)))?;
                let hash = transfer.copy(&mut input, &mut file, entry.size, Sha256::new())?;
                if !entry.matches(hash) {
                    return Err(validation(
                        "Workspace evidence failed SHA-256 verification.",
                    ));
                }
                file.sync_all().map_err(CoreError::Output)?;
                Ok(())
            })?;
            #[cfg(unix)]
            {
                File::open(generation.path())?.sync_all()?;
                File::open(&evidence)?.sync_all()?;
                File::open(root)?.sync_all()?;
            }
            Some(generation)
        } else {
            None
        };
        if input.read(&mut [0])? != 0 || !stable(&before, path, &input)? {
            return Err(invalid());
        }
        context.check()?;
        if let Some(dir) = generation.as_ref() {
            check_evidence_directory(&evidence)?;
            verify_generation(&candidate, dir.path(), &mut transfer)?;
            let generation_name = dir
                .path()
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(invalid)?;
            let now = chrono::Utc::now().timestamp_millis();
            let changed = cancellable_sql(&mut candidate, context, |db| {
                db.execute(
                    "UPDATE evidence SET managed_filename=?1||'/'||id||'.bin',
                     integrity=1,last_verified_at=?2",
                    rusqlite::params![generation_name, now],
                )
            })?;
            if changed as u64 != manifest.evidence_count {
                return Err(invalid());
            }
        }
        audit(&candidate, "workspace_restore", &id)?;
        // Files in the fresh generation are reachable only after SQLite commits.
        // Preserve prior generations for older database-only snapshots. An abrupt
        // exit before commit can leave unreferenced files, never a mixed snapshot.
        self.publish_restore(&candidate, context)?;
        if let Some(generation) = generation {
            let _published_path = generation.keep();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::test_context;
    use std::io::{Seek, SeekFrom};

    fn two_entries(dir: &Path) -> Result<Database> {
        let db = Database::open(dir.join("test.db"))?;
        let evidence = dir.join("evidence");
        fs::create_dir(&evidence)?;
        let conn = db.connect()?;
        for n in 1..=2 {
            let id = uuid::Uuid::from_u128(n).to_string();
            let name = format!("{id}.bin");
            let bytes = [n as u8; 32];
            fs::write(evidence.join(&name), bytes)?;
            let hash = format!("{:x}", Sha256::digest(bytes));
            conn.execute("INSERT INTO evidence(id,managed_filename,original_filename,sha256,size,imported_at,source,description)
                VALUES(?,?,'test',?,32,1,'test','')",rusqlite::params![id,name,hash])?;
        }
        Ok(db)
    }
    #[test]
    fn destination_pass_reopens_synced_files_and_rejects_changes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let live = two_entries(tmp.path())?;
        let ctx = test_context(&live);
        let conn = live.connect()?;
        let manifest = Manifest {
            version: 1,
            schema_version: SCHEMA_VERSION,
            encrypted: false,
            database_bytes: 512,
            evidence_count: 2,
            evidence_bytes: 64,
            digest: "SHA-256".into(),
        };
        let staged = tmp.path().join("evidence");
        let first = staged.join(format!("{}.bin", uuid::Uuid::from_u128(1)));
        let mut transfer = Transfer::new(&ctx, &manifest, false)?;
        verify_generation(&conn, &staged, &mut transfer)?;
        // An earlier file was replaced after its input digest was checked.
        fs::write(&first, [4; 32])?;
        assert!(verify_generation(&conn, &staged, &mut transfer).is_err());
        fs::remove_file(first)?;
        assert!(verify_generation(&conn, &staged, &mut transfer).is_err());
        Ok(())
    }

    #[test]
    fn inventory_sql_interrupts_and_clears_the_handler() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let live = two_entries(tmp.path())?;
        let ctx = test_context(&live);
        let mut private = Connection::open_in_memory()?;
        const COUNT: &str = "WITH RECURSIVE n(x) AS (
            VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<50000
        ) SELECT count(*) FROM n";
        let result = cancellable_sql(&mut private, &ctx, |db| {
            ctx.cancellation.cancel();
            let query = db.query_row(COUNT, [], |row| row.get::<_, i64>(0));
            assert_eq!(
                query
                    .as_ref()
                    .err()
                    .and_then(rusqlite::Error::sqlite_error_code),
                Some(rusqlite::ErrorCode::OperationInterrupted)
            );
            query
        });
        assert!(matches!(result, Err(CoreError::Cancelled)));
        assert_eq!(
            private.query_row(COUNT, [], |r| r.get::<_, i64>(0))?,
            50_000
        );
        Ok(())
    }

    #[test]
    fn missing_changed_and_unsafe_sources_never_publish() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = two_entries(tmp.path())?;
        let ctx = test_context(&db);
        let original = tmp
            .path()
            .join("evidence")
            .join(format!("{}.bin", uuid::Uuid::from_u128(1)));
        let out = tmp.path().join("test.ttworkspace");
        fs::write(&original, [3; 32])?;
        assert!(db.backup_workspace(&out, &ctx).is_err());
        assert!(!out.exists());
        fs::remove_file(&original)?;
        assert!(db.backup_workspace(&out, &ctx).is_err());
        assert!(!out.exists());
        fs::write(&out, b"keep")?;
        assert!(db.backup_workspace(&out, &ctx).is_err());
        assert_eq!(fs::read(&out)?, b"keep");
        for bad in [
            "../",
            "ws-../../",
            "ws-00000000000000000000000./",
            "C:/",
            "ws-000000000000000000000000\\",
        ] {
            let id = uuid::Uuid::from_u128(1).to_string();
            assert!(validate_managed_name(&id, &format!("{bad}{id}.bin")).is_err());
        }
        Ok(())
    }
    #[test]
    fn damaged_envelope_and_duplicate_paths_never_replace_the_database() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = two_entries(tmp.path())?;
        let archive = tmp.path().join("good.ttworkspace");
        let bad = tmp.path().join("bad.ttworkspace");
        let ctx = test_context(&db);
        db.backup_workspace(&archive, &ctx)?;
        db.save_settings("preserve", &Default::default())?;
        let mut file = File::open(&archive)?;
        let (manifest, _) = Manifest::read(&mut file)?;
        let db_at = file.stream_position()?;
        let first = db_at + manifest.database_bytes + 32;
        let second = first + PATH_BYTES as u64 + 32;
        let size = file.metadata()?.len();
        let name = format!("evidence/{}.bin", uuid::Uuid::from_u128(1));
        for (offset, data) in [
            (0, &b"OLD!"[..]),
            (8, &u32::MAX.to_le_bytes()),
            (12, b"\0"),
            (db_at + 256, b"BAD"),
            (first, b"../"),
            (first, b"C:\\"),
            (first, b"/"),
            (second, name.as_bytes()),
            (size - 1, b"X"),
            (size, b"extra"),
        ] {
            fs::copy(&archive, &bad)?;
            let mut out = fs::OpenOptions::new().write(true).open(&bad)?;
            out.seek(SeekFrom::Start(offset))?;
            out.write_all(data)?;
            drop(out);
            assert!(
                db.restore_workspace(&bad, &ctx).is_err(),
                "accepted damaged offset {offset}"
            );
            assert_eq!(db.settings()?.analyst, "preserve");
            assert_eq!(fs::read_dir(tmp.path().join("evidence"))?.count(), 2);
        }
        fs::OpenOptions::new()
            .write(true)
            .open(&bad)?
            .set_len(size - 1)?;
        assert!(db.restore_workspace(&bad, &ctx).is_err());
        let error = db
            .restore_workspace_with_space(&archive, &ctx, |_| Ok(1))
            .unwrap_err();
        assert!(error.to_string().contains("Insufficient free disk space"));
        assert_eq!(db.settings()?.analyst, "preserve");
        ctx.cancellation.cancel();
        assert!(matches!(
            db.restore_workspace(&archive, &ctx),
            Err(CoreError::Cancelled)
        ));
        assert!(matches!(
            db.backup_workspace(&tmp.path().join("cancelled"), &ctx),
            Err(CoreError::Cancelled)
        ));
        assert!(!tmp.path().join("cancelled").exists());
        Ok(())
    }
}
