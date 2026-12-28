//! Opt-in NTFS permission fault. Only a fresh empty child directory is modified.
use super::*;
use std::process::Command;

struct DenyCreation {
    directory: PathBuf,
    tool: PathBuf,
    active: bool,
}

impl DenyCreation {
    fn new(parent: &tempfile::TempDir) -> io::Result<Self> {
        let directory = parent.path().join("restricted");
        fs::create_dir(&directory)?;
        let root = std::env::var_os("SystemRoot")
            .ok_or_else(|| io::Error::other("Windows SystemRoot is required"))?;
        let mut guard = Self {
            directory,
            tool: PathBuf::from(root).join("System32").join("icacls.exe"),
            active: false,
        };
        // Everyone, write-data/create-file and append-data/create-directory.
        // No inheritance, recursion, owner changes or denial of DELETE/WRITE_DAC.
        guard.active = true;
        guard.change("/deny", "*S-1-1-0:(WD,AD)")?;
        Ok(guard)
    }

    fn change(&self, operation: &str, acl: &str) -> io::Result<()> {
        let result = Command::new(&self.tool)
            .arg(&self.directory)
            .args([operation, acl])
            .output()?;
        if !result.status.success() {
            return Err(io::Error::other(
                "Could not update the isolated test directory ACL",
            ));
        }
        Ok(())
    }

    fn restore(&mut self) -> io::Result<()> {
        self.change("/remove:d", "*S-1-1-0")?;
        self.active = false;
        Ok(())
    }
}

impl Drop for DenyCreation {
    fn drop(&mut self) {
        if self.active {
            if let Err(error) = self.restore() {
                eprintln!("Test ACL cleanup failed: {error}");
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires a Windows temporary filesystem with editable NTFS directory ACLs"]
async fn backup_in_read_only_directory_fails_without_publication() -> Result<()> {
    let parent = tempfile::tempdir()?;
    let path = parent.path().join("workspace.db");
    let db = Database::open(&path)?;
    let mut guard = DenyCreation::new(&parent)?;
    let probe = guard.directory.join("probe");
    assert_eq!(
        File::create_new(&probe)
            .expect_err("deny file creation")
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    let service = JobService::single_worker(db.clone());
    let destination = guard.directory.join("snapshot.ttbackup");
    let source = db.clone();
    let job = service
        .start("backup", "restricted".into(), 0, move |ctx| {
            source.backup_to(&destination, &ctx)?;
            Ok(String::new())
        })
        .await?;
    let started = Instant::now();
    loop {
        let state = service.status(&job.id)?;
        if state.finished_at.is_some() {
            assert_eq!(state.status, "failed");
            assert!(state.error.is_some());
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(30));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(fs::read_dir(&guard.directory)?.next().is_none());
    guard.restore()?;
    File::create_new(&probe)?;
    check_sqlite(&path)?;
    drop(guard);
    parent.close()?;
    Ok(())
}
