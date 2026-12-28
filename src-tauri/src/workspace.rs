//! One desktop owner per local workspace. The empty lock file is never a
//! liveness marker. Closing the handle, including on a crash, releases the lock.
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io,
    path::{Path, PathBuf},
};

const LOCK_FILE: &str = "threattrace.lock";

pub(crate) struct WorkspaceGuard {
    _file: File,
}

pub(crate) fn acquire(directory: &Path) -> io::Result<(PathBuf, WorkspaceGuard)> {
    fs::create_dir_all(directory)?;
    let directory = directory.canonicalize()?;
    let path = directory.join(LOCK_FILE);
    match fs::symlink_metadata(&path) {
        Ok(m) if !m.is_file() => return Err(io::Error::other("Invalid workspace lock file")),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE. Prevent unlinking a live lock.
        options.share_mode(0x01 | 0x02);
    }
    let file = options.open(path)?;
    match file.try_lock() {
        Ok(()) => Ok((directory, WorkspaceGuard { _file: file })),
        Err(TryLockError::WouldBlock) => Err(io::ErrorKind::WouldBlock.into()),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn workspace_lock_is_exclusive_per_directory_and_reopens() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let first = parent.path().join("one");
        let (canonical, guard) = acquire(&first)?;
        assert!(matches!(acquire(&canonical), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        let _other = acquire(&parent.path().join("two"))?;
        assert!(!canonical.join("threattrace.db").exists());
        drop(guard);
        assert!(canonical.join(LOCK_FILE).exists());
        let _reopened = acquire(&first)?;
        Ok(())
    }

    #[test]
    fn workspace_lock_survives_contention_and_releases_on_process_exit() -> io::Result<()> {
        const MODE: &str = "THREATTRACE_WORKSPACE_TEST_CHILD";
        const LOCKED: i32 = 73;
        const BUSY: i32 = 74;
        if std::env::var_os(MODE).is_some() {
            let path = std::env::current_dir()?;
            assert!(path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("tt-workspace-")));
            match acquire(&path) {
                Ok(_guard) => std::process::exit(LOCKED),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::process::exit(BUSY),
                Err(e) => return Err(e),
            }
        }
        let dir = tempfile::Builder::new().prefix("tt-workspace-").tempdir()?;
        let child = || -> io::Result<Option<i32>> {
            Ok(Command::new(std::env::current_exe()?)
                .current_dir(dir.path())
                .env(MODE, "1")
                .args([
                    "--exact",
                    "workspace::tests::workspace_lock_survives_contention_and_releases_on_process_exit",
                ])
                .status()?
                .code())
        };
        let owner = acquire(dir.path())?;
        assert_eq!(child()?, Some(BUSY));
        drop(owner);
        assert_eq!(child()?, Some(LOCKED));
        let _recovered = acquire(dir.path())?;
        Ok(())
    }
}
