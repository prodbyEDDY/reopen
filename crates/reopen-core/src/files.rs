//! Files that must survive a power cut in the middle of a write.

use std::io::Write;
use std::path::{Path, PathBuf};

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// Name of the previous version kept by [`write_with_backup`].
pub fn backup_path(path: &Path) -> PathBuf {
    with_suffix(path, ".bak")
}

/// Replaces the file in one step: readers and a power cut see the old content or the new one,
/// never a half of it.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = with_suffix(path, ".tmp");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(data)?;
    // Without this the new name can reach the disk before the content does.
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)
}

/// Like [`write_atomic`], and keeps the previous version next to it.
pub fn write_with_backup(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if path.exists() {
        let _ = std::fs::copy(path, backup_path(path));
    }
    write_atomic(path, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_the_file_and_keeps_the_previous_version() {
        let dir = std::env::temp_dir().join(format!("reopen-files-{}", std::process::id()));
        let path = dir.join("state.json");
        write_with_backup(&path, b"one").unwrap();
        assert!(!backup_path(&path).exists());
        write_with_backup(&path, b"two").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        assert_eq!(std::fs::read(backup_path(&path)).unwrap(), b"one");
        assert_eq!(backup_path(&path).file_name().unwrap(), "state.json.bak");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "no temporary files are left");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
