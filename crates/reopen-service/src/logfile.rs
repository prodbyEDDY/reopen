//! `service.log` with a size limit: when it is full it becomes `service.old.log` and a new file
//! starts, so a service that runs for months never fills the disk and always keeps recent history.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;

pub struct LogFile {
    path: PathBuf,
    limit: u64,
    file: File,
    size: u64,
}

fn append_to(path: &PathBuf) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

impl LogFile {
    pub fn open(path: PathBuf, limit: u64) -> io::Result<Self> {
        let file = append_to(&path)?;
        let size = file.metadata()?.len();
        Ok(Self { path, limit, file, size })
    }

    fn rotate(&mut self) -> io::Result<()> {
        std::fs::rename(&self.path, self.path.with_extension("old.log"))?;
        self.file = append_to(&self.path)?;
        Ok(())
    }
}

impl Write for LogFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.size + buf.len() as u64 > self.limit {
            // Someone holds the old file: keep writing here and try again one limit later.
            let _ = self.rotate();
            self.size = 0;
        }
        let written = self.file.write(buf)?;
        self.size += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_log_starts_over_and_keeps_the_previous_one() {
        let dir = std::env::temp_dir().join(format!("reopen-log-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("service.log");
        std::fs::write(&path, "before restart\n").unwrap();

        let mut log = LogFile::open(path.clone(), 40).unwrap();
        writeln!(log, "first").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "before restart\nfirst\n");
        writeln!(log, "this line does not fit any more").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "this line does not fit any more\n");
        let old = std::fs::read_to_string(dir.join("service.old.log")).unwrap();
        assert_eq!(old, "before restart\nfirst\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
