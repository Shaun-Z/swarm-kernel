//! A small logger (SPEC §12.1): lines to stderr and to `logs/kernel.log`, rotated
//! by size (8 MiB per file, 4 files kept), owner-only. Callers pass identifiers,
//! method names, error codes, lengths and timings only — never tokens, hashes, the
//! discovery secret, `auth` params or message content.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use swarm_kernel_transport::Log;

pub const MAX_BYTES: u64 = 8 * 1_024 * 1_024;
pub const KEEP: usize = 4;

pub struct FileLog {
    dir: PathBuf,
    inner: Mutex<Option<(File, u64)>>,
    max_bytes: u64,
}

impl std::fmt::Debug for FileLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileLog").finish_non_exhaustive()
    }
}

fn open(path: &Path) -> Option<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => None,
        _ => opts.open(path).ok(),
    }
}

impl FileLog {
    /// Logs into `<home>/logs/` (created 0700).
    pub fn new(home: &Path, max_bytes: u64) -> Result<Self, String> {
        let dir = home.join(super::home::LOGS_DIR);
        super::home::ensure_dir(&dir)?;
        let path = dir.join("kernel.log");
        let file = open(&path).ok_or("cannot open the log file")?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            dir,
            inner: Mutex::new(Some((file, size))),
            max_bytes,
        })
    }

    fn rotate(&self) -> Option<(File, u64)> {
        let name = |i: usize| {
            if i == 0 {
                self.dir.join("kernel.log")
            } else {
                self.dir.join(format!("kernel.log.{i}"))
            }
        };
        for i in (0..KEEP.saturating_sub(1)).rev() {
            let _ = std::fs::rename(name(i), name(i.saturating_add(1)));
        }
        open(&name(0)).map(|f| (f, 0))
    }

    fn write(&self, level: &str, message: &str) {
        let ms = super::os::now().0;
        let line = format!("{ms} {level} {message}\n");
        eprint!("{line}");
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let len = u64::try_from(line.len()).unwrap_or(u64::MAX);
        let full = guard
            .as_ref()
            .is_some_and(|(_, size)| size.saturating_add(len) > self.max_bytes);
        if full {
            *guard = self.rotate();
        }
        if let Some((file, size)) = guard.as_mut()
            && file.write_all(line.as_bytes()).is_ok()
        {
            *size = size.saturating_add(len);
        }
    }
}

impl Log for FileLog {
    fn info(&self, message: &str) {
        self.write("INFO", message);
    }

    fn warn(&self, message: &str) {
        self.write("WARN", message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_by_size_and_keeps_four_files() {
        let home = std::env::temp_dir().join(format!("swarm-kernel-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let log = FileLog::new(&home, 200).unwrap();
        for i in 0..100 {
            log.info(&format!("line {i} with some padding to fill the file"));
        }
        let files: Vec<_> = std::fs::read_dir(home.join("logs")).unwrap().collect();
        assert_eq!(files.len(), KEEP);
        std::fs::remove_dir_all(&home).unwrap();
    }
}
