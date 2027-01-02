//! The kernel home and its files (SPEC §11, §12.1): resolution, ownership checks,
//! the instance lock, the socket path and the discovery file. No path is followed
//! through a symlink: every check uses `symlink_metadata`, and opened files are
//! verified against the path by device and inode.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use sha2::{Digest, Sha256};

pub const LOCK_FILE: &str = "lock";
pub const DISCOVERY_FILE: &str = "discovery.json";
pub const CONFIG_FILE: &str = "config.json";
pub const LOGS_DIR: &str = "logs";
pub const SOCKET_PATH_LIMIT: usize = 103;

/// Resolves the kernel home: `--home`, else `SWARM_KERNEL_HOME` (empty = unset),
/// else the per-user data directory. The value must be absolute; `~` is not expanded.
pub fn resolve(flag: Option<&str>) -> Result<PathBuf, String> {
    let chosen = match flag {
        Some(v) => v.to_owned(),
        None => match std::env::var("SWARM_KERNEL_HOME") {
            Ok(v) if !v.is_empty() => v,
            _ => default_home()?,
        },
    };
    if chosen.is_empty() || chosen.starts_with('~') || !Path::new(&chosen).is_absolute() {
        return Err("the kernel home must be an absolute path (no ~ expansion)".into());
    }
    Ok(PathBuf::from(chosen))
}

fn default_home() -> Result<String, String> {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    if cfg!(target_os = "macos") {
        let home = var("HOME").ok_or("HOME is not set")?;
        return Ok(format!("{home}/Library/Application Support/swarm-kernel"));
    }
    if let Some(data) = var("XDG_DATA_HOME") {
        return Ok(format!("{data}/swarm-kernel"));
    }
    let home = var("HOME").ok_or("HOME is not set")?;
    Ok(format!("{home}/.local/share/swarm-kernel"))
}

/// Creates `path` as an owner-only directory if absent (its parents normally).
pub fn ensure_dir(path: &Path) -> Result<(), String> {
    if std::fs::symlink_metadata(path).is_ok() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|_| "cannot create the kernel home's parent")?;
    }
    create_private_dir(path)
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| format!("cannot create {}", path.display()))
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir(path).map_err(|_| format!("cannot create {}", path.display()))
}

/// The effective user ID: the owner of a file this process creates.
#[cfg(unix)]
pub fn euid_via(dir: &Path) -> Result<u32, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        let n = N.fetch_add(1, Ordering::Relaxed);
        let probe = dir.join(format!(
            ".swarm-kernel-uid-probe-{}-{n}",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&probe)
        {
            Ok(f) => {
                let uid = f.metadata().map(|m| m.uid());
                drop(f);
                let _ = std::fs::remove_file(&probe);
                return uid.map_err(|_| "cannot read a probe file".into());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(format!("{} is not writable", dir.display())),
        }
    }
    Err("cannot create a probe file".into())
}

/// The checks `status` makes without creating anything (SPEC §12.3): a real
/// directory with no group or other access. Ownership follows from opening the
/// owner-only lock file read-write.
pub fn check_home_readonly(home: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(home)
        .map_err(|_| format!("the kernel home {} does not exist", home.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("the kernel home is not a real directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("the kernel home grants group or other access".into());
        }
    }
    Ok(())
}

/// SPEC §11: the kernel home is a real directory (not a symlink), owned by the
/// effective user, with no group or other access. Returns the owner's uid.
#[cfg(unix)]
pub fn check_home(home: &Path) -> Result<u32, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(home)
        .map_err(|_| format!("the kernel home {} does not exist", home.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("the kernel home is not a real directory".into());
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err("the kernel home grants group or other access".into());
    }
    if euid_via(home)? != meta.uid() {
        return Err("the kernel home is owned by another user".into());
    }
    Ok(meta.uid())
}

#[cfg(not(unix))]
pub fn check_home(home: &Path) -> Result<u32, String> {
    let meta = std::fs::symlink_metadata(home)
        .map_err(|_| format!("the kernel home {} does not exist", home.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("the kernel home is not a real directory".into());
    }
    Ok(0)
}

/// Opens `path` without following a symlink: refuses a symlink or non-file, opens
/// it, and verifies the descriptor and the path name the same file.
fn open_regular(path: &Path, create: bool) -> Result<File, String> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            return Err(format!("{} is not a regular file", path.display()));
        }
        Ok(_) => {}
        Err(_) if create => {}
        Err(_) => return Err(format!("{} does not exist", path.display())),
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(create).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(path)
        .map_err(|_| format!("cannot open {}", path.display()))?;
    same_file(&file, path)?;
    private_file(&file, path)?;
    Ok(file)
}

#[cfg(unix)]
fn same_file(file: &File, path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let a = file.metadata().map_err(|_| "cannot stat an open file")?;
    let b = std::fs::symlink_metadata(path).map_err(|_| "the path changed while opening")?;
    if a.dev() != b.dev() || a.ino() != b.ino() || b.file_type().is_symlink() {
        return Err(format!("{} changed while opening", path.display()));
    }
    Ok(())
}

#[cfg(not(unix))]
fn same_file(_file: &File, _path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn private_file(file: &File, path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = file
        .metadata()
        .map_err(|_| "cannot stat an open file")?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!("{} grants group or other access", path.display()));
    }
    Ok(())
}

#[cfg(not(unix))]
fn private_file(_file: &File, _path: &Path) -> Result<(), String> {
    Ok(())
}

/// The instance lock (SPEC §12.1): held for the life of the value; never unlinked.
#[derive(Debug)]
pub struct Lock {
    file: File,
}

#[derive(Debug)]
pub enum LockState {
    Held(Lock),
    /// Another process holds it.
    Busy,
}

/// Takes the exclusive lock on `<home>/lock` without blocking.
pub fn lock(home: &Path, create: bool) -> Result<LockState, String> {
    let path = home.join(LOCK_FILE);
    let file = open_regular(&path, create)?;
    match file.try_lock() {
        Ok(()) => {
            // After acquiring it, the path must still name the file we locked.
            same_file(&file, &path)?;
            Ok(LockState::Held(Lock { file }))
        }
        Err(std::fs::TryLockError::WouldBlock) => Ok(LockState::Busy),
        Err(_) => Err("cannot lock the kernel home".into()),
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Whether another process holds the lock; an absent lock file means not running.
pub fn running(home: &Path) -> Result<bool, String> {
    if std::fs::symlink_metadata(home.join(LOCK_FILE)).is_err() {
        return Ok(false);
    }
    Ok(matches!(lock(home, false)?, LockState::Busy))
}

/// `swarm-kernel-<16 hex of SHA-256(home)>.sock` in the runtime directory
/// (SPEC §12.1). The directory must be a real directory owned by `uid` and not
/// writable by group or other; a set variable that fails is an error, not a fallback.
#[cfg(unix)]
pub fn socket_path(home: &Path, uid: u32) -> Result<PathBuf, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let digest = Sha256::digest(home.as_os_str().as_encoded_bytes());
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    let name = format!("swarm-kernel-{hex}.sock");
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let dir = if cfg!(target_os = "linux") && var("XDG_RUNTIME_DIR").is_some() {
        PathBuf::from(var("XDG_RUNTIME_DIR").unwrap_or_default())
    } else if cfg!(target_os = "macos") && var("TMPDIR").is_some() {
        PathBuf::from(var("TMPDIR").unwrap_or_default())
    } else {
        let run = home.join("run");
        ensure_dir(&run)?;
        run
    };
    if !dir.is_absolute() {
        return Err("the socket directory is not an absolute path".into());
    }
    let meta = std::fs::symlink_metadata(&dir)
        .map_err(|_| format!("the socket directory {} does not exist", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("the socket directory is not a real directory".into());
    }
    if meta.uid() != uid || meta.permissions().mode() & 0o022 != 0 {
        return Err(
            "the socket directory is not owned by the user or is writable by others".into(),
        );
    }
    let path = dir.join(name);
    if path.as_os_str().len() > SOCKET_PATH_LIMIT {
        return Err(format!(
            "the socket path would exceed {SOCKET_PATH_LIMIT} bytes; choose a shorter kernel home or runtime directory"
        ));
    }
    Ok(path)
}

/// Handles an existing socket path while holding the lock: refuses one that accepts
/// connections (a live listener), removes one that does not (stale).
#[cfg(unix)]
pub fn clear_stale_socket(path: &Path) -> Result<(), String> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    use std::os::unix::fs::FileTypeExt;
    if !meta.file_type().is_socket() {
        return Err(format!("{} exists and is not a socket", path.display()));
    }
    if std::os::unix::net::UnixStream::connect(path).is_ok() {
        return Err(format!("{} is in use by another listener", path.display()));
    }
    std::fs::remove_file(path).map_err(|_| "cannot remove a stale socket".into())
}

/// Writes `discovery.json` atomically: a new owner-only temporary file in the home
/// (a unique name with a random nonce, created exclusively, so no existing file is
/// ever touched), synced, then renamed over the target (SPEC §11). Only the temporary
/// file this call created is removed on failure.
pub fn write_discovery(
    home: &Path,
    contents: &[u8],
    random: &dyn swarm_kernel_core::traits::RandomSource,
) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut created = None;
    for _ in 0..16 {
        let mut nonce = [0u8; 8];
        random
            .fill(&mut nonce)
            .map_err(|_| "the randomness source failed")?;
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let tmp = home.join(format!(".discovery.{}.{hex}.tmp", std::process::id()));
        match opts.open(&tmp) {
            Ok(f) => {
                created = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("cannot create the discovery file".into()),
        }
    }
    let (tmp, mut f) = created.ok_or("cannot create the discovery file")?;
    let written = f.write_all(contents).and_then(|()| f.sync_all());
    drop(f);
    let installed = written.and_then(|()| std::fs::rename(&tmp, home.join(DISCOVERY_FILE)));
    if installed.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("cannot write the discovery file".into());
    }
    Ok(())
}

/// Removes the discovery file (clean shutdown, or stale while holding the lock).
pub fn remove_discovery(home: &Path) {
    let _ = std::fs::remove_file(home.join(DISCOVERY_FILE));
}

/// Reads `discovery.json` with the §11 client checks (regular owner-only file of at
/// most 4096 bytes); `None` if absent or failing.
pub fn read_discovery(home: &Path) -> Option<serde_json::Value> {
    use std::io::Read;
    let path = home.join(DISCOVERY_FILE);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let file = OpenOptions::new().read(true).open(&path).ok()?;
    same_file(&file, &path).ok()?;
    private_file(&file, &path).ok()?;
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 4096 {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

/// Reads a small owner-only regular file without following a symlink (SPEC §12
/// preamble): the request file of `operator approve`. Refuses a symlink, another
/// owner, group or other access, and anything longer than `max` bytes.
pub fn read_private_file(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| format!("cannot read {}", crate::operator::shown_path(path)))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "{} is not a regular file",
            crate::operator::shown_path(path)
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|_| format!("cannot read {}", crate::operator::shown_path(path)))?;
    same_file(&file, path)?;
    private_file(&file, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = file
            .metadata()
            .map_err(|_| "cannot stat an open file")?
            .uid();
        if owner != rustix::process::geteuid().as_raw() {
            return Err(format!(
                "{} belongs to another user",
                crate::operator::shown_path(path)
            ));
        }
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| format!("cannot read {}", crate::operator::shown_path(path)))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > max) {
        return Err(format!(
            "{} is larger than {max} bytes",
            crate::operator::shown_path(path)
        ));
    }
    Ok(bytes)
}

/// Writes a token to a new owner-only file (create-new, so an existing path or a
/// symlink fails) and syncs it (SPEC §12.2 token delivery).
pub fn write_token_file(path: &Path, token: &str) -> Result<PathBuf, String> {
    create_private(path, token, "token file")
}

/// Writes an offline downgrade receipt to a new owner-only file, exactly as a token
/// file (SPEC §12.5 step 4; Lead ruling #1504 item 2).
pub fn write_receipt_file(path: &Path, body: &str) -> Result<PathBuf, String> {
    create_private(path, body, "receipt file")
}

/// Writes the request file of `swarm downgrade prepare`, exactly as a token file
/// (SPEC §12.5).
pub fn write_request_file(path: &Path, body: &str) -> Result<PathBuf, String> {
    create_private(path, body, "request file")
}

/// Publishes a complete owner-only output under a new name. The temporary name
/// is never the name a later command opens, even if this process is killed.
pub fn publish_private(path: &Path, body: &str) -> Result<(), String> {
    PrivateOutput::reserve(path)?.publish(body)
}

/// The checked directory and the private temporary file stay open until publication.
#[derive(Debug)]
pub struct PrivateOutput {
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(unix)]
    dir: std::os::fd::OwnedFd,
    #[cfg(unix)]
    pending: String,
    #[cfg(unix)]
    file: File,
}

impl PrivateOutput {
    pub fn reserve(path: &Path) -> Result<Self, String> {
        #[cfg(unix)]
        return Self::reserve_unix(path);
        #[cfg(not(unix))]
        {
            let _ = path;
            Err("publishing private output requires Unix".into())
        }
    }

    #[cfg(unix)]
    fn reserve_unix(path: &Path) -> Result<Self, String> {
        use rustix::fs::{self, AtFlags, Mode, OFlags};
        use swarm_kernel_core::traits::RandomSource as _;

        let fail = || {
            format!(
                "cannot publish new output {}",
                crate::operator::shown_path(path)
            )
        };
        let path = std::path::absolute(path).map_err(|_| fail())?;
        let name = path.file_name().ok_or_else(fail)?;
        let dir = path.parent().ok_or_else(fail)?;
        let dir = fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| fail())?;
        let metadata = fs::fstat(&dir).map_err(|_| fail())?;
        if metadata.st_mode & 0o077 != 0 || metadata.st_uid != rustix::process::geteuid().as_raw() {
            return Err("the output directory must be owner-only".into());
        }
        match fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => {}
            _ => return Err(fail()),
        }
        let mut nonce = [0; 16];
        crate::os::OsRandom.fill(&mut nonce).map_err(|_| fail())?;
        let hex: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
        let pending = format!(".swarm-output-{hex}.tmp");
        let file = File::from(
            fs::openat(
                &dir,
                pending.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|_| fail())?,
        );
        Ok(Self {
            path,
            dir,
            pending,
            file,
        })
    }

    pub fn publish(self, body: &str) -> Result<(), String> {
        #[cfg(unix)]
        {
            let mut output = self;
            output.publish_unix(body)
        }
        #[cfg(not(unix))]
        {
            let _ = (self, body);
            Err("publishing private output requires Unix".into())
        }
    }

    #[cfg(unix)]
    fn publish_unix(&mut self, body: &str) -> Result<(), String> {
        use rustix::fs::{self, AtFlags};

        let fail = || {
            format!(
                "cannot publish new output {}",
                crate::operator::shown_path(&self.path)
            )
        };
        let name = self.path.file_name().ok_or_else(fail)?;
        self.file
            .write_all(body.as_bytes())
            .and_then(|()| self.file.write_all(b"\n"))
            .and_then(|()| self.file.sync_all())
            .map_err(|_| fail())?;
        // Both names are pinned to the checked directory. The hard link refuses
        // a destination created after the reservation, including a symlink.
        fs::linkat(
            &self.dir,
            self.pending.as_str(),
            &self.dir,
            name,
            AtFlags::empty(),
        )
        .map_err(|_| fail())
    }
}

#[cfg(unix)]
impl Drop for PrivateOutput {
    fn drop(&mut self) {
        let _ = rustix::fs::unlinkat(
            &self.dir,
            self.pending.as_str(),
            rustix::fs::AtFlags::empty(),
        );
    }
}

/// Creates `path` exclusively (`O_CREAT | O_EXCL`: an existing path, including a
/// symlink, fails), owner-only, writes `body` and a newline and syncs it; a failed
/// write removes the file.
fn create_private(path: &Path, body: &str, what: &str) -> Result<PathBuf, String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|_| {
        format!(
            "cannot create the {what} {}",
            crate::operator::shown_path(path)
        )
    })?;
    f.write_all(body.as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
        .map_err(|_| {
            let _ = std::fs::remove_file(path);
            format!(
                "cannot write the {what} {}",
                crate::operator::shown_path(path)
            )
        })?;
    std::path::absolute(path).map_err(|_| format!("cannot resolve the {what} path"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("skh-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn a_killed_publisher_never_leaves_a_partial_output_at_the_final_name() {
        use rustix::process::{Signal, getpid, kill_process};
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        use std::os::unix::process::ExitStatusExt as _;

        const CHILD: &str = "SWARM_TEST_KILL_PRIVATE_OUTPUT";
        const PHASE: &str = "SWARM_TEST_KILL_PRIVATE_OUTPUT_PHASE";
        const BODY: &str = "a token fixture";
        if let Some(path) = std::env::var_os(CHILD) {
            let mut output = PrivateOutput::reserve(Path::new(&path)).unwrap();
            match std::env::var(PHASE).unwrap().as_str() {
                "reserve" => {}
                "body" => output.file.write_all(BODY.as_bytes()).unwrap(),
                phase @ ("newline" | "sync") => {
                    output.file.write_all(BODY.as_bytes()).unwrap();
                    output.file.write_all(b"\n").unwrap();
                    if phase == "sync" {
                        output.file.sync_all().unwrap();
                    }
                }
                "publish" => output.publish_unix(BODY).unwrap(),
                phase => panic!("{phase}"),
            }
            kill_process(getpid(), Signal::KILL).unwrap();
            unreachable!("SIGKILL must end the child");
        }

        let root = temp("kill-private-output");
        for (phase, expected) in [
            ("reserve", ""),
            ("body", BODY),
            ("newline", "a token fixture\n"),
            ("sync", "a token fixture\n"),
            ("publish", "a token fixture\n"),
        ] {
            let dir = root.join(phase);
            std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let final_path = dir.join("credential");
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "home::tests::a_killed_publisher_never_leaves_a_partial_output_at_the_final_name"])
                .env(CHILD, &final_path)
                .env(PHASE, phase)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));
            let mut pending = std::fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path != &final_path);
            let scratch = pending.next().unwrap();
            assert!(pending.next().is_none());
            assert_eq!(std::fs::read_to_string(&scratch).unwrap(), expected);
            assert_eq!(
                std::fs::metadata(scratch).unwrap().permissions().mode() & 0o777,
                0o600
            );
            if phase == "publish" {
                assert_eq!(std::fs::read_to_string(&final_path).unwrap(), expected);
                assert_eq!(
                    std::fs::metadata(final_path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            } else {
                assert!(!final_path.exists());
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Draws 0, 1, 2, … as big-endian nonces: the first collides with a planted file.
    struct Counter(std::sync::atomic::AtomicU64);

    impl swarm_kernel_core::traits::RandomSource for Counter {
        fn fill(&self, buf: &mut [u8]) -> Result<(), swarm_kernel_core::traits::RandomError> {
            let n = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            for (b, v) in buf.iter_mut().zip(n.to_be_bytes()) {
                *b = v;
            }
            Ok(())
        }
    }

    #[test]
    fn writing_discovery_never_touches_other_files() {
        let random = Counter(std::sync::atomic::AtomicU64::new(0));
        let home = temp("disc");
        let pid = std::process::id();
        let theirs = [
            home.join(format!(".discovery.{pid}.tmp")),
            home.join(format!(".discovery.{pid}.0000000000000000.tmp")),
        ];
        for t in &theirs {
            std::fs::write(t, b"user data").unwrap();
        }
        write_discovery(&home, b"{}", &random).unwrap();
        write_discovery(&home, b"{\"x\":1}", &random).unwrap();
        for t in &theirs {
            assert_eq!(std::fs::read(t).unwrap(), b"user data");
        }
        assert_eq!(
            std::fs::read(home.join(DISCOVERY_FILE)).unwrap(),
            b"{\"x\":1}"
        );
        let leftovers = std::fs::read_dir(&home)
            .unwrap()
            .filter(|e| {
                let n = e
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .into_owned();
                n.starts_with(".discovery.") && !theirs.iter().any(|t| t.ends_with(&n))
            })
            .count();
        assert_eq!(leftovers, 0);
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_readonly_home_check_creates_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let home = temp("ro");
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        check_home_readonly(&home).unwrap();
        assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0);
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(check_home_readonly(&home).is_err());
        std::fs::remove_dir_all(&home).unwrap();
    }
}
