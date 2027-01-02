//! Reads small files that only their owner may read. Nothing here follows a link or waits:
//! the file is opened first, and the open file is checked.

use std::path::Path;

use zeroize::Zeroizing;

/// No file there, a link, not a regular file, another owner, rights for others, or too large.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Refused;

/// The rules of SPEC §11 for the kernel home, and of a directory with credentials.
#[cfg(unix)]
pub(crate) fn check_dir(path: &Path) -> Result<(), Refused> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::symlink_metadata(path).map_err(|_| Refused)?;
    let own = meta.uid() == rustix::process::geteuid().as_raw();
    if meta.is_dir() && own && meta.mode() & 0o077 == 0 {
        Ok(())
    } else {
        Err(Refused)
    }
}

/// At most `max` bytes of the file. With `one_link` the file may have no second name.
#[cfg(unix)]
pub(crate) fn read(path: &Path, max: usize, one_link: bool) -> Result<Zeroizing<Vec<u8>>, Refused> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;

    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = rustix::fs::open(path, flags, Mode::empty()).map_err(|_| Refused)?;
    let mut file = std::fs::File::from(fd);
    let meta = file.metadata().map_err(|_| Refused)?;
    let own = meta.uid() == rustix::process::geteuid().as_raw();
    let private = meta.mode() & 0o077 == 0;
    let small = usize::try_from(meta.len()).is_ok_and(|n| n <= max);
    if !meta.is_file() || !own || !private || !small || (one_link && meta.nlink() != 1) {
        return Err(Refused);
    }
    // One buffer that never grows: a larger one would leave a copy of a secret behind.
    let mut bytes = Zeroizing::new(vec![0; max.saturating_add(1)]);
    let mut n = 0_usize;
    while let Some(rest) = bytes.get_mut(n..).filter(|rest| !rest.is_empty()) {
        match file.read(rest) {
            Ok(0) => break,
            Ok(more) => n = n.saturating_add(more),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Refused),
        }
    }
    if n > max {
        return Err(Refused);
    }
    bytes.truncate(n);
    Ok(bytes)
}

/// No other platform has these checks yet, so nothing is read there.
#[cfg(not(unix))]
pub(crate) fn check_dir(_: &Path) -> Result<(), Refused> {
    Err(Refused)
}

#[cfg(not(unix))]
pub(crate) fn read(_: &Path, _: usize, _: bool) -> Result<Zeroizing<Vec<u8>>, Refused> {
    Err(Refused)
}
