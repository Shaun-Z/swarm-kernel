//! Secret input from the controlling terminal only (SPEC §12.4 "Passphrase input").
//!
//! [`Terminal`] is the seam the passphrase commands use: production reads
//! `/dev/tty` through [`Tty`]; tests pass a scripted implementation. Secrets are
//! never read from stdin, arguments or the environment, and there is no other
//! implementation outside tests. Without a controlling terminal the commands fail
//! closed with `no_terminal`.
//!
//! While a secret is typed the terminal is in raw mode (`ECHO`, `ICANON` and `ISIG`
//! off). Ctrl-C and Ctrl-D arrive as bytes and cancel; a drop guard restores the saved
//! attributes on every return path, including errors and cancellation. There is no
//! signal handler: if the process is killed by a signal while the prompt is open
//! (`SIGKILL`, or `SIGTERM`/`SIGHUP` sent by another process), the terminal can stay
//! without echo. Run `stty sane` (or `reset`) to recover it.
//!
//! Secret bytes live only in [`Zeroizing`] buffers sized up front (no reallocation
//! leaves copies behind), and are wiped on every path, including cancel and errors.

use zeroize::Zeroizing;

/// Why a terminal operation failed. Messages name no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalError {
    /// No controlling terminal (`no_terminal`).
    NoTerminal,
    /// The platform has no supported terminal input (`unsupported_platform`).
    Unsupported,
    /// The human cancelled with Ctrl-C or Ctrl-D.
    Cancelled,
    /// Reading or writing the terminal failed.
    Io,
}

impl std::fmt::Display for TerminalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TerminalError::NoTerminal => {
                "no_terminal: a passphrase is read only from the controlling terminal"
            }
            TerminalError::Unsupported => "unsupported_platform: passphrase entry is Unix-only",
            TerminalError::Cancelled => "cancelled",
            TerminalError::Io => "the terminal failed",
        })
    }
}

/// The longest secret line kept: a 1,024-byte passphrase. Longer input is read to
/// its end and reported as too long, never truncated silently.
pub const MAX_SECRET: usize = 1024;

/// One secret line as typed, without its line ending; `too_long` when more than
/// [`MAX_SECRET`] bytes were typed (the bytes are then discarded).
#[derive(Debug)]
pub struct Secret {
    pub bytes: Zeroizing<Vec<u8>>,
    pub too_long: bool,
}

/// The human's terminal.
pub trait Terminal {
    /// Shows text on the terminal (never on stdout).
    fn show(&mut self, text: &str) -> Result<(), TerminalError>;
    /// How many columns a row has, or `None` when the terminal does not say.
    fn columns(&self) -> Option<u16> {
        None
    }
    /// Prompts and reads one line without echo.
    fn secret(&mut self, prompt: &str) -> Result<Secret, TerminalError>;
}

/// Applies one typed byte to the line being read: `Some(done)` ends the line
/// (`true`) or cancels it (`false`).
fn edit(line: &mut Zeroizing<Vec<u8>>, overflow: &mut bool, byte: u8) -> Option<bool> {
    match byte {
        b'\r' | b'\n' => Some(true),
        // Ctrl-C, Ctrl-D: ISIG is off, so they arrive as bytes.
        0x03 | 0x04 => Some(false),
        // Backspace and DEL remove the last character (a whole UTF-8 sequence).
        0x08 | 0x7f => {
            while let Some(b) = line.pop() {
                if b & 0xC0 != 0x80 {
                    break;
                }
            }
            None
        }
        b => {
            if line.len() < MAX_SECRET {
                line.push(b);
            } else {
                *overflow = true;
            }
            None
        }
    }
}

/// Reads a secret line from `next_byte` with the editing rules of the terminal
/// reader; shared by [`Tty`] and the tests.
pub fn read_line(
    mut next_byte: impl FnMut() -> Result<Option<u8>, TerminalError>,
) -> Result<Secret, TerminalError> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_SECRET));
    let mut overflow = false;
    loop {
        let Some(byte) = next_byte()? else {
            // End of input without a line ending counts as a cancel.
            return Err(TerminalError::Cancelled);
        };
        match edit(&mut line, &mut overflow, byte) {
            Some(true) => break,
            Some(false) => return Err(TerminalError::Cancelled),
            None => {}
        }
    }
    if overflow {
        zeroize::Zeroize::zeroize(&mut *line);
    }
    Ok(Secret {
        bytes: line,
        too_long: overflow,
    })
}

/// The controlling terminal, `/dev/tty`.
#[cfg(unix)]
#[derive(Debug)]
pub struct Tty {
    file: std::fs::File,
}

#[cfg(unix)]
impl Tty {
    /// Opens `/dev/tty`, after marking the process non-dumpable on Linux (SPEC
    /// §12.4: before any secret is read).
    pub fn open() -> Result<Self, TerminalError> {
        #[cfg(target_os = "linux")]
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
            .map_err(|_| TerminalError::Io)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|_| TerminalError::NoTerminal)?;
        if !rustix::termios::isatty(&file) {
            return Err(TerminalError::NoTerminal);
        }
        Ok(Self { file })
    }
}

/// Restores the saved terminal settings on every exit path.
#[cfg(unix)]
struct Restore<'a> {
    file: &'a std::fs::File,
    saved: rustix::termios::Termios,
}

#[cfg(unix)]
impl Drop for Restore<'_> {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(
            self.file,
            rustix::termios::OptionalActions::Flush,
            &self.saved,
        );
    }
}

#[cfg(unix)]
fn write_text(mut file: &std::fs::File, text: &str) -> Result<(), TerminalError> {
    use std::io::Write;
    file.write_all(text.as_bytes())
        .and_then(|()| file.flush())
        .map_err(|_| TerminalError::Io)
}

#[cfg(unix)]
impl Terminal for Tty {
    fn show(&mut self, text: &str) -> Result<(), TerminalError> {
        write_text(&self.file, text)
    }

    fn columns(&self) -> Option<u16> {
        let size = rustix::termios::tcgetwinsize(&self.file).ok()?;
        (size.ws_col > 0).then_some(size.ws_col)
    }

    fn secret(&mut self, prompt: &str) -> Result<Secret, TerminalError> {
        use rustix::termios::{
            LocalModes, OptionalActions, SpecialCodeIndex, tcgetattr, tcsetattr,
        };
        use std::io::Read;
        let saved = tcgetattr(&self.file).map_err(|_| TerminalError::Io)?;
        let mut raw = saved.clone();
        // No echo; bytes one at a time; Ctrl-C and Ctrl-D arrive as input, so the
        // reader restores the terminal itself instead of being killed by a signal.
        raw.local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
        raw.special_codes[SpecialCodeIndex::VMIN] = 1;
        raw.special_codes[SpecialCodeIndex::VTIME] = 0;
        let guard = Restore {
            file: &self.file,
            saved,
        };
        tcsetattr(&self.file, OptionalActions::Flush, &raw).map_err(|_| TerminalError::Io)?;
        // Only now the prompt: what is typed in answer to it, by a person or a
        // program, is neither echoed nor thrown away by the change of mode.
        write_text(&self.file, prompt)?;
        let mut file = &self.file;
        let result = read_line(|| {
            let mut b = Zeroizing::new([0u8; 1]);
            loop {
                match file.read(b.as_mut_slice()) {
                    Ok(0) => return Ok(None),
                    Ok(_) => return Ok(b.first().copied()),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => return Err(TerminalError::Io),
                }
            }
        });
        drop(guard);
        self.show("\n")?;
        result
    }
}

/// Opens the controlling terminal for secret input.
#[cfg(unix)]
pub fn open() -> Result<Tty, TerminalError> {
    Tty::open()
}

/// A terminal opened on first use, so a command that may finish without a secret
/// (a re-run of a committed `swarm downgrade`) needs none, and one that does still
/// fails closed with `no_terminal` at that point.
pub struct OnDemand<T, F> {
    open: F,
    term: Option<T>,
}

impl<T, F> std::fmt::Debug for OnDemand<T, F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnDemand")
            .field("opened", &self.term.is_some())
            .finish_non_exhaustive()
    }
}

impl<T: Terminal, F: FnMut() -> Result<T, TerminalError>> OnDemand<T, F> {
    pub fn new(open: F) -> Self {
        Self { open, term: None }
    }

    fn get(&mut self) -> Result<&mut T, TerminalError> {
        if self.term.is_none() {
            self.term = Some((self.open)()?);
        }
        self.term.as_mut().ok_or(TerminalError::Io)
    }
}

impl<T: Terminal, F: FnMut() -> Result<T, TerminalError>> Terminal for OnDemand<T, F> {
    fn show(&mut self, text: &str) -> Result<(), TerminalError> {
        self.get()?.show(text)
    }

    fn columns(&self) -> Option<u16> {
        self.term.as_ref()?.columns()
    }

    fn secret(&mut self, prompt: &str) -> Result<Secret, TerminalError> {
        self.get()?.secret(prompt)
    }
}

/// Passphrase entry is Unix-only: every command that reads a secret fails closed.
#[cfg(not(unix))]
pub fn open() -> Result<Unsupported, TerminalError> {
    Err(TerminalError::Unsupported)
}

/// The terminal of a platform without secret input; never constructed.
#[cfg(not(unix))]
#[derive(Debug)]
pub enum Unsupported {}

#[cfg(not(unix))]
impl Terminal for Unsupported {
    fn show(&mut self, _: &str) -> Result<(), TerminalError> {
        match *self {}
    }
    fn secret(&mut self, _: &str) -> Result<Secret, TerminalError> {
        match *self {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(input: &[u8]) -> Result<Secret, TerminalError> {
        let mut it = input.iter().copied();
        read_line(|| Ok(it.next()))
    }

    #[test]
    fn lines_end_at_cr_or_lf_and_backspace_removes_whole_characters() {
        assert_eq!(&*feed(b"secret\r").unwrap().bytes, b"secret");
        assert_eq!(&*feed(b"secret\nrest").unwrap().bytes, b"secret");
        assert_eq!(&*feed(b"abx\x7fc\n").unwrap().bytes, b"abc");
        assert_eq!(&*feed("aé\x08\n".as_bytes()).unwrap().bytes, b"a");
        assert_eq!(&*feed(b"\x7f\x7fok\n").unwrap().bytes, b"ok");
    }

    #[test]
    fn ctrl_c_ctrl_d_and_end_of_input_cancel() {
        for input in [&b"abc\x03def\n"[..], b"abc\x04", b"abc"] {
            assert_eq!(feed(input).unwrap_err(), TerminalError::Cancelled);
        }
    }

    #[test]
    fn over_long_input_is_reported_not_truncated() {
        let mut long = vec![b'a'; MAX_SECRET + 5];
        long.push(b'\n');
        let s = feed(&long).unwrap();
        assert!(s.too_long);
        assert!(s.bytes.is_empty());
        let mut exact = vec![b'a'; MAX_SECRET];
        exact.push(b'\n');
        let s = feed(&exact).unwrap();
        assert!(!s.too_long);
        assert_eq!(s.bytes.len(), MAX_SECRET);
    }

    /// The two ends of a new pseudo-terminal: the side of the person typing, and
    /// the path of the side the kernel reads.
    #[cfg(unix)]
    fn pty() -> (std::fs::File, std::path::PathBuf) {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        use std::os::unix::ffi::OsStringExt;
        let person = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&person).unwrap();
        unlockpt(&person).unwrap();
        let name = ptsname(&person, Vec::new()).unwrap().into_bytes();
        (
            std::fs::File::from(person),
            std::ffi::OsString::from_vec(name).into(),
        )
    }

    /// Opens the kernel's side; `write` false makes every prompt fail.
    #[cfg(unix)]
    fn kernel_side(path: &std::path::Path, write: bool) -> std::fs::File {
        use rustix::fs::{Mode, OFlags};
        let access = if write { OFlags::RDWR } else { OFlags::RDONLY };
        let fd = rustix::fs::open(path, access | OFlags::NOCTTY, Mode::empty()).unwrap();
        std::fs::File::from(fd)
    }

    #[cfg(unix)]
    fn local_modes(file: &std::fs::File) -> rustix::termios::LocalModes {
        rustix::termios::tcgetattr(file).unwrap().local_modes
    }

    #[cfg(unix)]
    #[test]
    fn the_echo_is_off_before_the_prompt_is_shown() {
        use rustix::termios::{Action, LocalModes, tcflow};
        use std::io::{Read, Write};
        use std::time::{Duration, Instant};
        let (mut person, path) = pty();
        let kernel = kernel_side(&path, true);
        let watch = kernel_side(&path, true);
        let before = local_modes(&watch);
        assert!(before.contains(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG));

        // While the output is stopped no prompt gets out, so the echo can only go
        // off here if that comes first.
        tcflow(&watch, Action::OOff).unwrap();
        let reader = std::thread::spawn(move || Tty { file: kernel }.secret("Passphrase: "));
        let limit = Instant::now() + Duration::from_secs(20);
        let mut off = false;
        while !off && Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(2));
            off = !local_modes(&watch).contains(LocalModes::ECHO);
        }
        tcflow(&watch, Action::OOn).unwrap();
        assert!(off, "the prompt was written while the echo was still on");

        // Answer in the moment the prompt arrives, as a program would.
        let mut seen = Vec::new();
        let mut buffer = [0u8; 64];
        while !seen.ends_with(b"Passphrase: ") {
            let n = person.read(&mut buffer).unwrap();
            seen.extend_from_slice(&buffer[..n]);
        }
        person.write_all(b"hunter2\n").unwrap();
        let secret = reader.join().unwrap().unwrap();
        assert_eq!(&*secret.bytes, b"hunter2");
        while !seen.ends_with(b"\n") {
            let n = person.read(&mut buffer).unwrap();
            seen.extend_from_slice(&buffer[..n]);
        }
        assert_eq!(
            String::from_utf8(seen).unwrap().replace('\r', ""),
            "Passphrase: \n"
        );
        assert_eq!(local_modes(&watch), before);
    }

    #[cfg(unix)]
    #[test]
    fn a_prompt_that_cannot_be_shown_leaves_the_terminal_as_it_was() {
        let (_person, path) = pty();
        let watch = kernel_side(&path, true);
        let before = local_modes(&watch);
        let mut tty = Tty {
            file: kernel_side(&path, false),
        };
        assert_eq!(tty.secret("Passphrase: ").unwrap_err(), TerminalError::Io);
        assert_eq!(local_modes(&watch), before);
    }
}
