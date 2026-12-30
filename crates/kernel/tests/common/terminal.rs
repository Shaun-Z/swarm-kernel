//! A person at a terminal: runs a command of the real program that asks for a passphrase. The
//! program reads it from its controlling terminal and from nowhere else (SPEC §12.4), so it
//! gets one of its own.

use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use serde_json::Value;

use super::{BIN, HANG_LIMIT, Home};

const TTY: &str = "SWARM_KERNEL_TEST_TTY";
const ARGS: &str = "SWARM_KERNEL_TEST_ARGS";
const OUT: &str = "SWARM_KERNEL_TEST_OUT";

/// What a command at the terminal left.
pub struct Done {
    pub ok: bool,
    pub code: Option<i32>,
    /// The JSON on stdout.
    pub out: Value,
    /// Everything on stdout and stderr.
    pub printed: String,
    /// What the person saw.
    pub seen: String,
    /// What was on stdout and stderr when it first asked for a passphrase. Empty if it never did.
    pub before: String,
}

/// Runs the program with `args`. The person types `secret` whenever it asks for a passphrase.
pub fn at_terminal(home: &Home, args: &[&str], secret: &str) -> Done {
    at_prompt(home, args, secret, |_| true)
}

/// Call `before` at the first prompt, before sending the passphrase. Returning
/// false leaves the command without a typed passphrase.
pub fn at_prompt(
    home: &Home,
    args: &[&str],
    secret: &str,
    before: impl FnOnce(u32) -> bool + Send + 'static,
) -> Done {
    let person = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    rustix::io::fcntl_setfd(&person, rustix::io::FdFlags::CLOEXEC).unwrap();
    grantpt(&person).unwrap();
    unlockpt(&person).unwrap();
    let path = ptsname(&person, Vec::new()).unwrap();
    let path = path.to_str().unwrap().to_owned();
    // Open until the program has ended: without any user the terminal hangs up.
    let held = rustix::fs::open(
        path.as_str(),
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();

    let out = home.root.join(format!("out-{}", super::rand_suffix()));
    let mut all = vec!["--home", home.path.to_str().unwrap()];
    all.extend(args);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "common::terminal::becomes_the_program_at_a_terminal",
        ])
        .env(TTY, &path)
        .env(ARGS, serde_json::to_string(&all).unwrap())
        .env(OUT, &out)
        .env("XDG_RUNTIME_DIR", &home.root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let pid = child.id();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (shown, typed) = (seen.clone(), format!("{secret}\n"));
    let mut person = std::fs::File::from(person);
    let printing = out.clone();
    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut printed = None;
        let mut before = Some(before);
        // The program shows the prompt when it is ready to read.
        while let Ok(n @ 1..) = person.read(&mut buf) {
            let mut shown = shown.lock().unwrap();
            shown.extend_from_slice(&buf[..n]);
            if shown.ends_with(b"assphrase: ") {
                printed.get_or_insert_with(|| std::fs::read_to_string(&printing).unwrap());
                if let Some(hook) = before.take()
                    && !hook(pid)
                {
                    break;
                }
                person.write_all(typed.as_bytes()).unwrap();
            }
        }
        printed.unwrap_or_default()
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > HANG_LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{args:?} did not end");
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    drop(held);
    let before = reader.join().unwrap();
    let seen = String::from_utf8(seen.lock().unwrap().clone()).unwrap();
    let printed = std::fs::read_to_string(&out).unwrap();
    let json = printed.lines().rev().find(|l| l.starts_with('{'));
    Done {
        ok: status.success(),
        code: status.code(),
        out: json.map_or(Value::Null, |l| serde_json::from_str(l).unwrap()),
        printed,
        seen,
        before,
    }
}

/// Not a test of its own: [`at_terminal`] starts this test program again with only this
/// function. It takes the terminal and becomes the kernel program, all without `unsafe`.
#[test]
fn becomes_the_program_at_a_terminal() {
    let Some(tty) = std::env::var_os(TTY) else {
        return;
    };
    rustix::process::setsid().unwrap();
    let tty = std::fs::File::options()
        .read(true)
        .write(true)
        .open(tty)
        .unwrap();
    rustix::process::ioctl_tiocsctty(&tty).unwrap();
    let args: Vec<String> = serde_json::from_str(&std::env::var(ARGS).unwrap()).unwrap();
    let out = std::fs::File::create(std::env::var_os(OUT).unwrap()).unwrap();
    let e = Command::new(BIN)
        .args(args)
        .env_remove(TTY)
        .env_remove(ARGS)
        .env_remove(OUT)
        .stdin(tty)
        .stderr(out.try_clone().unwrap())
        .stdout(out)
        .exec();
    panic!("{e}");
}
