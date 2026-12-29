//! Native Cargo shard runner, compiled once by test-part.sh with the pinned host rustc.
//! Standalone checks: rustfmt --edition 2024 --check scripts/test-part-runner.rs
//! and clippy-driver --edition=2024 -D warnings scripts/test-part-runner.rs -o <scratch-exe>.

#![forbid(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};

fn main() {
    match run() {
        Ok(code) => process::exit(code),
        Err(error) => {
            eprintln!("test-part: {error}");
            process::exit(1);
        }
    }
}

#[derive(Default)]
struct State {
    load: Vec<usize>,
    tests: Vec<String>,
    selected: Vec<usize>,
    ran: usize,
    exits: Vec<i32>,
}

impl State {
    fn read(dir: &Path, parts: usize) -> io::Result<Self> {
        let Some(snapshot) = read_optional(&dir.join("state"))? else {
            return Ok(Self {
                load: vec![0; parts],
                ..Self::default()
            });
        };
        let mut lines = snapshot.lines();
        let load = lines
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .map(number)
            .collect::<io::Result<Vec<_>>>()?;
        if load.len() != parts {
            return Err(io::Error::other(format!(
                "{} parts instead of {parts}",
                load.len()
            )));
        }
        let ran = number(lines.next().unwrap_or_default())?;
        let selected = lines
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .map(number)
            .collect::<io::Result<Vec<_>>>()?;
        let exits = lines
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .map(str::parse::<i32>)
            .collect::<Result<_, _>>()
            .map_err(io::Error::other)?;
        Ok(Self {
            load,
            ran,
            exits,
            selected,
            tests: lines.map(str::to_owned).collect(),
        })
    }

    fn record(&self, dir: &Path) -> io::Result<()> {
        let join = |v: &[usize]| v.iter().map(usize::to_string).collect::<Vec<_>>().join(" ");
        let snapshot = format!(
            "{}\n{}\n{}\n{}\n{}",
            join(&self.load),
            self.ran,
            join(&self.selected),
            self.exits
                .iter()
                .map(i32::to_string)
                .collect::<Vec<_>>()
                .join(" "),
            self.tests.join("\n")
        );
        replace(dir, "state", &snapshot)
    }

    fn summarize(&self, dir: &Path) -> io::Result<()> {
        let rows = self
            .tests
            .iter()
            .enumerate()
            .map(|(i, row)| format!("{i} {row}\n"));
        let inventory: Vec<_> = rows.collect();
        let mut mine = String::new();
        for &i in &self.selected {
            let row = inventory
                .get(i)
                .ok_or_else(|| io::Error::other("invalid saved ordinal"))?;
            mine.push_str(row);
        }
        fs::write(dir.join("list"), inventory.concat())?;
        fs::write(dir.join("mine"), mine)?;
        fs::write(dir.join("total"), format!("{}\n", self.tests.len()))?;
        fs::write(dir.join("chosen"), format!("{}\n", self.selected.len()))?;
        fs::write(dir.join("ran"), format!("{}\n", self.ran))?;
        fs::write(
            dir.join("failed"),
            if self.exits.iter().any(|code| *code != 0) {
                "1\n"
            } else {
                "0\n"
            },
        )
    }

    fn assign(&mut self, label: &str, tests: &[String], part: usize) -> io::Result<Vec<String>> {
        let mut order: Vec<_> = (0..self.load.len()).collect();
        order.sort_unstable_by_key(|&part| (self.load[part], part));
        let (mut seconds, shared) = weight(label, tests.len());
        if tests.is_empty() {
            order.clear();
        } else if shared {
            seconds /= order.len();
        } else {
            order.truncate(1);
        }
        for &part in &order {
            self.load[part] = add(self.load[part], seconds)?;
        }
        let mut chosen = Vec::new();
        for (i, test) in tests.iter().enumerate() {
            if order[i % order.len()] == part - 1 {
                self.selected.push(self.tests.len());
                chosen.push(test.clone());
            }
            self.tests.push(format!("{label} {test}"));
        }
        Ok(chosen)
    }
}

fn run() -> io::Result<i32> {
    let mut args = env::args_os().skip(1);
    let mode = next(&mut args, "mode")?;
    let dir = PathBuf::from(next(&mut args, "state")?);
    let parts = number(&next(&mut args, "part count")?.to_string_lossy())?;
    if parts == 0 || parts > 9999 {
        return Err(io::Error::other("invalid part count"));
    }
    let mut state = State::read(&dir, parts)?;
    if mode == "summarize" {
        let mut incomplete = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let name = entry?.file_name();
            if let Some(binary) = name.to_str().and_then(|name| name.strip_prefix("pending-")) {
                incomplete.push(binary.to_owned());
            }
        }
        incomplete.sort_unstable();
        for name in &incomplete {
            eprintln!("test-part: {name} began but has no confirmed result");
        }
        state.summarize(&dir)?;
        return Ok(i32::from(!incomplete.is_empty()));
    }
    if mode != "run" {
        return Err(io::Error::other("unknown runner mode"));
    }
    let part = number(&next(&mut args, "part")?.to_string_lossy())?;
    if part == 0 || part > parts {
        return Err(io::Error::other("invalid part"));
    }
    let exe = PathBuf::from(next(&mut args, "test executable")?);
    let args: Vec<_> = args.collect();
    let name = exe
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("test executable has no UTF-8 name"))?;
    let stem = name.strip_suffix(".exe").unwrap_or(name);
    let label = stem.rsplit_once('-').map_or(stem, |(label, _)| label);

    // Cargo invokes each binary serially within a part. The assignment is committed
    // before executing any tests, so even a failed binary contributes to later placement.
    let pending = dir.join(format!("pending-{name}"));
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pending)?;
    let tests = list(&exe)?;
    let selected = state.assign(label, &tests, part)?;
    state.record(&dir)?;
    println!(
        "test-part: {label}: {} of {} tests",
        selected.len(),
        tests.len()
    );

    let mut code = 0;
    let mut remaining = selected.as_slice();
    while !remaining.is_empty() {
        let mut length = 0;
        let end = remaining
            .iter()
            .take_while(|test| {
                if length >= 24000 {
                    return false;
                }
                length += test.len() + 1;
                true
            })
            .count();
        let status = execute(&exe, &remaining[..end], &args)?;
        if status != 0 {
            code = status;
        }
        state.ran = add(state.ran, end)?;
        remaining = &remaining[end..];
    }
    state.exits.push(code);
    state.record(&dir)?;
    fs::remove_file(pending)?;
    Ok(code)
}

fn read_optional(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn replace(dir: &Path, name: &str, text: &str) -> io::Result<()> {
    let temporary = dir.join(format!("{name}.next"));
    fs::write(&temporary, text)?;
    fs::rename(temporary, dir.join(name))
}

fn next(args: &mut impl Iterator<Item = OsString>, what: &str) -> io::Result<OsString> {
    args.next()
        .ok_or_else(|| io::Error::other(format!("missing {what}")))
}

fn number(text: &str) -> io::Result<usize> {
    text.parse().map_err(io::Error::other)
}

fn add(a: usize, b: usize) -> io::Result<usize> {
    a.checked_add(b)
        .ok_or_else(|| io::Error::other("test counter overflow"))
}

fn list(exe: &Path) -> io::Result<Vec<String>> {
    let output = Command::new(exe)
        .arg("--list")
        .stderr(Stdio::inherit())
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{} --list: {}",
            exe.display(),
            output.status
        )));
    }
    let text = String::from_utf8(output.stdout).map_err(io::Error::other)?;
    let mut tests = Vec::new();
    let mut reported = None;
    for line in text.lines().filter(|l| !l.is_empty()) {
        if let Some(name) = line.strip_suffix(": test") {
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b':')
            {
                return Err(io::Error::other(format!("unexpected test name: {name}")));
            }
            tests.push(name.to_owned());
        } else {
            let fields: Vec<_> = line.split_whitespace().collect();
            match fields.as_slice() {
                [count, "test," | "tests,", "0", "benchmark" | "benchmarks"]
                    if reported.is_none() =>
                {
                    reported = Some(number(count)?);
                }
                _ => {
                    return Err(io::Error::other(format!(
                        "unexpected test inventory line: {line}"
                    )));
                }
            }
        }
    }
    if reported == Some(tests.len()) {
        Ok(tests)
    } else {
        Err(io::Error::other("test inventory is incomplete"))
    }
}

// Per-binary seconds from the slower Windows target in CI run 52514851317.
// The boolean means that the binary's tests are spread across the parts.
fn weight(label: &str, count: usize) -> (usize, bool) {
    match label {
        "damaged_swarm" => (7104, true),
        "authority_change" => (2689, false),
        "verifier_leaked_two_damage" => (1933, false),
        "verifier_switch" => (1119, false),
        "one_commit" => (999, false),
        "handed_back" => (969, false),
        "left_over" => (953, false),
        "verifier_nobodys" => (794, false),
        "settle_reads" => (652, false),
        "verifier_damage" => (534, false),
        "verifier_reconcile_reads" => (512, false),
        "held_writes" => (450, false),
        "downgrade" => (415, false),
        "lost_race" => (360, false),
        "session_move" => (329, false),
        "verifier_leaked_walk" => (301, false),
        "stale_index" => (297, false),
        "one_way_in" => (287, false),
        "timer_shares" => (261, false),
        "verifier_gate" => (259, false),
        "verifier_one_commit" => (246, false),
        "verifier_used_members" => (239, false),
        "verifier_second_run" => (232, false),
        "older_rows" => (215, false),
        "verifier_timer_wakes" => (211, false),
        "timer_instants" => (200, false),
        "verifier_timer_full" => (188, false),
        "mode_drivers" => (176, false),
        "verifier_session_members" => (157, false),
        "verifier_credential_member" => (148, false),
        "verifier_interleaved" => (144, false),
        "verifier_approval" => (140, false),
        "closed_connection" => (138, false),
        "removing_power" => (134, false),
        "verifier_open_deliveries" => (124, false),
        "timer_slices" => (115, false),
        "verifier_handback_exposed" => (107, false),
        "verifier_leaked_two" => (96, false),
        "verifier_switch_rows" => (95, false),
        "damaged_identity" => (85, false),
        "frame_limits" => (81, false),
        "verifier_timer_bound" => (81, false),
        "visibility" => (80, false),
        "vectors" => (73, false),
        "verifier_past_sessions" => (71, false),
        "verifier_settle_passes" => (71, false),
        "manifest" => (70, false),
        "session_members" => (67, false),
        "verifier_turns" => (66, false),
        "verifier_settle_stranger" => (64, false),
        "lease_selection" => (63, false),
        "shown" => (61, false),
        "timer_turns" => (53, false),
        "verifier_damaged_driver" => (52, false),
        "vector_runner" => (50, false),
        "revocation_damage" => (48, false),
        "verifier_inbox_bytes" => (45, false),
        "intent_evidence" => (42, false),
        "verifier_timer_turns" => (42, false),
        "switch_approval" => (38, false),
        "verifier_consumed" => (37, false),
        "verifier_inbox" => (36, false),
        "verifier_marks_told" => (36, false),
        "leaked_token" => (35, false),
        "verifier_hint" => (32, false),
        "settlement_evidence" => (30, false),
        "suspended" => (30, false),
        "verifier_no_native" => (30, false),
        "credential_events" => (28, false),
        "credential_attack" => (26, false),
        "verifier_leaked" => (25, false),
        "verifier_removal" => (25, false),
        _ => (1 + count / 2, false),
    }
}

fn execute(exe: &Path, chosen: &[String], args: &[OsString]) -> io::Result<i32> {
    let mut child = Command::new(exe)
        .arg("--exact")
        .args(chosen)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()?;
    let output = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing test output"))?;
    let result = count_results(BufReader::new(output), &mut io::stdout().lock());
    let status = child.wait()?;
    // Every launched batch is attempted once. A crash may leave no libtest summary,
    // but its exit status still makes the Cargo invocation fail and cannot be hidden.
    if !status.success() {
        eprintln!("test-part: {} exited with {status}", exe.display());
    }
    let got = result?;
    if got != Some(chosen.len()) {
        return Err(io::Error::other(format!(
            "{}: expected {} test results, received {got:?}",
            exe.display(),
            chosen.len()
        )));
    }
    Ok(status.code().unwrap_or(1))
}

fn count_results(mut reader: impl BufRead, writer: &mut impl Write) -> io::Result<Option<usize>> {
    let mut total = None;
    let mut line = Vec::new();
    while reader.read_until(b'\n', &mut line)? != 0 {
        writer.write_all(&line)?;
        if line
            .windows(b"test result: ".len())
            .any(|w| w == b"test result: ")
        {
            let text = String::from_utf8_lossy(&line);
            let plain = without_color(&text);
            if let Some(summary) = plain.strip_prefix("test result: ") {
                let fields: Vec<_> = summary.split_whitespace().collect();
                let mut count = total.unwrap_or(0);
                for pair in fields.windows(2) {
                    if matches!(pair[1], "passed;" | "failed;" | "ignored;" | "measured;") {
                        count = add(count, number(pair[0])?)?;
                    }
                }
                total = Some(count);
            }
        }
        line.clear();
    }
    Ok(total)
}

fn without_color(line: &str) -> String {
    let mut plain = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            while chars
                .peek()
                .is_some_and(|c| c.is_ascii_digit() || *c == ';')
            {
                chars.next();
            }
            if chars.peek() == Some(&'m') {
                chars.next();
            }
        } else {
            plain.push(c);
        }
    }
    plain
}
