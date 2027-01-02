//! `swarm show`, `swarm receipt show` (SPEC §12.3 and EXT-PASEO §12.5, "Reading without a
//! kernel") and `audit show` (SPEC §12.3): commands that somebody runs while the kernel cannot
//! run. They read the ledger on a read-only connection in one read transaction, and every refusal
//! starts with a stable code.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{HandbackId, NodeId, SwarmId};
use swarm_kernel_core::shown::{EventPage, ShownEvent, ShownStore as _};
use swarm_kernel_core::traits::NoFaults;
use swarm_kernel_proto::ext_paseo::handback::{MAX_RECEIPT_SHOW_BYTES, MAX_SWARM_SHOW_BYTES};
use swarm_kernel_server::{Config, Service};
use swarm_kernel_store::{OpenError, SqliteStore};

use crate::home::{self, Lock, LockState};
use crate::{downgrade, os, summary};

/// Why one of these commands printed nothing: a row of the table in SPEC §12.3.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    /// `<code>: <text>`.
    line: String,
}

/// One line, whatever the text quotes: a path may contain a line break.
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.line.chars() {
            if c.is_control() {
                write!(f, "{}", c.escape_default())?;
            } else {
                write!(f, "{c}")?;
            }
        }
        Ok(())
    }
}

fn refusal(code: &str, text: impl fmt::Display) -> Refusal {
    Refusal {
        line: format!("{code}: {text}"),
    }
}

/// The kernel's codes that the table names; any other error is a failed read.
fn kernel_refusal(e: &KernelError) -> Refusal {
    match e {
        KernelError::NotFound | KernelError::Conflict(_) | KernelError::CorruptStore(_) => {
            Refusal {
                line: downgrade::kernel_err(e),
            }
        }
        e => refusal("ledger_unusable", format_args!("the read failed ({e})")),
    }
}

fn open_refusal(e: &OpenError) -> Refusal {
    let code = match e {
        OpenError::UnsafeDirectory(_) => "home_unusable",
        OpenError::Missing => "ledger_missing",
        OpenError::NeedsMigration(_) => "ledger_older",
        OpenError::Incompatible(_) => "ledger_incompatible",
        OpenError::NewerVersion(_) => "ledger_newer",
        OpenError::UnsafeFile(_) | OpenError::Unfinished | OpenError::Unavailable => {
            "ledger_unusable"
        }
        OpenError::Corrupt
        | OpenError::AuditNumbers
        | OpenError::NobodysPassphrase
        | OpenError::DamagedUpgrade(_)
        | OpenError::WrongNumber(_)
        | OpenError::OtherSchema => "corrupt_store",
    };
    refusal(code, e)
}

/// Prints `swarm_show_record` for `--swarm`. The instance lock is held until the output
/// is written.
pub fn swarm_show(home: Option<&str>, swarm: &str, out: &mut dyn Write) -> Result<(), Refusal> {
    let swarm: SwarmId = swarm
        .parse()
        .map_err(|_| refusal("invalid_params", "--swarm is not a Swarm ID"))?;
    let (home, lock) = enter(home)?;
    let _lock = lock.ok_or_else(|| {
        refusal(
            "kernel_running",
            "another process holds the instance lock. Beside `swarm-kernel serve` use \
             paseo.swarm.mode.get and policy.get, or stop it first",
        )
    })?;
    let record = open(&home)?
        .swarm_show(&swarm)
        .map_err(|e| kernel_refusal(&e))?;
    print(serde_json::to_value(record), MAX_SWARM_SHOW_BYTES, out)
}

/// Prints `handback_record` for `--receipt-id`, beside a running `serve` too. A lock
/// that was free is held until the output is written.
pub fn receipt_show(home: Option<&str>, id: &str, out: &mut dyn Write) -> Result<(), Refusal> {
    let id: HandbackId = id
        .parse()
        .map_err(|_| refusal("invalid_params", "--receipt-id is not a hand-back ID"))?;
    let (home, _lock) = enter(home)?;
    let record = open(&home)?
        .handback_record(&id)
        .map_err(|e| kernel_refusal(&e))?;
    print(serde_json::to_value(record), MAX_RECEIPT_SHOW_BYTES, out)
}

/// Prints the events of `page`, the newest first, beside a running `serve` too. No value in the
/// ledger stops it, because it is for finding out what happened to one that no kernel serves. A
/// lock that was free is held until the output is written.
pub fn audit_show(
    home: Option<&str>,
    page: &EventPage,
    out: &mut dyn Write,
) -> Result<(), Refusal> {
    let (home, _lock) = enter(home)?;
    let store =
        SqliteStore::open_to_look(&home, Arc::new(NoFaults)).map_err(|e| open_refusal(&e))?;
    let shown = (store.event_page(page)).map_err(|e| kernel_refusal(&KernelError::from(e)))?;
    let entries: Vec<Value> = shown.into_iter().map(event).collect();
    writeln!(out, "{}", summary::escaped(&json!({ "entries": entries })))
        .and_then(|()| out.flush())
        .map_err(|_| refusal("output_failed", "cannot write to stdout"))
}

/// An entry of `audit show`. A field that is absent and not in `damaged` is not stored.
fn event(e: ShownEvent) -> Value {
    let fields = [
        ("id", Some(json!(e.number))),
        ("at_ms", e.at.map(|at| json!(at.0))),
        ("swarm_id", e.swarm.map(|s| json!(s.to_string()))),
        ("delivery_id", e.delivery.map(|d| json!(d.to_string()))),
        ("kind", e.kind.map(|k| json!(k))),
        ("actor", e.actor.map(|a| json!(a.to_string()))),
        ("detail", e.detail.map(|d| json!(d))),
        ("damaged", (!e.damaged.is_empty()).then(|| json!(e.damaged))),
    ];
    let stored = (fields.into_iter()).filter_map(|(name, value)| Some((name.to_owned(), value?)));
    Value::Object(stored.collect())
}

/// The checked home, and its instance lock unless another process holds it.
fn enter(home: Option<&str>) -> Result<(PathBuf, Option<Lock>), Refusal> {
    let unusable = |e: String| refusal("home_unusable", e);
    let home = home::resolve(home).map_err(unusable)?;
    home::check_home(&home).map_err(unusable)?;
    let lock = match home::lock(&home, true).map_err(unusable)? {
        LockState::Held(lock) => Some(lock),
        LockState::Busy => None,
    };
    Ok((home, lock))
}

/// A service over the read-only ledger: no transport, no configuration file and no node
/// identity; the two reads need none of them. Damage stops only the Swarm or the record that
/// it is in, and the checks of a start find it.
fn open(home: &Path) -> Result<Service<SqliteStore>, Refusal> {
    let store =
        SqliteStore::open_to_show(home, Arc::new(NoFaults)).map_err(|e| open_refusal(&e))?;
    // With a damaged node the store says nothing about the numbers of this node. A read that
    // only failed just now must not look like that.
    let node = match store.stored_node() {
        Err(e) if e.is_passing() => return Err(kernel_refusal(&e.into())),
        node => node.ok().flatten(),
    };
    let mut service = Service::without_leases(
        store,
        Arc::new(os::SystemClock::new()),
        Arc::new(os::OsRandom),
        Arc::new(NoFaults),
        Config::new(node.unwrap_or(NodeId::from_u128(0))),
    );
    service.mark_damaged().map_err(|e| kernel_refusal(&e))?;
    Ok(service)
}

/// Writes `record` as one line of at most `max` bytes.
fn print(
    record: serde_json::Result<Value>,
    max: usize,
    out: &mut dyn Write,
) -> Result<(), Refusal> {
    let mut line = record
        .map_err(|_| refusal("corrupt_store", "the stored rows do not encode"))?
        .to_string();
    line.push('\n');
    if line.len() > max {
        let text = format!("the output would have {} bytes, above {max}", line.len());
        return Err(refusal("corrupt_store", text));
    }
    out.write_all(line.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|_| refusal("output_failed", "cannot write to stdout"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_is_one_line() {
        let r = refusal("home_unusable", "the home /a\nb\u{1b}[31m does not exist");
        assert_eq!(
            r.to_string(),
            "home_unusable: the home /a\\nb\\u{1b}[31m does not exist"
        );
    }

    #[test]
    fn an_output_above_its_limit_is_not_printed() {
        let record = || Ok(json!({"a": 1}));
        let mut out = Vec::new();
        assert_eq!(print(record(), 8, &mut out), Ok(()));
        assert_eq!(out, b"{\"a\":1}\n");
        out.clear();
        let refused = print(record(), 7, &mut out).unwrap_err().to_string();
        assert!(refused.starts_with("corrupt_store: "), "{refused}");
        assert!(out.is_empty());
    }

    /// No other code than those of the table, whatever the read answers.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn kernel_errors_have_a_code_of_the_table() {
        let code = |e: KernelError| {
            let line = kernel_refusal(&e).to_string();
            line.split_once(": ").unwrap().0.to_owned()
        };
        assert_eq!(code(KernelError::NotFound), "not_found");
        assert_eq!(code(KernelError::Conflict("x")), "conflict");
        assert_eq!(
            code(swarm_kernel_core::traits::StoreError::corrupt().into()),
            "corrupt_store"
        );
        for e in [
            KernelError::Internal,
            KernelError::Busy { retry_after_ms: 1 },
            KernelError::InvalidParams("x".into()),
        ] {
            assert_eq!(code(e), "ledger_unusable");
        }
    }
}
