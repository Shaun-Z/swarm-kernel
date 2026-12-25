//! `swarm-kernel swarm downgrade prepare` (SPEC §12.5 "Preparing the request"): builds
//! the request file for `swarm downgrade` from the current state of the ledger. It
//! reads no secret and writes one file, the request. Everything it reads comes from a
//! store opened with `SqliteStore::open_read_only`.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use swarm_kernel_core::ext_paseo::switch::NativeMode;
use swarm_kernel_core::ids::{OperationId, SwarmId};
use swarm_kernel_proto::ext_paseo::handback::{DOWNGRADE_METHOD, DowngradeRequest};
use swarm_kernel_proto::text::{Digest, Str, Uint53};
use swarm_kernel_server::{OfflineCheck, OfflineState, OfflineView, Service, Store};

use crate::downgrade::{kernel_err, parse_request};
use crate::operator;

/// The arguments of the command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// The kernel home, for the next command that the text names.
    pub home: PathBuf,
    pub swarm: SwarmId,
    pub native_mode: NativeMode,
    pub operation: OperationId,
    pub out: PathBuf,
}

/// Creates the request file and returns its absolute path.
pub type WriteRequest<'a> = dyn FnMut(&Path, &str) -> Result<PathBuf, String> + 'a;

/// What the command prints once the file is written.
#[derive(Debug, Clone, PartialEq)]
pub struct Prepared {
    pub path: PathBuf,
    /// The object on stdout.
    pub summary: Value,
    /// The text on stderr.
    pub text: String,
}

/// One word of a POSIX shell command line.
pub fn shell_word(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-:".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// The refusal of a command that reads only: the ledger has the older schema version
/// `v`, and which command upgrades it.
pub fn older_schema(home: &Path, v: u32) -> String {
    format!(
        "the ledger has the older schema version {v}. With the kernel stopped, upgrade it \
         with: swarm-kernel --home {} principal list. Then run this command again",
        shell_word(&home.to_string_lossy())
    )
}

/// What `swarm downgrade` adds on stderr when the request is out of date.
pub fn stale_hint(home: &Path, p: &DowngradeRequest) -> String {
    format!(
        "the request is out of date. Write a new one with: \
         swarm-kernel --home {} swarm downgrade prepare --swarm {} --native-mode {} \
         --operation-id {} --out <path of a new file>",
        shell_word(&home.to_string_lossy()),
        p.swarm_id.0,
        p.native_mode.0.as_str(),
        shell_word(p.operation_id.0.as_str()),
    )
}

fn uint(value: u64) -> Result<Uint53, String> {
    Uint53::try_from(value).map_err(|_| "corrupt_store".to_owned())
}

fn transition(state: &OfflineState) -> Option<Value> {
    state.transition.as_ref().map(|t| {
        json!({
            "transition_id": t.transition_id.to_string(),
            "to": t.to.as_str(),
            "phase": t.phase.as_str(),
            "operation_id": t.operation_id.as_str(),
        })
    })
}

/// The text for the human. Free text from the store is JSON-encoded, so no control
/// character reaches the terminal.
fn text(a: &Args, s: &OfflineState, path: &Path, digest: &str, passphrase: bool) -> String {
    let quoted = |s: &str| operator::shown(&[Value::String(s.to_owned()).to_string()]);
    let open = s.transition.as_ref().map_or_else(
        || "none".to_owned(),
        |t| {
            format!(
                "{} to {} in {}, operation {}; the downgrade will abort it",
                t.transition_id,
                t.to,
                t.phase,
                quoted(t.operation_id.as_str())
            )
        },
    );
    let title = s.team_title.as_deref().unwrap_or(s.swarm.team_id.as_str());
    let home = shell_word(&a.home.to_string_lossy());
    let mut lines = vec![
        "Wrote the request for an offline downgrade. The ledger was not changed.".to_owned(),
        format!("  request file:       {}", quoted(&path.to_string_lossy())),
        format!("  swarm_id:           {}", a.swarm),
        format!("  team:               {}", quoted(title)),
        format!("  operator:           {}", s.operator),
        format!("  operation_id:       {}", quoted(a.operation.as_str())),
        format!("  native_mode:        {}", a.native_mode),
        "  authority:          kernel".to_owned(),
        format!("  mode_revision:      {}", s.revisions.mode),
        format!("  policy_revision:    {}", s.revisions.policy),
        format!("  lineage_revision:   {}", s.revisions.lineage),
        format!("  placement_revision: {}", s.revisions.placement),
        format!("  driver_epoch:       {}", s.driver_epoch),
        format!("  open transition:    {open}"),
        format!("  open deliveries:    {}", s.open_deliveries),
        format!("  open intents:       {}", s.open_intents),
        format!("  request digest:     {digest}"),
    ];
    if !passphrase {
        lines.push(format!(
            "The operator has no passphrase, and the downgrade asks for it. Set one first: \
             swarm-kernel --home {home} operator passphrase set --id {}",
            s.operator
        ));
    }
    lines.push(format!(
        "Next, while the kernel is stopped: swarm-kernel --home {home} swarm downgrade \
         --request {} --receipt <absolute path of a new file>",
        shell_word(&path.to_string_lossy())
    ));
    lines.join("\n")
}

/// The steps after the lock and the read-only store: the current state, the request,
/// every check that `swarm downgrade` makes before the passphrase on exactly the bytes
/// that go into the file, and then the file.
pub fn prepare<S: Store>(
    service: &mut Service<S>,
    a: &Args,
    write: &mut WriteRequest<'_>,
) -> Result<Prepared, String> {
    let view = service
        .offline_view(&a.swarm, &a.operation)
        .map_err(|e| kernel_err(&e))?;
    let state = match view {
        OfflineView::State(state) => *state,
        OfflineView::NoOperator => {
            return Err(format!(
                "forbidden: no live operator has this Swarm. Give it to one first: \
                 swarm-kernel --home {} swarm adopt --operator <op_id> --swarm {}",
                shell_word(&a.home.to_string_lossy()),
                a.swarm
            ));
        }
        OfflineView::Committed(id) => {
            return Err(format!(
                "conflict: operation_conflict: a downgrade with this operation_id is already \
                 committed as {id}. To see it: swarm-kernel --home {} swarm receipt show \
                 --receipt-id {id}",
                shell_word(&a.home.to_string_lossy())
            ));
        }
    };
    let params = DowngradeRequest {
        swarm_id: Str(a.swarm),
        operation_id: Str(a.operation.clone()),
        native_mode: Str(a.native_mode),
        expected_mode_revision: uint(state.revisions.mode)?,
        expected_policy_revision: uint(state.revisions.policy)?,
        expected_lineage_revision: uint(state.revisions.lineage)?,
        expected_placement_revision: uint(state.revisions.placement)?,
        expected_driver_epoch: uint(state.driver_epoch)?,
    };
    let body = json!({
        "format": 1,
        "operator": state.operator.to_string(),
        "kind": "operation",
        "method": DOWNGRADE_METHOD,
        "params": params,
    })
    .to_string();
    let request = parse_request(body.as_bytes())?.offline;
    match service
        .offline_check(&request)
        .map_err(|e| kernel_err(&e))?
    {
        OfflineCheck::Proceed { .. } => {}
        // `offline_view` found no earlier run under the same lock.
        OfflineCheck::Replay(_) => return Err("corrupt_store".into()),
    }
    let passphrase = service
        .store()
        .passphrase(&state.operator)
        .map_err(|e| kernel_err(&e.into()))?
        .is_some();
    let path = write(&a.out, &body)?;
    let digest = Digest::sha256(&request.request_digest);
    let mut summary = Map::new();
    let mut put = |k: &str, v: Value| summary.insert(k.to_owned(), v);
    put("format", json!(1));
    put("request", json!(path.to_string_lossy()));
    put("operator", json!(state.operator.to_string()));
    put("passphrase_set", json!(passphrase));
    put("swarm_id", json!(a.swarm.to_string()));
    put("operation_id", json!(a.operation.as_str()));
    put("native_mode", json!(a.native_mode.as_str()));
    put("request_digest", json!(digest.as_str()));
    put("authority", json!("kernel"));
    put("mode_revision", json!(state.revisions.mode));
    put("policy_revision", json!(state.revisions.policy));
    put("lineage_revision", json!(state.revisions.lineage));
    put("placement_revision", json!(state.revisions.placement));
    put("driver_epoch", json!(state.driver_epoch));
    if let Some(t) = transition(&state) {
        put("open_transition", t);
    }
    put("open_deliveries", json!(state.open_deliveries));
    put("open_intents", json!(state.open_intents));
    Ok(Prepared {
        text: text(a, &state, &path, digest.as_str(), passphrase),
        path,
        summary: Value::Object(summary),
    })
}

#[cfg(test)]
mod tests {
    use super::shell_word;

    #[test]
    fn shell_words_are_quoted() {
        assert_eq!(shell_word("/tmp/a-b_c.json"), "/tmp/a-b_c.json");
        assert_eq!(shell_word("/tmp/a b"), "'/tmp/a b'");
        assert_eq!(shell_word("$(x)'y"), r"'$(x)'\''y'");
        assert_eq!(shell_word(""), "''");
    }
}
