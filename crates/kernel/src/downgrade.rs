//! `swarm-kernel swarm downgrade` and `swarm receipt show|consume` (SPEC §12.5):
//! request parsing, the human-facing steps and the output. The transaction itself
//! is the server crate's [`Service::offline_downgrade`], run over the store this
//! process opened; nothing here opens a socket or starts a transport.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::OperatorId;
use swarm_kernel_core::traits::WallMs;
use swarm_kernel_proto::ext_paseo::handback::{
    DOWNGRADE_METHOD, DowngradeReceipt, DowngradeRequest, HandbackRecordOutput,
};
use swarm_kernel_proto::text::Str;
use swarm_kernel_server::{OfflineCheck, OfflineRequest, Service, Store};

use crate::operator::{self, Secret};
use crate::terminal::{Terminal, TerminalError};

/// The command name recorded by a failed passphrase (`operator.passphrase.failed`,
/// Lead ruling #1504 item 7).
pub const COMMAND: &str = "swarm downgrade";

/// [`kernel_err`] of a request whose expected values are out of date.
pub const STALE: &str = "conflict: revision_mismatch";

/// A validated offline downgrade request file (SPEC §12.4 "Request file" with
/// `kind: "operation"` and `method: "swarm.downgrade"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub offline: OfflineRequest,
    /// The request file's optional `receipt`; `--receipt` must equal it.
    pub receipt: Option<PathBuf>,
}

/// A kernel error as one diagnostic line: the code, then the reason or message.
pub fn kernel_err(e: &KernelError) -> String {
    match e {
        KernelError::Refused(r) => format!("{}: {}", r.code().as_str(), r.as_str()),
        KernelError::Conflict(m) => format!("conflict: {m}"),
        KernelError::InvalidParams(m) => format!("invalid_params: {m}"),
        other => format!("{}: {other}", other.code().as_str()),
    }
}

/// Parses and validates the request file's bytes: strict I-JSON, no unknown
/// members, `format` 1, `kind` `operation`, `method` `swarm.downgrade` and params
/// that are exactly a [`DowngradeRequest`].
pub fn parse_request(bytes: &[u8]) -> Result<Request, String> {
    swarm_kernel_proto::strict::check(bytes).map_err(|e| format!("request file: {e:?}"))?;
    let Value::Object(mut top) =
        serde_json::from_slice(bytes).map_err(|_| "request file: not JSON")?
    else {
        return Err("request file: not an object".into());
    };
    const MEMBERS: [&str; 6] = ["format", "operator", "kind", "method", "params", "receipt"];
    if let Some(k) = top.keys().find(|k| !MEMBERS.contains(&k.as_str())) {
        return Err(format!(
            "request file: unknown member {}",
            operator::shown(&[operator::quoted(k)])
        ));
    }
    if top.get("format") != Some(&json!(1)) {
        return Err("request file: format must be 1".into());
    }
    let text = |top: &Map<String, Value>, k: &str| -> Result<String, String> {
        top.get(k)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(format!("request file: `{k}` must be a string"))
    };
    let operator: OperatorId = text(&top, "operator")?
        .parse()
        .map_err(|_| "request file: `operator` is not an operator ID")?;
    if text(&top, "kind")? != "operation" {
        return Err("request file: a downgrade request has kind `operation`".into());
    }
    if text(&top, "method")? != DOWNGRADE_METHOD {
        return Err(format!(
            "request file: `swarm downgrade` reads only method `{DOWNGRADE_METHOD}`"
        ));
    }
    let receipt = match top.get("receipt") {
        None => None,
        Some(Value::String(p)) => Some(PathBuf::from(p)),
        Some(_) => return Err("request file: `receipt` must be a string".into()),
    };
    let Some(Value::Object(params)) = top.remove("params") else {
        return Err("request file: `params` must be an object".into());
    };
    let request_digest =
        swarm_kernel_proto::canonical::request_digest_bytes(DOWNGRADE_METHOD, &params)
            .map_err(|e| format!("request file: params: {e:?}"))?;
    let params: DowngradeRequest = serde_json::from_value(Value::Object(params))
        .map_err(|e| format!("request file: params: {e}"))?;
    Ok(Request {
        offline: OfflineRequest {
            operator,
            params,
            request_digest,
        },
        receipt,
    })
}

/// `--receipt` is authoritative; a request file `receipt` must name the same path
/// (Lead ruling #1504 item 2). Checked before anything else reads the store.
pub fn receipt_path(flag: &Path, request: &Request) -> Result<PathBuf, String> {
    if let Some(file) = &request.receipt
        && file != flag
    {
        return Err("--receipt differs from the request file's receipt".into());
    }
    if !flag.is_absolute() {
        return Err("--receipt must be an absolute path".into());
    }
    Ok(flag.to_path_buf())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The text shown before the passphrase is read, from the request only; values are
/// JSON-encoded, so no control character reaches the terminal.
pub fn summary(r: &Request) -> String {
    let p = &r.offline.params;
    let quoted = |s: &str| Value::String(s.to_owned()).to_string();
    operator::shown(&[
        "Downgrade this Swarm offline (the kernel is stopped)?".to_owned(),
        format!("  operator:                    {}", r.offline.operator),
        format!("  method:                      {DOWNGRADE_METHOD}"),
        format!(
            "  swarm_id:                    {}",
            quoted(&p.swarm_id.0.to_string())
        ),
        format!(
            "  operation_id:                {}",
            quoted(p.operation_id.0.as_str())
        ),
        format!(
            "  native_mode:                 {}",
            p.native_mode.0.as_str()
        ),
        format!(
            "  expected_mode_revision:      {}",
            p.expected_mode_revision.get()
        ),
        format!(
            "  expected_policy_revision:    {}",
            p.expected_policy_revision.get()
        ),
        format!(
            "  expected_lineage_revision:   {}",
            p.expected_lineage_revision.get()
        ),
        format!(
            "  expected_placement_revision: {}",
            p.expected_placement_revision.get()
        ),
        format!(
            "  expected_driver_epoch:       {}",
            p.expected_driver_epoch.get()
        ),
        format!(
            "  request digest:              sha256:{}",
            hex(&r.offline.request_digest)
        ),
        "Every queued and dispatching message and every open lifecycle intent of the Swarm \
         is settled without replay; the plugin must have stopped its own Driver path."
            .to_owned(),
        String::new(),
    ])
}

/// Writes the receipt file; a failure leaves the committed downgrade standing.
pub type WriteReceipt<'a> = dyn FnMut(&Path, &str) -> Result<(), String> + 'a;

/// What `swarm downgrade` prints, and a note for stderr.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub record: HandbackRecordOutput,
    pub note: Option<String>,
}

fn receipt_body(r: &Request, record: &HandbackRecordOutput) -> Result<String, String> {
    let body = DowngradeReceipt {
        format: 1,
        receipt_id: Str(record.handback.header.handback_id.0),
        swarm_id: r.offline.params.swarm_id,
        operation_id: r.offline.params.operation_id.clone(),
        handback_digest: record.handback_digest.clone(),
    };
    serde_json::to_string(&body).map_err(|_| "cannot encode the receipt".into())
}

/// `swarm downgrade` steps after the lock and the store (Lead ruling #1504 item 3):
/// the re-run lookup and the compare-and-set before the passphrase, then the
/// summary, backoff and passphrase, the transaction, and the receipt file.
///
/// A re-run of a committed request asks for no passphrase: it returns the stored
/// record and writes the receipt only when the path is free (ruling #1504 item 6).
/// After the commit a failed receipt write is an error that names the receipt ID;
/// the downgrade stands and a re-run or `swarm receipt show` recovers the record.
pub fn downgrade<S: Store, T: Terminal>(
    service: &mut Service<S>,
    t: &mut T,
    request: &Request,
    receipt: &Path,
    now: &dyn Fn() -> WallMs,
    write_receipt: &mut WriteReceipt<'_>,
) -> Result<Outcome, String> {
    let check = service
        .offline_check(&request.offline)
        .map_err(|e| kernel_err(&e))?;
    let (record, replayed) = match check {
        OfflineCheck::Replay(record) => (*record, true),
        OfflineCheck::Proceed { operator_epoch } => {
            // An older passphrase approves nothing: refused before anything is shown.
            service
                .store()
                .attempts(&request.offline.operator)
                .map_err(|e| kernel_err(&e.into()))?;
            t.show(&summary(request))
                .map_err(|e: TerminalError| e.to_string())?;
            let by = operator::verify(
                service.store_mut(),
                t,
                &request.offline.operator,
                Secret::Passphrase,
                COMMAND,
                now,
            )?;
            let record = service
                .offline_downgrade(&request.offline, operator_epoch, by)
                .map_err(|e| kernel_err(&e))?;
            (record, false)
        }
    };
    let id = record.handback.header.handback_id.0;
    if replayed && std::fs::symlink_metadata(receipt).is_ok() {
        return Ok(Outcome {
            record,
            note: Some(format!(
                "already committed: printed the stored record; {} exists and was left as is",
                receipt.display()
            )),
        });
    }
    let body = receipt_body(request, &record)?;
    if let Err(e) = write_receipt(receipt, &body) {
        return Err(format!(
            "{e}; the downgrade is committed (receipt ID {id}): run the same request again \
             or `swarm receipt show --receipt-id {id}`"
        ));
    }
    Ok(Outcome {
        record,
        note: replayed.then(|| "already committed: printed the stored record".to_owned()),
    })
}
