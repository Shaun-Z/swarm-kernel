//! `swarm-kernel swarm adopt` (SPEC §12.6): the human-facing steps. The checks and the
//! transaction are the server crate's [`Service::adopt_check`] and [`Service::adopt`],
//! run over the store this process opened; nothing here opens a socket.

use serde_json::Value;
use swarm_kernel_core::ids::{OperatorId, SwarmId};
use swarm_kernel_core::traits::WallMs;
use swarm_kernel_proto::adopt::AdoptRecord;
use swarm_kernel_server::{AdoptCheck, AdoptView, Service, Store};

use crate::downgrade::kernel_err;
use crate::operator::{self, Secret};
use crate::terminal::Terminal;

/// The command name recorded by a failed passphrase (`operator.passphrase.failed`).
pub const COMMAND: &str = "swarm adopt";

/// The text shown before the passphrase is read. Free text from the store is
/// JSON-encoded, so no control character reaches the terminal.
pub fn summary(v: &AdoptView) -> String {
    let quoted = |s: &str| Value::String(s.to_owned()).to_string();
    // `adopt_check` found it to be one of the two.
    let last = v.previous_operator;
    let previous = if last == v.operator {
        "the same operator, which has lost its grant".to_owned()
    } else {
        format!("{last} (revoked)")
    };
    let granted: Vec<String> = v.granted.iter().map(ToString::to_string).collect();
    let granted = if granted.is_empty() {
        "none (create them under this operator before or after)".to_owned()
    } else {
        granted.join(" ")
    };
    let transition = v.transition.as_ref().map_or_else(
        || "none".to_owned(),
        |t| {
            format!(
                "{} to {} in {}, operation {}; it will be aborted",
                t.transition_id,
                t.to,
                t.phase,
                quoted(t.operation_id.as_str())
            )
        },
    );
    let title = v.team_title.as_deref().unwrap_or(v.swarm.team_id.as_str());
    operator::shown(&[
        "Give this Swarm to another operator (the kernel is stopped)?".to_owned(),
        format!("  swarm_id:              {}", v.swarm.swarm_id),
        format!("  team:                  {}", quoted(title)),
        format!("  locator:               {}", quoted(&v.swarm.locator)),
        format!("  new operator:          {}", v.operator),
        format!("  earlier operator:      {previous}"),
        format!("  drivers and observers: {granted}"),
        format!("  authority:             {}", v.authority),
        format!("  mode_revision:         {}", v.revisions.mode),
        format!("  policy_revision:       {}", v.revisions.policy),
        format!("  lineage_revision:      {}", v.revisions.lineage),
        format!("  placement_revision:    {}", v.revisions.placement),
        format!("  driver_epoch:          {}", v.driver_epoch),
        format!("  open transition:       {transition}"),
        "The authority and every revision stay as they are. Member sessions stay bound to the \
         earlier operator's driver."
            .to_owned(),
        String::new(),
    ])
}

/// `swarm adopt` steps after the lock and the store: the checks, then the summary,
/// backoff and passphrase, then the transaction. An operator that already has the
/// Swarm gets the current state (`adopted: false`) and is asked for nothing.
pub fn adopt<S: Store, T: Terminal>(
    service: &mut Service<S>,
    t: &mut T,
    operator: OperatorId,
    swarm: &SwarmId,
    now: &dyn Fn() -> WallMs,
) -> Result<AdoptRecord, String> {
    let view = match service
        .adopt_check(operator, swarm)
        .map_err(|e| kernel_err(&e))?
    {
        AdoptCheck::Already(record) => return Ok(*record),
        AdoptCheck::Proceed(view) => *view,
    };
    t.show(&summary(&view)).map_err(|e| e.to_string())?;
    let by = operator::verify(
        service.store_mut(),
        t,
        &operator,
        Secret::Passphrase,
        COMMAND,
        now,
    )?;
    service.adopt(&view, by).map_err(|e| kernel_err(&e))
}
