//! The stage-flow table of SPEC §13.8 (`protocol/stage-flow.md`) and the per-attempt
//! state it drives: `stage_not_allowed`, `attempt_closed`, late predecessors, and the
//! implied stages whose absence becomes `missing`.

use serde::{Deserialize, Serialize};
use swarm_kernel_core::ids::MAX_SAFE_INTEGER;
use swarm_kernel_proto::ext_paseo::shadow::{NativeOutcome, Operation, StageName};

use Operation as O;
use StageName as N;

/// The allowed stages of `op`, in flow order; the first is the attempt's first stage.
pub fn stages(op: Operation) -> &'static [StageName] {
    match op {
        O::DirectSend => &[N::Submit, N::Handoff, N::Outcome],
        O::CappedSend => &[N::Submit, N::Enqueue, N::Outcome],
        O::Drain => &[N::Drain, N::Handoff, N::Outcome],
        O::Expiry => &[N::Expiry, N::Outcome],
        O::AgentOpen | O::AgentTurn | O::AgentArchive | O::Feed | O::Status => &[N::Outcome],
        O::Spawn
        | O::SpawnApproval
        | O::Terminate
        | O::ModelGuide
        | O::Apply
        | O::Reset
        | O::Reconnect
        | O::Restore => &[N::Submit, N::Outcome],
    }
}

pub fn allowed(op: Operation, stage: StageName) -> bool {
    stages(op).contains(&stage)
}

/// What follows `stage` with `outcome`: the next stage, or `None` when the row says
/// `closed`. Outcomes the table does not list for the row close the attempt.
pub fn next(op: Operation, stage: StageName, outcome: NativeOutcome) -> Option<StageName> {
    use NativeOutcome as A;
    match (op, stage, outcome) {
        (O::DirectSend, N::Submit, A::Allow) => Some(N::Handoff),
        (O::DirectSend, N::Handoff, A::HandedOff | A::Uncertain | A::Error) => Some(N::Outcome),
        (O::CappedSend, N::Submit, A::Allow) => Some(N::Enqueue),
        (O::CappedSend, N::Enqueue, A::Queued) => Some(N::Outcome),
        (O::Drain, N::Drain, A::Allow) => Some(N::Handoff),
        (O::Drain, N::Handoff, _) => Some(N::Outcome),
        (O::Expiry, N::Expiry, A::Expired | A::Uncertain) => Some(N::Outcome),
        (
            O::Spawn
            | O::SpawnApproval
            | O::Terminate
            | O::ModelGuide
            | O::Apply
            | O::Reset
            | O::Reconnect
            | O::Restore,
            N::Submit,
            A::Allow,
        ) => Some(N::Outcome),
        _ => None,
    }
}

/// The stage before `stage` in `op`'s flow, if `stage` is not the first.
pub fn predecessor(op: Operation, stage: StageName) -> Option<StageName> {
    let list = stages(op);
    let i = list.iter().position(|s| *s == stage)?;
    list.get(i.checked_sub(1)?).copied()
}

/// A recorded stage of an attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recorded {
    pub stage: StageName,
    pub run_id: String,
    pub ordinal: u64,
    pub observed_at: u64,
    pub outcome: NativeOutcome,
    /// The row says `closed`.
    pub closes: bool,
    /// Deadline of the implied next stage from the stage's data, if it has one.
    pub data_deadline: Option<u64>,
}

/// An implied stage that has not arrived.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub stage: StageName,
    /// The stage's own deadline (before the late threshold).
    pub deadline: u64,
    /// Already counted as `missing`.
    pub counted: bool,
}

/// One attempt's state, stored as the attempt row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    pub operation: Operation,
    pub recorded: Vec<Recorded>,
    pub pending: Vec<Pending>,
}

impl Pending {
    /// When the stage becomes `missing`. An observer may name any deadline of the
    /// protocol (Lead #471): after the last one no moment is left, so the largest number
    /// stands for never, and the store can keep it.
    fn due(&self, late_ms: u64) -> u64 {
        self.deadline.saturating_add(late_ms).min(MAX_SAFE_INTEGER)
    }
}

/// Capture order (SPEC §13.5): by ordinal within a run, by `observed_at` across runs.
fn before(a: &Recorded, run_id: &str, ordinal: u64, observed_at: u64) -> bool {
    if a.run_id == run_id {
        a.ordinal < ordinal
    } else {
        a.observed_at < observed_at
    }
}

/// Why a stage is refused by the flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowRefusal {
    StageNotAllowed,
    AttemptClosed,
}

/// How the flow places an accepted stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    /// A terminal row with a later capture position is already recorded: a late
    /// predecessor (`incomplete` / `out_of_order`).
    pub out_of_order: bool,
    /// The stage's predecessor is not recorded (`incomplete`, never paired).
    pub predecessor_missing: Option<StageName>,
}

impl Attempt {
    pub fn new(operation: Operation) -> Self {
        Self {
            operation,
            recorded: Vec::new(),
            pending: Vec::new(),
        }
    }

    /// Checks `row` against the table and the recorded stages.
    pub fn check(&self, row: &Recorded) -> Result<Placement, FlowRefusal> {
        if !allowed(self.operation, row.stage) {
            return Err(FlowRefusal::StageNotAllowed);
        }
        // Any stage after a terminal row, a repeated one included, is
        // `attempt_closed` (stage-flow.md).
        let closed_before = self
            .recorded
            .iter()
            .any(|r| r.closes && before(r, &row.run_id, row.ordinal, row.observed_at));
        if closed_before {
            return Err(FlowRefusal::AttemptClosed);
        }
        // No stage repeats within one attempt.
        if self.recorded.iter().any(|r| r.stage == row.stage) {
            return Err(FlowRefusal::StageNotAllowed);
        }
        let out_of_order = self.recorded.iter().any(|r| {
            r.closes
                && !before(r, &row.run_id, row.ordinal, row.observed_at)
                && r.stage != row.stage
        });
        let predecessor_missing = predecessor(self.operation, row.stage)
            .filter(|p| !self.recorded.iter().any(|r| r.stage == *p));
        Ok(Placement {
            out_of_order,
            predecessor_missing,
        })
    }

    /// Records `row` (already checked) and recomputes the implied stages. Every
    /// implied stage is tracked on its own, including interior stages and stages
    /// before the first recorded row; a later or terminal row never suppresses one.
    pub fn record(&mut self, row: Recorded, horizon_ms: u64) {
        self.recorded.push(row);
        let mut implied: Vec<(StageName, u64)> = Vec::new();
        let earliest = self
            .recorded
            .iter()
            .map(|r| r.observed_at)
            .min()
            .unwrap_or(0);
        for r in &self.recorded {
            if let Some(n) = next(self.operation, r.stage, r.outcome) {
                let deadline = r
                    .data_deadline
                    .unwrap_or_else(|| r.observed_at.saturating_add(horizon_ms));
                implied.push((n, deadline));
            }
            // Every unrecorded stage before `r` back to the nearest recorded one is
            // implied too; a hole before the first recorded row gets that row's time
            // plus the horizon (a nearer predecessor's own rule wins below).
            let mut cursor = predecessor(self.operation, r.stage);
            while let Some(p) = cursor {
                if self.recorded.iter().any(|x| x.stage == p) {
                    break;
                }
                implied.push((p, earliest.saturating_add(horizon_ms)));
                cursor = predecessor(self.operation, p);
            }
        }
        // Prefer the deadline from the stage's own predecessor where both exist.
        let mut merged: Vec<(StageName, u64)> = Vec::new();
        for (s, d) in implied {
            match merged.iter_mut().find(|(m, _)| *m == s) {
                Some(entry) => entry.1 = entry.1.min(d),
                None => merged.push((s, d)),
            }
        }
        let previous = std::mem::take(&mut self.pending);
        self.pending = merged
            .into_iter()
            .filter(|(s, _)| !self.recorded.iter().any(|r| r.stage == *s))
            .map(|(stage, deadline)| Pending {
                stage,
                deadline,
                counted: previous.iter().any(|p| p.stage == stage && p.counted),
            })
            .collect();
    }

    /// The earliest moment an uncounted pending stage becomes `missing`.
    pub fn next_due(&self, late_ms: u64) -> Option<u64> {
        self.pending
            .iter()
            .filter(|p| !p.counted)
            .map(|p| p.due(late_ms))
            .min()
    }

    /// Marks every pending stage due at `now` as counted and returns them.
    pub fn take_missing(&mut self, now: u64, late_ms: u64) -> Vec<StageName> {
        let mut out = Vec::new();
        for p in &mut self.pending {
            if !p.counted && p.due(late_ms) <= now {
                p.counted = true;
                out.push(p.stage);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(stage: StageName, ordinal: u64, outcome: NativeOutcome) -> Recorded {
        Recorded {
            stage,
            run_id: "r".into(),
            ordinal,
            observed_at: 1_000_u64.saturating_add(ordinal),
            outcome,
            closes: next(O::DirectSend, stage, outcome).is_none(),
            data_deadline: None,
        }
    }

    #[test]
    fn allowed_stages_follow_the_table() {
        assert!(allowed(O::CappedSend, N::Enqueue));
        assert!(!allowed(O::DirectSend, N::Enqueue));
        assert!(!allowed(O::AgentTurn, N::Submit));
        assert_eq!(next(O::Drain, N::Drain, NativeOutcome::Queued), None);
        assert_eq!(
            next(O::Expiry, N::Expiry, NativeOutcome::Uncertain),
            Some(N::Outcome)
        );
    }

    #[test]
    fn interior_hole_is_pending_after_a_terminal_row() {
        let mut a = Attempt::new(O::DirectSend);
        let s = row(N::Submit, 1, NativeOutcome::Allow);
        a.check(&s).unwrap();
        a.record(s, 300);
        let o = row(N::Outcome, 3, NativeOutcome::HandedOff);
        assert_eq!(a.check(&o).unwrap().predecessor_missing, Some(N::Handoff));
        a.record(o, 300);
        assert_eq!(a.pending.len(), 1);
        assert_eq!(a.pending[0].stage, N::Handoff);
        assert_eq!(a.pending[0].deadline, 1_001 + 300);
        assert!(a.take_missing(1_301 + 59, 60).is_empty());
        assert_eq!(a.take_missing(1_301 + 60, 60), vec![N::Handoff]);
        assert!(a.take_missing(9_999, 60).is_empty(), "counted once");
    }

    #[test]
    fn leading_hole_uses_the_first_recorded_row() {
        let mut a = Attempt::new(O::DirectSend);
        let o = row(N::Outcome, 5, NativeOutcome::HandedOff);
        a.record(o, 300);
        let stages: Vec<_> = a.pending.iter().map(|p| p.stage).collect();
        assert_eq!(stages, vec![N::Handoff, N::Submit]);
        assert!(a.pending.iter().all(|p| p.deadline == 1_005 + 300));
    }

    #[test]
    fn closed_and_late_predecessors() {
        let mut a = Attempt::new(O::DirectSend);
        let deny = row(N::Submit, 2, NativeOutcome::Deny);
        a.record(deny, 300);
        let later = row(N::Handoff, 3, NativeOutcome::HandedOff);
        assert_eq!(a.check(&later), Err(FlowRefusal::AttemptClosed));
        let mut b = Attempt::new(O::DirectSend);
        b.record(row(N::Outcome, 9, NativeOutcome::HandedOff), 300);
        let late = row(N::Handoff, 4, NativeOutcome::HandedOff);
        assert!(b.check(&late).unwrap().out_of_order);
        assert_eq!(
            b.check(&row(N::Outcome, 10, NativeOutcome::Error)),
            Err(FlowRefusal::AttemptClosed),
            "a repeat after the terminal row is closed"
        );
        let mut c = Attempt::new(O::DirectSend);
        c.record(row(N::Submit, 2, NativeOutcome::Allow), 300);
        assert_eq!(
            c.check(&row(N::Submit, 3, NativeOutcome::Allow)),
            Err(FlowRefusal::StageNotAllowed),
            "no repeats"
        );
    }
}
