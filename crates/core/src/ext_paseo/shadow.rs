//! Storage contract of shadow comparison (SPEC §13). The store keeps shadow rows in
//! their own tables: they never share a transaction with delivery state, never
//! create a message, delivery, lease, session or idempotency row, and write no audit
//! events except window open, close and discard.
//!
//! The store treats observation content, comparison results and attempt state as
//! opaque encoded values; their meaning belongs to the comparator in the server.

use crate::ids::{ObserverId, OperatorId, SwarmId, WindowId};
use crate::traits::{AuditEvent, OperationRecord, PrincipalRef, StoreError, WallMs};

/// The state of a comparison window (SPEC §13.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowState {
    Open,
    Closed,
    Discarded,
}

impl WindowState {
    pub const fn as_str(self) -> &'static str {
        match self {
            WindowState::Open => "open",
            WindowState::Closed => "closed",
            WindowState::Discarded => "discarded",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "open" => Some(WindowState::Open),
            "closed" => Some(WindowState::Closed),
            "discarded" => Some(WindowState::Discarded),
            _ => None,
        }
    }
}

/// A comparison window and its running counters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowRecord {
    pub window_id: WindowId,
    pub swarm: SwarmId,
    pub observer: ObserverId,
    pub operator: OperatorId,
    pub state: WindowState,
    pub opened_at: WallMs,
    pub closed_at: Option<WallMs>,
    pub discarded_at: Option<WallMs>,
    pub observed_from: Option<WallMs>,
    pub policy_revision: u64,
    pub control_revision: u64,
    pub mode_revision: u64,
    /// The closed `trust` object, encoded as given.
    pub trust: Vec<u8>,
    pub baseline_trusted: bool,
    pub control_rollback: bool,
    pub comparator_version: String,
    /// The canonical policy of `policy_revision`, kept with the window so a later
    /// commit does not change what the window compares against.
    pub policy: Vec<u8>,
    pub open_operation: String,
    pub close_operation: Option<String>,
    pub discard_operation: Option<String>,
    /// Stored observations (facts and stages).
    pub observations: u64,
    /// Stored facts; the comparator's `fact_high_water`.
    pub facts: u64,
    /// The last simulated sequence number assigned (SPEC §13.5).
    pub simulated_seq: u64,
    /// The operator-supplied Project and Workspace the window protects (SPEC
    /// §13.3), the feed and status evaluators' reference.
    pub scope: Option<WindowScope>,
}

/// A window's protected placement: opaque Project and Workspace references.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowScope {
    pub project_ref: String,
    pub workspace_ref: String,
}

/// Where an observation sits in its capture run (SPEC §13.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturePoint {
    pub run_id: String,
    pub ordinal: u64,
    pub observed_at: WallMs,
}

/// A stored fact, for the comparator's ordered lookups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactRow {
    pub kind: String,
    pub member: Option<String>,
    pub at: CapturePoint,
    /// The encoded fact `data`.
    pub data: Vec<u8>,
}

/// A row of a window's generated-lineage overlay (SPEC §13.5): a spawn the
/// kernel saw, a member it allowed, a terminate it allowed or a removal. The store
/// keeps `data` opaque; the first row written under a `key` wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageRow {
    pub key: String,
    pub at: CapturePoint,
    pub data: Vec<u8>,
}

/// A stored stage with its comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageRow {
    pub window_id: WindowId,
    /// Insertion order within the store (cursor for `paseo.shadow.stages`).
    pub seq: u64,
    pub operation: String,
    pub stage: String,
    pub attempt_id: String,
    pub classification: String,
    /// The encoded stage record as `paseo.shadow.stages` returns it.
    pub record: Vec<u8>,
}

/// One observation to store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservationWrite {
    pub observation_id: String,
    pub digest: [u8; 32],
    pub at: CapturePoint,
    pub recorded_at: WallMs,
    pub body: ObservationBody,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObservationBody {
    Fact {
        kind: String,
        member: Option<String>,
        data: Vec<u8>,
    },
    Stage {
        operation: String,
        stage: String,
        attempt_id: String,
        classification: String,
        /// The classification code and missing inputs, for the `code` filter.
        codes: Vec<String>,
        record: Vec<u8>,
    },
}

/// A counter of one report row (SPEC §13.6): `counter` is a classification kind,
/// `missing`, `late`, `expired` or `dropped`; `code` is empty or the code counted
/// under `by_code`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AggregateKey {
    pub operation: String,
    pub stage: String,
    pub counter: String,
    pub code: String,
}

/// A gap, declared by the observer or counted by the kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GapRow {
    /// `observer` or `kernel`.
    pub source: String,
    pub reason: String,
    pub count: u64,
    pub from: WallMs,
    pub to: WallMs,
}

/// Per-run capture summary (kernel-computed from recorded rows).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureRow {
    pub run_id: String,
    pub count: u64,
    pub min_ordinal: u64,
    pub max_ordinal: u64,
    /// Observations that reused an ordinal already recorded in the run (SPEC §13.6).
    pub duplicates: u64,
    /// Highest `recorded_at`, for "most recent first".
    pub last_at: WallMs,
}

/// An attempt's stage-flow state, encoded by the comparator, with the earliest
/// pending deadline (for the missing-stage pass).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptRow {
    pub window_id: WindowId,
    pub attempt_id: String,
    pub state: Vec<u8>,
    pub next_deadline: Option<WallMs>,
}

/// A native alias seen in a window (SPEC §13.5 alias checks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliasRow {
    pub alias: u64,
    pub lineage: String,
    pub run_id: String,
    pub ordinal: u64,
}

/// Everything one `paseo.shadow.submit` (or one missing-stage pass) changes in one
/// transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShadowBatch {
    pub observations: Vec<ObservationWrite>,
    pub attempts: Vec<AttemptRow>,
    pub aliases: Vec<AliasRow>,
    /// Added to the report counters.
    pub aggregates: Vec<(AggregateKey, u64)>,
    /// Kernel-counted gaps, merged per reason (count added, range widened).
    pub kernel_gaps: Vec<GapRow>,
    /// The window's new simulated sequence, if it changed.
    pub simulated_seq: Option<u64>,
    /// Spawn proposals the native path left pending for approval (`proposal_ref`),
    /// for later `spawn_approval` stages.
    pub proposals: Vec<(String, CapturePoint)>,
    /// Capture points of recorded `reconnect`/`restore` stages with Workspace
    /// scope (SPEC §13.5 `scope_changed`).
    pub scope_changes: Vec<CapturePoint>,
    /// Generated-lineage overlay rows (SPEC §13.5); a row whose key the window
    /// already has is ignored.
    pub lineage: Vec<LineageRow>,
}

/// Shadow comparison storage (SPEC §13). Every write is one transaction of its own.
pub trait ShadowStore {
    fn shadow_window(&self, id: &WindowId) -> Result<Option<WindowRecord>, StoreError>;
    /// The swarm's windows, newest first (by `opened_at`, then ID), after `after`.
    fn shadow_windows(
        &self,
        swarm: &SwarmId,
        after: Option<&WindowId>,
        limit: usize,
    ) -> Result<Vec<WindowRecord>, StoreError>;
    /// The swarm's most recently opened window.
    fn latest_window(&self, swarm: &SwarmId) -> Result<Option<WindowRecord>, StoreError>;
    /// The swarm's open window, if any (at most one is open).
    fn open_window_of(&self, swarm: &SwarmId) -> Result<Option<WindowRecord>, StoreError>;
    /// The principal that committed the swarm's current policy revision, if known.
    fn policy_committer(&self, swarm: &SwarmId) -> Result<Option<PrincipalRef>, StoreError>;

    /// Opens `window`, closing the swarm's open window (if any) at the same time,
    /// with the operation record and audit events.
    fn open_window(
        &mut self,
        window: WindowRecord,
        operation: OperationRecord,
        audit: Vec<AuditEvent>,
    ) -> Result<(), StoreError>;
    /// Closes an open window; [`StoreError::Conflict`] unless it is open.
    fn close_window(
        &mut self,
        id: &WindowId,
        at: WallMs,
        operation_id: &str,
        operation: OperationRecord,
        audit: AuditEvent,
    ) -> Result<(), StoreError>;
    /// Deletes a closed window's observations, comparisons and gaps and marks it
    /// discarded; returns the deleted (observations, gaps). [`StoreError::Conflict`]
    /// unless it is closed. The audit event is built from the counts.
    fn discard_window(
        &mut self,
        id: &WindowId,
        at: WallMs,
        operation_id: &str,
        operation: &dyn Fn(u64, u64) -> Result<(OperationRecord, AuditEvent), StoreError>,
    ) -> Result<(u64, u64), StoreError>;

    /// Stored shadow observations of the whole kernel. A window adds at most
    /// `per_window`; one of a Swarm that is not served, or with an unreadable count, adds
    /// nothing and is not recorded: the caller may have no access to it (SPEC §15.11).
    fn shadow_total(&self, per_window: u64) -> Result<u64, StoreError>;
    /// The digest of a stored observation.
    fn shadow_observation(
        &self,
        window: &WindowId,
        observation_id: &str,
    ) -> Result<Option<[u8; 32]>, StoreError>;
    fn shadow_attempt(
        &self,
        window: &WindowId,
        attempt_id: &str,
    ) -> Result<Option<AttemptRow>, StoreError>;
    /// The latest fact of `kind` for `member` (or about all members when `member` is
    /// `None`) that precedes `before`: a lower ordinal in the same run, or an earlier
    /// `observed_at` in another run (SPEC §13.5). Within the run only the ordinal
    /// orders facts; the run's latest wins unless another run has a strictly later
    /// `observed_at`.
    fn latest_fact(
        &self,
        window: &WindowId,
        kind: &str,
        member: Option<&str>,
        before: &CapturePoint,
    ) -> Result<Option<FactRow>, StoreError>;
    /// Aliases of the window with `alias` or the same `run_id`.
    fn shadow_aliases(
        &self,
        window: &WindowId,
        alias: u64,
        run_id: &str,
    ) -> Result<Vec<AliasRow>, StoreError>;
    /// The capture point of the spawn that left `proposal_ref` pending in the
    /// window; `None` if there is none or its capture point is unknown (a row from
    /// before schema v4).
    fn shadow_proposal(
        &self,
        window: &WindowId,
        proposal_ref: &str,
    ) -> Result<Option<CapturePoint>, StoreError>;
    /// Whether a Workspace-scope `reconnect`/`restore` was recorded in the window
    /// before `before` in capture order.
    fn scope_changed_before(
        &self,
        window: &WindowId,
        before: &CapturePoint,
    ) -> Result<bool, StoreError>;
    /// The distinct members named by facts of `kind` that precede `before` in
    /// capture order, in member order, at most `limit`.
    fn fact_members(
        &self,
        window: &WindowId,
        kind: &str,
        before: &CapturePoint,
        limit: usize,
    ) -> Result<Vec<String>, StoreError>;
    /// The window's lineage overlay rows in write order, at most `limit`.
    fn shadow_lineage(
        &self,
        window: &WindowId,
        limit: usize,
    ) -> Result<Vec<LineageRow>, StoreError>;
    /// The digest and status of an observer gap.
    fn observer_gap(&self, window: &WindowId, gap_id: &str)
    -> Result<Option<[u8; 32]>, StoreError>;

    /// Writes a batch. [`StoreError::Conflict`] if the window is not open, unless
    /// `allow_closed` (the missing-stage pass after a window closed).
    fn record_shadow(
        &mut self,
        window: &WindowId,
        batch: ShadowBatch,
        allow_closed: bool,
    ) -> Result<(), StoreError>;
    /// Records an observer gap (idempotent per (window, `gap_id`) by digest).
    fn record_observer_gap(
        &mut self,
        window: &WindowId,
        gap_id: &str,
        digest: [u8; 32],
        gap: GapRow,
    ) -> Result<(), StoreError>;

    fn shadow_aggregates(&self, window: &WindowId) -> Result<Vec<(AggregateKey, u64)>, StoreError>;
    /// Capture runs, most recent first, at most `limit`.
    fn shadow_captures(
        &self,
        window: &WindowId,
        limit: usize,
    ) -> Result<Vec<CaptureRow>, StoreError>;
    /// Capture runs in the window.
    fn shadow_capture_count(&self, window: &WindowId) -> Result<u64, StoreError>;
    /// Gaps, observer gaps first, at most `limit`.
    fn shadow_gaps(&self, window: &WindowId, limit: usize) -> Result<Vec<GapRow>, StoreError>;
    fn shadow_gap_count(&self, window: &WindowId) -> Result<u64, StoreError>;
    /// Stage rows of `windows` in insertion order after `after_seq`, filtered.
    fn shadow_stages(
        &self,
        windows: &[WindowId],
        filter: &StageFilter,
        after_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<StageRow>, StoreError>;
    /// Attempts with a pending deadline at or before `due`, at most `limit`.
    fn due_attempts(&self, due: WallMs, limit: usize) -> Result<Vec<AttemptRow>, StoreError>;
    /// Deletes windows closed or discarded before `before` with all their rows, at
    /// most `max` windows; returns how many were deleted.
    fn prune_shadow(&mut self, before: WallMs, max: usize) -> Result<usize, StoreError>;
}

/// `paseo.shadow.stages` filters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageFilter {
    pub operation: Option<String>,
    pub stage: Option<String>,
    pub classification: Option<String>,
    pub attempt_id: Option<String>,
    /// Rows whose classification code or one of whose missing inputs equals this.
    pub code: Option<String>,
}
