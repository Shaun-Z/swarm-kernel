//! Shadow comparison methods (SPEC §13): windows (operator),
//! submissions (observer), reports (operator), and the timer passes for missing
//! stages and retention. Shadow writes never touch delivery state.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ext_paseo::shadow::{
    AggregateKey, AliasRow, AttemptRow, CapturePoint, FactRow, GapRow, ObservationBody,
    ObservationWrite, ShadowBatch, StageFilter, WindowRecord as Window, WindowScope,
    WindowState as StoredState,
};
use swarm_kernel_core::ids::{ObserverId, OperationId, SwarmId, WindowId};
use swarm_kernel_core::policy::Policy;
use swarm_kernel_core::traits::{
    AuditEvent, MonoMs, OperationKey, OperationRecord, PrincipalRef, Reader, StoreError, WallMs,
};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::ext_paseo::ExtMethod;
use swarm_kernel_proto::ext_paseo::shadow::{
    CaptureSummary, Classification, ComparatorVersion, FactData, FactKind, GapSource, GapStatus,
    KernelDecision, Observation, Operation, PlacementChangesScope, ReportCounts, ReportGap,
    ReportRow, ResultReason, ShadowGapParams, ShadowGapResult, ShadowReportParams,
    ShadowReportResult, ShadowStagesParams, ShadowStagesResult, ShadowSubmitParams,
    ShadowSubmitResult, ShadowWindowCloseParams, ShadowWindowCloseResult,
    ShadowWindowDiscardParams, ShadowWindowDiscardResult, ShadowWindowOpenParams,
    ShadowWindowOpenResult, ShadowWindowsParams, ShadowWindowsResult, StageData, StageName,
    StageRecord, SubmitItem, SubmitItemResult, SubmitStatus, Trust, WindowRecord as WireWindow,
    WindowScope as WireScope, WindowState as WireState,
};
use swarm_kernel_proto::text::OpaqueRef;
use swarm_kernel_proto::text::{Str, Uint53};
use swarm_kernel_proto::wire::{OccupancyState, PolicyWire};

use crate::caller::Caller;
use crate::cursor;
use crate::ext_paseo::comparison::compare::{self, COMPARATOR_VERSION, Facts, MemberFacts};
use crate::ext_paseo::comparison::flow::{self, Attempt, FlowRefusal, Recorded};
use crate::methods::Outcome;
use crate::methods::page::{PageBudget, encoded_len};
use crate::service::{Service, Store, audit, invalid, not_found, to_object};

/// Capture runs listed per window in reports (schema: `captures` ≤ 16).
pub(crate) const REPORT_CAPTURES: usize = 16;
/// Gaps and codes listed per report (SPEC §13.6).
pub(crate) const REPORT_GAPS: usize = 256;
pub(crate) const REPORT_CODES: usize = 256;
/// The counts of a report row.
const REPORT_COUNTERS: [&str; 9] = [
    "match",
    "expected_difference",
    "mismatch",
    "incomplete",
    "recorded_only",
    "missing",
    "late",
    "expired",
    "dropped",
];
/// Attempts examined per missing-stage pass.
const MISSING_BATCH: usize = 256;
/// Windows deleted per retention pass.
const PRUNE_BATCH: usize = 16;
/// Default page sizes.
const DEFAULT_LIMIT: usize = 50;

/// Per-observer token buckets (SPEC §13.7 rate), in thousandths of an observation.
#[derive(Clone, Debug, Default)]
pub(crate) struct ShadowState {
    buckets: BTreeMap<ObserverId, (u64, MonoMs)>,
    /// Drops counted outside the service (the transport's queue share), per window.
    pending_drops: BTreeMap<WindowId, (u64, WallMs)>,
    last_prune: Option<MonoMs>,
}

impl ShadowState {
    /// Takes one observation from the observer's rate budget (SPEC §13.7: per
    /// principal, all connections together); false if exhausted.
    fn take_rate(&mut self, observer: ObserverId, rate: u64, now: MonoMs) -> bool {
        let capacity = rate.saturating_mul(1_000);
        let (tokens, last) = self
            .buckets
            .get(&observer)
            .copied()
            .unwrap_or((capacity, now));
        let refill = now.0.saturating_sub(last.0).saturating_mul(rate);
        let tokens = tokens.saturating_add(refill).min(capacity);
        let (left, ok) = if tokens >= 1_000 {
            (tokens.saturating_sub(1_000), true)
        } else {
            (tokens, false)
        };
        self.buckets.insert(observer, (left, now));
        ok
    }
}

fn uint53(v: u64) -> Result<Uint53, KernelError> {
    Uint53::try_from(v).map_err(|_| KernelError::Internal)
}

fn wall(v: Uint53) -> WallMs {
    WallMs(v.get())
}

fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, KernelError> {
    serde_json::to_vec(value).map_err(|_| KernelError::Internal)
}

fn digest<T: serde::Serialize>(value: &T) -> Result<[u8; 32], KernelError> {
    Ok(Sha256::digest(encode(value)?).into())
}

fn stored_state(state: StoredState) -> WireState {
    match state {
        StoredState::Open => WireState::Open,
        StoredState::Closed => WireState::Closed,
        StoredState::Discarded => WireState::Discarded,
    }
}

/// The text of a serde enum value (`"direct_send"` → `direct_send`).
fn name<T: serde::Serialize>(value: &T) -> Result<String, KernelError> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => Ok(s),
        _ => Err(KernelError::Internal),
    }
}

/// Capture order across runs (SPEC §13.5).
/// The classification's code and missing inputs (the `paseo.shadow.stages` `code` filter).
fn codes_of(c: &Classification) -> Vec<String> {
    match c {
        Classification::Match | Classification::RecordedOnly => Vec::new(),
        Classification::ExpectedDifference { code } | Classification::Mismatch { code } => {
            vec![code.as_str().to_owned()]
        }
        Classification::Incomplete { missing } => {
            missing.iter().map(|m| m.as_str().to_owned()).collect()
        }
    }
}

use crate::ext_paseo::comparison::lineage::{self, Overlay, precedes};

fn point(head: &swarm_kernel_proto::ext_paseo::shadow::ObservationHead) -> CapturePoint {
    CapturePoint {
        run_id: head.capture.run_id.0.as_str().to_owned(),
        ordinal: head.capture.ordinal.get(),
        observed_at: wall(head.observed_at),
    }
}

fn fact_kind(kind: FactKind) -> Result<String, KernelError> {
    name(&kind)
}

/// The member a fact describes (`None` for window-wide facts).
fn fact_member(data: &FactData) -> Option<String> {
    let m = match data {
        FactData::SessionBound(d) => &d.member_id,
        FactData::SessionEpoch(d) => &d.member_id,
        FactData::Turn(d) => &d.member_id,
        FactData::Archive(d) => &d.member_id,
        FactData::Occupancy(d) => &d.member_id,
        FactData::PlacementRetired(d) => &d.member_id,
        FactData::Snapshot(_) | FactData::DefinitionDrift(_) => return None,
    };
    Some(m.0.as_str().to_owned())
}

fn fact_json(data: &FactData) -> Result<Vec<u8>, KernelError> {
    match data {
        FactData::SessionBound(d) => encode(d),
        FactData::SessionEpoch(d) => encode(d),
        FactData::Turn(d) => encode(d),
        FactData::Archive(d) => encode(d),
        FactData::Occupancy(d) => encode(d),
        FactData::Snapshot(d) => encode(d),
        FactData::DefinitionDrift(d) => encode(d),
        FactData::PlacementRetired(d) => encode(d),
    }
}

/// `(native_alias, delivery_ref)` of a stage, when it carries them.
fn alias_of(data: &StageData) -> (Option<u64>, Option<&OpaqueRef>) {
    match data {
        StageData::SendEnqueue(d) => (d.native_alias.map(Uint53::get), Some(&d.delivery_ref)),
        StageData::SendHandoff(d) => (d.native_alias.map(Uint53::get), d.delivery_ref.as_ref()),
        StageData::SendOutcome(d) => (d.native_alias.map(Uint53::get), d.delivery_ref.as_ref()),
        StageData::Drain(d) => (d.native_alias.map(Uint53::get), Some(&d.delivery_ref)),
        StageData::DrainOutcome(d) => (d.native_alias.map(Uint53::get), Some(&d.delivery_ref)),
        StageData::Expiry(d) => (d.native_alias.map(Uint53::get), Some(&d.delivery_ref)),
        StageData::ExpiryOutcome(d) => (d.native_alias.map(Uint53::get), Some(&d.delivery_ref)),
        _ => (None, None),
    }
}

/// The data deadline of the stage implied after `stage` (stage-flow.md deadlines).
fn data_deadline(op: Operation, data: &StageData) -> Option<u64> {
    match (op, data) {
        (Operation::CappedSend, StageData::SendEnqueue(d)) => Some(d.deadline_ms.get()),
        (Operation::Drain, StageData::Drain(d)) => d.deadline_ms.map(Uint53::get),
        (Operation::Expiry, StageData::Expiry(d)) => Some(d.deadline_ms.get()),
        _ => None,
    }
}

/// A fact visible to the comparator: stored, or earlier in the same submission.
#[derive(Clone)]
struct PendingFact {
    kind: String,
    member: Option<String>,
    at: CapturePoint,
    data: Vec<u8>,
}

/// The comparator's view of facts, attempts and aliases during one submission.
struct View<'a, S: Store> {
    store: &'a S,
    window: WindowId,
    facts: Vec<PendingFact>,
    /// Spawns this submission left pending, with their capture points.
    spawns: BTreeMap<String, CapturePoint>,
    /// Workspace-scope placement changes this submission recorded.
    scope_changes: Vec<CapturePoint>,
    scope: Option<WindowScope>,
    current: Option<(u64, String)>,
    /// The window's lineage overlay: stored rows, then this submission's.
    lineage: Overlay,
    /// A stored row of the window was unreadable: the submission is refused.
    damaged: Cell<bool>,
}

impl<S: Store> View<'_, S> {
    /// What a read gave; `None` when it failed. A failed read counts as unknown, except
    /// that a damaged row also refuses the submission.
    fn known<T>(&self, read: Result<T, StoreError>) -> Option<T> {
        if matches!(read, Err(StoreError::Corrupt(_))) {
            self.damaged.set(true);
        }
        read.ok()
    }

    /// The payload of a fact; `None` when it is unreadable.
    fn data<T: serde::de::DeserializeOwned>(&self, f: &FactRow) -> Option<T> {
        let data = serde_json::from_slice(&f.data);
        if data.is_err() {
            self.damaged.set(true);
        }
        data.ok()
    }

    fn latest(&self, kind: &str, member: Option<&str>, before: &CapturePoint) -> Option<FactRow> {
        let stored = self
            .known(self.store.latest_fact(&self.window, kind, member, before))
            .flatten();
        let pending = self
            .facts
            .iter()
            .filter(|f| f.kind == kind && f.member.as_deref() == member && precedes(&f.at, before))
            .max_by(|a, b| {
                if precedes(&a.at, &b.at) {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Greater
                }
            })
            .map(|f| FactRow {
                kind: f.kind.clone(),
                member: f.member.clone(),
                at: f.at.clone(),
                data: f.data.clone(),
            });
        match (stored, pending) {
            (Some(s), Some(p)) => Some(if precedes(&s.at, &p.at) { p } else { s }),
            (s, p) => s.or(p),
        }
    }
}

impl<S: Store> Facts for View<'_, S> {
    fn member(&self, member: &str, before: &CapturePoint) -> MemberFacts {
        // The latest placement fact decides liveness and the bound agent.
        let mut best: Option<(CapturePoint, Option<bool>, Option<String>)> = None;
        let mut consider = |at: CapturePoint, live: Option<bool>, agent: Option<String>| {
            if best.as_ref().is_none_or(|(b, _, _)| precedes(b, &at)) {
                best = Some((at, live, agent));
            }
        };
        if let Some(f) = self.latest("session_bound", Some(member), before)
            && let Some(d) =
                self.data::<swarm_kernel_proto::ext_paseo::shadow::FactSessionBoundData>(&f)
        {
            consider(f.at, Some(true), Some(d.agent_ref.as_str().to_owned()));
        }
        for kind in ["archive", "placement_retired"] {
            if let Some(f) = self.latest(kind, Some(member), before) {
                consider(f.at, Some(false), None);
            }
        }
        if let Some(f) = self.latest("snapshot", None, before)
            && let Some(d) =
                self.data::<swarm_kernel_proto::ext_paseo::shadow::FactSnapshotData>(&f)
        {
            let entry = d
                .placements
                .iter()
                .find(|p| p.member_id.0.as_str() == member);
            match entry {
                Some(p) => consider(f.at, Some(p.live), Some(p.agent_ref.as_str().to_owned())),
                // A snapshot that omits the member says it has no placement.
                None => consider(f.at, Some(false), None),
            }
        }
        let (live, agent_ref) = best.map_or((None, None), |(_, l, a)| (l, a));
        let occupancy = self
            .latest("occupancy", Some(member), before)
            .and_then(|f| {
                self.data::<swarm_kernel_proto::ext_paseo::shadow::FactOccupancyData>(&f)
            });
        MemberFacts {
            live,
            agent_ref,
            in_run: occupancy.as_ref().map(|o| {
                matches!(
                    o.state,
                    OccupancyState::Running | OccupancyState::AwaitingPermission
                )
            }),
            occupancy_agent_ref: occupancy.map(|o| o.agent_ref.as_str().to_owned()),
        }
    }

    fn proposal_pending(&self, proposal_ref: &str, before: &CapturePoint) -> bool {
        // This submission's pending spawns, then those recorded earlier in the
        // window; only a spawn that precedes the approval in capture order counts.
        // A store error counts as unknown (`proposal_missing`).
        let spawn = match self.spawns.get(proposal_ref) {
            Some(at) => Some(at.clone()),
            None => self
                .known(self.store.shadow_proposal(&self.window, proposal_ref))
                .flatten(),
        };
        spawn.is_some_and(|at| precedes(&at, before))
    }

    fn committed_digest(&self, revision: u64) -> Option<String> {
        self.current
            .as_ref()
            .filter(|(r, _)| *r == revision)
            .map(|(_, d)| d.clone())
    }

    fn window_scope(&self) -> Option<WindowScope> {
        self.scope.clone()
    }

    fn placed_members(&self, before: &CapturePoint) -> Option<Vec<String>> {
        // Bounded: more members than this cannot be listed, so the stage is then
        // `incomplete` rather than paired on a partial set.
        const LIMIT: usize = 1024;
        let stored =
            self.known(
                self.store
                    .fact_members(&self.window, "session_bound", before, LIMIT),
            )?;
        if stored.len() >= LIMIT {
            return None;
        }
        let mut members: std::collections::BTreeSet<String> = stored.into_iter().collect();
        members.extend(
            self.facts
                .iter()
                .filter(|f| f.kind == "session_bound" && precedes(&f.at, before))
                .filter_map(|f| f.member.clone()),
        );
        if let Some(f) = self.latest("snapshot", None, before) {
            let d: swarm_kernel_proto::ext_paseo::shadow::FactSnapshotData = self.data(&f)?;
            members.extend(
                d.placements
                    .iter()
                    .map(|p| p.member_id.0.as_str().to_owned()),
            );
        }
        // The bound holds for the merged set, this submission's facts included.
        if members.len() >= LIMIT {
            return None;
        }
        Some(members.into_iter().collect())
    }

    fn lineage(&self) -> Option<&Overlay> {
        Some(&self.lineage)
    }

    fn bound(&self, member: &str, before: &CapturePoint) -> Option<(CapturePoint, String)> {
        let f = self.latest("session_bound", Some(member), before)?;
        let d: swarm_kernel_proto::ext_paseo::shadow::FactSessionBoundData = self.data(&f)?;
        Some((f.at, d.provider.0.as_str().to_owned()))
    }

    fn scope_changed(&self, before: &CapturePoint) -> bool {
        // A store error counts as changed: the stage is then `incomplete`, never
        // paired against a baseline that may no longer hold.
        self.scope_changes.iter().any(|at| precedes(at, before))
            || self
                .known(self.store.scope_changed_before(&self.window, before))
                .unwrap_or(true)
    }
}

/// Whether the report has a place for this count. A drop is counted before anything
/// looks at the stage, so it may name one that its operation does not have.
fn is_reported(k: &AggregateKey) -> bool {
    let dropped = k.counter == "dropped";
    let op = Operation::ALL.iter().find(|o| o.as_str() == k.operation);
    let stage = StageName::ALL.iter().find(|s| s.as_str() == k.stage);
    let (Some(op), Some(stage)) = (op, stage) else {
        return false;
    };
    let counted = REPORT_COUNTERS.contains(&k.counter.as_str());
    counted && (dropped || flow::allowed(*op, *stage))
}

/// Counters of one submission, merged into one store batch.
#[derive(Default)]
struct Tally {
    aggregates: BTreeMap<AggregateKey, u64>,
    gaps: BTreeMap<String, GapRow>,
}

impl Tally {
    fn add(&mut self, operation: &str, stage: &str, counter: &str, code: &str) {
        let key = AggregateKey {
            operation: operation.to_owned(),
            stage: stage.to_owned(),
            counter: counter.to_owned(),
            code: code.to_owned(),
        };
        let n = self.aggregates.entry(key).or_insert(0);
        *n = n.saturating_add(1);
    }

    fn gap(&mut self, reason: &str, at: WallMs) {
        let g = self.gaps.entry(reason.to_owned()).or_insert(GapRow {
            source: "kernel".into(),
            reason: reason.to_owned(),
            count: 0,
            from: at,
            to: at,
        });
        g.count = g.count.saturating_add(1);
        g.from = WallMs(g.from.0.min(at.0));
        g.to = WallMs(g.to.0.max(at.0));
    }

    fn classified(&mut self, op: &str, stage: &str, c: &Classification) -> Result<(), KernelError> {
        let kind = name(&c.kind())?;
        self.add(op, stage, &kind, "");
        match c {
            Classification::Match | Classification::RecordedOnly => {}
            Classification::ExpectedDifference { code } | Classification::Mismatch { code } => {
                self.add(op, stage, &kind, code.as_str());
            }
            Classification::Incomplete { missing } => {
                for m in missing {
                    self.add(op, stage, &kind, m.as_str());
                }
            }
        }
        Ok(())
    }

    fn into_batch(self, batch: &mut ShadowBatch) {
        batch.aggregates.extend(self.aggregates);
        batch.kernel_gaps.extend(self.gaps.into_values());
    }
}

/// What happens to one submitted item.
enum Verdict {
    Recorded,
    Duplicate,
    Dropped(ResultReason),
    Refused(ResultReason),
}

impl<S: Store> Service<S> {
    // ---------------------------------------------------------------- windows

    /// A window the caller (an operator) may act on: its swarm must be in scope.
    fn operator_window(&self, caller: &Caller, id: &WindowId) -> Result<Window, KernelError> {
        let window = self.store.shadow_window(id)?.ok_or_else(not_found)?;
        self.in_scope(caller, &window.swarm)?;
        Ok(window)
    }

    pub(crate) fn shadow_window_open(
        &mut self,
        caller: &Caller,
        p: ShadowWindowOpenParams,
    ) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let operator = caller.operator_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(
            caller,
            Method::Extension(ExtMethod::ShadowWindowOpen),
            &p.operation_id.0,
        );
        let params_digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(caller, &key, &params_digest)? {
            return Ok((result, Vec::new()));
        }
        // The observer must be live and created under this operator.
        let observer = p.observer.0;
        self.store
            .live_principal(&PrincipalRef::Observer(observer))?
            .filter(|r| r.operator == Some(operator))
            .ok_or_else(not_found)?;
        let policy = self.store.policy(&swarm)?.ok_or_else(not_found)?;
        if policy.revision != p.policy_revision.get() {
            return Err(KernelError::Conflict("policy_revision is not current"));
        }
        let now = self.wall_now();
        if let Some(from) = p.observed_from {
            let earliest = now
                .0
                .saturating_sub(self.config.shadow.observed_from_max_ms);
            if from.get() < earliest || from.get() > now.0 {
                return Err(invalid(
                    "observed_from must lie at most 600000 ms before the open",
                ));
            }
        }
        let previous = self.store.latest_window(&swarm)?;
        let control_rollback = previous
            .as_ref()
            .is_some_and(|w| p.control_revision.get() < w.control_revision);
        let committer = self.store.policy_committer(&swarm)?;
        let baseline_trusted =
            committer == Some(PrincipalRef::Operator(operator)) && !control_rollback;
        let window_id =
            WindowId::generate(self.random.as_ref()).map_err(|_| KernelError::Internal)?;
        // The swarm's open window, which this open closes; not necessarily the
        // newest by `opened_at` if the wall clock stepped back.
        let closed = self.store.open_window_of(&swarm)?.map(|w| w.window_id);
        let result = to_object(&ShadowWindowOpenResult {
            window_id: Str(window_id),
            opened_at: uint53(now.0)?,
            closed_window_id: closed.map(Str),
        })?;
        let mut events = Vec::new();
        if let Some(old) = closed {
            events.push(audit(
                "shadow.window.closed",
                format!("{old} superseded by {window_id}"),
            ));
        }
        events.push(audit(
            "shadow.window.opened",
            format!(
                "{window_id} swarm {swarm} operator {operator} observer {observer} policy {} control {} mode {}{}{}",
                p.policy_revision.get(),
                p.control_revision.get(),
                p.mode_revision.get(),
                p.observed_from
                    .map(|f| format!(" observed_from {}", f.get()))
                    .unwrap_or_default(),
                self.authorized()
            ),
        ));
        let window = Window {
            window_id,
            swarm,
            observer,
            operator,
            state: StoredState::Open,
            opened_at: now,
            closed_at: None,
            discarded_at: None,
            observed_from: p.observed_from.map(wall),
            policy_revision: policy.revision,
            control_revision: p.control_revision.get(),
            mode_revision: p.mode_revision.get(),
            trust: encode(&p.trust)?,
            baseline_trusted,
            control_rollback,
            comparator_version: COMPARATOR_VERSION.to_owned(),
            policy: policy.policy,
            open_operation: p.operation_id.0.as_str().to_owned(),
            close_operation: None,
            discard_operation: None,
            observations: 0,
            facts: 0,
            simulated_seq: 0,
            scope: p.scope.as_ref().map(|s| WindowScope {
                project_ref: s.project_ref.as_str().to_owned(),
                workspace_ref: s.workspace_ref.as_str().to_owned(),
            }),
        };
        let op = self.operation(key, params_digest, &result)?;
        self.store.open_window(window, op, events)?;
        self.committed()?;
        Ok((result, Vec::new()))
    }

    pub(crate) fn shadow_window_close(
        &mut self,
        caller: &Caller,
        p: ShadowWindowCloseParams,
    ) -> Outcome {
        let key = Self::op_key(
            caller,
            Method::Extension(ExtMethod::ShadowWindowClose),
            &p.operation_id.0,
        );
        let params_digest = Self::params_digest(&p)?;
        let window = self.operator_window(caller, &p.window_id.0)?;
        if let Some(result) = self.replay(caller, &key, &params_digest)? {
            return Ok((result, Vec::new()));
        }
        if window.state != StoredState::Open {
            return Err(KernelError::Conflict("the window is not open"));
        }
        let now = self.wall_now();
        let result = to_object(&ShadowWindowCloseResult {
            closed_at: uint53(now.0)?,
        })?;
        let event = audit(
            "shadow.window.closed",
            format!(
                "{} swarm {} operator {} reason {} bytes{}",
                window.window_id,
                window.swarm,
                Self::who(caller),
                p.reason.as_str().len(),
                self.authorized()
            ),
        );
        let op = self.operation(key, params_digest, &result)?;
        match self
            .store
            .close_window(&window.window_id, now, p.operation_id.0.as_str(), op, event)
        {
            Err(StoreError::Conflict) => {
                return Err(KernelError::Conflict("the window is not open"));
            }
            other => other?,
        }
        self.committed()?;
        Ok((result, Vec::new()))
    }

    pub(crate) fn shadow_window_discard(
        &mut self,
        caller: &Caller,
        p: ShadowWindowDiscardParams,
    ) -> Outcome {
        let key = Self::op_key(
            caller,
            Method::Extension(ExtMethod::ShadowWindowDiscard),
            &p.operation_id.0,
        );
        let params_digest = Self::params_digest(&p)?;
        let window = self.operator_window(caller, &p.window_id.0)?;
        if let Some(result) = self.replay(caller, &key, &params_digest)? {
            return Ok((result, Vec::new()));
        }
        if window.state != StoredState::Closed {
            return Err(KernelError::Conflict(
                "only a closed window can be discarded",
            ));
        }
        let now = self.wall_now();
        let who = Self::who(caller);
        let request_digest = self.request_digest;
        let auth = self.auth;
        let authorized = self.authorized();
        let build = |observations: u64, gaps: u64| -> Result<_, StoreError> {
            let result = to_object(&ShadowWindowDiscardResult {
                observations: Uint53::try_from(observations).map_err(|_| StoreError::Exhausted)?,
                gaps: Uint53::try_from(gaps).map_err(|_| StoreError::Exhausted)?,
            })
            .map_err(|_| StoreError::Exhausted)?;
            let op = OperationRecord {
                key: key.clone(),
                params_digest,
                request_digest,
                result: serde_json::to_vec(&result).map_err(|_| StoreError::Exhausted)?,
                at: now,
                auth,
            };
            let event = AuditEvent {
                kind: "shadow.window.discarded",
                detail: format!(
                    "{} swarm {} operator {who} observations {observations} gaps {gaps}{authorized}",
                    window.window_id, window.swarm
                ),
            };
            Ok((op, event))
        };
        let (observations, gaps) = match self.store.discard_window(
            &window.window_id,
            now,
            p.operation_id.0.as_str(),
            &build,
        ) {
            Err(StoreError::Conflict) => {
                return Err(KernelError::Conflict(
                    "only a closed window can be discarded",
                ));
            }
            other => other?,
        };
        let result = to_object(&ShadowWindowDiscardResult {
            observations: uint53(observations)?,
            gaps: uint53(gaps)?,
        })?;
        self.committed()?;
        Ok((result, Vec::new()))
    }

    // ---------------------------------------------------------------- submissions

    /// The window an observer may submit to: `not_found` unless it exists, its swarm
    /// is in the observer's scopes and it is bound to this observer (SPEC §13.4).
    fn observer_window(&self, caller: &Caller, id: &WindowId) -> Result<Window, KernelError> {
        let observer = caller.observer_id().ok_or(KernelError::Forbidden)?;
        let window = self.store.shadow_window(id)?.ok_or_else(not_found)?;
        if window.observer != observer {
            return Err(not_found());
        }
        self.in_scope(caller, &window.swarm)?;
        Ok(window)
    }

    pub(crate) fn shadow_submit(&mut self, caller: &Caller, p: ShadowSubmitParams) -> Outcome {
        // SPEC §13.4 order: schema validity of the whole request first.
        let (window_id, items) = p.decode()?;
        let window = self.observer_window(caller, &window_id.0)?;
        let observer = window.observer;
        let now = self.wall_now();
        let mono = self.mono();
        if window.state != StoredState::Open {
            // Every item is refused, so the plugin can count what it lost.
            let results = items
                .iter()
                .map(|i| SubmitItemResult {
                    observation_id: i.observation.head().observation_id.clone(),
                    status: SubmitStatus::Refused,
                    reason: Some(ResultReason::WindowClosed),
                })
                .collect();
            return Ok((to_object(&ShadowSubmitResult { results })?, Vec::new()));
        }
        let swarm = window.swarm;
        let policy: PolicyWire = self.decoded(
            &swarm,
            "shadow window",
            serde_json::from_slice(&window.policy),
        )?;
        let policy: Policy = self.decoded(&swarm, "shadow window", policy.to_core())?;
        let current = self.store.policy(&window.swarm)?;
        let current_revision = current.as_ref().map_or(0, |c| c.revision);
        let limits = self.config.shadow;
        let mut stored_total = self.store.shadow_total(limits.per_window)?;
        let mut stored_window = window.observations;
        let lower = window
            .observed_from
            .unwrap_or(window.opened_at)
            .0
            .saturating_sub(limits.clock_skew_ms);
        let upper = now.0.saturating_add(limits.clock_skew_ms);

        let mut view = View {
            store: &self.store,
            window: window.window_id,
            facts: Vec::new(),
            spawns: BTreeMap::new(),
            scope_changes: Vec::new(),
            scope: window.scope.clone(),
            current: current.map(|c| (c.revision, c.policy_digest)),
            lineage: Overlay::from_rows(
                self.store
                    .shadow_lineage(&window.window_id, lineage::LIMIT)?,
            ),
            damaged: Cell::new(false),
        };
        let mut batch = ShadowBatch::default();
        let mut tally = Tally::default();
        let mut attempts: BTreeMap<String, Attempt> = BTreeMap::new();
        let mut seen: BTreeMap<String, [u8; 32]> = BTreeMap::new();
        let mut aliases: Vec<AliasRow> = Vec::new();
        let mut simulated = window.simulated_seq;
        let mut facts_count = window.facts;
        let mut results = Vec::with_capacity(items.len());

        for item in items {
            let SubmitItem {
                observation,
                encoded_len,
                digest: item_digest,
            } = item;
            let head = observation.head().clone();
            let id = head.observation_id.0.as_str().to_owned();
            let at = point(&head);
            let (op_name, stage_name) = match &observation {
                Observation::Stage(s) => (Some(name(&s.operation)?), Some(name(&s.stage)?)),
                Observation::Fact { .. } => (None, None),
            };
            let verdict = 'v: {
                if encoded_len > swarm_kernel_proto::ext_paseo::shadow::MAX_OBSERVATION_BYTES {
                    break 'v Verdict::Refused(ResultReason::TooLarge);
                }
                if head.observed_at.get() < lower || head.observed_at.get() > upper {
                    break 'v Verdict::Refused(ResultReason::ObservedAtOutOfRange);
                }
                // Idempotency before the §13.8 table: a retried, already recorded stage
                // is `duplicate`, not a repeated stage (vector
                // shadow-submit-statuses-and-binding; question to the Lead).
                let prior = match seen.get(&id) {
                    Some(d) => Some(*d),
                    None => self.store.shadow_observation(&window.window_id, &id)?,
                };
                if let Some(prior) = prior {
                    break 'v if prior == item_digest {
                        Verdict::Duplicate
                    } else {
                        Verdict::Refused(ResultReason::ObservationConflict)
                    };
                }
                if !self
                    .ext
                    .shadow
                    .take_rate(observer, limits.rate_per_second, mono)
                {
                    break 'v Verdict::Dropped(ResultReason::RateLimit);
                }
                if stored_window >= limits.per_window || stored_total >= limits.per_kernel {
                    break 'v Verdict::Dropped(ResultReason::StoreFull);
                }
                let body = match &observation {
                    Observation::Fact { fact, data, .. } => {
                        let member = fact_member(data);
                        let kind = fact_kind(*fact)?;
                        let json = fact_json(data)?;
                        view.facts.push(PendingFact {
                            kind: kind.clone(),
                            member: member.clone(),
                            at: at.clone(),
                            data: json.clone(),
                        });
                        facts_count = facts_count.saturating_add(1);
                        ObservationBody::Fact {
                            kind,
                            member,
                            data: json,
                        }
                    }
                    Observation::Stage(stage) => {
                        let revision = stage.policy_revision.get();
                        if revision == 0 || revision > current_revision {
                            break 'v Verdict::Refused(ResultReason::UnknownRevision);
                        }
                        let attempt_key = stage.attempt_id.0.as_str().to_owned();
                        let mut attempt = match attempts.remove(&attempt_key) {
                            Some(a) => a,
                            None => {
                                match self.store.shadow_attempt(&window.window_id, &attempt_key)? {
                                    Some(row) => self.decoded(
                                        &swarm,
                                        "shadow attempt",
                                        serde_json::from_slice(&row.state),
                                    )?,
                                    None => Attempt::new(stage.operation),
                                }
                            }
                        };
                        if attempt.operation != stage.operation {
                            attempts.insert(attempt_key, attempt);
                            break 'v Verdict::Refused(ResultReason::StageNotAllowed);
                        }
                        let row = Recorded {
                            stage: stage.stage,
                            run_id: at.run_id.clone(),
                            ordinal: at.ordinal,
                            observed_at: at.observed_at.0,
                            outcome: stage.native.outcome,
                            closes: flow::next(stage.operation, stage.stage, stage.native.outcome)
                                .is_none(),
                            data_deadline: data_deadline(stage.operation, &stage.data),
                        };
                        let placement = match attempt.check(&row) {
                            Ok(p) => p,
                            Err(refusal) => {
                                attempts.insert(attempt_key, attempt);
                                break 'v Verdict::Refused(match refusal {
                                    FlowRefusal::StageNotAllowed => ResultReason::StageNotAllowed,
                                    FlowRefusal::AttemptClosed => ResultReason::AttemptClosed,
                                });
                            }
                        };
                        let drift = revision != window.policy_revision;
                        let mut eval = compare::evaluate(&policy, &view, &at, stage, drift);
                        // Late and expired observations (SPEC §13.6).
                        let age = now.0.saturating_sub(head.observed_at.get());
                        if age > limits.late_threshold_ms {
                            tally.add(
                                op_name.as_deref().unwrap_or(""),
                                stage_name.as_deref().unwrap_or(""),
                                "late",
                                "",
                            );
                        }
                        if age > limits.stage_horizon_ms {
                            tally.add(
                                op_name.as_deref().unwrap_or(""),
                                stage_name.as_deref().unwrap_or(""),
                                "expired",
                                "",
                            );
                            eval.classification = Classification::incomplete([
                                swarm_kernel_proto::ext_paseo::shadow::Code::from_static("expired"),
                            ]);
                        } else if placement.out_of_order {
                            eval.classification = Classification::incomplete([
                                swarm_kernel_proto::ext_paseo::shadow::Code::from_static(
                                    "out_of_order",
                                ),
                            ]);
                        } else if let Some(p) = placement.predecessor_missing {
                            // Missing the predecessor's name (stage-flow.md).
                            let code = swarm_kernel_proto::ext_paseo::shadow::Code::new(&name(&p)?)
                                .map_err(|_| KernelError::Internal)?;
                            eval.classification = Classification::incomplete([code]);
                        }
                        // Alias checks: unique and increasing per window.
                        let (alias, delivery) = alias_of(&stage.data);
                        if let Some(alias) = alias {
                            let lineage = delivery
                                .map(|d| d.as_str().to_owned())
                                .unwrap_or_else(|| attempt_key.clone());
                            let mut known =
                                self.store
                                    .shadow_aliases(&window.window_id, alias, &at.run_id)?;
                            known.extend(
                                aliases
                                    .iter()
                                    .filter(|a| a.alias == alias || a.run_id == at.run_id)
                                    .cloned(),
                            );
                            let own = known
                                .iter()
                                .any(|a| a.alias == alias && a.lineage == lineage);
                            if !own {
                                let reused = known
                                    .iter()
                                    .any(|a| a.alias == alias && a.lineage != lineage);
                                let not_monotone = known.iter().any(|a| {
                                    a.run_id == at.run_id
                                        && a.lineage != lineage
                                        && ((a.ordinal < at.ordinal && a.alias > alias)
                                            || (a.ordinal > at.ordinal && a.alias < alias))
                                });
                                if reused || not_monotone {
                                    eval.classification = Classification::Mismatch {
                                        code:
                                            swarm_kernel_proto::ext_paseo::shadow::Code::from_static(
                                                if reused {
                                                    "alias_reused"
                                                } else {
                                                    "alias_not_monotone"
                                                },
                                            ),
                                    };
                                }
                                aliases.push(AliasRow {
                                    alias,
                                    lineage,
                                    run_id: at.run_id.clone(),
                                    ordinal: at.ordinal,
                                });
                            }
                        }
                        // Simulated sequence for sends the kernel allows (SPEC §13.5).
                        let simulated_seq = if matches!(
                            stage.operation,
                            Operation::DirectSend | Operation::CappedSend
                        ) && stage.stage == StageName::Submit
                            && eval.kernel.outcome
                                == swarm_kernel_proto::ext_paseo::shadow::KernelOutcome::Allow
                        {
                            simulated = simulated.saturating_add(1);
                            Some(uint53(simulated)?)
                        } else {
                            None
                        };
                        if stage.operation == Operation::Spawn
                            && stage.native.outcome
                                == swarm_kernel_proto::ext_paseo::shadow::NativeOutcome::Queued
                            && let StageData::Spawn(d) = &stage.data
                            && let Some(r) = &d.proposal_ref
                        {
                            view.spawns
                                .entry(r.as_str().to_owned())
                                .or_insert_with(|| at.clone());
                            batch.proposals.push((r.as_str().to_owned(), at.clone()));
                        }
                        // The generated-lineage overlay (SPEC §13.5): spawns, allowed
                        // members and terminates, and removals, at this capture point.
                        let submit_recorded = attempt
                            .recorded
                            .iter()
                            .any(|r| r.stage == StageName::Submit);
                        for (key, entry) in lineage::entries(
                            stage,
                            eval.kernel.outcome,
                            &view.lineage,
                            submit_recorded,
                        ) {
                            if let Some(row) = view
                                .lineage
                                .push(key, at.clone(), entry)
                                .map_err(|_| KernelError::Internal)?
                            {
                                batch.lineage.push(row);
                            }
                        }
                        // A Workspace-scope reconnect or restore ends the window's
                        // scope baseline for later feed/status stages (SPEC §13.5).
                        if matches!(stage.operation, Operation::Reconnect | Operation::Restore)
                            && let StageData::PlacementChanges(d) = &stage.data
                            && d.scope == PlacementChangesScope::Workspace
                        {
                            view.scope_changes.push(at.clone());
                            batch.scope_changes.push(at.clone());
                        }
                        attempt.record(row, limits.stage_horizon_ms);
                        let record = StageRecord {
                            window_id: Str(window.window_id),
                            observation_id: head.observation_id.clone(),
                            attempt_id: stage.attempt_id.clone(),
                            operation: stage.operation,
                            stage: stage.stage,
                            observed_at: head.observed_at,
                            recorded_at: uint53(now.0)?,
                            policy_revision: stage.policy_revision,
                            native: stage.native.clone(),
                            kernel: KernelDecision {
                                outcome: eval.kernel.outcome,
                                cause: eval.kernel.cause.clone(),
                            },
                            classification: eval.classification.clone(),
                            comparator_version: ComparatorVersion::new(COMPARATOR_VERSION)
                                .map_err(|_| KernelError::Internal)?,
                            fact_high_water: uint53(facts_count)?,
                            simulated_seq,
                            native_alias: alias.map(uint53).transpose()?,
                            capture: head.capture.clone(),
                            observer: Str(observer),
                        };
                        tally.classified(
                            op_name.as_deref().unwrap_or(""),
                            stage_name.as_deref().unwrap_or(""),
                            &eval.classification,
                        )?;
                        let deadline = attempt.next_due(limits.late_threshold_ms).map(WallMs);
                        batch.attempts.retain(|a| a.attempt_id != attempt_key);
                        batch.attempts.push(AttemptRow {
                            window_id: window.window_id,
                            attempt_id: attempt_key.clone(),
                            state: encode(&attempt)?,
                            next_deadline: deadline,
                        });
                        attempts.insert(attempt_key.clone(), attempt);
                        ObservationBody::Stage {
                            operation: op_name.clone().unwrap_or_default(),
                            stage: stage_name.clone().unwrap_or_default(),
                            attempt_id: attempt_key,
                            classification: name(&eval.classification.kind())?,
                            codes: codes_of(&eval.classification),
                            record: encode(&record)?,
                        }
                    }
                };
                seen.insert(id.clone(), item_digest);
                batch.observations.push(ObservationWrite {
                    observation_id: id.clone(),
                    digest: item_digest,
                    at: at.clone(),
                    recorded_at: now,
                    body,
                });
                stored_window = stored_window.saturating_add(1);
                stored_total = stored_total.saturating_add(1);
                Verdict::Recorded
            };
            let (status, reason) = match verdict {
                Verdict::Recorded => (SubmitStatus::Recorded, None),
                Verdict::Duplicate => (SubmitStatus::Duplicate, None),
                Verdict::Dropped(r) => (SubmitStatus::Dropped, Some(r)),
                Verdict::Refused(r) => (SubmitStatus::Refused, Some(r)),
            };
            if let Some(r) = reason {
                let reason_name = name(&r)?;
                tally.gap(&reason_name, at.observed_at);
                if let (Some(op), Some(stage)) = (&op_name, &stage_name)
                    && status == SubmitStatus::Dropped
                {
                    tally.add(op, stage, "dropped", &reason_name);
                }
            }
            results.push(SubmitItemResult {
                observation_id: head.observation_id,
                status,
                reason,
            });
        }
        // Nothing was written yet, and nothing is compared with facts that are damaged.
        if view.damaged.get() {
            return Err(self.damaged(&swarm, "shadow fact"));
        }
        tally.into_batch(&mut batch);
        batch.aliases = aliases;
        if simulated != window.simulated_seq {
            batch.simulated_seq = Some(simulated);
        }
        if let Some((n, at)) = self.ext.shadow.pending_drops.remove(&window.window_id) {
            batch.kernel_gaps.push(GapRow {
                source: "kernel".into(),
                reason: "queue_share".into(),
                count: n,
                from: at,
                to: at,
            });
        }
        let nothing = batch == ShadowBatch::default();
        if !nothing {
            match self.store.record_shadow(&window.window_id, batch, false) {
                // Closed while this submission was evaluated: every item is lost.
                Err(StoreError::Conflict) => {
                    for r in &mut results {
                        if r.status == SubmitStatus::Recorded {
                            r.status = SubmitStatus::Refused;
                            r.reason = Some(ResultReason::WindowClosed);
                        }
                    }
                }
                other => other?,
            }
        }
        Ok((to_object(&ShadowSubmitResult { results })?, Vec::new()))
    }

    pub(crate) fn shadow_gap(&mut self, caller: &Caller, p: ShadowGapParams) -> Outcome {
        let window = self.observer_window(caller, &p.window_id.0)?;
        let gap_digest = digest(&p)?;
        let gap_id = p.gap_id.0.as_str().to_owned();
        let status = |s| to_object(&ShadowGapResult { status: s });
        if let Some(prior) = self.store.observer_gap(&window.window_id, &gap_id)? {
            return if prior == gap_digest {
                Ok((status(GapStatus::Duplicate)?, Vec::new()))
            } else {
                Err(KernelError::Conflict(
                    "gap_id was used with different content",
                ))
            };
        }
        if window.state != StoredState::Open {
            return Err(KernelError::Conflict("the window is not open"));
        }
        // A gap counts against the same rate as observations (SPEC §13.4).
        let (rate, mono) = (self.config.shadow.rate_per_second, self.mono());
        if !self.ext.shadow.take_rate(window.observer, rate, mono) {
            return Err(KernelError::Busy {
                retry_after_ms: self.config.busy_retry_after_ms,
            });
        }
        let row = GapRow {
            source: "observer".into(),
            reason: name(&p.reason)?,
            count: p.count.get(),
            from: wall(p.from),
            to: wall(p.to),
        };
        match self
            .store
            .record_observer_gap(&window.window_id, &gap_id, gap_digest, row)
        {
            Err(StoreError::Conflict) => {
                return Err(KernelError::Conflict("the window is not open"));
            }
            other => other?,
        }
        Ok((status(GapStatus::Recorded)?, Vec::new()))
    }

    /// Counts drops the transport answered without the service (SPEC §13.7 queue
    /// share); they join the window's kernel gaps with the next write.
    pub fn note_queue_share_drops(&mut self, observer: ObserverId, window: WindowId, count: u64) {
        // Counted only against an open window the observer holds: the transport
        // answered without the service, so the window ID is untrusted here, and a
        // damaged window of a foreign Swarm is an unknown one (SPEC §15.11).
        self.store.read_as(Some(Reader {
            principal: PrincipalRef::Observer(observer),
            scopes: BTreeSet::new(),
        }));
        let window_row = self.store.shadow_window(&window);
        self.store.read_as(None);
        let held = window_row
            .ok()
            .flatten()
            .is_some_and(|w| w.observer == observer && w.state == StoredState::Open);
        if !held || count == 0 {
            return;
        }
        let at = self.wall_now();
        let entry = self
            .ext
            .shadow
            .pending_drops
            .entry(window)
            .or_insert((0, at));
        entry.0 = entry.0.saturating_add(count);
    }

    // ---------------------------------------------------------------- reports

    /// How the window's opening was authorized, from its open operation's record
    /// (SPEC §12.4 "RecordingX (before store V7, or an operator without a passphrase gate).
    fn window_auth(
        &self,
        w: &Window,
    ) -> Result<Option<Str<swarm_kernel_core::authority::AuthMethod>>, KernelError> {
        let key = OperationKey {
            principal: PrincipalRef::Operator(w.operator),
            method: ExtMethod::ShadowWindowOpen.as_str(),
            operation_id: self.of_window(w, OperationId::parse(&w.open_operation))?,
        };
        Ok(self
            .store
            .operation(&key)?
            .and_then(|op| op.auth)
            .map(|a| Str(a.method)))
    }

    /// The decoding of a stored value of the window `w`.
    fn of_window<T, E>(&self, w: &Window, value: Result<T, E>) -> Result<T, KernelError> {
        self.decoded(&w.swarm, "shadow window", value)
    }

    fn wire_window(&self, w: &Window) -> Result<WireWindow, KernelError> {
        let auth_method = self.window_auth(w)?;
        let captures = self.store.shadow_captures(&w.window_id, REPORT_CAPTURES)?;
        let total = self.store.shadow_capture_count(&w.window_id)?;
        let trust: Trust = self.of_window(w, serde_json::from_slice(&w.trust))?;
        let key = |s: &str| {
            let key = swarm_kernel_core::ids::IdempotencyKey::parse(s).map(Str);
            self.of_window(w, key)
        };
        Ok(WireWindow {
            window_id: Str(w.window_id),
            opened_at: uint53(w.opened_at.0)?,
            closed_at: w.closed_at.map(|t| uint53(t.0)).transpose()?,
            policy_revision: uint53(w.policy_revision)?,
            control_revision: uint53(w.control_revision)?,
            mode_revision: uint53(w.mode_revision)?,
            trust,
            comparator_version: self.of_window(w, ComparatorVersion::new(&w.comparator_version))?,
            baseline_trusted: w.baseline_trusted,
            control_rollback: w.control_rollback,
            observer: Str(w.observer),
            state: stored_state(w.state),
            discarded_at: w.discarded_at.map(|t| uint53(t.0)).transpose()?,
            observed_from: w.observed_from.map(|t| uint53(t.0)).transpose()?,
            scope: w
                .scope
                .as_ref()
                .map(|s| {
                    Ok::<_, KernelError>(WireScope {
                        project_ref: self.of_window(w, OpaqueRef::new(&s.project_ref))?,
                        workspace_ref: self.of_window(w, OpaqueRef::new(&s.workspace_ref))?,
                    })
                })
                .transpose()?,
            open_operation_id: key(&w.open_operation)?,
            close_operation_id: w.close_operation.as_deref().map(key).transpose()?,
            discard_operation_id: w.discard_operation.as_deref().map(key).transpose()?,
            captures: captures
                .iter()
                .map(|c| {
                    let span = c
                        .max_ordinal
                        .saturating_sub(c.min_ordinal)
                        .saturating_add(1);
                    Ok(CaptureSummary {
                        run_id: key(&c.run_id)?,
                        count: uint53(c.count)?,
                        min_ordinal: uint53(c.min_ordinal)?,
                        max_ordinal: uint53(c.max_ordinal)?,
                        // Distinct ordinals: a reused ordinal never fills a gap.
                        ordinal_gaps: uint53(
                            span.saturating_sub(c.count.saturating_sub(c.duplicates)),
                        )?,
                        ordinal_duplicates: uint53(c.duplicates)?,
                    })
                })
                .collect::<Result<_, KernelError>>()?,
            captures_truncated: total > u64::try_from(REPORT_CAPTURES).unwrap_or(u64::MAX),
            auth_method,
        })
    }

    pub(crate) fn shadow_report(&mut self, caller: &Caller, p: ShadowReportParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let window = match p.window_id {
            Some(id) => {
                let w = self.store.shadow_window(&id.0)?.ok_or_else(not_found)?;
                if w.swarm != swarm {
                    return Err(not_found());
                }
                w
            }
            None => self.store.latest_window(&swarm)?.ok_or_else(not_found)?,
        };
        let wire = self.wire_window(&window)?;
        let aggregates = self.store.shadow_aggregates(&window.window_id)?;
        // A count that no row of the report shows would be lost without a word.
        if !aggregates.iter().all(|(k, _)| is_reported(k)) {
            return Err(self.damaged(&swarm, "shadow aggregate"));
        }
        let mut rows = Vec::new();
        for op in Operation::ALL {
            for stage in flow::stages(op) {
                let (op_name, stage_name) = (op.as_str(), stage.as_str());
                let mut plain: BTreeMap<&str, u64> = BTreeMap::new();
                let mut by_code: BTreeMap<swarm_kernel_proto::ext_paseo::shadow::Code, Uint53> =
                    BTreeMap::new();
                let mut codes_truncated = false;
                for (k, n) in aggregates
                    .iter()
                    .filter(|(k, _)| k.operation == op_name && k.stage == stage_name)
                {
                    if k.code.is_empty() {
                        let e = plain.entry(k.counter.as_str()).or_insert(0);
                        *e = e.saturating_add(*n);
                    } else {
                        let code = swarm_kernel_proto::ext_paseo::shadow::Code::new(&k.code);
                        let code = self.decoded(&swarm, "shadow count", code)?;
                        let prev = by_code.get(&code).map_or(0, |v| v.get());
                        if by_code.len() >= REPORT_CODES && !by_code.contains_key(&code) {
                            codes_truncated = true;
                            continue;
                        }
                        by_code.insert(code, uint53(prev.saturating_add(*n))?);
                    }
                }
                // Drops are counted per reason only.
                let dropped: u64 = aggregates
                    .iter()
                    .filter(|(k, _)| {
                        k.operation == op_name && k.stage == stage_name && k.counter == "dropped"
                    })
                    .map(|(_, n)| *n)
                    .fold(0u64, u64::saturating_add);
                let get = |c: &str| plain.get(c).copied().unwrap_or(0);
                let evidence = get("match")
                    .saturating_add(get("expected_difference"))
                    .saturating_add(get("mismatch"));
                rows.push(ReportRow {
                    operation: op,
                    stage: *stage,
                    counts: ReportCounts {
                        r#match: uint53(get("match"))?,
                        expected_difference: uint53(get("expected_difference"))?,
                        mismatch: uint53(get("mismatch"))?,
                        incomplete: uint53(get("incomplete"))?,
                        recorded_only: uint53(get("recorded_only"))?,
                        missing: uint53(get("missing"))?,
                        late: uint53(get("late"))?,
                        expired: uint53(get("expired"))?,
                        dropped: uint53(dropped)?,
                        by_code,
                        no_evidence: evidence == 0,
                        codes_truncated,
                    },
                });
            }
        }
        let gaps = self.store.shadow_gaps(&window.window_id, REPORT_GAPS)?;
        let gap_total = self.store.shadow_gap_count(&window.window_id)?;
        let gaps = gaps
            .into_iter()
            .map(|g| {
                Ok(ReportGap {
                    source: if g.source == "observer" {
                        GapSource::Observer
                    } else {
                        GapSource::Kernel
                    },
                    reason: self.decoded(
                        &swarm,
                        "shadow gap",
                        swarm_kernel_proto::ext_paseo::shadow::Code::new(&g.reason),
                    )?,
                    count: uint53(g.count)?,
                    from: uint53(g.from.0)?,
                    to: uint53(g.to.0)?,
                })
            })
            .collect::<Result<Vec<_>, KernelError>>()?;
        let result = ShadowReportResult {
            window: wire,
            rows,
            gaps,
            gaps_truncated: gap_total > u64::try_from(REPORT_GAPS).unwrap_or(u64::MAX),
        };
        Ok((to_object(&result)?, Vec::new()))
    }

    pub(crate) fn shadow_windows(&mut self, caller: &Caller, p: ShadowWindowsParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        // Bound to the principal and params (SPEC §7.1; Lead ruling #1693 D1).
        let mut unbound = p.clone();
        unbound.cursor = None;
        let tag = cursor::params_tag(
            b"swarm-kernel/shadow-windows-cursor/2",
            &caller.principal,
            &unbound,
        )?;
        let after = p
            .cursor
            .as_ref()
            .map(|c| {
                let position = cursor::decode_position(c, tag)?;
                std::str::from_utf8(&position)
                    .ok()
                    .and_then(|t| WindowId::parse(t).ok())
                    .ok_or_else(|| invalid("cursor is not valid for these params"))
            })
            .transpose()?;
        if let Some(after) = &after {
            let known = self.store.shadow_window(after)?;
            if known.is_none_or(|w| w.swarm != swarm) {
                return Err(invalid("cursor is not valid for these params"));
            }
        }
        let limit = p.limit.map_or(DEFAULT_LIMIT, |l| l as usize);
        let rows = self
            .store
            .shadow_windows(&swarm, after.as_ref(), limit.saturating_add(1))?;
        let cursor_at =
            |w: &Window| cursor::encode_position(tag, w.window_id.to_string().as_bytes());
        let mut result = ShadowWindowsResult {
            windows: Vec::new(),
            next_cursor: rows.first().map(cursor_at).transpose()?,
        };
        // Fewer windows than asked when the result would not fit in `max_frame`.
        let mut budget = PageBudget::new(&result, self.config.max_frame)?;
        let mut last: Option<&Window> = None;
        let mut more = false;
        for row in &rows {
            if result.windows.len() >= limit {
                more = true;
                break;
            }
            let wire = self.wire_window(row)?;
            if !budget.take(encoded_len(&wire)?) {
                more = true;
                break;
            }
            result.windows.push(wire);
            last = Some(row);
        }
        result.next_cursor = last.filter(|_| more).map(cursor_at).transpose()?;
        Ok((to_object(&result)?, Vec::new()))
    }

    pub(crate) fn shadow_stages(&mut self, caller: &Caller, p: ShadowStagesParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let windows: Vec<WindowId> = match &p.window_id {
            Some(id) => {
                let w = self.store.shadow_window(&id.0)?.ok_or_else(not_found)?;
                if w.swarm != swarm {
                    return Err(not_found());
                }
                vec![w.window_id]
            }
            None => self
                .store
                .shadow_windows(&swarm, None, 10_000)?
                .into_iter()
                .map(|w| w.window_id)
                .collect(),
        };
        let mut unbound = p.clone();
        unbound.cursor = None;
        let tag = cursor::params_tag(
            b"swarm-kernel/shadow-stages-cursor/2",
            &caller.principal,
            &unbound,
        )?;
        let after = p
            .cursor
            .as_ref()
            .map(|c| {
                let position = cursor::decode_position(c, tag)?;
                <[u8; 8]>::try_from(position.as_slice())
                    .map(u64::from_be_bytes)
                    .map_err(|_| invalid("cursor is not valid for these params"))
            })
            .transpose()?;
        let filter = StageFilter {
            operation: p.operation.map(|o| o.as_str().to_owned()),
            stage: p.stage.map(|s| s.as_str().to_owned()),
            classification: p.classification.as_ref().map(name).transpose()?,
            attempt_id: p.attempt_id.as_ref().map(|a| a.0.as_str().to_owned()),
            code: p.code.as_ref().map(|c| c.as_str().to_owned()),
        };
        let limit = p.limit.map_or(DEFAULT_LIMIT, |l| l as usize);
        let rows = self
            .store
            .shadow_stages(&windows, &filter, after, limit.saturating_add(1))?;
        let more = rows.len() > limit;
        let mut stages = Vec::new();
        let mut used = crate::methods::driver::RESPONSE_OVERHEAD;
        let mut last = None;
        for row in rows.iter().take(limit) {
            let size = row.record.len().saturating_add(1);
            // Fewer rows than asked when the result would not fit in max_frame.
            if !stages.is_empty() && used.saturating_add(size) > self.config.max_frame {
                break;
            }
            used = used.saturating_add(size);
            let record: StageRecord = self.decoded(
                &swarm,
                "shadow observation",
                serde_json::from_slice(&row.record),
            )?;
            stages.push(record);
            last = Some(row.seq);
        }
        let truncated = stages.len() < rows.len().min(limit);
        let next_cursor = if more || truncated {
            last.map(|s: u64| cursor::encode_position(tag, &s.to_be_bytes()))
                .transpose()?
        } else {
            None
        };
        Ok((
            to_object(&ShadowStagesResult {
                stages,
                next_cursor,
            })?,
            Vec::new(),
        ))
    }

    // ---------------------------------------------------------------- timers

    /// Counts implied stages whose deadline plus the late threshold has passed
    /// (`missing`, stage-flow.md) and prunes shadow rows past retention. Failures
    /// leave the work for the next tick.
    pub(crate) fn shadow_tick(&mut self, now: WallMs, mono: MonoMs) {
        let late = self.config.shadow.late_threshold_ms;
        self.contain_damage();
        if let Ok(due) = self.store.due_attempts(now, MISSING_BATCH) {
            let mut per_window: BTreeMap<WindowId, ShadowBatch> = BTreeMap::new();
            for row in due {
                let Ok(mut attempt) = serde_json::from_slice::<Attempt>(&row.state) else {
                    // Its Swarm is marked, so the row is not read again.
                    if let Ok(Some(w)) = self.store.shadow_window(&row.window_id) {
                        let _ = self.damaged(&w.swarm, "shadow attempt");
                    }
                    continue;
                };
                let missing = attempt.take_missing(now.0, late);
                let batch = per_window.entry(row.window_id).or_default();
                for stage in missing {
                    batch.aggregates.push((
                        AggregateKey {
                            operation: attempt.operation.as_str().to_owned(),
                            stage: stage.as_str().to_owned(),
                            counter: "missing".into(),
                            code: String::new(),
                        },
                        1,
                    ));
                }
                let Ok(state) = encode(&attempt) else {
                    continue;
                };
                batch.attempts.push(AttemptRow {
                    window_id: row.window_id,
                    attempt_id: row.attempt_id,
                    state,
                    next_deadline: attempt.next_due(late).map(WallMs),
                });
            }
            // Every damaged row of the pass, also of the list, is known before the first
            // write.
            let owners: BTreeMap<WindowId, SwarmId> = per_window
                .keys()
                .filter_map(|w| Some((*w, self.store.shadow_window(w).ok()??.swarm)))
                .collect();
            self.contain_damage();
            for (window, batch) in per_window {
                if owners.get(&window).is_some_and(|s| !self.is_damaged(s)) {
                    let _ = self.store.record_shadow(&window, batch, true);
                }
            }
        }
        // Queue-share drops not yet joined by a later submission.
        for (window, (count, at)) in std::mem::take(&mut self.ext.shadow.pending_drops) {
            let read = self.store.shadow_window(&window);
            self.contain_damage();
            // Nothing is written for a damaged Swarm (SPEC §15.11).
            if matches!(read, Err(StoreError::Corrupt(_)))
                || matches!(&read, Ok(Some(w)) if self.is_damaged(&w.swarm))
            {
                continue;
            }
            let batch = ShadowBatch {
                kernel_gaps: vec![GapRow {
                    source: "kernel".into(),
                    reason: "queue_share".into(),
                    count,
                    from: at,
                    to: at,
                }],
                ..ShadowBatch::default()
            };
            if self.store.record_shadow(&window, batch, true).is_err() {
                // Kept for the next tick; bounded by the open windows.
                let entry = self
                    .ext
                    .shadow
                    .pending_drops
                    .entry(window)
                    .or_insert((0, at));
                entry.0 = entry.0.saturating_add(count);
            }
        }
        let due =
            self.ext.shadow.last_prune.is_none_or(|last| {
                mono.0 >= last.0.saturating_add(self.config.retention_interval_ms)
            });
        if due {
            let before = WallMs(now.0.saturating_sub(self.config.shadow.retention_ms));
            match self.store.prune_shadow(before, PRUNE_BATCH) {
                Ok(n) if n >= PRUNE_BATCH => self.ext.shadow.last_prune = None,
                Ok(_) => self.ext.shadow.last_prune = Some(mono),
                Err(_) => {}
            }
        }
    }
}
