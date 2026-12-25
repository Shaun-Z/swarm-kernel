//! [`ShadowStore`] for the in-memory store: the same contract as the SQLite store,
//! with every write applied to a copy of the tables and kept only on success.

use std::collections::BTreeMap;

use super::{MemoryStore, Tables, points, record_operation, row};
use swarm_kernel_core::ext_paseo::shadow::{
    AggregateKey, AliasRow, AttemptRow, CapturePoint, CaptureRow, FactRow, GapRow, LineageRow,
    ObservationBody, ShadowBatch, ShadowStore, StageFilter, StageRow, WindowRecord, WindowState,
};
use swarm_kernel_core::ids::{SwarmId, WindowId};
use swarm_kernel_core::traits::{AuditEvent, OperationRecord, PrincipalRef, StoreError, WallMs};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Obs {
    seq: u64,
    window: WindowId,
    id: String,
    digest: [u8; 32],
    at: CapturePoint,
    body: ObservationBody,
}

/// An observer gap with the digest of its first report (kernel gaps carry none).
type StoredGap = (Option<[u8; 32]>, GapRow);

/// Shadow tables of the in-memory store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShadowTables {
    windows: BTreeMap<WindowId, WindowRecord>,
    observations: Vec<Obs>,
    next_seq: u64,
    attempts: BTreeMap<(WindowId, String), AttemptRow>,
    aliases: Vec<(WindowId, AliasRow)>,
    aggregates: BTreeMap<(WindowId, AggregateKey), u64>,
    captures: BTreeMap<(WindowId, String), CaptureRow>,
    proposals: BTreeMap<(WindowId, String), CapturePoint>,
    scope_changes: Vec<(WindowId, CapturePoint)>,
    /// Lineage overlay rows in write order; the first row per (window, key) wins.
    lineage: Vec<(WindowId, LineageRow)>,
    /// (window, gap key) → (digest for observer gaps, row).
    gaps: BTreeMap<(WindowId, String), StoredGap>,
    pub(super) committers: BTreeMap<SwarmId, PrincipalRef>,
}

impl ShadowTables {
    /// Closes the Swarm's open window, if any, as the switch commit does (SPEC §14.9).
    pub(super) fn close_open_window(&mut self, swarm: &SwarmId, at: WallMs, operation_id: &str) {
        for w in self.windows.values_mut() {
            if w.swarm == *swarm && w.state == WindowState::Open {
                w.state = WindowState::Closed;
                w.closed_at = Some(at);
                w.close_operation = Some(operation_id.to_owned());
            }
        }
    }
}

fn precedes(a: &CapturePoint, b: &CapturePoint) -> bool {
    if a.run_id == b.run_id {
        a.ordinal < b.ordinal
    } else {
        a.observed_at < b.observed_at
    }
}

fn delete_rows(s: &mut ShadowTables, w: &WindowId) -> (u64, u64) {
    let before = s.observations.len();
    s.observations.retain(|o| o.window != *w);
    let observations = before.saturating_sub(s.observations.len());
    let before = s.gaps.len();
    s.gaps.retain(|(win, _), _| win != w);
    let gaps = before.saturating_sub(s.gaps.len());
    s.attempts.retain(|(win, _), _| win != w);
    s.aliases.retain(|(win, _)| win != w);
    s.aggregates.retain(|(win, _), _| win != w);
    s.captures.retain(|(win, _), _| win != w);
    s.proposals.retain(|(win, _), _| win != w);
    s.scope_changes.retain(|(win, _)| win != w);
    s.lineage.retain(|(win, _)| win != w);
    (
        u64::try_from(observations).unwrap_or(u64::MAX),
        u64::try_from(gaps).unwrap_or(u64::MAX),
    )
}

fn audit_row(t: &mut Tables, swarm: SwarmId, at: WallMs, a: &AuditEvent) {
    t.audit
        .push(row(at, Some(swarm), None, a.kind, a.detail.clone()));
}

impl MemoryStore {
    /// Inserts a window record exactly as given, closing nothing.
    pub fn seed_window(&mut self, w: WindowRecord) {
        self.t.shadow.windows.insert(w.window_id, w);
    }

    /// Records who committed the swarm's current policy (shadow `baseline_trusted`).
    pub fn seed_policy_committer(&mut self, swarm: &SwarmId, who: PrincipalRef) {
        self.t.shadow.committers.insert(*swarm, who);
    }

    /// Inserts a gap row as a fixture writes it, whatever the window's state; an
    /// observer gap is keyed by `key`, a kernel gap by its reason.
    pub fn seed_gap(&mut self, window: &WindowId, key: &str, g: GapRow) {
        let (id, digest) = if g.source == "observer" {
            (format!("observer:{key}"), Some([0u8; 32]))
        } else {
            (format!("kernel:{}", g.reason), None)
        };
        self.t.shadow.gaps.insert((*window, id), (digest, g));
    }

    /// Sets a window's capture summary for one run, as a fixture writes it.
    pub fn seed_capture(&mut self, window: &WindowId, c: CaptureRow) {
        self.t
            .shadow
            .captures
            .insert((*window, c.run_id.clone()), c);
    }
}

impl ShadowStore for MemoryStore {
    fn shadow_window(&self, id: &WindowId) -> Result<Option<WindowRecord>, StoreError> {
        Ok(self.read()?.shadow.windows.get(id).cloned())
    }

    fn shadow_windows(
        &self,
        swarm: &SwarmId,
        after: Option<&WindowId>,
        limit: usize,
    ) -> Result<Vec<WindowRecord>, StoreError> {
        let s = &self.read()?.shadow;
        let mut all: Vec<&WindowRecord> =
            s.windows.values().filter(|w| w.swarm == *swarm).collect();
        all.sort_by_key(|w| std::cmp::Reverse((w.opened_at, w.window_id)));
        let start = match after {
            Some(a) => match s.windows.get(a) {
                Some(anchor) => all
                    .iter()
                    .position(|w| (w.opened_at, w.window_id) < (anchor.opened_at, anchor.window_id))
                    .unwrap_or(all.len()),
                None => all.len(),
            },
            None => 0,
        };
        Ok(all.into_iter().skip(start).take(limit).cloned().collect())
    }

    fn latest_window(&self, swarm: &SwarmId) -> Result<Option<WindowRecord>, StoreError> {
        Ok(self.shadow_windows(swarm, None, 1)?.into_iter().next())
    }

    fn open_window_of(&self, swarm: &SwarmId) -> Result<Option<WindowRecord>, StoreError> {
        Ok(self
            .read()?
            .shadow
            .windows
            .values()
            .filter(|w| w.swarm == *swarm && w.state == WindowState::Open)
            .max_by_key(|w| (w.opened_at, w.window_id))
            .cloned())
    }

    fn policy_committer(&self, swarm: &SwarmId) -> Result<Option<PrincipalRef>, StoreError> {
        Ok(self.read()?.shadow.committers.get(swarm).copied())
    }

    fn open_window(
        &mut self,
        window: WindowRecord,
        operation: OperationRecord,
        audit: Vec<AuditEvent>,
    ) -> Result<(), StoreError> {
        self.write(points::SHADOW_WINDOW, |t| {
            for w in t.shadow.windows.values_mut() {
                if w.swarm == window.swarm && w.state == WindowState::Open {
                    w.state = WindowState::Closed;
                    w.closed_at = Some(window.opened_at);
                }
            }
            if t.shadow.windows.contains_key(&window.window_id) {
                return Err(StoreError::Conflict);
            }
            for a in &audit {
                audit_row(t, window.swarm, window.opened_at, a);
            }
            t.shadow.windows.insert(window.window_id, window);
            record_operation(t, operation)
        })
    }

    fn close_window(
        &mut self,
        id: &WindowId,
        at: WallMs,
        operation_id: &str,
        operation: OperationRecord,
        audit: AuditEvent,
    ) -> Result<(), StoreError> {
        self.write(points::SHADOW_WINDOW, |t| {
            let w = t.shadow.windows.get_mut(id).ok_or(StoreError::Conflict)?;
            if w.state != WindowState::Open {
                return Err(StoreError::Conflict);
            }
            w.state = WindowState::Closed;
            w.closed_at = Some(at);
            w.close_operation = Some(operation_id.to_owned());
            let swarm = w.swarm;
            audit_row(t, swarm, at, &audit);
            record_operation(t, operation)
        })
    }

    fn discard_window(
        &mut self,
        id: &WindowId,
        at: WallMs,
        operation_id: &str,
        operation: &dyn Fn(u64, u64) -> Result<(OperationRecord, AuditEvent), StoreError>,
    ) -> Result<(u64, u64), StoreError> {
        self.write(points::SHADOW_WINDOW, |t| {
            let state = t.shadow.windows.get(id).map(|w| w.state);
            if state != Some(WindowState::Closed) {
                return Err(StoreError::Conflict);
            }
            let (observations, gaps) = delete_rows(&mut t.shadow, id);
            let w = t.shadow.windows.get_mut(id).ok_or(StoreError::Conflict)?;
            w.state = WindowState::Discarded;
            w.discarded_at = Some(at);
            w.discard_operation = Some(operation_id.to_owned());
            w.observations = 0;
            w.facts = 0;
            let swarm = w.swarm;
            let (record, audit) = operation(observations, gaps)?;
            audit_row(t, swarm, at, &audit);
            record_operation(t, record)?;
            Ok((observations, gaps))
        })
    }

    fn shadow_total(&self, per_window: u64) -> Result<u64, StoreError> {
        Ok(self
            .read()?
            .shadow
            .windows
            .values()
            .filter(|w| !self.left_out.contains(&w.swarm))
            .map(|w| w.observations.min(per_window))
            .fold(0, u64::saturating_add))
    }

    fn shadow_observation(
        &self,
        window: &WindowId,
        observation_id: &str,
    ) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self
            .read()?
            .shadow
            .observations
            .iter()
            .find(|o| o.window == *window && o.id == observation_id)
            .map(|o| o.digest))
    }

    fn shadow_attempt(
        &self,
        window: &WindowId,
        attempt_id: &str,
    ) -> Result<Option<AttemptRow>, StoreError> {
        Ok(self
            .read()?
            .shadow
            .attempts
            .get(&(*window, attempt_id.to_owned()))
            .cloned())
    }

    fn scope_changed_before(
        &self,
        window: &WindowId,
        before: &CapturePoint,
    ) -> Result<bool, StoreError> {
        Ok(self
            .read()?
            .shadow
            .scope_changes
            .iter()
            .any(|(w, at)| w == window && precedes(at, before)))
    }

    fn fact_members(
        &self,
        window: &WindowId,
        kind: &str,
        before: &CapturePoint,
        limit: usize,
    ) -> Result<Vec<String>, StoreError> {
        let s = &self.read()?.shadow;
        let mut members = std::collections::BTreeSet::new();
        for o in &s.observations {
            if let ObservationBody::Fact {
                kind: k,
                member: Some(m),
                ..
            } = &o.body
                && o.window == *window
                && k == kind
                && precedes(&o.at, before)
            {
                members.insert(m.clone());
            }
        }
        Ok(members.into_iter().take(limit).collect())
    }

    fn shadow_lineage(
        &self,
        window: &WindowId,
        limit: usize,
    ) -> Result<Vec<LineageRow>, StoreError> {
        Ok(self
            .read()?
            .shadow
            .lineage
            .iter()
            .filter(|(w, _)| w == window)
            .take(limit)
            .map(|(_, row)| row.clone())
            .collect())
    }

    fn shadow_proposal(
        &self,
        window: &WindowId,
        proposal_ref: &str,
    ) -> Result<Option<CapturePoint>, StoreError> {
        Ok(self
            .read()?
            .shadow
            .proposals
            .get(&(*window, proposal_ref.to_owned()))
            .cloned())
    }

    fn latest_fact(
        &self,
        window: &WindowId,
        kind: &str,
        member: Option<&str>,
        before: &CapturePoint,
    ) -> Result<Option<FactRow>, StoreError> {
        let s = &self.read()?.shadow;
        // Same run: capture order only; other runs: `observed_at` (SPEC §13.5).
        let mut same: Option<(&Obs, &Vec<u8>)> = None;
        let mut other: Option<(&Obs, &Vec<u8>)> = None;
        for o in &s.observations {
            let ObservationBody::Fact {
                kind: k,
                member: m,
                data,
            } = &o.body
            else {
                continue;
            };
            if o.window != *window
                || k != kind
                || m.as_deref() != member
                || !precedes(&o.at, before)
            {
                continue;
            }
            if o.at.run_id == before.run_id {
                if same.is_none_or(|(b, _)| (o.at.ordinal, o.seq) > (b.at.ordinal, b.seq)) {
                    same = Some((o, data));
                }
            } else if other.is_none_or(|(b, _)| {
                (o.at.observed_at, o.at.ordinal, o.seq) > (b.at.observed_at, b.at.ordinal, b.seq)
            }) {
                other = Some((o, data));
            }
        }
        let best = match (same, other) {
            (Some(s), Some(o)) => Some(if o.0.at.observed_at > s.0.at.observed_at {
                o
            } else {
                s
            }),
            (s, o) => s.or(o),
        };
        Ok(best.map(|(o, data)| FactRow {
            kind: kind.to_owned(),
            member: member.map(str::to_owned),
            at: o.at.clone(),
            data: data.clone(),
        }))
    }

    fn shadow_aliases(
        &self,
        window: &WindowId,
        alias: u64,
        run_id: &str,
    ) -> Result<Vec<AliasRow>, StoreError> {
        Ok(self
            .read()?
            .shadow
            .aliases
            .iter()
            .filter(|(w, a)| w == window && (a.alias == alias || a.run_id == run_id))
            .map(|(_, a)| a.clone())
            .collect())
    }

    fn observer_gap(
        &self,
        window: &WindowId,
        gap_id: &str,
    ) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self
            .read()?
            .shadow
            .gaps
            .get(&(*window, format!("observer:{gap_id}")))
            .and_then(|(d, _)| *d))
    }

    fn record_shadow(
        &mut self,
        window: &WindowId,
        batch: ShadowBatch,
        allow_closed: bool,
    ) -> Result<(), StoreError> {
        self.write(points::SHADOW_RECORD, |t| {
            let state = t.shadow.windows.get(window).map(|w| w.state);
            match state {
                Some(WindowState::Open) => {}
                Some(WindowState::Closed) if allow_closed => {}
                _ => return Err(StoreError::Conflict),
            }
            let s = &mut t.shadow;
            let mut stored: u64 = 0;
            let mut facts: u64 = 0;
            for o in batch.observations {
                if s.observations
                    .iter()
                    .any(|x| x.window == *window && x.id == o.observation_id)
                {
                    return Err(StoreError::Conflict);
                }
                s.next_seq = s.next_seq.saturating_add(1);
                let duplicate = s.observations.iter().any(|x| {
                    x.window == *window
                        && x.at.run_id == o.at.run_id
                        && x.at.ordinal == o.at.ordinal
                });
                let c = s
                    .captures
                    .entry((*window, o.at.run_id.clone()))
                    .or_insert(CaptureRow {
                        run_id: o.at.run_id.clone(),
                        count: 0,
                        min_ordinal: o.at.ordinal,
                        max_ordinal: o.at.ordinal,
                        duplicates: 0,
                        last_at: o.recorded_at,
                    });
                c.count = c.count.saturating_add(1);
                c.duplicates = c.duplicates.saturating_add(u64::from(duplicate));
                c.min_ordinal = c.min_ordinal.min(o.at.ordinal);
                c.max_ordinal = c.max_ordinal.max(o.at.ordinal);
                c.last_at = WallMs(c.last_at.0.max(o.recorded_at.0));
                stored = stored.saturating_add(1);
                if matches!(o.body, ObservationBody::Fact { .. }) {
                    facts = facts.saturating_add(1);
                }
                s.observations.push(Obs {
                    seq: s.next_seq,
                    window: *window,
                    id: o.observation_id,
                    digest: o.digest,
                    at: o.at,
                    body: o.body,
                });
            }
            for a in batch.attempts {
                s.attempts.insert((*window, a.attempt_id.clone()), a);
            }
            for a in batch.aliases {
                let exists = s
                    .aliases
                    .iter()
                    .any(|(w, x)| w == window && x.alias == a.alias && x.lineage == a.lineage);
                if !exists {
                    s.aliases.push((*window, a));
                }
            }
            for (k, n) in batch.aggregates {
                let e = s.aggregates.entry((*window, k)).or_insert(0);
                *e = e.saturating_add(n);
            }
            for g in batch.kernel_gaps {
                let e = s
                    .gaps
                    .entry((*window, format!("kernel:{}", g.reason)))
                    .or_insert((
                        None,
                        GapRow {
                            count: 0,
                            ..g.clone()
                        },
                    ));
                e.1.count = e.1.count.saturating_add(g.count);
                e.1.from = WallMs(e.1.from.0.min(g.from.0));
                e.1.to = WallMs(e.1.to.0.max(g.to.0));
            }
            let w = s.windows.get_mut(window).ok_or(StoreError::Conflict)?;
            w.observations = w.observations.saturating_add(stored);
            w.facts = w.facts.saturating_add(facts);
            if let Some(seq) = batch.simulated_seq {
                w.simulated_seq = seq;
            }
            for at in &batch.scope_changes {
                s.scope_changes.push((*window, at.clone()));
            }
            for (p, at) in &batch.proposals {
                s.proposals
                    .entry((*window, p.clone()))
                    .or_insert_with(|| at.clone());
            }
            for row in &batch.lineage {
                if !s
                    .lineage
                    .iter()
                    .any(|(w, r)| w == window && r.key == row.key)
                {
                    s.lineage.push((*window, row.clone()));
                }
            }
            Ok(())
        })
    }

    fn record_observer_gap(
        &mut self,
        window: &WindowId,
        gap_id: &str,
        digest: [u8; 32],
        gap: GapRow,
    ) -> Result<(), StoreError> {
        self.write(points::SHADOW_RECORD, |t| {
            if t.shadow.windows.get(window).map(|w| w.state) != Some(WindowState::Open) {
                return Err(StoreError::Conflict);
            }
            let key = (*window, format!("observer:{gap_id}"));
            if t.shadow.gaps.contains_key(&key) {
                return Err(StoreError::Conflict);
            }
            t.shadow.gaps.insert(key, (Some(digest), gap));
            Ok(())
        })
    }

    fn shadow_aggregates(&self, window: &WindowId) -> Result<Vec<(AggregateKey, u64)>, StoreError> {
        Ok(self
            .read()?
            .shadow
            .aggregates
            .iter()
            .filter(|((w, _), _)| w == window)
            .map(|((_, k), n)| (k.clone(), *n))
            .collect())
    }

    fn shadow_captures(
        &self,
        window: &WindowId,
        limit: usize,
    ) -> Result<Vec<CaptureRow>, StoreError> {
        let mut rows: Vec<CaptureRow> = self
            .read()?
            .shadow
            .captures
            .iter()
            .filter(|((w, _), _)| w == window)
            .map(|(_, c)| c.clone())
            .collect();
        rows.sort_by(|a, b| b.last_at.cmp(&a.last_at).then(a.run_id.cmp(&b.run_id)));
        rows.truncate(limit);
        Ok(rows)
    }

    fn shadow_capture_count(&self, window: &WindowId) -> Result<u64, StoreError> {
        let n = self
            .read()?
            .shadow
            .captures
            .keys()
            .filter(|(w, _)| w == window)
            .count();
        Ok(u64::try_from(n).unwrap_or(u64::MAX))
    }

    fn shadow_gaps(&self, window: &WindowId, limit: usize) -> Result<Vec<GapRow>, StoreError> {
        let mut rows: Vec<(bool, u64, String, GapRow)> = self
            .read()?
            .shadow
            .gaps
            .iter()
            .filter(|((w, _), _)| w == window)
            .map(|((_, id), (_, g))| (g.source == "kernel", g.from.0, id.clone(), g.clone()))
            .collect();
        rows.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
        Ok(rows.into_iter().take(limit).map(|r| r.3).collect())
    }

    fn shadow_gap_count(&self, window: &WindowId) -> Result<u64, StoreError> {
        let n = self
            .read()?
            .shadow
            .gaps
            .keys()
            .filter(|(w, _)| w == window)
            .count();
        Ok(u64::try_from(n).unwrap_or(u64::MAX))
    }

    fn shadow_stages(
        &self,
        windows: &[WindowId],
        filter: &StageFilter,
        after_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<StageRow>, StoreError> {
        let after = after_seq.unwrap_or(0);
        let mut out = Vec::new();
        for o in &self.read()?.shadow.observations {
            let ObservationBody::Stage {
                operation,
                stage,
                attempt_id,
                classification,
                codes,
                record,
            } = &o.body
            else {
                continue;
            };
            let keep = windows.contains(&o.window)
                && o.seq > after
                && filter.operation.as_ref().is_none_or(|f| f == operation)
                && filter.stage.as_ref().is_none_or(|f| f == stage)
                && filter
                    .classification
                    .as_ref()
                    .is_none_or(|f| f == classification)
                && filter.attempt_id.as_ref().is_none_or(|f| f == attempt_id)
                && filter.code.as_ref().is_none_or(|f| codes.contains(f));
            if keep {
                out.push(StageRow {
                    window_id: o.window,
                    seq: o.seq,
                    operation: operation.clone(),
                    stage: stage.clone(),
                    attempt_id: attempt_id.clone(),
                    classification: classification.clone(),
                    record: record.clone(),
                });
            }
        }
        out.sort_by_key(|r| r.seq);
        out.truncate(limit);
        Ok(out)
    }

    fn due_attempts(&self, due: WallMs, limit: usize) -> Result<Vec<AttemptRow>, StoreError> {
        let shadow = &self.read()?.shadow;
        let mut rows: Vec<AttemptRow> = shadow
            .attempts
            .values()
            .filter(|a| a.next_deadline.is_some_and(|d| d <= due))
            .filter(|a| {
                let window = shadow.windows.get(&a.window_id);
                !window.is_some_and(|w| self.left_out.contains(&w.swarm))
            })
            .cloned()
            .collect();
        rows.sort_by_key(|a| a.next_deadline);
        rows.truncate(limit);
        Ok(rows)
    }

    fn prune_shadow(&mut self, before: WallMs, max: usize) -> Result<usize, StoreError> {
        let left_out = self.left_out.clone();
        self.write(points::SHADOW_PRUNE, |t| {
            let mut old: Vec<(WallMs, WindowId)> = t
                .shadow
                .windows
                .values()
                .filter_map(|w| {
                    let ended = w.discarded_at.or(w.closed_at)?;
                    (!left_out.contains(&w.swarm) && w.state != WindowState::Open && ended < before)
                        .then_some((ended, w.window_id))
                })
                .collect();
            old.sort();
            old.truncate(max);
            for (_, id) in &old {
                delete_rows(&mut t.shadow, id);
                t.shadow.windows.remove(id);
            }
            Ok(old.len())
        })
    }
}
