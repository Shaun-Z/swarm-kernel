//! The generated-lineage overlay of a shadow window (SPEC §13.5, 817f8c4).
//!
//! The overlay is simulated and window-scoped; it is never written to the committed
//! policy. Its rows are kept in the store (`paseo_shadow_lineage`) so that it survives a
//! restart:
//!
//! - `spawn:<proposal_ref>`: a spawn submit's parent and requested grants, for a
//!   later `spawn_approval`;
//! - `member:<attempt_id>`: a member that native and kernel both allowed (an
//!   automatic `spawn`, or a `spawn_approval`) with a `new_member_id`, recorded at
//!   that stage; without the ID nothing is recorded and nothing binds by timing
//!   (Lead #745);
//! - `terminate:<attempt_id>`: a terminate submit the kernel allowed;
//! - `removal:<attempt_id>`: that terminate's native `allow` outcome;
//! - `incomplete:<attempt_id>`: a native-allowed terminate outcome recorded while
//!   its submit was not (dropped by the plugin, or not yet arrived): the removal is
//!   unknown, so the overlay is incomplete for the rest of the window (Lead #783 Q1).
//!
//! A member row counts at a capture point once the latest `session_bound` fact for
//! the member before that point follows the row. A removal takes away the target, if
//! generated, and every generated descendant known through parent links (Lead #729:
//! the native cascade list is not used). Everything is ordered by capture point, never
//! by arrival.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use swarm_kernel_core::ext_paseo::shadow::{CapturePoint, LineageRow};
use swarm_kernel_core::ids::{MemberId, PoolId, RoleId};
use swarm_kernel_core::policy::{Member, MemberOrigin, Policy, Role};
use swarm_kernel_proto::ext_paseo::shadow::{
    KernelOutcome, NativeOutcome, Operation, StageData, StageName, StageObservation, TerminateScope,
};
use swarm_kernel_proto::wire::{GrantWire, grant_to_core};

/// Overlay rows per window: four times the policy member cap (256), enough for every
/// member to be spawned and terminated twice. Past it the overlay is incomplete.
pub const LIMIT: usize = 1024;

/// The latest `session_bound` fact for a member before a point: its capture point
/// and provider.
pub type BoundLookup<'a> = dyn Fn(&str, &CapturePoint) -> Option<(CapturePoint, String)> + 'a;

/// One overlay row's data.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Entry {
    Spawn {
        parent: String,
        grants: Vec<GrantWire>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_member: Option<String>,
    },
    Member {
        member: String,
        parent: String,
        grants: Vec<GrantWire>,
    },
    Terminate {
        scope: TerminateScope,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
    Removal {
        scope: TerminateScope,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
    /// A removal the kernel could not record; marks the overlay incomplete.
    Incomplete,
}

/// Capture order (SPEC §13.5): the ordinal within a run, `observed_at` across runs.
pub fn precedes(a: &CapturePoint, b: &CapturePoint) -> bool {
    if a.run_id == b.run_id {
        a.ordinal < b.ordinal
    } else {
        a.observed_at < b.observed_at
    }
}

/// A window's overlay rows, stored ones first, then this submission's.
#[derive(Clone, Debug, Default)]
pub struct Overlay {
    rows: Vec<(String, CapturePoint, Entry)>,
    /// A row was refused at the bound, a stored row could not be decoded, or an
    /// `incomplete` row exists: a removal may be unknown.
    incomplete: bool,
}

enum Event<'a> {
    Add {
        member: &'a str,
        parent: &'a str,
        provider: String,
        grants: &'a [GrantWire],
    },
    Remove {
        scope: TerminateScope,
        target: Option<&'a str>,
    },
}

impl Overlay {
    /// The stored rows, read with `limit` [`LIMIT`]. Exactly `LIMIT` rows count as
    /// incomplete even if none was refused: the store cannot tell the two apart, so
    /// the conservative reading wins (Lead #783).
    pub fn from_rows(rows: Vec<LineageRow>) -> Self {
        let mut overlay = Self {
            incomplete: rows.len() >= LIMIT,
            rows: Vec::with_capacity(rows.len()),
        };
        for row in rows {
            match serde_json::from_slice::<Entry>(&row.data) {
                Ok(entry) => {
                    if entry == Entry::Incomplete {
                        overlay.incomplete = true;
                    }
                    overlay.rows.push((row.key, row.at, entry));
                }
                Err(_) => overlay.incomplete = true,
            }
        }
        overlay
    }

    /// Whether a removal may be missing: every generated endpoint is then
    /// `lineage_unknown`, never authorized on a possibly stale overlay.
    pub fn incomplete(&self) -> bool {
        self.incomplete
    }

    pub fn get(&self, key: &str) -> Option<&Entry> {
        self.rows
            .iter()
            .find(|(k, _, _)| k == key)
            .map(|(_, _, e)| e)
    }

    /// Adds a row unless its key exists; returns the row to store. At the bound the
    /// row is refused and the overlay becomes incomplete.
    pub fn push(
        &mut self,
        key: String,
        at: CapturePoint,
        entry: Entry,
    ) -> Result<Option<LineageRow>, serde_json::Error> {
        if self.get(&key).is_some() {
            return Ok(None);
        }
        if self.rows.len() >= LIMIT {
            self.incomplete = true;
            return Ok(None);
        }
        let data = serde_json::to_vec(&entry)?;
        if entry == Entry::Incomplete {
            self.incomplete = true;
        }
        self.rows.push((key.clone(), at.clone(), entry));
        Ok(Some(LineageRow { key, at, data }))
    }

    /// The window's policy together with the overlay at `at`. `bound` returns the
    /// capture point and provider of the latest `session_bound` fact for a member
    /// before a point. `None` if the result does not validate as a policy.
    pub fn effective(
        &self,
        policy: &Policy,
        at: &CapturePoint,
        bound: &BoundLookup<'_>,
    ) -> Option<Policy> {
        let mut events: Vec<(CapturePoint, Event<'_>)> = Vec::new();
        for (_, point, entry) in &self.rows {
            if !precedes(point, at) {
                continue;
            }
            match entry {
                Entry::Member {
                    member,
                    parent,
                    grants,
                } => {
                    if let Some((bound_at, provider)) = bound(member, at)
                        && precedes(point, &bound_at)
                    {
                        events.push((
                            bound_at,
                            Event::Add {
                                member,
                                parent,
                                provider,
                                grants,
                            },
                        ));
                    }
                }
                Entry::Removal { scope, target } => events.push((
                    point.clone(),
                    Event::Remove {
                        scope: *scope,
                        target: target.as_deref(),
                    },
                )),
                Entry::Spawn { .. } | Entry::Terminate { .. } | Entry::Incomplete => {}
            }
        }
        if events.is_empty() {
            return Some(policy.clone());
        }
        events.sort_by(|(a, _), (b, _)| {
            if precedes(a, b) {
                std::cmp::Ordering::Less
            } else if precedes(b, a) {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        });
        let mut parts = policy.to_parts();
        let mut members: BTreeMap<MemberId, Member> =
            parts.members.drain(..).map(|m| (m.id.clone(), m)).collect();
        let mut role_ids: BTreeSet<RoleId> = parts.roles.iter().map(|r| r.id.clone()).collect();
        let mut next_role: u64 = 0;
        for (_, event) in events {
            match event {
                Event::Add {
                    member,
                    parent,
                    provider,
                    grants,
                } => {
                    let (Ok(id), Ok(parent), Ok(provider)) = (
                        MemberId::parse(member),
                        MemberId::parse(parent),
                        PoolId::parse(&provider),
                    ) else {
                        continue;
                    };
                    // A member already present (baseline or earlier) is not duplicated;
                    // a parent that is gone cannot gain a child.
                    if members.contains_key(&id) || !members.contains_key(&parent) {
                        continue;
                    }
                    let Ok(grants) = grants.iter().map(grant_to_core).collect::<Result<_, _>>()
                    else {
                        continue;
                    };
                    let role = loop {
                        next_role = next_role.saturating_add(1);
                        let Ok(role) = RoleId::parse(&format!("lineage-{next_role}")) else {
                            return None;
                        };
                        if !role_ids.contains(&role) {
                            break role;
                        }
                    };
                    role_ids.insert(role.clone());
                    parts.roles.push(Role {
                        id: role.clone(),
                        grants: Some(grants),
                    });
                    members.insert(
                        id.clone(),
                        Member {
                            id,
                            role,
                            pool: Some(provider),
                            origin: MemberOrigin::Generated {
                                parent: Some(parent),
                            },
                        },
                    );
                }
                Event::Remove { scope, target } => {
                    let gone: BTreeSet<MemberId> = match scope {
                        TerminateScope::StopAll => members
                            .values()
                            .filter(|m| m.is_generated())
                            .map(|m| m.id.clone())
                            .collect(),
                        TerminateScope::One | TerminateScope::Remove => {
                            let Some(Ok(target)) = target.map(MemberId::parse) else {
                                continue;
                            };
                            descendants(&members, &target)
                        }
                    };
                    members.retain(|id, _| !gone.contains(id));
                }
            }
        }
        parts.members = members.into_values().collect();
        Policy::new(parts).ok()
    }
}

/// `target` if generated, and every generated member below it through parent links.
fn descendants(members: &BTreeMap<MemberId, Member>, target: &MemberId) -> BTreeSet<MemberId> {
    let mut below: BTreeSet<MemberId> = BTreeSet::new();
    let mut frontier = vec![target.clone()];
    while let Some(id) = frontier.pop() {
        for m in members.values() {
            if m.parent() == Some(&id) && below.insert(m.id.clone()) {
                frontier.push(m.id.clone());
            }
        }
    }
    if members.get(target).is_some_and(Member::is_generated) {
        below.insert(target.clone());
    }
    below
}

/// The overlay rows a recorded stage adds, given the kernel's decision.
/// `submit_recorded`: the stage's attempt already has a recorded submit.
pub fn entries(
    stage: &StageObservation,
    kernel: KernelOutcome,
    overlay: &Overlay,
    submit_recorded: bool,
) -> Vec<(String, Entry)> {
    let attempt = stage.attempt_id.0.as_str();
    let mut out = Vec::new();
    match (&stage.data, stage.operation, stage.stage) {
        (StageData::Spawn(d), Operation::Spawn, StageName::Submit) => {
            let Some(grants) = &d.requested_grants else {
                return out;
            };
            let parent = d.parent_member_id.0.as_str().to_owned();
            let new_member = d.new_member_id.as_ref().map(|m| m.0.as_str().to_owned());
            if let Some(r) = &d.proposal_ref {
                out.push((
                    format!("spawn:{}", r.as_str()),
                    Entry::Spawn {
                        parent: parent.clone(),
                        grants: grants.clone(),
                        new_member: new_member.clone(),
                    },
                ));
            }
            // An automatic spawn: native and kernel both allow.
            if stage.native.outcome == NativeOutcome::Allow
                && kernel == KernelOutcome::Allow
                && let Some(member) = new_member
            {
                out.push((
                    format!("member:{attempt}"),
                    Entry::Member {
                        member,
                        parent,
                        grants: grants.clone(),
                    },
                ));
            }
        }
        // An approval spawned something only when native and kernel both allow
        // (verifier #735): a denied or failed approval never mints lineage.
        (StageData::SpawnApproval(d), _, StageName::Submit)
            if kernel == KernelOutcome::Allow && stage.native.outcome == NativeOutcome::Allow =>
        {
            if let Some(Entry::Spawn {
                parent,
                grants,
                new_member,
            }) = overlay.get(&format!("spawn:{}", d.proposal_ref.as_str()))
            {
                let member = d
                    .new_member_id
                    .as_ref()
                    .map(|m| m.0.as_str().to_owned())
                    .or_else(|| new_member.clone());
                if let Some(member) = member {
                    out.push((
                        format!("member:{attempt}"),
                        Entry::Member {
                            member,
                            parent: parent.clone(),
                            grants: grants.clone(),
                        },
                    ));
                }
            }
        }
        (StageData::Terminate(d), _, StageName::Submit) if kernel == KernelOutcome::Allow => {
            out.push((
                format!("terminate:{attempt}"),
                Entry::Terminate {
                    scope: d.scope,
                    target: d.target_member_id.as_ref().map(|m| m.0.as_str().to_owned()),
                },
            ));
        }
        (StageData::Terminate(_), _, StageName::Outcome)
            if stage.native.outcome == NativeOutcome::Allow =>
        {
            match overlay.get(&format!("terminate:{attempt}")) {
                Some(Entry::Terminate { scope, target }) => out.push((
                    format!("removal:{attempt}"),
                    Entry::Removal {
                        scope: *scope,
                        target: target.clone(),
                    },
                )),
                // The submit is missing: whether native removed something the
                // kernel would have allowed is unknown (fail closed, Lead #783 Q1).
                // A recorded submit the kernel did not allow removes nothing: its
                // decision is already a visible difference (Q2 residual).
                _ if !submit_recorded => {
                    out.push((format!("incomplete:{attempt}"), Entry::Incomplete));
                }
                _ => {}
            }
        }
        _ => {}
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use swarm_kernel_core::policy::{Concurrency, Grant, PolicyParts};
    use swarm_kernel_core::traits::WallMs;

    fn at(ordinal: u64) -> CapturePoint {
        CapturePoint {
            run_id: "run-1".into(),
            ordinal,
            observed_at: WallMs(1_000),
        }
    }

    fn id(s: &str) -> MemberId {
        MemberId::parse(s).unwrap()
    }

    fn policy() -> Policy {
        let role = |r: &str, grants: Option<Vec<Grant>>| Role {
            id: RoleId::parse(r).unwrap(),
            grants,
        };
        let member = |m: &str, origin: MemberOrigin| Member {
            id: id(m),
            role: RoleId::parse(if m == "lead" {
                "orchestrator"
            } else {
                "worker"
            })
            .unwrap(),
            pool: Some(PoolId::parse("codex").unwrap()),
            origin,
        };
        Policy::new(PolicyParts {
            format: swarm_kernel_core::policy::PolicyFormat::V1,
            orchestrator: Some(id("lead")),
            roles: vec![
                role("orchestrator", Some(vec![Grant::SwarmSpawn])),
                role("worker", None),
                // A role named like the overlay's own: the overlay must not reuse it.
                role("lineage-1", None),
            ],
            members: vec![
                member("lead", MemberOrigin::Configured),
                member(
                    "g0",
                    MemberOrigin::Generated {
                        parent: Some(id("lead")),
                    },
                ),
            ],
            concurrency: Concurrency {
                pools: BTreeMap::new(),
                expiry_minutes: 30,
            },
            spawn_policy: None,
            contact_members: vec![],
        })
        .unwrap()
    }

    fn member(name: &str, parent: &str) -> Entry {
        Entry::Member {
            member: name.into(),
            parent: parent.into(),
            grants: Vec::new(),
        }
    }

    fn removal(scope: TerminateScope, target: &str) -> Entry {
        Entry::Removal {
            scope,
            target: Some(target.into()),
        }
    }

    /// Every member is bound at ordinal `bound_at`, from the `codex` provider.
    fn effective(overlay: &Overlay, at_ordinal: u64, bound_at: u64) -> Policy {
        let bound = |_: &str, before: &CapturePoint| {
            precedes(&at(bound_at), before).then(|| (at(bound_at), "codex".to_owned()))
        };
        overlay
            .effective(&policy(), &at(at_ordinal), &bound)
            .unwrap()
    }

    #[test]
    fn rows_are_bounded_and_a_refused_row_makes_the_overlay_incomplete() {
        let mut overlay = Overlay::default();
        for n in 0..LIMIT {
            let row = overlay
                .push(format!("member:{n}"), at(1), member("m1", "lead"))
                .unwrap();
            assert!(row.is_some());
        }
        assert!(!overlay.incomplete());
        // The first row per key wins, even at the bound.
        assert!(
            overlay
                .push("member:0".into(), at(2), member("m2", "lead"))
                .unwrap()
                .is_none()
        );
        assert!(!overlay.incomplete());
        assert!(
            overlay
                .push("member:x".into(), at(2), member("m2", "lead"))
                .unwrap()
                .is_none()
        );
        assert!(overlay.incomplete());
    }

    #[test]
    fn a_stored_row_that_does_not_decode_makes_the_overlay_incomplete() {
        let rows = vec![LineageRow {
            key: "member:1".into(),
            at: at(1),
            data: b"{\"kind\":\"member\"}".to_vec(),
        }];
        assert!(Overlay::from_rows(rows).incomplete());
        let full = vec![
            LineageRow {
                key: "x".into(),
                at: at(1),
                data: serde_json::to_vec(&member("m1", "lead")).unwrap(),
            };
            LIMIT
        ];
        assert!(Overlay::from_rows(full).incomplete());
    }

    #[test]
    fn a_member_joins_at_its_bound_fact_and_a_later_spawn_after_a_removal_rejoins() {
        let mut overlay = Overlay::default();
        overlay
            .push("member:a".into(), at(2), member("m1", "lead"))
            .unwrap();
        // Bound at 3: absent at 3, present at 4.
        assert!(effective(&overlay, 3, 3).member(&id("m1")).is_none());
        let p = effective(&overlay, 4, 3);
        let m1 = p.member(&id("m1")).unwrap();
        assert_eq!(m1.parent(), Some(&id("lead")));
        // The overlay role is fresh, not the policy's `lineage-1`.
        assert_ne!(m1.role.as_str(), "lineage-1");
        overlay
            .push(
                "removal:t".into(),
                at(5),
                removal(TerminateScope::One, "m1"),
            )
            .unwrap();
        assert!(effective(&overlay, 6, 3).member(&id("m1")).is_none());
        // A respawn after the removal, bound again later, joins again.
        overlay
            .push("member:b".into(), at(7), member("m1", "lead"))
            .unwrap();
        assert!(effective(&overlay, 9, 8).member(&id("m1")).is_some());
    }

    #[test]
    fn removal_takes_generated_descendants_but_never_a_configured_member() {
        let mut overlay = Overlay::default();
        overlay
            .push("member:a".into(), at(1), member("m1", "g0"))
            .unwrap();
        overlay
            .push("member:b".into(), at(2), member("m2", "m1"))
            .unwrap();
        let p = effective(&overlay, 4, 3);
        assert!(p.member(&id("m2")).is_some());
        // Removing the configured Orchestrator removes only what descends from it.
        overlay
            .push(
                "removal:t".into(),
                at(5),
                removal(TerminateScope::Remove, "lead"),
            )
            .unwrap();
        let p = effective(&overlay, 6, 3);
        assert!(p.member(&id("lead")).is_some());
        for gone in ["g0", "m1", "m2"] {
            assert!(p.member(&id(gone)).is_none(), "{gone}");
        }
    }

    #[test]
    fn a_member_whose_parent_is_unknown_or_already_present_is_not_added() {
        let mut overlay = Overlay::default();
        overlay
            .push("member:a".into(), at(1), member("m1", "nobody"))
            .unwrap();
        // `g0` is a baseline member: a later approval does not duplicate it.
        overlay
            .push("member:b".into(), at(1), member("g0", "lead"))
            .unwrap();
        let p = effective(&overlay, 4, 2);
        assert!(p.member(&id("m1")).is_none());
        assert_eq!(p.members().count(), 2);
    }
}
