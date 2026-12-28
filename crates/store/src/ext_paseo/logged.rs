//! The rows of a switch that still give something, against the log (`logged.rs`).

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::ext_paseo::other_events::OTHER_EVENTS;
use swarm_kernel_core::ext_paseo::switch::{GIVEN_EVENTS, HandbackMeta};
use swarm_kernel_core::ids::SwarmId;

use crate::logged::{Event, Unreadable, older};
use crate::start::Swarms;
use crate::{OpenError, SqliteStore};

pub(crate) const KINDS: [&str; 3] = [
    "swarm.handback.consumed",
    "swarm.mode.abort",
    "swarm.mode.commit",
];

/// Every kind of event that the kernel writes.
pub(crate) fn every_kind() -> impl Iterator<Item = &'static str> {
    OTHER_EVENTS.into_iter().chain(GIVEN_EVENTS)
}

/// What the log says is over. A hand-back record whose row says `open` although it was consumed
/// is shown to nobody, and the Swarm is served.
#[derive(Clone, Debug, Default)]
pub(crate) struct KeptBack {
    handbacks: BTreeSet<String>,
    /// The Swarms whose authority is from before a switch or a hand-back.
    authorities: BTreeSet<SwarmId>,
}

impl KeptBack {
    pub(crate) fn handback(&self, h: &HandbackMeta) -> bool {
        h.consumed.is_none() && self.handbacks.contains(&h.handback_id.to_string())
    }

    pub(crate) fn authority(&self, swarm: &SwarmId) -> bool {
        self.authorities.contains(swarm)
    }
}

/// The open hand-back records and switches by ID, each with the event that ended it.
pub(crate) struct Rows {
    handbacks: BTreeMap<String, Open>,
    switches: BTreeMap<String, Open>,
    /// The `mode_revision` of each Swarm that was switched, with the newest commit of a later one.
    authorities: BTreeMap<SwarmId, (u64, Option<(i64, String)>)>,
}

type Open = (SwarmId, Option<(i64, String)>);

impl Rows {
    pub(crate) fn load(store: &SqliteStore, swarms: &Swarms) -> Result<Self, OpenError> {
        let load = |sql: &str| {
            let mut open = BTreeMap::new();
            store.each(sql, |r| {
                if let (Ok(id), Some(swarm)) = (r.get(0), swarms.registered_at(r, 1)) {
                    open.insert(id, (swarm, None));
                }
                Ok(())
            })?;
            Ok::<_, OpenError>(open)
        };
        let mut authorities = BTreeMap::new();
        store.each(
            "SELECT swarm_id, mode_revision FROM paseo_swarms NOT INDEXED",
            |r| {
                let revision = r.get::<_, i64>(1).ok().and_then(|n| u64::try_from(n).ok());
                if let (Some(swarm), Some(revision)) = (swarms.registered_at(r, 0), revision) {
                    authorities.insert(swarm, (revision, None));
                }
                Ok(())
            },
        )?;
        Ok(Self {
            authorities,
            handbacks: load(
                "SELECT handback_id, swarm_id FROM paseo_handbacks NOT INDEXED WHERE state = 'open'",
            )?,
            switches: load(
                "SELECT transition_id, swarm_id FROM paseo_swarm_transitions NOT INDEXED
                 WHERE phase IN ('fencing_in', 'draining_out')",
            )?,
        })
    }

    /// Whether the lineage of the Swarm of `e` starts anew with it: a switch to the kernel
    /// retires every generation, and counts the imported ones from what retention left.
    pub(crate) fn take(&mut self, e: &Event<'_>) -> Result<bool, Unreadable> {
        let commit = e.kind == "swarm.mode.commit";
        if commit {
            let given = e.number("mode_revision")?.ok_or(Unreadable)?;
            let swarm = e.swarm.ok_or(Unreadable)?;
            if let Some((revision, against)) = self.authorities.get_mut(&swarm)
                && given > *revision
            {
                *against = Some((e.id, e.kind.to_owned()));
            }
        }
        let row = if e.kind == "swarm.handback.consumed" {
            self.handbacks.get_mut(e.word("handback")?)
        } else if commit && e.detail.starts_with("operation ") {
            // The offline command commits no switch, and has an event for the one it aborts.
            None
        } else {
            self.switches.get_mut(e.word("transition")?)
        };
        if let Some((_, against)) = row {
            *against = Some((e.id, e.kind.to_owned()));
        }
        Ok(commit && e.word("to")? == "kernel")
    }

    pub(crate) fn found(&self, store: &mut SqliteStore, notes: &mut Vec<String>) {
        for (swarm, (revision, against)) in &self.authorities {
            if let Some((event, why)) = against {
                store.damaged(Some(*swarm), "authority");
                store.outdated.ext.authorities.insert(*swarm);
                let what = format!("with mode_revision {revision}");
                let line = older("authority", &what, *event, why);
                notes.push(format!("swarm {swarm}: {line}"));
            }
        }
        for (rows, kind) in [
            (&self.handbacks, "handback"),
            (&self.switches, "transition"),
        ] {
            for (id, (swarm, against)) in rows {
                if let Some((event, why)) = against {
                    store.damaged(Some(*swarm), kind);
                    let line = older(kind, id, *event, why);
                    notes.push(format!("swarm {swarm}: {line}"));
                    if kind == "handback" {
                        store.outdated.ext.handbacks.insert(id.clone());
                    }
                }
            }
        }
    }
}
