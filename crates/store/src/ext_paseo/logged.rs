//! The rows of a switch that still give something, against the log (`logged.rs`).

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::authority::Authority;
use swarm_kernel_core::ext_paseo::other_events::OTHER_EVENTS;
use swarm_kernel_core::ext_paseo::switch::{GIVEN_EVENTS, HandbackMeta};
use swarm_kernel_core::ids::SwarmId;

use crate::logged::{Event, Unreadable, older};
use crate::start::{Swarms, readable};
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

    pub(crate) fn older_authorities(&mut self, of: BTreeSet<SwarmId>) {
        self.authorities.extend(of);
    }
}

/// The open hand-back records and switches by ID, each with the event that ended it.
#[derive(Default)]
pub(crate) struct Rows {
    handbacks: BTreeMap<String, Open>,
    switches: BTreeMap<String, Open>,
    authorities: BTreeMap<SwarmId, Held>,
}

/// The `mode_revision` of a Swarm, its authority when that can be read, and the last commit.
struct Held {
    revision: u64,
    authority: Option<Authority>,
    last: Option<Commit>,
}

/// A commit in the log: the `mode_revision` that it left, the event, and to whom the Swarm went.
type Commit = (u64, i64, Option<String>);

impl Held {
    /// The event that this authority is older than. Every commit raises the revision by one, so
    /// another authority at the same revision is from before the commit too.
    fn against(&self) -> Option<i64> {
        let (given, event, to) = self.last.as_ref()?;
        let other = matches!((self.authority, to), (Some(a), Some(to)) if a.as_str() != to);
        (*given > self.revision || *given == self.revision && other).then_some(*event)
    }
}

type Open = (SwarmId, Option<(i64, String)>);

/// What an offline hand-back says after its operation ID. That is any printable text (SPEC
/// §7.1), so it can hold these words too, and nothing after the last of them is free text.
fn own_words(detail: &str) -> Result<&str, Unreadable> {
    let id = detail.rfind(" to native native_mode ").ok_or(Unreadable)?;
    detail.get(id.saturating_add(1)..).ok_or(Unreadable)
}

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
            "SELECT swarm_id, mode_revision, authority FROM paseo_swarms NOT INDEXED
             NATURAL LEFT JOIN swarm_authority NOT INDEXED",
            |r| {
                let revision = r.get::<_, i64>(1).ok().and_then(|n| u64::try_from(n).ok());
                if let (Some(swarm), Some(revision)) = (swarms.registered_at(r, 0), revision) {
                    let held = Held {
                        revision,
                        authority: readable(r, 2),
                        last: None,
                    };
                    authorities.insert(swarm, held);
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

    /// Takes in what `e` says.
    pub(crate) fn take(&mut self, e: &Event<'_>) -> Result<(), Unreadable> {
        let commit = e.kind == "swarm.mode.commit";
        // The offline command commits no switch, and has an event for the one it aborts.
        let offline = commit && e.detail.starts_with("operation ");
        let own = Event {
            detail: if offline {
                own_words(e.detail)?
            } else {
                e.detail
            },
            ..*e
        };
        let e = &own;
        if commit {
            let given = e.number("mode_revision")?.ok_or(Unreadable)?;
            let swarm = e.swarm.ok_or(Unreadable)?;
            let commit = (given, e.id, e.word("to").ok().map(str::to_owned));
            if let Some(held) = self.authorities.get_mut(&swarm) {
                // The highest one, and the later one of two with the same number.
                held.last = held.last.take().max(Some(commit));
            }
        }
        let row = if e.kind == "swarm.handback.consumed" {
            self.handbacks.get_mut(e.word("handback")?)
        } else if offline {
            None
        } else {
            self.switches.get_mut(e.word("transition")?)
        };
        if let Some((_, against)) = row {
            *against = Some((e.id, e.kind.to_owned()));
        }
        Ok(())
    }

    /// The rows of the extension for `SqliteStore::ends_since`.
    #[cfg(feature = "test-fixtures")]
    pub(crate) fn ends(&self, now: &Self, end: &mut dyn FnMut(&'static str, &str, Option<&str>)) {
        for (swarm, held) in &self.authorities {
            let is = now.authorities.get(swarm);
            let as_then = |n: &Held| (n.revision, n.authority) == (held.revision, held.authority);
            if !is.is_some_and(as_then) {
                let named = held.against().map(|_| "swarm.mode.commit");
                end("paseo_swarms", &swarm.to_string(), named);
            }
        }
        for (table, was, is) in [
            ("paseo_handbacks", &self.handbacks, &now.handbacks),
            ("paseo_swarm_transitions", &self.switches, &now.switches),
        ] {
            for (id, (_, against)) in was.iter().filter(|(id, _)| !is.contains_key(*id)) {
                end(table, id, against.as_ref().map(|(_, kind)| kind.as_str()));
            }
        }
    }

    pub(crate) fn found(&self, store: &mut SqliteStore, notes: &mut Vec<String>) {
        for (swarm, held) in &self.authorities {
            if let Some(event) = held.against() {
                store.damaged(Some(*swarm), "authority");
                store.outdated.ext.authorities.insert(*swarm);
                let what = format!("with mode_revision {}", held.revision);
                let line = older("authority", &what, event, "swarm.mode.commit");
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
