//! What a start checks of the rows and words that only the extension has. The rules are those
//! of [`crate::start`].

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::ext_paseo::switch::{
    DrainAtStart, HandbackPart, NativeMode, TransitionPhase,
};
use swarm_kernel_core::ids::{SwarmId, TransitionId};
use swarm_kernel_core::traits::StoreError;

use crate::codec::Flag;
use crate::damage::Of;
use crate::ext_paseo::native::traces;
use crate::start::{
    Decoded, Look, Owner, SWARM_ID, Swarms, Table, Word, of_swarm, open_err, read, readable,
    table_rows, word,
};
use crate::{OpenError, SqliteStore};

const WINDOW: Owner = Owner::Through("window_id", "paseo_shadow_windows");
const TRANSITION: Owner = Owner::Through("transition_id", "paseo_swarm_transitions");
const HANDBACK: Owner = Owner::Through("handback_id", "paseo_handbacks");

/// The tables that others find their Swarm through.
pub(crate) const EXT_PARENTS: [Owner; 3] = [WINDOW, TRANSITION, HANDBACK];

/// Every table of the extension.
pub(crate) const EXT_TABLES: &[Table] = &[
    of_swarm("paseo_handback_items", "handback item", HANDBACK),
    of_swarm("paseo_handbacks", "handback", SWARM_ID),
    of_swarm("paseo_handed_back", "handback number", SWARM_ID),
    of_swarm("paseo_shadow_aggregates", "shadow aggregate", WINDOW),
    of_swarm("paseo_intents", "intent", SWARM_ID),
    of_swarm("paseo_swarms", "authority", SWARM_ID),
    of_swarm("paseo_shadow_aliases", "shadow alias", WINDOW),
    of_swarm("paseo_shadow_attempts", "shadow attempt", WINDOW),
    of_swarm("paseo_shadow_captures", "shadow capture", WINDOW),
    of_swarm("paseo_shadow_gaps", "shadow gap", WINDOW),
    of_swarm("paseo_shadow_lineage", "shadow lineage", WINDOW),
    of_swarm("paseo_shadow_observations", "shadow observation", WINDOW),
    of_swarm("paseo_shadow_proposals", "shadow proposal", WINDOW),
    of_swarm("paseo_shadow_scope_changes", "shadow scope change", WINDOW),
    of_swarm("paseo_shadow_windows", "shadow window", SWARM_ID),
    of_swarm("paseo_swarm_transitions", "transition", SWARM_ID),
    of_swarm("paseo_switch_manifest", "manifest item", TRANSITION),
    of_swarm("paseo_switch_settlements", "settlement", TRANSITION),
];

pub(crate) const EXT_WORDS: &[Word] = &[
    word("paseo_handback_items", "part", |w| {
        HandbackPart::ALL.iter().any(|p| p.as_str() == w)
    }),
    word("paseo_shadow_aggregates", "counter", |w| {
        COUNTS.contains(&w)
    }),
    word("paseo_shadow_aggregates", "operation", |w| {
        OPERATIONS.contains(&w)
    }),
    word("paseo_shadow_aggregates", "stage", |w| STAGES.contains(&w)),
    word("paseo_shadow_observations", "classification", |w| {
        CLASSIFICATIONS.contains(&w)
    }),
    word("paseo_shadow_observations", "fact", |w| FACTS.contains(&w)),
    word("paseo_shadow_observations", "operation", |w| {
        OPERATIONS.contains(&w)
    }),
    word("paseo_shadow_observations", "stage", |w| {
        STAGES.contains(&w)
    }),
    word("paseo_swarms", "native_mode", |w| {
        NativeMode::parse(w).is_some()
    }),
    word("paseo_swarm_transitions", "phase", |w| {
        TransitionPhase::parse(w).is_some()
    }),
];

// The words of SPEC §13.4 and §13.5, which this crate only stores. A test compares them
// with the protocol.
const CLASSIFICATIONS: [&str; 5] = [
    "match",
    "expected_difference",
    "mismatch",
    "incomplete",
    "recorded_only",
];

/// The counts of a report row (SPEC §13.6).
const COUNTS: [&str; 9] = [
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

const OPERATIONS: [&str; 17] = [
    "direct_send",
    "capped_send",
    "drain",
    "expiry",
    "agent_open",
    "agent_turn",
    "agent_archive",
    "spawn",
    "spawn_approval",
    "terminate",
    "model_guide",
    "apply",
    "reset",
    "reconnect",
    "restore",
    "feed",
    "status",
];

const STAGES: [&str; 6] = ["submit", "enqueue", "drain", "handoff", "expiry", "outcome"];

const FACTS: [&str; 8] = [
    "session_bound",
    "session_epoch",
    "turn",
    "archive",
    "occupancy",
    "snapshot",
    "definition_drift",
    "placement_retired",
];

/// Whether a switch brought the generated member `t` of `lineage` into its Swarm.
pub(crate) const EXT_BROUGHT: &str =
    "EXISTS (SELECT 1 FROM paseo_swarm_transitions AS s NOT INDEXED
     WHERE s.swarm_id = t.swarm_id AND s.committed_at = t.admitted_at)";

/// The methods of the extension and the offline downgrade.
pub(crate) const EXT_METHODS: [&str; 19] = [
    "paseo.swarm.register",
    "paseo.shadow.window.open",
    "paseo.shadow.window.close",
    "paseo.shadow.window.discard",
    "paseo.shadow.submit",
    "paseo.shadow.gap",
    "paseo.shadow.report",
    "paseo.shadow.windows",
    "paseo.shadow.stages",
    "paseo.swarm.mode.get",
    "paseo.placement.change",
    "paseo.swarm.mode.begin",
    "paseo.swarm.mode.settle",
    "paseo.swarm.mode.commit",
    "paseo.swarm.mode.abort",
    "paseo.swarm.handback.get",
    "paseo.swarm.handback.consume",
    "paseo.swarm.mode.manifest",
    "swarm.downgrade",
];

pub(crate) const EXT_DECODED: [Decoded<'static>; 3] = [
    (
        "paseo_shadow_windows AS t",
        crate::ext_paseo::shadow::WINDOW_COLUMNS,
        "shadow window",
        1,
        |r| read(crate::ext_paseo::shadow::window_from(r)),
    ),
    (
        "paseo_handbacks AS t",
        crate::ext_paseo::switch::HANDBACK_COLUMNS,
        "handback",
        1,
        |r| crate::ext_paseo::switch::handback_from(r).is_ok(),
    ),
    (
        "paseo_handed_back AS t",
        crate::ext_paseo::switch::HANDED_BACK_COLUMNS,
        "handback number",
        0,
        |r| crate::ext_paseo::switch::handed_back_from(r).is_some(),
    ),
];

/// The rows whose state and time contradict each other: the table, the kind that the log
/// names, SQL for their Swarm, and SQL for the contradiction.
pub(crate) fn ext_contradictions() -> [(&'static str, &'static str, &'static str, String); 3] {
    // A placement that a driver reported names the work that it did, as long as that is
    // stored.
    let placed = || {
        "placed_by LIKE 'drv!_%' ESCAPE '!'
             AND substr(placed_by, instr(placed_by, ' ') + 1)
                 IN (SELECT intent_id FROM intents NOT INDEXED)
             AND (swarm_id, placed_by) NOT IN
                 (SELECT swarm_id, lease_driver || ' ' || intent_id FROM intents NOT INDEXED
                  WHERE kind = 'workspace' AND state = 'done' AND lease_driver IS NOT NULL)"
            .to_owned()
    };
    [
        ("paseo_swarms", "authority", "swarm_id", placed()),
        ("paseo_intents", "intent", "swarm_id", placed()),
        // The pages of a comparison count its rows from 1 and pass over any other.
        (
            "paseo_shadow_observations",
            "shadow observation",
            "(SELECT swarm_id FROM paseo_shadow_windows NOT INDEXED
                    WHERE paseo_shadow_windows.window_id = paseo_shadow_observations.window_id)",
            "seq < 1".to_owned(),
        ),
    ]
}

/// What a command says about a Swarm whose authority no stored change explains. A hand-back whose
/// every trace is lost but its number looks the same.
fn unexplained(swarm: &SwarmId) -> String {
    format!(
        "swarm {swarm}: no stored switch explains the authority of this Swarm, so another host may \
         have the Swarm already. Ask that host before you hand it back"
    )
}

/// What a command says when something stored says more than the authority, and the log does not
/// say that the authority is the older one. Then a row of a switch can be the wrong one.
fn contradicted(swarm: &SwarmId) -> String {
    format!("swarm {swarm}: a stored switch or hand-back contradicts the authority of this Swarm")
}

/// The Swarms whose authority is not what the last change left.
#[derive(Default)]
struct Unlike {
    /// A stored switch or hand-back says something else at the same `mode_revision` or a higher
    /// one. Somebody else can have the Swarm.
    older: BTreeSet<SwarmId>,
    /// No stored change explains it, because a row is lost or does not read. A start does not
    /// serve such a Swarm. A hand-back is its way out, and the human reads [`unexplained`] first.
    /// With whether the kernel has the Swarm, so that it could be handed back.
    unexplained: BTreeMap<SwarmId, bool>,
    /// A row whose Swarm cannot be read: it stops a start and no command.
    of_no_swarm: bool,
}

impl SqliteStore {
    /// Records the Swarms with an intent whose mark and row disagree on whether it has a part
    /// here (SPEC §15.12), or whose part does not read. Both tables are read whole: a row that
    /// has lost its index entry is found. `look`: at the unsettled intents of one Swarm, or
    /// at all of them.
    pub(crate) fn parts_as_marked(&self, swarms: &Swarms, look: Look<'_>) -> Result<(), OpenError> {
        let mut found: BTreeMap<String, (SwarmId, bool)> = BTreeMap::new();
        let sql = format!(
            "SELECT intent_id, {} FROM paseo_intents NOT INDEXED WHERE {}",
            super::intents::PART_COLUMNS,
            look.of("paseo_intents")
        );
        self.each(&sql, |row| {
            let swarm = swarms.registered_at(row, 1).ok_or(OpenError::Corrupt)?;
            let reads = matches!(super::intents::part_from(row, 1, true), Ok(Ok(_)));
            // Two rows for one intent are two rows for one key.
            let other = match row.get::<_, String>(0) {
                Ok(id) => found.insert(id, (swarm, reads)).map(|(other, _)| other),
                Err(_) => Some(swarm),
            };
            if let Some(other) = other {
                self.damaged(Some(other), "intent");
                self.damaged(Some(swarm), "intent");
            }
            Ok(())
        })?;
        let sql = format!(
            "SELECT intent_id, swarm_id, has_part, {} FROM intents NOT INDEXED WHERE {}",
            look.at("intents"),
            look.of("intents")
        );
        self.each(&sql, |row| {
            let swarm = swarms.registered_at(row, 1).ok_or(OpenError::Corrupt)?;
            let part = row
                .get::<_, String>(0)
                .ok()
                .and_then(|id| found.remove(&id));
            let sound = match (row.get::<_, Flag>(2), part) {
                (Ok(Flag(true)), Some((of, reads))) => reads && of == swarm,
                (Ok(Flag(false)), None) => true,
                _ => false,
            };
            // Of one Swarm, the settled ones are no reason to refuse.
            if !sound && row.get::<_, bool>(3).unwrap_or(true) {
                self.damaged(Some(swarm), "intent");
                if let Some((of, _)) = part {
                    self.damaged(Some(of), "intent");
                }
            }
            Ok(())
        })?;
        // Parts of no intent. Nothing reads one, so no request waits for its repair.
        if matches!(look, Look::Ledger) {
            for (swarm, _) in found.into_values() {
                self.damaged(Some(swarm), "intent");
            }
        }
        Ok(())
    }

    /// What the last change of a Swarm's authority left, and the open one.
    pub(crate) fn extension_as_switched(&self, swarms: &Swarms) -> Result<(), OpenError> {
        self.switches_as_begun(swarms)?;
        let unlike = self.authorities_unlike_the_last_change(swarms)?;
        if unlike.of_no_swarm {
            return Err(OpenError::Corrupt);
        }
        for swarm in unlike
            .older
            .into_iter()
            .chain(unlike.unexplained.into_keys())
        {
            self.damaged(Some(swarm), "authority");
        }
        Ok(())
    }

    /// Records the Swarms that were never under the kernel by their authority record and have
    /// rows or numbers of such a time ([`traces`]), and names the tables for the repair.
    pub(crate) fn native_from_the_beginning(
        &self,
        notes: &mut Vec<String>,
    ) -> Result<(), OpenError> {
        for (swarm, tables) in traces(&self.conn, None).map_err(|e| open_err(&e))? {
            self.damaged(Some(swarm), "authority");
            let tables: Vec<&str> = tables.into_iter().collect();
            notes.push(format!(
                "swarm {swarm}: its authority says that it was never under the kernel, but these \
                 tables say otherwise: {}",
                tables.join(", ")
            ));
        }
        Ok(())
    }

    /// Records the Swarms with an open switch that is not the one its operator began: its
    /// direction and its deadline follow from the stored request.
    fn switches_as_begun(&self, swarms: &Swarms) -> Result<(), OpenError> {
        // `json_valid` before `json_extract`, which fails on what is no JSON.
        let begun = |field: &str| {
            format!(
                "CASE WHEN json_valid(CAST(begin_params AS TEXT))
                    THEN json_extract(CAST(begin_params AS TEXT), '$.{field}') END"
            )
        };
        let sql = format!(
            "SELECT swarm_id FROM paseo_swarm_transitions NOT INDEXED
             WHERE phase IN ('fencing_in', 'draining_out')
               AND ({to} IS NOT to_authority OR from_authority = to_authority
                 OR to_authority IS NOT iif(phase = 'fencing_in', 'kernel', 'native')
                 OR {timeout} IS NOT drain_deadline - started_at)",
            to = begun("to"),
            timeout = begun("drain_timeout_ms"),
        );
        self.each(&sql, |row| {
            let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
            self.damaged(Some(swarm), "transition");
            Ok(())
        })?;
        // In every phase: the revision of a committed switch says which one was the last. A
        // row that moved is missing in the Swarm that it was begun for.
        let sql = format!(
            "SELECT swarm_id, {asked} FROM paseo_swarm_transitions NOT INDEXED
             WHERE ({asked} IS NOT swarm_id OR {operation} IS NOT operation_id
                 OR {mode} IS NOT mode_revision OR {policy} IS NOT policy_revision
                 OR {lineage} IS NOT lineage_revision OR {placement} IS NOT placement_revision)",
            asked = begun("swarm_id"),
            operation = begun("operation_id"),
            mode = begun("expected_mode_revision"),
            policy = begun("expected_policy_revision"),
            lineage = begun("expected_lineage_revision"),
            placement = begun("expected_placement_revision"),
        );
        self.each(&sql, |row| {
            let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
            self.damaged(Some(swarm), "transition");
            if let Some(asked) = swarms.registered_at(row, 1) {
                self.damaged(Some(asked), "transition");
            }
            Ok(())
        })
    }

    /// The part of [`SqliteStore::check_to_command`] about the authority of a Swarm. It comes
    /// after the comparison with the log, whose line explains more.
    pub(crate) fn extension_to_command(
        &mut self,
        swarms: &Swarms,
        notes: &mut Vec<String>,
    ) -> Result<(), OpenError> {
        let unlike = self.authorities_unlike_the_last_change(swarms)?;
        for swarm in &unlike.older {
            if !self.outdated.ext.authority(swarm) {
                notes.push(contradicted(swarm));
            }
        }
        self.outdated.ext.older_authorities(unlike.older);
        for (swarm, kernel) in unlike.unexplained {
            if kernel && !self.outdated.ext.authority(&swarm) {
                notes.push(unexplained(&swarm));
            }
        }
        Ok(())
    }

    /// The Swarms whose authority or `mode_revision` is not what the last change
    /// left, for the start and for a command that gives a Swarm back. Every commit raises the revision by one, and so does the offline downgrade,
    /// which writes no transition but a hand-back with both revisions. No clock decides
    /// what came last. A Swarm without either has the authority of its origin and revision
    /// 0.
    ///
    /// Damage of a hand-back stops no Swarm. When it hides what an offline downgrade left,
    /// `native` with a higher revision than anything readable is what that downgrade leaves.
    /// It gives the kernel no power. `kernel` still needs the switch that says so.
    ///
    /// The number that the last hand-back left beside its record is asked too, but only to
    /// refuse: an authority from before that hand-back was put back from a copy, also when the
    /// record is lost. It never makes an authority right that the rest does not explain.
    fn authorities_unlike_the_last_change(&self, swarms: &Swarms) -> Result<Unlike, OpenError> {
        let mut unlike = Unlike::default();
        // What each change left: the revision, and whether the Swarm was `kernel`.
        let mut last: BTreeMap<SwarmId, (i64, bool)> = BTreeMap::new();
        let sql = "SELECT swarm_id, mode_revision, to_authority = 'kernel', transition_id,
                       phase = 'committed'
                   FROM paseo_swarm_transitions NOT INDEXED";
        self.each(sql, |row| {
            let Some(swarm) = swarms.registered_at(row, 0) else {
                unlike.of_no_swarm = true;
                return Ok(());
            };
            let id = row.get::<_, String>(3).ok();
            let (Some(_), Ok(revision), Ok(to_kernel), Ok(committed)) = (
                id.and_then(|id| id.parse::<TransitionId>().ok()),
                row.get::<_, i64>(1),
                row.get::<_, bool>(2),
                row.get::<_, bool>(4),
            ) else {
                self.damaged(Some(swarm), "transition");
                return Ok(());
            };
            if !committed {
                return Ok(());
            }
            let left = (revision.saturating_add(1), to_kernel);
            let known = last.entry(swarm).or_insert(left);
            *known = (*known).max(left);
            Ok(())
        })?;
        // The records of an offline downgrade, and those whose switch cannot be read. One that
        // names a switch explains no more than the switch itself.
        let mut offline: BTreeMap<String, SwarmId> = BTreeMap::new();
        let mut unread: BTreeSet<SwarmId> = BTreeSet::new();
        let sql = "SELECT swarm_id, handback_id, transition_id FROM paseo_handbacks NOT INDEXED";
        self.each(sql, |row| {
            let Some(swarm) = swarms.registered_at(row, 0) else {
                unlike.of_no_swarm = true;
                return Ok(());
            };
            let of = row.get::<_, Option<String>>(2).ok().flatten();
            if of.is_some_and(|t| t.parse::<TransitionId>().is_ok()) {
                return Ok(());
            }
            match row.get(1) {
                Ok(id) => {
                    offline.insert(id, swarm);
                }
                Err(_) => {
                    unread.insert(swarm);
                }
            }
            Ok(())
        })?;
        let sql = "SELECT CASE WHEN valid THEN json_extract(text, '$.swarm_id') END, handback_id,
                       CASE WHEN valid THEN
                           json_extract(text, '$.revisions.mode_revision.after') END
                   FROM (SELECT handback_id, CAST(canonical AS TEXT) AS text,
                             json_valid(CAST(canonical AS TEXT)) AS valid
                         FROM paseo_handback_items NOT INDEXED WHERE part = 'header')";
        self.each(sql, |row| {
            let Some(swarm) = row
                .get::<_, String>(1)
                .ok()
                .and_then(|id| offline.remove(&id))
            else {
                return Ok(());
            };
            let named = swarms.registered_at(row, 0);
            let (Ok(after), true) = (row.get::<_, i64>(2), named == Some(swarm)) else {
                self.damaged(Some(swarm), "handback");
                unread.extend(named);
                unread.insert(swarm);
                return Ok(());
            };
            let left = (after, false);
            let known = last.entry(swarm).or_insert(left);
            *known = (*known).max(left);
            Ok(())
        })?;
        for swarm in offline.values() {
            self.damaged(Some(*swarm), "handback");
            unread.insert(*swarm);
        }
        // A row whose number cannot be read proves nothing.
        let mut handed_back: BTreeMap<SwarmId, i64> = BTreeMap::new();
        let sql = "SELECT swarm_id, mode_revision FROM paseo_handed_back NOT INDEXED";
        self.each(sql, |row| {
            if let (Some(swarm), Ok(revision)) = (swarms.registered_at(row, 0), row.get(1)) {
                handed_back.insert(swarm, revision);
            }
            Ok(())
        })?;
        // A row that is missing on one side is no number, and marks its Swarm.
        let sql = "SELECT swarm_id, authority = 'kernel',
                       iif(origin = 'created', 0, mode_revision), origin = 'created'
                   FROM swarm_authority NOT INDEXED
                   NATURAL LEFT JOIN paseo_swarms NOT INDEXED";
        self.each(sql, |row| {
            let Some(swarm) = swarms.registered_at(row, 0) else {
                unlike.of_no_swarm = true;
                return Ok(());
            };
            let (Ok(kernel), Ok(revision), Ok(created)) = (
                row.get::<_, bool>(1),
                row.get::<_, i64>(2),
                row.get::<_, bool>(3),
            ) else {
                unlike.unexplained.insert(swarm, true);
                return Ok(());
            };
            // A created Swarm never switches (SPEC §15.5).
            let left = match last.get(&swarm) {
                Some(left) => *left,
                None => (0, created),
            };
            let hidden = !kernel && !created && revision > left.0 && unread.contains(&swarm);
            // The hand-back left `native` with this revision, and only a switch goes on from it.
            let before_it = handed_back
                .get(&swarm)
                .is_some_and(|&n| n > revision || kernel && n == revision);
            if before_it || left.0 >= revision && (revision, kernel) != left {
                unlike.older.insert(swarm);
            } else if revision > left.0 && !hidden {
                unlike.unexplained.insert(swarm, kernel);
            }
            Ok(())
        })?;
        Ok(unlike)
    }

    /// Every open drain, its manifest and the answers that are its own or name it, for the
    /// comparison of the digest. A value that does not read is given as an empty
    /// one, which matches nothing.
    pub(super) fn open_drains(&self) -> Result<Vec<DrainAtStart>, StoreError> {
        self.read(Of::All("transition"), |c| {
            let mut drains: BTreeMap<TransitionId, DrainAtStart> = BTreeMap::new();
            // The request that a switch names as its own.
            let mut begun: BTreeMap<(String, String), Vec<TransitionId>> = BTreeMap::new();
            let sql = "SELECT swarm_id, transition_id, principal, operation_id
                       FROM paseo_swarm_transitions NOT INDEXED
                       WHERE phase = 'draining_out'";
            table_rows(c, sql, &mut |r| {
                // The check of the owners found a Swarm that is none.
                let Some(swarm) = readable(r, 0) else { return };
                let (Some(transition), Ok(principal), Ok(operation)) =
                    (readable(r, 1), r.get(2), r.get(3))
                else {
                    return self.damaged(Some(swarm), "transition");
                };
                let drain = DrainAtStart {
                    swarm,
                    transition,
                    items: Vec::new(),
                    answers: Vec::new(),
                };
                begun
                    .entry((principal, operation))
                    .or_default()
                    .push(transition);
                drains.insert(transition, drain);
            })?;
            if drains.is_empty() {
                return Ok(Vec::new());
            }
            let sql = "SELECT transition_id, item_ref, kind FROM paseo_switch_manifest NOT INDEXED";
            table_rows(c, sql, &mut |r| {
                if let Some(d) = readable(r, 0).and_then(|of| drains.get_mut(&of)) {
                    let text = |at| r.get(at).unwrap_or_default();
                    d.items.push((text(1), text(2)));
                }
            })?;
            let sql = "SELECT principal, operation_id, result,
                           CASE WHEN json_valid(CAST(result AS TEXT))
                               THEN json_extract(CAST(result AS TEXT), '$.transition_id') END
                       FROM operations NOT INDEXED WHERE method = 'paseo.swarm.mode.begin'";
            table_rows(c, sql, &mut |r| {
                let request = (r.get(0).unwrap_or_default(), r.get(1).unwrap_or_default());
                let result: Vec<u8> = r.get(2).unwrap_or_default();
                let own = begun.get(&request).map_or(&[][..], Vec::as_slice);
                let named = readable(r, 3).filter(|t| !own.contains(t));
                let own = own.iter().map(|t| (*t, true));
                for (transition, its_own) in own.chain(named.map(|t| (t, false))) {
                    if let Some(d) = drains.get_mut(&transition) {
                        d.answers.push((its_own, result.clone()));
                    }
                }
            })?;
            Ok(drains.into_values().collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A word that is new in the protocol must not count as damage.
    #[test]
    fn the_words_are_those_of_the_protocol() {
        use serde_json::Value;
        let schema = include_str!("../../../../protocol/schema/ext-paseo.json");
        let schema: Value = serde_json::from_str(schema).unwrap();
        let filter = &schema["$defs"]["paseo.shadow.stages.params"]["properties"];
        for (name, known) in [
            ("operation", &OPERATIONS[..]),
            ("stage", &STAGES),
            ("classification", &CLASSIFICATIONS),
        ] {
            assert_eq!(filter[name]["enum"], serde_json::json!(known));
        }
        let result = schema["$defs"]["paseo.shadow.report.result"].to_string();
        for counter in COUNTS {
            assert!(result.contains(&format!("\"{counter}\":")), "{counter}");
        }
        let facts = schema["$defs"]["fact_observation"]["oneOf"].as_array();
        let facts = facts.unwrap().iter();
        let facts: Vec<&Value> = facts.map(|f| &f["properties"]["fact"]["const"]).collect();
        assert_eq!(facts, FACTS);
    }
}
