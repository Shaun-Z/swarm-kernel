//! What a kernel that starts to serve does about broken values (SPEC §15.11).
//!
//! `PRAGMA quick_check` refuses the whole file for one value that breaks a `CHECK` or a
//! `NOT NULL`. Such a value stops only what rests on its row, so this finds the rows and
//! whose they are. Everything else the check reports, and every broken value whose
//! owner stays unknown, still refuses the start. The offline commands do not come here:
//! they refuse a ledger that fails the check.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension};
use swarm_kernel_core::authority::Authority;
use swarm_kernel_core::availability::EXPIRY_MAX_MS;
use swarm_kernel_core::binding::SessionEndReason;
use swarm_kernel_core::credential::TTL_MAX_MS;
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::ext_paseo::switch::{HandbackPart, NativeMode, TransitionPhase};
use swarm_kernel_core::ids::{MemberId, NodeId, SwarmId, TransitionId};
use swarm_kernel_core::lineage::{IntentState, LineageState, PROPOSAL_LIFETIME_MS, ProposalState};
use swarm_kernel_core::traits::{
    AdmittedOnce, Damage, DrainAtStart, OpenRows, PrincipalRef, StoreError, Whose, policy_digest,
};

use crate::codec::{MAX_NUMBER, Row, sql_err};
use crate::damage::Of;
use crate::{OpenError, SqliteStore, parse_principal};

/// Whose the rows of a table are, and what rests on them.
struct Table {
    name: &'static str,
    /// A row, as the log names it.
    kind: &'static str,
    owner: Owner,
    /// What a broken row without a readable Swarm means.
    other: Other,
}

/// How a row names its Swarm.
#[derive(Clone, Copy)]
enum Owner {
    /// It names none.
    None,
    /// In this column.
    Swarm(&'static str),
    /// Through the row of the table (second) with the same key in this column (first).
    Through(&'static str, &'static str),
}

#[derive(Clone, Copy)]
enum Other {
    /// Nobody knows what rests on it.
    Refuse,
    /// One principal, in this column.
    Principal(&'static str),
    /// Only what reads the row itself, which is then refused or passes it over.
    Row,
}

const fn of_swarm(name: &'static str, kind: &'static str, owner: Owner) -> Table {
    Table {
        name,
        kind,
        owner,
        other: Other::Refuse,
    }
}

const fn of(name: &'static str, kind: &'static str, other: Other) -> Table {
    Table {
        name,
        kind,
        owner: Owner::None,
        other,
    }
}

const SWARM_ID: Owner = Owner::Swarm("swarm_id");
const SWARM: Owner = Owner::Swarm("swarm");
const WINDOW: Owner = Owner::Through("window_id", "shadow_windows");
const TRANSITION: Owner = Owner::Through("transition_id", "swarm_transitions");
const HANDBACK: Owner = Owner::Through("handback_id", "handbacks");

/// The tables that others find their Swarm through.
const PARENTS: [Owner; 3] = [WINDOW, TRANSITION, HANDBACK];

/// Every table of the schema.
const TABLES: &[Table] = &[
    of("audit", "audit", Other::Row),
    of_swarm("availability", "availability", SWARM_ID),
    of("counters", "counter", Other::Refuse),
    of_swarm("credentials", "credential", SWARM_ID),
    of_swarm("deliveries", "delivery", SWARM),
    of_swarm("driver_attachments", "attachment", SWARM_ID),
    Table {
        name: "grants",
        kind: "grant",
        owner: SWARM_ID,
        other: Other::Principal("principal"),
    },
    of_swarm("handback_items", "handback item", HANDBACK),
    of_swarm("handbacks", "handback", SWARM_ID),
    of_swarm("idempotency", "idempotency", SWARM),
    of_swarm("intents", "intent", SWARM_ID),
    of_swarm("lanes", "lane", SWARM),
    of_swarm("lineage", "lineage member", SWARM_ID),
    of_swarm("member_launch", "launch", SWARM_ID),
    of_swarm("messages", "message", SWARM),
    of("meta", "meta", Other::Refuse),
    of("operations", "operation", Other::Row),
    of("operator_attempts", "attempt counter", Other::Refuse),
    // An approval counts only for the kernel that it was given to, and every start deletes the
    // earlier ones. So a damaged one stops no Swarm, whatever Swarm it names.
    of("operator_grants", "approval", Other::Row),
    of("operator_passphrase", "passphrase", Other::Row),
    of_swarm("policies", "policy", SWARM_ID),
    of("principals", "principal", Other::Principal("principal_id")),
    of_swarm("proposals", "proposal", SWARM_ID),
    of_swarm("seqs", "message counter", SWARM),
    of_swarm("sessions", "session", SWARM_ID),
    of_swarm("shadow_aggregates", "shadow aggregate", WINDOW),
    of_swarm("shadow_aliases", "shadow alias", WINDOW),
    of_swarm("shadow_attempts", "shadow attempt", WINDOW),
    of_swarm("shadow_captures", "shadow capture", WINDOW),
    of_swarm("shadow_gaps", "shadow gap", WINDOW),
    of_swarm("shadow_lineage", "shadow lineage", WINDOW),
    of_swarm("shadow_observations", "shadow observation", WINDOW),
    of_swarm("shadow_proposals", "shadow proposal", WINDOW),
    of_swarm("shadow_scope_changes", "shadow scope change", WINDOW),
    of_swarm("shadow_windows", "shadow window", SWARM_ID),
    of_swarm("spawn_history", "spawn history", SWARM_ID),
    of_swarm("swarm_authority", "authority", SWARM_ID),
    of_swarm("swarm_transitions", "transition", SWARM_ID),
    of_swarm("swarms", "swarm", SWARM_ID),
    of_swarm("switch_manifest", "manifest item", TRANSITION),
    of_swarm("switch_settlements", "settlement", TRANSITION),
    of_swarm("used_members", "used member ID", SWARM_ID),
];

/// Whether the policy in the column `policy` is the one that the digest in `digest` was
/// made of.
pub(crate) fn policy_as_hashed(row: &rusqlite::Row<'_>, digest: usize, policy: usize) -> bool {
    match (row.get::<_, String>(digest), row.get::<_, Vec<u8>>(policy)) {
        (Ok(digest), Ok(policy)) => digest == policy_digest(&policy),
        _ => false,
    }
}

/// A column whose words select rows without a `CHECK`: a query never sees a row whose
/// word it does not know, so nobody would notice that row.
struct Word {
    table: &'static str,
    column: &'static str,
    known: fn(&str) -> bool,
}

const fn word(table: &'static str, column: &'static str, known: fn(&str) -> bool) -> Word {
    Word {
        table,
        column,
        known,
    }
}

const WORDS: &[Word] = &[
    word("deliveries", "state", |w| DeliveryState::parse(w).is_some()),
    word("handback_items", "part", |w| {
        HandbackPart::ALL.iter().any(|p| p.as_str() == w)
    }),
    word("intents", "state", |w| IntentState::parse(w).is_some()),
    word("lineage", "state", |w| LineageState::parse(w).is_some()),
    word("proposals", "state", |w| ProposalState::parse(w).is_some()),
    word("shadow_aggregates", "counter", |w| COUNTS.contains(&w)),
    word("shadow_aggregates", "operation", |w| {
        OPERATIONS.contains(&w)
    }),
    word("shadow_aggregates", "stage", |w| STAGES.contains(&w)),
    word("shadow_observations", "classification", |w| {
        CLASSIFICATIONS.contains(&w)
    }),
    word("shadow_observations", "fact", |w| FACTS.contains(&w)),
    word("shadow_observations", "operation", |w| {
        OPERATIONS.contains(&w)
    }),
    word("shadow_observations", "stage", |w| STAGES.contains(&w)),
    word("swarm_authority", "authority", |w| {
        Authority::parse(w).is_some()
    }),
    word("swarm_authority", "native_mode", |w| {
        NativeMode::parse(w).is_some()
    }),
    word("swarm_transitions", "phase", |w| {
        TransitionPhase::parse(w).is_some()
    }),
    word("used_members", "member_id", |w| MemberId::parse(w).is_ok()),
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

/// The methods of the protocol and the offline downgrade.
const METHODS: [&str; 59] = [
    "hello",
    "auth",
    "policy.commit",
    "policy.get",
    "paseo.swarm.register",
    "swarm.create",
    "session.bind",
    "message.send",
    "message.get",
    "message.list",
    "driver.lease",
    "driver.report",
    "driver.reconcile",
    "driver.occupancy",
    "driver.availability",
    "delivery.resolve",
    "paseo.shadow.window.open",
    "paseo.shadow.window.close",
    "paseo.shadow.window.discard",
    "paseo.shadow.submit",
    "paseo.shadow.gap",
    "paseo.shadow.report",
    "paseo.shadow.windows",
    "paseo.shadow.stages",
    "paseo.swarm.mode.get",
    "swarm.list",
    "operation.lookup",
    "driver.attach",
    "member.spawn",
    "member.approve",
    "member.reject",
    "member.terminate",
    "lineage.get",
    "member.proposals",
    "driver.intents",
    "driver.intent_report",
    "intent.resolve",
    "intent.list",
    "member.reset",
    "member.release",
    "driver.detach",
    "session.end",
    "session.open",
    "session.credential.issue",
    "session.credential.revoke",
    "session.info",
    "message.ack",
    "message.inbox",
    "paseo.placement.change",
    "paseo.swarm.mode.begin",
    "paseo.swarm.mode.settle",
    "paseo.swarm.mode.commit",
    "paseo.swarm.mode.abort",
    "paseo.swarm.handback.get",
    "paseo.swarm.handback.consume",
    "capability.check",
    "paseo.swarm.mode.manifest",
    "swarm.status",
    "swarm.downgrade",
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

/// From here on a kernel does not start: far from the last number SQLite has, and far more
/// than any kernel writes from the largest number of the protocol on.
const AUDIT_NUMBERS_END: u64 = 1 << 62;

/// `'a', 'b'` for a SQL `IN`.
fn list(words: impl Iterator<Item = &'static str>) -> String {
    let quoted: Vec<String> = words.map(|w| format!("'{w}'")).collect();
    quoted.join(", ")
}

/// The rows that a check looks at.
#[derive(Clone, Copy)]
enum Look<'a> {
    /// All of them, at a start.
    Ledger,
    /// The unsettled ones of one Swarm, by the tables of [`MEMBER_ROWS`]. A row whose state
    /// cannot be read is one of them.
    Open(&'a SwarmId),
}

/// The tables whose rows name members and wait for something.
const MEMBER_ROWS: [&str; 5] = ["deliveries", "intents", "lineage", "proposals", "sessions"];

impl Look<'_> {
    /// SQL for whether this looks at a row of `table`.
    fn at(self, table: &str) -> String {
        match self {
            Self::Ledger => "TRUE".to_owned(),
            Self::Open(_) => format!("{} AND {}", self.of(table), unsettled(table)),
        }
    }

    /// Whether this looks at `table` at all.
    fn takes(self, table: &str) -> bool {
        matches!(self, Self::Ledger) || MEMBER_ROWS.contains(&table)
    }

    /// SQL for whether a row of `table` is of the Swarm that this looks at, unsettled or not.
    fn of(self, table: &str) -> String {
        match self {
            Self::Ledger => "TRUE".to_owned(),
            Self::Open(swarm) => {
                let column = match table {
                    "deliveries" | "messages" => "swarm",
                    _ => "swarm_id",
                };
                // An ID has no character that means something in SQL.
                format!("{column} = '{swarm}'")
            }
        }
    }
}

/// How a row of `table` says that nothing happens to it any more: the words in `state`, for a
/// SQL `IN`, and the column of the time that every kernel wrote with them. The start and the
/// check of a commit both go by it.
fn settled(table: &str) -> Option<(String, &'static str)> {
    Some(match table {
        "deliveries" => (terminal_states(), "terminal_at"),
        "intents" => (
            list(
                IntentState::ALL
                    .iter()
                    .filter(|s| s.is_terminal())
                    .map(|s| s.as_str()),
            ),
            "settled_at",
        ),
        "lineage" => (
            list([LineageState::Terminated.as_str()].into_iter()),
            "terminated_at",
        ),
        "proposals" => (decided_states(), "decided_at"),
        _ => return None,
    })
}

/// SQL for whether a row of `table` has the word of [`settled`] without the time, or the time
/// without the word.
fn half_settled(table: &str) -> String {
    settled(table).map_or("FALSE".to_owned(), |(words, time)| {
        format!("({time} IS NOT NULL) <> (state IN ({words}))")
    })
}

/// SQL for whether a row of `table` waits for something, or does not say readably that it is
/// over. A settled word alone does not say it: damage can make one of any state.
pub(crate) fn unsettled(table: &str) -> String {
    let over = match (table, settled(table)) {
        (_, Some((words, time))) => format!("state IN ({words}) AND {time} IS NOT NULL"),
        ("sessions", _) => format!(
            "replaced_at >= 0 OR (ended_at >= 0 AND end_reason IN ({}))",
            list(SessionEndReason::ALL.iter().map(|r| r.as_str()))
        ),
        _ => "FALSE".to_owned(),
    };
    format!("NOT coalesce({over}, FALSE)")
}

/// The states of a proposal that was decided, for a SQL `IN`.
pub(crate) fn decided_states() -> String {
    list(
        ProposalState::ALL
            .iter()
            .filter(|s| **s != ProposalState::Pending)
            .map(|s| s.as_str()),
    )
}

/// The states after which nothing happens to a delivery any more, for a SQL `IN`.
pub(crate) fn terminal_states() -> String {
    list(
        DeliveryState::ALL
            .iter()
            .filter(|s| s.is_terminal())
            .map(|s| s.as_str()),
    )
}

/// The broken values of one table, as `quick_check` counts them.
#[derive(Default)]
struct Broken {
    checks: i64,
    nulls: BTreeMap<String, i64>,
}

impl SqliteStore {
    /// The integrity check of a kernel that will serve. Damage of a Swarm is recorded
    /// as by a read; for the other rows it passes over, the log lines are kept for
    /// [`Self::take_start_notes`].
    pub(crate) fn check_to_serve(&mut self) -> Result<(), OpenError> {
        self.check_to_rotate()?;
        // Last, because the rotation of an operator goes on past this one only.
        let mut notes = std::mem::take(&mut self.start_notes);
        self.passphrases_as_owned(&mut notes)?;
        notes.sort_unstable();
        notes.dedup();
        self.start_notes = notes;
        Ok(())
    }

    /// All of [`Self::check_to_serve`] but the owners of the passphrases.
    pub(crate) fn check_to_rotate(&mut self) -> Result<(), OpenError> {
        let mut notes = Vec::new();
        self.check_schema()?;
        let broken = self.broken_values()?;
        let swarms = self.swarms_at_start()?;
        self.check_keys(&swarms)?;
        for (name, broken) in broken {
            let table = table(&name)?;
            let columns = columns(&self.conn, table)?;
            if broken.checks > 0 {
                let failed: Vec<String> = checks(&self.conn, table)?
                    .iter()
                    .map(|c| format!("({c}) IS FALSE"))
                    .collect();
                if failed.is_empty() {
                    return Err(OpenError::Corrupt);
                }
                self.owners(
                    table,
                    &failed.join(" OR "),
                    broken.checks,
                    &swarms,
                    &mut notes,
                )?;
            }
            for (column, count) in broken.nulls {
                if !columns.contains(&column) {
                    return Err(OpenError::Corrupt);
                }
                // SQLite takes `IS NULL` to be false for a `NOT NULL` column.
                let missing = format!("typeof(t.{column}) = 'null'");
                self.owners(table, &missing, count, &swarms, &mut notes)?;
            }
        }
        for table in TABLES {
            self.owners_and_words(table, &swarms, &mut notes)?;
        }
        self.policies_as_hashed(&swarms)?;
        self.rows_without_end(&swarms, Look::Ledger)?;
        self.deliveries_without_end(&swarms, Look::Ledger)?;
        self.rows_as_read(&swarms, Look::Ledger)?;
        self.states_with_times(&swarms, Look::Ledger)?;
        self.switches_as_begun(&swarms)?;
        self.authority_as_switched(&swarms)?;
        self.members_as_approved(Look::Ledger)?;
        self.members_as_answered(Look::Ledger)?;
        self.spawns_as_admitted(Look::Ledger)?;
        self.launches_as_approved(Look::Ledger)?;
        self.creates_as_approved(Look::Ledger)?;
        self.launches_as_bound()?;
        self.credentials_of_sessions(&swarms, Look::Ledger)?;
        self.names_as_used(&swarms, Look::Ledger)?;
        self.message_numbers(&swarms)?;
        self.principals_and_scopes(&swarms, &mut notes)?;
        self.operation_keys(&mut notes)?;
        if self.last_audit_number()? > MAX_NUMBER {
            notes.push(
                "a stored audit row has a damaged number; new audit rows are numbered after it"
                    .to_owned(),
            );
        }
        self.start_notes = notes;
        Ok(())
    }

    /// What the checks of a start say of the unsettled rows of `swarm` that name its members,
    /// and of the unsettled rows of the same tables that name no Swarm. For a request that gives a used
    /// member ID again: what a damaged row hides could take effect for the member that comes
    /// back (SPEC §15.11).
    pub(crate) fn open_rows_of(&self, swarm: &SwarmId) -> Result<OpenRows, StoreError> {
        // The checks record what they find, which is not this request's to mark.
        let before = self.damage.take();
        let found = self.checked_open_rows(swarm);
        let met = self.damage.replace(before);
        match found {
            Err(OpenError::Corrupt) => return Err(StoreError::corrupt()),
            Err(_) => return Err(StoreError::Unavailable),
            Ok(Some(kind)) => return Ok(OpenRows::WithoutSwarm(kind)),
            Ok(None) => {}
        }
        let of = |d: &&Damage| d.whose == Whose::Swarm(*swarm);
        Ok(met
            .iter()
            .find(of)
            .map_or(OpenRows::Sound, |d| OpenRows::Damaged(d.kind)))
    }

    /// The checks of [`Self::open_rows_of`]. The kind of an unsettled row that names no
    /// Swarm, if there is one: a start would refuse the ledger for it.
    fn checked_open_rows(&self, swarm: &SwarmId) -> Result<Option<&'static str>, OpenError> {
        let swarms = self.swarms_at_start()?;
        for name in MEMBER_ROWS.into_iter().chain(["used_members"]) {
            let table = table(name)?;
            let mut lost = false;
            let sql = format!(
                "SELECT DISTINCT {} FROM {name} AS t NOT INDEXED WHERE {}",
                table.columns().0,
                unsettled(name)
            );
            self.each(&sql, |row| {
                lost |= swarms.of(table, row, 0).is_none();
                Ok(())
            })?;
            if lost {
                return Ok(Some(table.kind));
            }
        }
        let look = Look::Open(swarm);
        self.values_as_declared(&swarms, look)?;
        self.rows_without_end(&swarms, look)?;
        self.deliveries_without_end(&swarms, look)?;
        self.rows_as_read(&swarms, look)?;
        self.states_with_times(&swarms, look)?;
        self.members_as_approved(look)?;
        self.members_as_answered(look)?;
        self.spawns_as_admitted(look)?;
        self.launches_as_approved(look)?;
        self.creates_as_approved(look)?;
        self.credentials_of_sessions(&swarms, look)?;
        self.names_as_used(&swarms, look)?;
        // It may be the record of any ID.
        let sql = format!(
            "SELECT 1 FROM used_members NOT INDEXED WHERE {} AND NOT {} LIMIT 1",
            look.of("used_members"),
            crate::schema::is_member_id!("member_id")
        );
        let kind = table("used_members")?.kind;
        self.each(&sql, |_| {
            self.damaged(Some(*swarm), kind);
            Ok(())
        })?;
        Ok(None)
    }

    /// Records the Swarms with a value that breaks a `CHECK` or a `NOT NULL` in the tables of
    /// [`MEMBER_ROWS`]. A start learns that from SQLite, which can only check the whole ledger.
    fn values_as_declared(&self, swarms: &Swarms, look: Look<'_>) -> Result<(), OpenError> {
        for name in MEMBER_ROWS {
            let table = table(name)?;
            let mut broken: Vec<String> = checks(&self.conn, table)?
                .iter()
                .map(|c| format!("({c}) IS FALSE"))
                .collect();
            let columns = required(&self.conn, table)?;
            broken.extend(columns.iter().map(|c| format!("typeof({c}) = 'null'")));
            let sql = format!(
                "SELECT DISTINCT {} FROM {name} AS t NOT INDEXED WHERE {} AND ({})",
                table.columns().0,
                look.at(name),
                broken.join(" OR ")
            );
            self.each(&sql, |row| {
                let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
                self.damaged(Some(swarm), table.kind);
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Records the Swarms with an unsettled delivery, proposal or generated member whose
    /// sender, recipient or parent the Swarm has never had: the name was changed into another
    /// one (SPEC §15.11). Whoever ended keeps its place among the used IDs.
    fn names_as_used(&self, swarms: &Swarms, look: Look<'_>) -> Result<(), OpenError> {
        let mut used: BTreeSet<(String, String)> = BTreeSet::new();
        let sql = format!(
            "SELECT swarm_id, member_id FROM used_members NOT INDEXED WHERE {}",
            look.of("used_members")
        );
        self.each(&sql, |row| {
            if let (Ok(swarm), Ok(member)) = (row.get(0), row.get(1)) {
                used.insert((swarm, member));
            }
            Ok(())
        })?;
        for (table, swarm, [one, other]) in crate::used::NAMING_ROWS {
            let sql = format!(
                "SELECT DISTINCT {swarm}, {one}, {other} FROM {table} NOT INDEXED
                 WHERE {} AND {}",
                look.of(table),
                unsettled(table)
            );
            let kind = self::table(table)?.kind;
            self.each(&sql, |row| {
                let id = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
                for at in [1, 2] {
                    // A name that does not read was marked by `rows_as_read`.
                    if let Some(name) = readable::<MemberId>(row, at)
                        && !used.contains(&(id.to_string(), name.to_string()))
                    {
                        self.damaged(Some(id), kind);
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// What even a revocation needs: tables that can be read, and the schema of the
    /// migrations, whose triggers would not undo it.
    pub(crate) fn check_to_revoke(&self) -> Result<(), OpenError> {
        self.check_schema()?;
        self.broken_values().map(drop)
    }

    /// The tables of the damaged rows met since the last [`DamageStore::take_damage`], for
    /// the message of a command.
    pub fn damaged_tables(&self) -> Vec<&'static str> {
        let met = self.damage.borrow();
        let named = |t: &&Table| met.iter().any(|d| d.kind == t.kind);
        TABLES.iter().filter(named).map(|t| t.name).collect()
    }

    /// What the check of the start passed over without marking a Swarm: one line for
    /// each principal and each kind of row, never the content of a row.
    pub fn take_start_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.start_notes)
    }

    /// The schema in the ledger is the one that the migrations make, word for word. A
    /// changed rule would let broken values pass, and a changed index or trigger would
    /// hide rows or let them be changed.
    fn check_schema(&self) -> Result<(), OpenError> {
        // What the migrations make is the same for every ledger of this process.
        static MADE: std::sync::OnceLock<SchemaText> = std::sync::OnceLock::new();
        let right = if let Some(right) = MADE.get() {
            right
        } else {
            let made = Connection::open_in_memory().map_err(|e| open_err(&e))?;
            for sql in crate::schema::MIGRATIONS {
                made.execute_batch(sql).map_err(|e| open_err(&e))?;
            }
            let text = schema_text(&made)?;
            MADE.get_or_init(|| text)
        };
        if schema_text(&self.conn)? == *right {
            Ok(())
        } else {
            Err(OpenError::OtherSchema)
        }
    }

    /// The key of a stored operation: who did it, and the method. Under a broken one no
    /// repeat finds the operation, and nothing else would tell (SPEC §15.11).
    fn operation_keys(&self, notes: &mut Vec<String>) -> Result<(), OpenError> {
        let sql = "SELECT DISTINCT principal, method FROM operations NOT INDEXED";
        self.each(sql, |row| {
            let known = row
                .get::<_, String>(1)
                .is_ok_and(|m| METHODS.contains(&m.as_str()));
            if !known || principal_at(row, 0).is_none() {
                notes.push(row_note("operation"));
            }
            Ok(())
        })
    }

    /// The number after which SQLite numbers the next audit row. Every write of every
    /// Swarm adds one, so nothing could be written once the numbers are used up.
    fn last_audit_number(&self) -> Result<u64, OpenError> {
        // A number that is no integer is as good as used up: SQLite's own table has no type.
        let sql = "SELECT max(coalesce((SELECT max(id) FROM audit NOT INDEXED), 0),
                coalesce((SELECT max(seq) FROM sqlite_sequence WHERE name = 'audit'), 0))";
        let last = self
            .conn
            .query_row(sql, [], |r| Ok(r.get::<_, i64>(0).ok()))
            .map_err(|e| open_err(&e))?;
        match last.map(|n| u64::try_from(n).unwrap_or(0)) {
            Some(n) if n < AUDIT_NUMBERS_END => Ok(n),
            _ => Err(OpenError::AuditNumbers),
        }
    }

    /// The broken `CHECK`s and `NOT NULL`s by table. Any other finding is an error.
    fn broken_values(&self) -> Result<BTreeMap<String, Broken>, OpenError> {
        let mut found: BTreeMap<String, Broken> = BTreeMap::new();
        // Without a number the check stops after 100 findings and could hide a worse one.
        let mut stmt = self
            .conn
            .prepare(&format!("PRAGMA quick_check({})", i32::MAX))
            .map_err(|e| open_err(&e))?;
        let mut rows = stmt.query([]).map_err(|e| open_err(&e))?;
        while let Some(row) = rows.next().map_err(|e| open_err(&e))? {
            let line: String = row.get(0).map_err(|e| open_err(&e))?;
            if line == "ok" {
                continue;
            }
            let count = if let Some(table) = line.strip_prefix("CHECK constraint failed in ") {
                &mut found.entry(table.to_owned()).or_default().checks
            } else if let Some((table, column)) = line
                .strip_prefix("NULL value in ")
                .and_then(|at| at.split_once('.'))
            {
                let broken = found.entry(table.to_owned()).or_default();
                broken.nulls.entry(column.to_owned()).or_default()
            } else {
                return Err(OpenError::Corrupt);
            };
            *count = count.saturating_add(1);
        }
        Ok(found)
    }

    /// Finds whose the rows of `table` with `condition` are. They must be exactly as
    /// many as SQLite reported: otherwise a broken row was not found.
    fn owners(
        &self,
        table: &Table,
        condition: &str,
        expected: i64,
        swarms: &Swarms,
        notes: &mut Vec<String>,
    ) -> Result<(), OpenError> {
        let name = table.name;
        let sql = format!("SELECT count(*) FROM {name} AS t NOT INDEXED WHERE {condition}");
        let found: i64 = self
            .conn
            .query_row(&sql, [], |r| r.get(0))
            .map_err(|e| open_err(&e))?;
        if found != expected {
            return Err(OpenError::Corrupt);
        }
        let (owner, principal) = table.columns();
        let sql = format!(
            "SELECT DISTINCT {owner}, {principal} FROM {name} AS t NOT INDEXED WHERE {condition}"
        );
        let mut stmt = self.conn.prepare(&sql).map_err(|e| open_err(&e))?;
        let mut rows = stmt.query([]).map_err(|e| open_err(&e))?;
        while let Some(row) = rows.next().map_err(|e| open_err(&e))? {
            if let Some(swarm) = swarms.of(table, row, 0) {
                self.damaged(Some(swarm), table.kind);
                continue;
            }
            match (table.other, principal_at(row, 1)) {
                (Other::Principal(_), Some(p)) => notes.push(principal_note(&p, table)),
                (Other::Row, _) => notes.push(row_note(table.kind)),
                (Other::Refuse | Other::Principal(_), _) => return Err(OpenError::Corrupt),
            }
        }
        Ok(())
    }

    /// The Swarms of the ledger and the rows that others name their Swarm through.
    fn swarms_at_start(&self) -> Result<Swarms, OpenError> {
        let mut swarms = Swarms::default();
        self.each("SELECT swarm_id FROM swarms NOT INDEXED", |row| {
            let id = readable::<SwarmId>(row, 0).ok_or(OpenError::Corrupt)?;
            swarms.registered.insert(id);
            Ok(())
        })?;
        for owner in PARENTS {
            let Owner::Through(key, parent) = owner else {
                continue;
            };
            let mut rows = BTreeMap::new();
            let sql = format!("SELECT {key}, swarm_id FROM {parent} NOT INDEXED");
            self.each(&sql, |row| {
                let key = row.get(0).map_err(|_| OpenError::Corrupt)?;
                let swarm = swarms.registered_at(row, 1).ok_or(OpenError::Corrupt)?;
                // Two rows with one key would leave open whose the rows below them are.
                match rows.insert(key, swarm) {
                    Some(other) if other != swarm => Err(OpenError::Corrupt),
                    _ => Ok(()),
                }
            })?;
            swarms.parents.insert(parent, rows);
        }
        Ok(swarms)
    }

    /// Every row of a table with a Swarm names one that the ledger has: no query finds
    /// the others, so what they say would be lost without a word. The same scan records
    /// the Swarms with a word that this kernel does not know.
    fn owners_and_words(
        &self,
        table: &Table,
        swarms: &Swarms,
        notes: &mut Vec<String>,
    ) -> Result<(), OpenError> {
        let words: Vec<&Word> = WORDS.iter().filter(|w| w.table == table.name).collect();
        if matches!(table.owner, Owner::None) {
            return Ok(());
        }
        let (owner, principal) = table.columns();
        let mut columns = vec![owner, principal];
        columns.extend(words.iter().map(|w| format!("t.{}", w.column)));
        let sql = format!(
            "SELECT DISTINCT {} FROM {} AS t NOT INDEXED",
            columns.join(", "),
            table.name
        );
        self.each(&sql, |row| {
            let Some(swarm) = swarms.of(table, row, 0) else {
                // A grant without a Swarm grants nothing.
                let (Other::Principal(_), Some(p)) = (table.other, principal_at(row, 1)) else {
                    return Err(OpenError::Corrupt);
                };
                notes.push(principal_note(&p, table));
                return Ok(());
            };
            for (at, word) in (2..).zip(&words) {
                let null = matches!(row.get_ref(at), Ok(rusqlite::types::ValueRef::Null));
                if !null && !row.get::<_, String>(at).is_ok_and(|w| (word.known)(&w)) {
                    self.damaged(Some(swarm), table.kind);
                }
            }
            Ok(())
        })
    }

    /// Records the Swarms whose policy is not the one its digest was made of.
    fn policies_as_hashed(&self, swarms: &Swarms) -> Result<(), OpenError> {
        let sql = "SELECT swarm_id, policy_digest, policy FROM policies NOT INDEXED";
        self.each(sql, |row| {
            let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
            if !policy_as_hashed(row, 1, 2) {
                self.damaged(Some(swarm), "policy");
            }
            Ok(())
        })
    }

    /// Records the Swarms with a credential or a proposal that lasts longer than the
    /// protocol allows. No query for ended rows would find it.
    fn rows_without_end(&self, swarms: &Swarms, look: Look<'_>) -> Result<(), OpenError> {
        for (table, kind, from, longest) in [
            ("credentials", "credential", "issued_at", TTL_MAX_MS),
            ("proposals", "proposal", "created_at", PROPOSAL_LIFETIME_MS),
        ] {
            if !look.takes(table) {
                continue;
            }
            let sql = format!(
                "SELECT DISTINCT swarm_id FROM {table} NOT INDEXED
                 WHERE expires_at - {from} NOT BETWEEN 1 AND {longest} AND {}",
                look.at(table)
            );
            self.each(&sql, |row| {
                let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
                self.damaged(Some(swarm), kind);
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Records the Swarms with a row that a later read would refuse. The decoders of the
    /// store say what contradicts itself, so the start and the reads cannot differ. Of the
    /// deliveries only the unsettled ones are decoded: there may be very many others.
    fn rows_as_read(&self, swarms: &Swarms, look: Look<'_>) -> Result<(), OpenError> {
        type Reads = fn(&rusqlite::Row<'_>) -> bool;
        fn read<T>(row: rusqlite::Result<Result<T, StoreError>>) -> bool {
            matches!(row, Ok(Ok(_)))
        }
        // A session's ninth column compares it with other rows, which happens below.
        let sessions = crate::SESSION_COLUMNS.replace(crate::SESSION_LATEST, "0");
        let deliveries = format!("{}, terminal_at", crate::DELIVERY_COLUMNS);
        let tables: [(&str, &str, &str, usize, Reads); 11] = [
            (
                "credentials AS t",
                crate::credential::COLUMNS,
                "credential",
                1,
                |r| crate::credential::decode(r).is_ok(),
            ),
            ("sessions AS s", &sessions, "session", 1, |r| {
                read(crate::session_record(r))
            }),
            (
                "lineage AS t",
                crate::lifecycle::LINEAGE_COLUMNS,
                "lineage member",
                0,
                |r| read(crate::lifecycle::lineage_row(r).map(crate::lifecycle::lineage_from)),
            ),
            (
                "proposals AS t",
                crate::lifecycle::PROPOSAL_COLUMNS,
                "proposal",
                1,
                |r| read(crate::lifecycle::proposal_from(r)),
            ),
            (
                "intents AS t",
                crate::lifecycle::INTENT_COLUMNS,
                "intent",
                1,
                |r| read(crate::lifecycle::intent_from(r)),
            ),
            (
                "member_launch AS t",
                crate::lifecycle::LAUNCH_COLUMNS,
                "launch",
                0,
                |r| read(crate::lifecycle::launch_from(r)),
            ),
            (
                "shadow_windows AS t",
                crate::ext_paseo::shadow::WINDOW_COLUMNS,
                "shadow window",
                1,
                |r| read(crate::ext_paseo::shadow::window_from(r)),
            ),
            (
                "availability AS t",
                crate::availability::COLUMNS,
                "availability",
                0,
                |r| crate::availability::record(r).is_ok(),
            ),
            (
                "handbacks AS t",
                crate::authority::HANDBACK_COLUMNS,
                "handback",
                1,
                |r| crate::ext_paseo::switch::handback_from(r).is_ok(),
            ),
            (
                "swarm_authority AS t",
                crate::authority::AUTHORITY_COLUMNS,
                "authority",
                17,
                crate::authority::authority_reads,
            ),
            ("deliveries AS t", &deliveries, "delivery", 1, |r| {
                Row::delivery(r).is_ok()
            }),
        ];
        for (table, columns, kind, owner, reads) in tables {
            let name = table.split(' ').next().unwrap_or_default();
            if !look.takes(name) {
                continue;
            }
            let open = if kind == "delivery" {
                unsettled(name)
            } else {
                "TRUE".to_owned()
            };
            let sql = format!(
                "SELECT {columns} FROM {table} NOT INDEXED WHERE {open} AND {}",
                look.at(name)
            );
            self.each(&sql, |row| {
                if !reads(row) {
                    let swarm = swarms.registered_at(row, owner).ok_or(OpenError::Corrupt)?;
                    self.damaged(Some(swarm), kind);
                }
                Ok(())
            })?;
        }
        let sql = concat!(
            "SELECT swarm_id, ",
            crate::binding_parts!("binding"),
            " FROM intents NOT INDEXED WHERE binding IS NOT NULL AND "
        );
        self.each(&format!("{sql}{}", look.at("intents")), |row| {
            if !matches!(crate::binding_reads(row, 1), Ok(true)) {
                let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
                self.damaged(Some(swarm), "intent");
            }
            Ok(())
        })?;
        // The latest session of a member is not one that another replaced.
        let mut latest: BTreeMap<(String, String), i64> = BTreeMap::new();
        let of = look.of("sessions");
        let sql = format!(
            "SELECT swarm_id, member, max(epoch) FROM sessions NOT INDEXED WHERE {of}
             GROUP BY 1, 2"
        );
        self.each(&sql, |row| {
            if let (Ok(swarm), Ok(member), Ok(epoch)) = (row.get(0), row.get(1), row.get(2)) {
                latest.insert((swarm, member), epoch);
            }
            Ok(())
        })?;
        let sql = format!(
            "SELECT swarm_id, member, epoch FROM sessions NOT INDEXED
             WHERE ended_at IS NULL AND replaced_at IS NOT NULL AND {of}"
        );
        self.each(&sql, |row| {
            if let (Ok(swarm), Ok(member), Ok(epoch)) = (row.get(0), row.get(1), row.get(2))
                && latest.get(&(swarm, member)) == Some(&epoch)
            {
                let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
                self.damaged(Some(swarm), "session");
            }
            Ok(())
        })
    }

    /// Records the Swarms with a delivery, an intent, a member, a proposal or a switch whose
    /// state and time contradict each other: an end without its time, or a time without its
    /// end. Every kernel wrote the two together. And those with an intent that waits to be leased for
    /// the first time and is pinned to a driver already: a lease pins it, and what proves
    /// that the lease had no effect ends the pin (SPEC §15.8). A `cleanup` is born pinned.
    /// And those with a row of a comparison that has no number from 1 on.
    fn states_with_times(&self, swarms: &Swarms, look: Look<'_>) -> Result<(), OpenError> {
        for (table, kind, owner, contradiction) in [
            (
                "deliveries",
                "delivery",
                "swarm",
                half_settled("deliveries"),
            ),
            ("intents", "intent", "swarm_id", half_settled("intents")),
            (
                "lineage",
                "lineage member",
                "swarm_id",
                half_settled("lineage"),
            ),
            (
                "proposals",
                "proposal",
                "swarm_id",
                half_settled("proposals"),
            ),
            (
                "intents",
                "intent",
                "swarm_id",
                "state = 'pending' AND outcome_unknown = 0 AND kind <> 'cleanup'
                 AND (pin_driver IS NOT NULL OR pin_kind IS NOT NULL)"
                    .to_owned(),
            ),
            // Kernels before schema 9 had no `closed_at`, no `mode_revision` and no
            // `begin_params`; since then every switch has all it needs of them. The digest
            // came with the switch to `native`.
            (
                "swarm_transitions",
                "transition",
                "swarm_id",
                "(committed_at IS NOT NULL) <> (phase = 'committed')
                 OR CASE WHEN phase IN ('fencing_in', 'draining_out') THEN closed_at IS NOT NULL
                    ELSE closed_at IS NULL AND mode_revision IS NOT NULL END
                 OR (mode_revision IS NULL AND begin_params IS NOT NULL)
                 OR (phase = 'draining_out' AND begin_policy_digest IS NULL)"
                    .to_owned(),
            ),
            // The pages of a comparison count its rows from 1 and pass over any other.
            (
                "shadow_observations",
                "shadow observation",
                "(SELECT swarm_id FROM shadow_windows NOT INDEXED
                    WHERE shadow_windows.window_id = shadow_observations.window_id)",
                "seq < 1".to_owned(),
            ),
        ] {
            if !look.takes(table) {
                continue;
            }
            let sql = format!(
                "SELECT DISTINCT {owner} FROM {table} NOT INDEXED WHERE ({contradiction}) AND {}",
                look.at(table)
            );
            self.each(&sql, |row| {
                let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
                self.damaged(Some(swarm), kind);
                Ok(())
            })?;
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
            "SELECT swarm_id FROM swarm_transitions NOT INDEXED
             WHERE phase IN ('fencing_in', 'draining_out') AND mode_revision IS NOT NULL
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
            "SELECT swarm_id, {asked} FROM swarm_transitions NOT INDEXED
             WHERE begin_params IS NOT NULL
               AND ({asked} IS NOT swarm_id OR {operation} IS NOT operation_id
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

    /// Records the Swarms whose authority or `mode_revision` is not what the last change
    /// left. Every commit raises the revision by one, and so does the offline downgrade,
    /// which writes no transition but a hand-back with both revisions. No clock decides
    /// what came last. A Swarm without either has the authority of its origin and revision
    /// 0.
    fn authority_as_switched(&self, swarms: &Swarms) -> Result<(), OpenError> {
        // What each change left: the revision, and whether the Swarm was `kernel`.
        let mut last: BTreeMap<SwarmId, (i64, bool)> = BTreeMap::new();
        // A switch of a schema before 9 says no revision, so it leaves open what came later.
        let mut unnumbered = BTreeSet::new();
        let sql = "SELECT swarm_id, mode_revision, to_authority = 'kernel', transition_id,
                       phase = 'committed'
                   FROM swarm_transitions NOT INDEXED";
        self.each(sql, |row| {
            let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
            let id = row.get::<_, String>(3).ok();
            let (Some(_), Ok(revision), Ok(to_kernel), Ok(committed)) = (
                id.and_then(|id| id.parse::<TransitionId>().ok()),
                row.get::<_, Option<i64>>(1),
                row.get::<_, bool>(2),
                row.get::<_, bool>(4),
            ) else {
                self.damaged(Some(swarm), "transition");
                return Ok(());
            };
            if !committed {
                return Ok(());
            }
            let Some(before) = revision else {
                unnumbered.insert(swarm);
                return Ok(());
            };
            let left = (before.saturating_add(1), to_kernel);
            let known = last.entry(swarm).or_insert(left);
            *known = (*known).max(left);
            Ok(())
        })?;
        let mut offline: BTreeMap<String, SwarmId> = BTreeMap::new();
        let sql = "SELECT swarm_id, handback_id FROM handbacks NOT INDEXED
                   WHERE transition_id IS NULL";
        self.each(sql, |row| {
            let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
            if let Ok(id) = row.get(1) {
                offline.insert(id, swarm);
            }
            Ok(())
        })?;
        let sql = "SELECT handback_id, CASE WHEN json_valid(CAST(canonical AS TEXT)) THEN
                       json_extract(CAST(canonical AS TEXT), '$.revisions.mode_revision.after')
                       END
                   FROM handback_items NOT INDEXED WHERE part = 'header'";
        self.each(sql, |row| {
            let Some(swarm) = row
                .get::<_, String>(0)
                .ok()
                .and_then(|id| offline.remove(&id))
            else {
                return Ok(());
            };
            let Ok(after) = row.get::<_, i64>(1) else {
                self.damaged(Some(swarm), "handback");
                return Ok(());
            };
            let left = (after, false);
            let known = last.entry(swarm).or_insert(left);
            *known = (*known).max(left);
            Ok(())
        })?;
        for swarm in offline.values() {
            self.damaged(Some(*swarm), "handback");
        }
        let sql = "SELECT swarm_id, authority = 'kernel', mode_revision, origin = 'created'
                   FROM swarm_authority NOT INDEXED";
        self.each(sql, |row| {
            let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
            let (Ok(kernel), Ok(revision), Ok(created)) = (
                row.get::<_, bool>(1),
                row.get::<_, i64>(2),
                row.get::<_, bool>(3),
            ) else {
                self.damaged(Some(swarm), "authority");
                return Ok(());
            };
            // A created Swarm never switches (SPEC §15.5).
            let left = match last.get(&swarm) {
                Some(left) => *left,
                None if unnumbered.contains(&swarm) => return Ok(()),
                None => (0, created),
            };
            if (revision, kernel) != left {
                self.damaged(Some(swarm), "authority");
            }
            Ok(())
        })
    }

    /// Every open drain, its manifest and the answers that are its own or name it, for the
    /// comparison of the digest. A value that does not read is given as an empty
    /// one, which matches nothing.
    pub(crate) fn open_drains(&self) -> Result<Vec<DrainAtStart>, StoreError> {
        self.read(Of::All("transition"), |c| {
            let mut drains: BTreeMap<TransitionId, DrainAtStart> = BTreeMap::new();
            // The request that a switch names as its own.
            let mut begun: BTreeMap<(String, String), Vec<TransitionId>> = BTreeMap::new();
            let sql = "SELECT swarm_id, transition_id, principal, operation_id
                       FROM swarm_transitions NOT INDEXED
                       WHERE phase = 'draining_out' AND begin_params IS NOT NULL";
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
            let sql = "SELECT transition_id, item_ref, kind FROM switch_manifest NOT INDEXED";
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

    /// Records the Swarms with a member that an approved proposal admitted, but with
    /// another parent, provider or list of grants. The approval gave both rows one time.
    fn members_as_approved(&self, look: Look<'_>) -> Result<(), OpenError> {
        type Admitted = (String, String, i64);
        type Given = (String, String, Option<Vec<u8>>);
        let of = |row: &rusqlite::Row<'_>| -> rusqlite::Result<(Admitted, Given)> {
            Ok((
                (row.get(0)?, row.get(1)?, row.get(2)?),
                (row.get(3)?, row.get(4)?, row.get(5)?),
            ))
        };
        let mut approved: BTreeMap<Admitted, Given> = BTreeMap::new();
        let sql = "SELECT swarm_id, member_id, decided_at, parent_member_id, provider, grants
                   FROM proposals NOT INDEXED WHERE state = 'approved'";
        self.each(sql, |row| {
            // What does not read here was marked by `rows_as_read`.
            approved.extend(of(row).ok());
            Ok(())
        })?;
        // More than one generation may have been admitted within a millisecond.
        let mut found: BTreeMap<Admitted, bool> = BTreeMap::new();
        let sql = format!(
            "SELECT swarm_id, member_id, admitted_at, parent_member_id, provider, grants
             FROM lineage NOT INDEXED WHERE {}",
            look.at("lineage")
        );
        self.each(&sql, |row| {
            if let Ok((member, given)) = of(row)
                && let Some(right) = approved.get(&member)
            {
                *found.entry(member).or_default() |= *right == given;
            }
            Ok(())
        })?;
        for ((swarm, ..), same) in found {
            if !same {
                let swarm = swarm.parse().map_err(|_| OpenError::Corrupt)?;
                self.damaged(Some(swarm), "lineage or proposal");
            }
        }
        Ok(())
    }

    /// Records the Swarms with a generated member that is not the one that the stored
    /// answer of its spawn or approval names. No answer is ever deleted, and nothing
    /// changes these values of a member. The intent in the answer says which Swarm it is
    /// about, for as long as it is stored; after that the time of the admission does.
    fn members_as_answered(&self, look: Look<'_>) -> Result<(), OpenError> {
        type Member = (String, i64);
        /// Parent, pool, grants as JSON text, depth and the time of the admission.
        type Facts = (String, String, Option<String>, i64, i64);
        let mut swarm_of: BTreeMap<String, String> = BTreeMap::new();
        let sql = "SELECT intent_id, swarm_id FROM intents NOT INDEXED WHERE kind = 'create'";
        self.each(sql, |row| {
            if let (Ok(intent), Ok(swarm)) = (row.get(0), row.get(1)) {
                swarm_of.insert(intent, swarm);
            }
            Ok(())
        })?;
        // After the owner, both queries give the member and its facts in one order.
        let read = |row: &rusqlite::Row<'_>| -> rusqlite::Result<(Member, Facts)> {
            Ok((
                (row.get(1)?, row.get(2)?),
                (
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ),
            ))
        };
        let mut known: BTreeMap<(String, Member), Facts> = BTreeMap::new();
        let mut unplaced: BTreeMap<(Member, i64), Vec<Facts>> = BTreeMap::new();
        // `json_valid` before `json_extract`, which fails on what is no JSON. An answer that
        // does not read, or of a spawn that was only proposed, says nothing about a member.
        // Both texts have no spaces and sorted keys.
        let columns = [
            "intent_id",
            "member.member_id",
            "member.generation",
            "member.parent_member_id",
            "member.provider",
            "member.grants",
            "member.depth",
            "member.admitted_at_ms",
        ]
        .map(|of| {
            format!(
                "CASE WHEN json_valid(CAST(result AS TEXT))
                     THEN json_extract(CAST(result AS TEXT), '$.{of}') END"
            )
        })
        .join(", ");
        let sql = format!(
            "SELECT {columns} FROM operations NOT INDEXED
             WHERE method IN ('member.spawn', 'member.approve')"
        );
        self.each(&sql, |row| {
            if let (Ok(intent), Ok((member, facts))) = (row.get::<_, String>(0), read(row)) {
                match swarm_of.get(&intent) {
                    Some(swarm) => {
                        known.insert((swarm.clone(), member), facts);
                    }
                    None => unplaced.entry((member, facts.4)).or_default().push(facts),
                }
            }
            Ok(())
        })?;
        // Grants that do not read are refused by whoever reads them.
        let sql = format!(
            "SELECT swarm_id, member_id, generation, parent_member_id, provider,
                CASE WHEN json_valid(CAST(grants AS TEXT)) THEN json(CAST(grants AS TEXT)) END,
                depth, admitted_at FROM lineage NOT INDEXED WHERE {}",
            look.at("lineage")
        );
        self.each(&sql, |row| {
            let (Ok(swarm), Ok((member, facts))) = (row.get::<_, String>(0), read(row)) else {
                return Ok(());
            };
            let key = (swarm, member);
            let same = match known.get(&key) {
                Some(right) => *right == facts,
                None => unplaced
                    .get(&(key.1.clone(), facts.4))
                    .is_none_or(|all| all.contains(&facts)),
            };
            if !same {
                let swarm = key.0.parse().map_err(|_| OpenError::Corrupt)?;
                self.damaged(Some(swarm), "lineage or operation");
            }
            Ok(())
        })
    }

    /// Records the Swarms with a spawn that counts for the rate and has no member that was
    /// admitted at its time: the spawn wrote both, and retention removes the member last.
    fn spawns_as_admitted(&self, look: Look<'_>) -> Result<(), OpenError> {
        type Spawn = (String, String, i64);
        let of = |row: &rusqlite::Row<'_>| -> rusqlite::Result<Spawn> {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        };
        let mut spawns: BTreeSet<Spawn> = BTreeSet::new();
        let sql = format!(
            "SELECT swarm_id, member_id, at FROM spawn_history NOT INDEXED WHERE {}",
            look.of("spawn_history")
        );
        self.each(&sql, |row| {
            spawns.extend(of(row).ok());
            Ok(())
        })?;
        let sql = "SELECT swarm_id, member_id, admitted_at FROM lineage NOT INDEXED";
        self.each(sql, |row| {
            if let Ok(member) = of(row) {
                spawns.remove(&member);
            }
            Ok(())
        })?;
        for (swarm, ..) in spawns {
            let swarm = swarm.parse().map_err(|_| OpenError::Corrupt)?;
            self.damaged(Some(swarm), "spawn history or lineage");
        }
        Ok(())
    }

    /// Records the Swarms with a `create` intent that an approval issued with another
    /// launch than the one of its proposal. Only an approval gives an intent the origin
    /// `approve`, and it gives both rows one time.
    fn launches_as_approved(&self, look: Look<'_>) -> Result<(), OpenError> {
        type Issued = (String, String, i64);
        type Launch = (Vec<u8>, Vec<u8>);
        let of = |row: &rusqlite::Row<'_>| -> rusqlite::Result<(Issued, Launch)> {
            Ok((
                (row.get(0)?, row.get(1)?, row.get(2)?),
                (row.get(3)?, row.get(4)?),
            ))
        };
        // What does not read here was marked by `rows_as_read`.
        let mut approved: BTreeMap<Issued, BTreeSet<Launch>> = BTreeMap::new();
        let sql = "SELECT swarm_id, member_id, decided_at, launch_digest, prompt_digest
                   FROM proposals NOT INDEXED WHERE state = 'approved'";
        self.each(sql, |row| {
            if let Ok((issued, launch)) = of(row) {
                approved.entry(issued).or_default().insert(launch);
            }
            Ok(())
        })?;
        let sql = "SELECT swarm_id, member_id, issued_at, launch_digest, prompt_digest
                   FROM intents NOT INDEXED WHERE kind = 'create' AND origin = 'approve' AND ";
        self.each(&format!("{sql}{}", look.at("intents")), |row| {
            if let Ok((issued, launch)) = of(row)
                && approved.get(&issued).is_some_and(|a| !a.contains(&launch))
            {
                let swarm = issued.0.parse().map_err(|_| OpenError::Corrupt)?;
                self.damaged(Some(swarm), "intent or proposal");
            }
            Ok(())
        })
    }

    /// Records the Swarms with a `create` intent for another member than the one that was
    /// approved. The approval copies the `replay_key` that the caller gave the proposal
    /// into the intent, at the time of the decision.
    fn creates_as_approved(&self, look: Look<'_>) -> Result<(), OpenError> {
        type Approval = (String, String, i64);
        let of = |row: &rusqlite::Row<'_>| -> rusqlite::Result<(Approval, String)> {
            Ok(((row.get(0)?, row.get(1)?, row.get(2)?), row.get(3)?))
        };
        // What does not read here was marked by `rows_as_read`.
        let mut approved: BTreeMap<Approval, BTreeSet<String>> = BTreeMap::new();
        let sql = "SELECT swarm_id, replay_key, decided_at, member_id
                   FROM proposals NOT INDEXED WHERE state = 'approved'";
        self.each(sql, |row| {
            if let Ok((approval, member)) = of(row) {
                approved.entry(approval).or_default().insert(member);
            }
            Ok(())
        })?;
        let sql = "SELECT swarm_id, replay_key, issued_at, member_id
                   FROM intents NOT INDEXED WHERE kind = 'create' AND origin = 'approve' AND ";
        self.each(&format!("{sql}{}", look.at("intents")), |row| {
            if let Ok((approval, member)) = of(row)
                && approved
                    .get(&approval)
                    .is_some_and(|a| !a.contains(&member))
            {
                let swarm = approval.0.parse().map_err(|_| OpenError::Corrupt)?;
                self.damaged(Some(swarm), "intent or proposal");
            }
            Ok(())
        })
    }

    /// Records the Swarms with a stored launch, the one that `member.reset` uses, that is
    /// not the launch of the `create` or `reset` it was written from. That is the `done` one
    /// with the highest number: a bind ends the other open ones of its member, and
    /// retention removes no newer one before an older one.
    fn launches_as_bound(&self) -> Result<(), OpenError> {
        type Of = (String, String, i64);
        type Launch = (Vec<u8>, Vec<u8>);
        // What does not read here was marked by `rows_as_read`.
        let mut last: BTreeMap<Of, (i64, Launch)> = BTreeMap::new();
        let sql = "SELECT swarm_id, member_id, coalesce(generation, 0), launch_digest,
                          prompt_digest, seq
                   FROM intents NOT INDEXED
                   WHERE state = 'done' AND kind IN ('create', 'reset')";
        let of = |row: &rusqlite::Row<'_>| -> rusqlite::Result<(Of, Launch)> {
            Ok((
                (row.get(0)?, row.get(1)?, row.get(2)?),
                (row.get(3)?, row.get(4)?),
            ))
        };
        self.each(sql, |row| {
            if let (Ok((of, launch)), Ok(seq)) = (of(row), row.get::<_, i64>(5))
                && last.get(&of).is_none_or(|(newest, _)| *newest < seq)
            {
                last.insert(of, (seq, launch));
            }
            Ok(())
        })?;
        let sql = "SELECT swarm_id, member_id, generation, launch_digest, prompt_digest
                   FROM member_launch NOT INDEXED";
        self.each(sql, |row| {
            if let Ok((of, launch)) = of(row)
                && last.get(&of).is_some_and(|(_, right)| *right != launch)
            {
                let swarm = of.0.parse().map_err(|_| OpenError::Corrupt)?;
                self.damaged(Some(swarm), "launch or intent");
            }
            Ok(())
        })
    }

    /// Records the Swarms with a credential for another member than its session's, or
    /// issued by another driver than the one of the session: no other can (SPEC §15.3).
    fn credentials_of_sessions(&self, swarms: &Swarms, look: Look<'_>) -> Result<(), OpenError> {
        let mut named: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
        let sql = "SELECT DISTINCT session_id, member, issued_by FROM credentials NOT INDEXED";
        self.each(sql, |row| {
            if let (Ok(session), Ok(member), Ok(by)) = (row.get(0), row.get(1), row.get(2)) {
                named.entry(session).or_default().insert((member, by));
            }
            Ok(())
        })?;
        let sql = format!(
            "SELECT swarm_id, session_id, member, driver FROM sessions NOT INDEXED WHERE {}",
            look.at("sessions")
        );
        self.each(&sql, |row| {
            let (Ok(session), Ok(member), Ok(driver)) = (
                row.get::<_, String>(1),
                row.get::<_, String>(2),
                row.get::<_, String>(3),
            ) else {
                return Ok(());
            };
            let other = |(m, by): &(String, String)| {
                let by_driver = matches!(parse_principal(by), Ok(PrincipalRef::Driver(_)));
                *m != member || (by_driver && *by != driver)
            };
            if named.get(&session).is_some_and(|n| n.iter().any(other)) {
                let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
                self.damaged(Some(swarm), "session or credential");
            }
            Ok(())
        })
    }

    /// Gives `each` every unsettled message with what the ledger remembers of its
    /// admission. The content is read by its row number, one at a time. A row that does not
    /// read marks its Swarm and hides nothing of the others.
    pub(crate) fn open_admissions(
        &self,
        each: &mut dyn FnMut(AdmittedOnce),
    ) -> Result<(), StoreError> {
        type Key = (String, String, i64);
        let closed = terminal_states();
        self.read(Of::All("message"), |c| {
            // The check of the owners found a Swarm that is none.
            let broken = |swarm: Option<SwarmId>| {
                if swarm.is_some() {
                    self.damaged(swarm, "message, delivery or idempotency");
                }
            };
            let mut open: BTreeMap<String, (Key, String, String)> = BTreeMap::new();
            let sql = format!(
                "SELECT delivery_id, swarm, node, seq, sender, recipient
                 FROM deliveries NOT INDEXED WHERE state NOT IN ({closed})"
            );
            table_rows(c, &sql, &mut |r| {
                let read = || -> rusqlite::Result<_> {
                    let key = (r.get(1)?, r.get(2)?, r.get(3)?);
                    Ok((r.get(0)?, (key, r.get(4)?, r.get(5)?)))
                };
                match read() {
                    Ok((id, delivery)) => {
                        open.insert(id, delivery);
                    }
                    Err(_) => broken(readable(r, 1)),
                }
            })?;
            let mut admitted: BTreeMap<Key, AdmittedOnce> = BTreeMap::new();
            let sql = "SELECT delivery_id, swarm, sender, fingerprint, node, seq
                       FROM idempotency NOT INDEXED";
            table_rows(c, sql, &mut |r| {
                let read = || -> rusqlite::Result<(String, Key, String, Vec<u8>)> {
                    let key = (r.get(1)?, r.get(4)?, r.get(5)?);
                    Ok((r.get(0)?, key, r.get(2)?, r.get(3)?))
                };
                let Ok((id, admitted_as, from, fingerprint)) = read() else {
                    return broken(readable(r, 1));
                };
                let Some((key, sender, recipient)) = open.remove(&id) else {
                    return;
                };
                // One of the two is wrong, and nothing says which Swarm lost the message.
                if admitted_as != key {
                    broken(admitted_as.0.parse().ok());
                    return broken(key.0.parse().ok());
                }
                if let Ok(swarm) = key.0.parse() {
                    let once = AdmittedOnce {
                        swarm,
                        same_sender: from == sender,
                        recipient,
                        content: Vec::new(),
                        fingerprint,
                    };
                    admitted.insert(key, once);
                }
            })?;
            drop(open);
            let mut content = c
                .prepare("SELECT content FROM messages NOT INDEXED WHERE rowid = ?1")
                .map_err(|e| sql_err(&e))?;
            let sql = "SELECT rowid, swarm, node, seq FROM messages NOT INDEXED";
            let mut failed = Ok(());
            table_rows(c, sql, &mut |r| {
                let read = || -> rusqlite::Result<(i64, Key)> {
                    Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?)))
                };
                let Ok((row, key)) = read() else {
                    return broken(readable(r, 1));
                };
                let Some(mut once) = admitted.remove(&key) else {
                    return;
                };
                // A failed read is not a value that does not read.
                match content.query_row([row], |r| Ok(r.get(0).ok())) {
                    Ok(Some(content)) => {
                        once.content = content;
                        each(once);
                    }
                    Ok(None) => broken(Some(once.swarm)),
                    Err(e) => failed = Err(sql_err(&e)),
                }
            })?;
            failed?;
            // An admission and its delivery without the message.
            for once in admitted.into_values() {
                broken(Some(once.swarm));
            }
            Ok(())
        })
    }

    /// Records the Swarms with an open delivery whose deadline, or the hard end it gets
    /// when it is held, is later than any policy allows. Closed ones wait for nothing.
    fn deliveries_without_end(&self, swarms: &Swarms, look: Look<'_>) -> Result<(), OpenError> {
        let closed = terminal_states();
        let sql = format!(
            "SELECT swarm, node, seq, max(expires_at, coalesce(hard_end, expires_at))
             FROM deliveries NOT INDEXED WHERE state NOT IN ({closed}) AND {}",
            look.at("deliveries")
        );
        let mut ends: BTreeMap<(String, String, i64), i64> = BTreeMap::new();
        self.each(&sql, |row| {
            // A row that cannot be read is found by the other checks.
            if let (Ok(swarm), Ok(node), Ok(seq), Ok(end)) =
                (row.get(0), row.get(1), row.get(2), row.get(3))
            {
                ends.insert((swarm, node, seq), end);
            }
            Ok(())
        })?;
        if ends.is_empty() {
            return Ok(());
        }
        let longest = i64::try_from(EXPIRY_MAX_MS).unwrap_or(i64::MAX);
        let sql = format!(
            "SELECT swarm, node, seq, admitted_at FROM messages NOT INDEXED WHERE {}",
            look.of("messages")
        );
        self.each(&sql, |row| {
            let (Ok(swarm), Ok(node), Ok(seq), Ok(at)) =
                (row.get(0), row.get(1), row.get(2), row.get::<_, i64>(3))
            else {
                return Ok(());
            };
            if ends
                .get(&(swarm, node, seq))
                .is_some_and(|end| end.saturating_sub(at) > longest)
            {
                let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
                self.damaged(Some(swarm), "delivery");
            }
            Ok(())
        })
    }

    /// Records the Swarms whose message counter is lower than a number that it gave: the
    /// number would be given again.
    fn message_numbers(&self, swarms: &Swarms) -> Result<(), OpenError> {
        let mut last: BTreeMap<(String, String), i64> = BTreeMap::new();
        self.each("SELECT swarm, node, last FROM seqs NOT INDEXED", |row| {
            if let (Ok(swarm), Ok(node), Ok(n)) = (row.get(0), row.get(1), row.get(2)) {
                last.insert((swarm, node), n);
            }
            Ok(())
        })?;
        for table in ["deliveries", "idempotency", "messages"] {
            // As for the counters of the kernel, see `check_keys`.
            let sql = format!(
                "SELECT swarm, node, max(seq) FROM {table} NOT INDEXED
                 WHERE seq BETWEEN 0 AND {MAX_NUMBER} GROUP BY swarm, node"
            );
            self.each(&sql, |row| {
                let (Ok(swarm), Ok(node), Ok(highest)) =
                    (row.get(0), row.get(1), row.get::<_, i64>(2))
                else {
                    return Ok(());
                };
                if last.get(&(swarm, node)).is_none_or(|n| *n < highest) {
                    let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
                    self.damaged(Some(swarm), "message counter");
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Compares what the ledger says twice about principals (SPEC §12.2): whether one is
    /// revoked, who has a Swarm, and who attached to it.
    fn principals_and_scopes(
        &self,
        swarms: &Swarms,
        notes: &mut Vec<String>,
    ) -> Result<(), OpenError> {
        let mut known: BTreeMap<String, Known> = BTreeMap::new();
        let sql = "SELECT principal_id, kind, operator, token_hash, revoked
                   FROM principals NOT INDEXED";
        self.each(sql, |row| {
            // A row without a readable ID is nobody's: no token and no request finds it.
            let Ok(id) = row.get::<_, String>(0) else {
                return Ok(());
            };
            let read = (|| {
                let hash: Option<Vec<u8>> = row.get(3)?;
                let hash = hash.map(|h| h.len() == 32);
                let kind: String = row.get(1)?;
                Ok::<_, rusqlite::Error>((kind, row.get(2)?, hash, row.get::<_, i64>(4)?))
            })();
            let Ok(who) = parse_principal(&id) else {
                return Ok(());
            };
            let state = match read {
                Ok((kind, operator, hash, revoked)) if kind == who.kind() => {
                    match (hash, revoked) {
                        (Some(true), 0) => Known::Live(who, operator),
                        (None, 1) => Known::Revoked,
                        _ => Known::Damaged,
                    }
                }
                _ => Known::Damaged,
            };
            if matches!(state, Known::Damaged) {
                notes.push(principal_note(&who, table("principals")?));
            }
            known.insert(id, state);
            Ok(())
        })?;
        let mut scopes: BTreeMap<String, BTreeSet<SwarmId>> = BTreeMap::new();
        self.each(
            "SELECT principal, swarm_id FROM grants NOT INDEXED",
            |row| {
                if let (Ok(who), Some(swarm)) = (row.get(0), swarms.registered_at(row, 1)) {
                    scopes.entry(who).or_default().insert(swarm);
                }
                Ok(())
            },
        )?;
        let none = BTreeSet::new();
        let has = |who: &str| scopes.get(who).unwrap_or(&none);
        let mut held = BTreeSet::new();
        for (id, state) in &known {
            let Known::Live(who, operator) = state else {
                continue;
            };
            match operator {
                // At most one live operator has a Swarm.
                None => {
                    for swarm in has(id) {
                        if matches!(who, PrincipalRef::Operator(_)) && !held.insert(*swarm) {
                            self.damaged(Some(*swarm), "grant");
                        }
                    }
                }
                // Its drivers and observers have only Swarms that it has. Under one that
                // is gone they do not act at all.
                Some(operator) => {
                    let acts = matches!(
                        known.get(operator),
                        Some(Known::Live(PrincipalRef::Operator(_), None))
                    );
                    for swarm in has(id).difference(has(operator)).filter(|_| acts) {
                        self.damaged(Some(*swarm), "grant");
                    }
                }
            }
        }
        let mut attached: BTreeSet<(SwarmId, Option<String>)> = BTreeSet::new();
        let sql = "SELECT swarm_id, driver FROM driver_attachments NOT INDEXED";
        self.each(sql, |row| {
            let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
            attached.insert((swarm, row.get(1).ok()));
            Ok(())
        })?;
        // Every attachment raises `driver_epoch`.
        let mut never_attached = BTreeSet::new();
        let sql = "SELECT swarm_id FROM swarm_authority NOT INDEXED WHERE driver_epoch = 0";
        self.each(sql, |row| {
            never_attached.extend(swarms.registered_at(row, 0));
            Ok(())
        })?;
        for (swarm, driver) in &attached {
            // Revoking a driver deletes its attachments and its grants.
            let had = match driver.as_ref().and_then(|d| known.get(d).map(|k| (d, k))) {
                Some((d, Known::Live(PrincipalRef::Driver(_), _))) => has(d),
                Some((_, Known::Damaged)) => continue,
                _ => &none,
            };
            if had.contains(swarm) {
                continue;
            }
            self.damaged(Some(*swarm), "attachment");
            // The row may have been of any Swarm that its driver has and is not attached to,
            // if anybody ever attached to that one.
            for other in had {
                if !never_attached.contains(other) && !attached.contains(&(*other, driver.clone()))
                {
                    self.damaged(Some(*other), "attachment");
                }
            }
        }
        Ok(())
    }

    /// A passphrase that names nobody. If it could be the one of an operator that seems to
    /// have none, nobody knows who has to be asked for an approval, and nothing is served.
    fn passphrases_as_owned(&self, notes: &mut Vec<String>) -> Result<(), OpenError> {
        match crate::operator::nobodys_passphrase(&self.conn) {
            Ok((_, true)) => Err(OpenError::NobodysPassphrase),
            Ok((true, false)) => {
                notes.push(row_note("passphrase"));
                Ok(())
            }
            Ok((false, false)) => Ok(()),
            Err(e) => Err(OpenError::from(crate::codec::sql_err(&e))),
        }
    }

    /// The keys of `meta` and `counters`. A row under another key is a lost one: the
    /// kernel would take a new identity, or give numbers a second time.
    fn check_keys(&self, swarms: &Swarms) -> Result<(), OpenError> {
        let mut node = false;
        self.each("SELECT key, value FROM meta NOT INDEXED", |row| {
            node = readable::<String>(row, 0).is_some_and(|k| k == "node_id")
                && readable::<NodeId>(row, 1).is_some();
            if node {
                Ok(())
            } else {
                Err(OpenError::Corrupt)
            }
        })?;
        if !node && !swarms.registered.is_empty() && !self.before_identities {
            return Err(OpenError::Corrupt);
        }
        let mut last: BTreeMap<String, i64> = BTreeMap::new();
        self.each("SELECT name, value FROM counters NOT INDEXED", |row| {
            let name = row.get(0).map_err(|_| OpenError::Corrupt)?;
            let value = row.get(1).map_err(|_| OpenError::Corrupt)?;
            last.insert(name, value);
            Ok(())
        })?;
        for (name, table, column) in COUNTERS {
            // A number outside the protocol's range is damage of its own row.
            let sql = format!(
                "SELECT coalesce(max({column}), 0) FROM {table} NOT INDEXED
                 WHERE {column} BETWEEN 0 AND {MAX_NUMBER}"
            );
            let highest: i64 = self
                .conn
                .query_row(&sql, [], |r| r.get(0))
                .map_err(|e| open_err(&e))?;
            if last.remove(name).unwrap_or(0) < highest {
                return Err(OpenError::Corrupt);
            }
        }
        if last.is_empty() {
            Ok(())
        } else {
            Err(OpenError::Corrupt)
        }
    }

    fn each(
        &self,
        sql: &str,
        mut f: impl FnMut(&rusqlite::Row<'_>) -> Result<(), OpenError>,
    ) -> Result<(), OpenError> {
        let mut stmt = self.conn.prepare(sql).map_err(|e| open_err(&e))?;
        let mut rows = stmt.query([]).map_err(|e| open_err(&e))?;
        while let Some(row) = rows.next().map_err(|e| open_err(&e))? {
            f(row)?;
        }
        Ok(())
    }
}

/// A stored principal, as its row says without contradiction.
enum Known {
    /// With its operator, if it is none itself.
    Live(PrincipalRef, Option<String>),
    Revoked,
    /// Found, and not to be trusted.
    Damaged,
}

/// Every key of `counters`, with the column that holds the numbers it gave.
const COUNTERS: [(&str, &str, &str); 2] = [
    ("admission_order", "deliveries", "admission_order"),
    ("lease_order", "lanes", "position"),
];

/// The Swarms that the ledger has.
#[derive(Default)]
struct Swarms {
    registered: BTreeSet<SwarmId>,
    /// By table and key, the Swarm of each row of [`PARENTS`].
    parents: BTreeMap<&'static str, BTreeMap<String, SwarmId>>,
}

impl Swarms {
    /// The Swarm of a row of `table` whose owner column is `at`. None when the row does
    /// not say it readably, and when the ledger does not have that Swarm.
    fn of(&self, table: &Table, row: &rusqlite::Row<'_>, at: usize) -> Option<SwarmId> {
        match table.owner {
            Owner::None => None,
            Owner::Swarm(_) => self.registered_at(row, at),
            Owner::Through(_, parent) => {
                let key: String = row.get(at).ok()?;
                self.parents.get(parent)?.get(&key).copied()
            }
        }
    }

    fn registered_at(&self, row: &rusqlite::Row<'_>, at: usize) -> Option<SwarmId> {
        readable::<SwarmId>(row, at).filter(|s| self.registered.contains(s))
    }
}

impl Table {
    /// SQL for the owner column and the principal of a row `t`.
    fn columns(&self) -> (String, String) {
        let owner = match self.owner {
            Owner::None => "NULL".to_owned(),
            Owner::Swarm(column) | Owner::Through(column, _) => format!("t.{column}"),
        };
        let principal = match self.other {
            Other::Principal(column) => format!("t.{column}"),
            Other::Refuse | Other::Row => "NULL".to_owned(),
        };
        (owner, principal)
    }
}

fn principal_at(row: &rusqlite::Row<'_>, at: usize) -> Option<PrincipalRef> {
    parse_principal(&row.get::<_, String>(at).ok()?).ok()
}

fn principal_note(p: &PrincipalRef, table: &Table) -> String {
    format!(
        "{p}: a stored {} row is damaged; what rests on it is refused until it is repaired",
        table.kind
    )
}

fn row_note(kind: &str) -> String {
    format!("a stored {kind} row is damaged; it marks no swarm and is passed over")
}

/// Type, name, table and text of every object in a schema.
type SchemaText = BTreeSet<(String, String, String, Option<String>)>;

/// Everything the schema of `c` says, without the pages.
fn schema_text(c: &Connection) -> Result<SchemaText, OpenError> {
    let mut stmt = c
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema")
        .map_err(|e| open_err(&e))?;
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .map_err(|e| open_err(&e))?
        .collect::<Result<_, _>>()
        .map_err(|e| open_err(&e))
}

type Each<'a> = &'a mut dyn FnMut(&rusqlite::Row<'_>);

/// Gives every row of `sql` to `f`. Only a failed read is an error: what a row says, `f`
/// has to answer for, so that one damaged row never ends the check of the others.
fn table_rows(c: &rusqlite::Connection, sql: &str, f: Each<'_>) -> Result<(), StoreError> {
    let mut stmt = c.prepare(sql).map_err(|e| sql_err(&e))?;
    let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
    while let Some(row) = rows.next().map_err(|e| sql_err(&e))? {
        f(row);
    }
    Ok(())
}

fn open_err(e: &rusqlite::Error) -> OpenError {
    OpenError::from(sql_err(e))
}

/// Column `at` if it can be read; a value of another type or form counts as none. An ID has
/// only one spelling, so one that is read here is also found by its text.
fn readable<T: std::str::FromStr>(row: &rusqlite::Row<'_>, at: usize) -> Option<T> {
    row.get::<_, String>(at).ok()?.parse().ok()
}

fn table(name: &str) -> Result<&'static Table, OpenError> {
    TABLES
        .iter()
        .find(|t| t.name == name)
        .ok_or(OpenError::Corrupt)
}

fn columns(c: &Connection, table: &Table) -> Result<Vec<String>, OpenError> {
    let mut stmt = c
        .prepare("SELECT name FROM pragma_table_info(?1)")
        .map_err(|e| open_err(&e))?;
    stmt.query_map([table.name], |r| r.get(0))
        .map_err(|e| open_err(&e))?
        .collect::<Result<_, _>>()
        .map_err(|e| open_err(&e))
}

/// The columns of `table` that must have a value.
fn required(c: &Connection, table: &Table) -> Result<Vec<String>, OpenError> {
    let mut stmt = c
        .prepare("SELECT name FROM pragma_table_info(?1) WHERE \"notnull\"")
        .map_err(|e| open_err(&e))?;
    stmt.query_map([table.name], |r| r.get(0))
        .map_err(|e| open_err(&e))?
        .collect::<Result<_, _>>()
        .map_err(|e| open_err(&e))
}

/// The expressions of the `CHECK`s of `table`, from the schema in the ledger itself, so
/// that they are the ones SQLite evaluates.
fn checks(c: &Connection, table: &Table) -> Result<Vec<String>, OpenError> {
    let sql: Option<String> = c
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = ?1",
            [table.name],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| open_err(&e))?;
    Ok(check_expressions(&sql.unwrap_or_default()))
}

/// The text in the parentheses after each `CHECK`. Comments and quoted text do not
/// count. A text read wrongly here finds other rows than SQLite, and that is refused.
fn check_expressions(sql: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut depth = 0_u32;
    // The expression being read, with the depth of its parenthesis.
    let mut open: Option<(u32, String)> = None;
    let mut word = String::new();
    let mut after_check = false;
    let mut chars = sql.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '-' && chars.peek() == Some(&'-') {
            chars.by_ref().find(|c| *c == '\n');
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            word.push(ch);
            after_check = false;
        } else if !word.is_empty() {
            after_check = std::mem::take(&mut word).eq_ignore_ascii_case("CHECK");
        }
        if ch == '(' {
            depth = depth.saturating_add(1);
            if open.is_none() && after_check {
                open = Some((depth, String::new()));
                after_check = false;
                continue;
            }
        }
        if ch == ')' {
            if open.as_ref().is_some_and(|(at, _)| *at == depth) {
                found.extend(open.take().map(|(_, text)| text));
            }
            depth = depth.saturating_sub(1);
        }
        let mut text = open.as_mut().map(|(_, text)| text);
        if let Some(text) = &mut text {
            text.push(ch);
        }
        if ch == '\'' || ch == '"' {
            for quoted in chars.by_ref() {
                if let Some(text) = &mut text {
                    text.push(quoted);
                }
                if quoted == ch {
                    break;
                }
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        for sql in crate::schema::MIGRATIONS {
            c.execute_batch(sql).unwrap();
        }
        c
    }

    /// A word that is new in the protocol must not count as damage.
    #[test]
    fn the_words_are_those_of_the_protocol() {
        use serde_json::Value;
        let schema = include_str!("../../../protocol/schema/ext-paseo.json");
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
        let methods = swarm_kernel_proto::envelope::Method::ALL.map(|m| m.as_str());
        let offline = swarm_kernel_proto::ext_paseo::handback::DOWNGRADE_METHOD;
        let known: BTreeSet<&str> = methods.into_iter().chain([offline]).collect();
        assert_eq!(BTreeSet::from(METHODS), known);
    }

    /// A new table has to say whose its rows are, and every query built here is valid.
    #[test]
    fn every_table_says_whose_its_rows_are() {
        let c = schema();
        let sql = "SELECT name FROM sqlite_schema WHERE type = 'table'
                   AND name NOT LIKE 'sqlite_%' ORDER BY name";
        let mut stmt = c.prepare(sql).unwrap();
        let names = stmt.query_map([], |r| r.get(0)).unwrap();
        let names: Vec<String> = names.map(Result::unwrap).collect();
        let known: Vec<&str> = TABLES.iter().map(|t| t.name).collect();
        assert_eq!(names, known);
        for t in TABLES {
            let (owner, principal) = t.columns();
            c.prepare(&format!("SELECT {owner}, {principal} FROM {} AS t", t.name))
                .unwrap();
        }
        for w in WORDS {
            c.prepare(&format!("SELECT t.{} FROM {} AS t", w.column, w.table))
                .unwrap();
        }
    }

    /// Rows found with the `CHECK`s of the schema that are not as many as SQLite reported
    /// refuse the start: some damage would have no owner.
    #[cfg(unix)]
    #[test]
    fn a_wrong_number_of_broken_rows_refuses_the_start() {
        use std::os::unix::fs::DirBuilderExt as _;

        let dir = std::env::temp_dir().join(format!("sk-owners-{}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let faults = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
        let s = SqliteStore::open(&dir, faults).unwrap();
        s.conn
            .execute_batch(
                "PRAGMA ignore_check_constraints = ON;
                 INSERT INTO principals (principal_id, kind, epoch, revoked)
                 VALUES ('op_1A23456789ABCDEFGHJKMNPQRS', 'x', 0, 0),
                        ('op_2123456789ABCDEFGHJKMNPQRS', 'y', 0, 0)",
            )
            .unwrap();
        let principals = table("principals").unwrap();
        let broken = "t.kind IN ('x', 'y')";
        for (expected, found) in [(1, false), (2, true), (3, false)] {
            let mut notes = Vec::new();
            let owners = s.owners(principals, broken, expected, &Swarms::default(), &mut notes);
            assert_eq!(owners.is_ok(), found, "{expected}");
            assert_eq!(notes.len(), if found { 2 } else { 0 }, "{expected}");
            assert!(found || matches!(owners, Err(OpenError::Corrupt)));
        }
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Every `CHECK` of the schema is found, and SQLite can evaluate it.
    #[test]
    fn every_check_is_found() {
        let c = schema();
        let mut found = 0_i64;
        for t in TABLES {
            for check in checks(&c, t).unwrap() {
                found = found.checked_add(1).unwrap();
                let sql = format!("SELECT 1 FROM {} AS t WHERE ({check}) IS FALSE", t.name);
                c.prepare(&sql).unwrap_or_else(|e| panic!("{check}: {e}"));
            }
        }
        let sql = "SELECT sum((length(sql) - length(replace(sql, 'CHECK (', ''))) / 7)
                   FROM sqlite_schema WHERE type = 'table'";
        let written: i64 = c.query_row(sql, [], |r| r.get(0)).unwrap();
        assert_eq!(found, written);
        assert!(found > 15, "{found}");
    }

    #[test]
    fn a_check_is_read_past_quotes_comments_and_parentheses() {
        let sql = "CREATE TABLE x (a TEXT DEFAULT 'CHECK (no)', -- CHECK (nor this)
            b TEXT CHECK (b IN (')', '''', 'c') -- it's )
              OR b IS NULL), checks INTEGER, CONSTRAINT k CHECK(length(a) > (1)))";
        let found = check_expressions(sql);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[1], "length(a) > (1)");
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(sql).unwrap();
        for f in found {
            c.prepare(&format!("SELECT 1 FROM x WHERE {f}")).unwrap();
        }
    }

    /// An index that lost a row must not hide it from the check: every statement here names
    /// `NOT INDEXED` beside each table, except for those of SQLite itself.
    #[test]
    fn every_statement_reads_the_table() {
        let source = include_str!("start.rs");
        let (code, _) = source.split_once("#[cfg(test)]").unwrap();
        let code = code.lines().filter(|l| !l.trim_start().starts_with("//"));
        let code = code.collect::<Vec<_>>().join(" ");
        let mut found = 0_usize;
        for part in code.split("FROM ").skip(1) {
            let mut words = part.split_whitespace();
            let table = words.next().unwrap();
            if table.starts_with("sqlite_") || table.starts_with("pragma_") {
                continue;
            }
            let rest = words.collect::<Vec<_>>().join(" ");
            let rest = rest.strip_prefix("AS t ").unwrap_or(&rest);
            assert!(rest.starts_with("NOT INDEXED"), "{table} {rest:.40}");
            found = found.checked_add(1).unwrap();
        }
        assert!(found >= 10, "{found}");
    }

    /// Sound ledgers of every schema version start, with rows in the tables that the check
    /// compares, and so does one that no kernel has served yet.
    #[cfg(unix)]
    #[test]
    fn every_sound_ledger_starts() {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        use swarm_kernel_core::traits::{NoFaults, PrincipalStore as _};

        const SWARM: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";
        const NODE: &str = "node_2123456789ABCDEFGHJKMNPQRS";
        let faults = || std::sync::Arc::new(NoFaults);
        let policy = r#"{"format":1,"members":[]}"#;
        for (n, version) in (1..=crate::schema::MIGRATIONS.len())
            .chain([1000])
            .enumerate()
        {
            let dir = std::env::temp_dir().join(format!("sk-sound-{}-{n}", std::process::id()));
            std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let empty = version == 1000;
            let version = version.min(crate::schema::MIGRATIONS.len());
            let file = dir.join(crate::DB_FILE);
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&file)
                .unwrap();
            let c = Connection::open(&file).unwrap();
            for sql in crate::schema::MIGRATIONS.iter().take(version) {
                c.execute_batch(sql).unwrap();
            }
            c.execute_batch(&format!("PRAGMA user_version = {version}"))
                .unwrap();
            if empty {
                // `principal create` before the first `serve`: no identity yet.
                c.execute_batch(
                    "INSERT INTO principals (principal_id, kind, epoch, token_hash, revoked)
                     VALUES ('op_2123456789ABCDEFGHJKMNPQRS', 'operator', 1, zeroblob(32), 0)",
                )
                .unwrap();
            } else {
                c.execute_batch(&format!(
                    "INSERT INTO swarms VALUES ('{SWARM}', 'p', 'l', 't');
                     INSERT INTO policies (swarm_id, revision, digest, policy_digest, policy,
                         committed_at)
                       VALUES ('{SWARM}', 1, 'd', '{}', CAST('{policy}' AS BLOB), 1);
                     INSERT INTO messages VALUES ('{SWARM}', '{NODE}', 1, 'dlv_2123456789ABCDEFGHJKMNPQRS',
                         1, x'00');
                     INSERT INTO deliveries (delivery_id, swarm, node, seq, sender, recipient,
                         state, outcome_unknown, lease_epoch, lease_open, holder_idempotent,
                         expires_at, admission_order)
                       VALUES ('dlv_2123456789ABCDEFGHJKMNPQRS', '{SWARM}', '{NODE}', 1, 'a', 'b', 'queued', 0, 0, 0, 0, 9, 3);
                     INSERT INTO lanes VALUES ('{SWARM}', 'b', 'a', 2);
                     INSERT INTO counters VALUES ('admission_order', 3), ('lease_order', 2);
                     INSERT INTO seqs VALUES ('{SWARM}', '{NODE}', 1);",
                    policy_digest(policy.as_bytes())
                ))
                .unwrap();
                if version >= crate::schema::USED_MEMBERS as usize {
                    let used = "INSERT INTO used_members VALUES (?1, 'a'), (?1, 'b')";
                    c.execute(used, [SWARM]).unwrap();
                }
                // Schema 1 has no place for the identity of the kernel.
                if version > 1 {
                    c.execute("INSERT INTO meta VALUES ('node_id', ?1)", [NODE])
                        .unwrap();
                }
            }
            drop(c);
            let mut s = SqliteStore::open_to_serve(&dir, faults()).unwrap();
            assert_eq!(s.take_start_notes(), Vec::<String>::new(), "{version}");
            assert!(s.damage.borrow().is_empty(), "{version}");
            let node = s.node_id(NodeId::from_u128(7)).unwrap();
            assert_eq!(node.to_string() == NODE, version > 1 && !empty, "{version}");
            drop(s);
            // Not only the start that upgrades.
            let mut s = SqliteStore::open_to_serve(&dir, faults()).unwrap();
            assert_eq!(s.node_id(NodeId::from_u128(8)).unwrap(), node);
            drop(s);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// A home with a ledger of schema `version`, and what `fill` puts into it.
    #[cfg(unix)]
    fn ledger_at(name: &str, version: usize, fill: &str) -> std::path::PathBuf {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        let dir = std::env::temp_dir().join(format!("sk-{name}-{}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let file = dir.join(crate::DB_FILE);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)
            .unwrap();
        let c = Connection::open(&file).unwrap();
        for sql in crate::schema::MIGRATIONS.iter().take(version) {
            c.execute_batch(sql).unwrap();
        }
        c.execute_batch(&format!("PRAGMA user_version = {version}; {fill}"))
            .unwrap();
        dir
    }

    #[cfg(unix)]
    fn serve(dir: &std::path::Path) -> Result<SqliteStore, OpenError> {
        let faults = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
        SqliteStore::open_to_serve(dir, faults)
    }

    /// A migration carries no broken value on, whether the check of the older schema finds
    /// it or only the migration does. The refusal says why.
    #[cfg(unix)]
    #[test]
    fn a_damaged_ledger_is_not_upgraded() {
        let broken = "PRAGMA ignore_check_constraints = ON;
                      INSERT INTO principals (principal_id, kind, epoch, revoked)
                      VALUES ('op_2123456789ABCDEFGHJKMNPQRS', 'x', 1, 0)";
        // The rules of this table are gone, so nothing says that its row breaks one.
        let hidden = "DROP TABLE member_launch;
                      CREATE TABLE member_launch (swarm_id, member_id, generation, launch_digest,
                          prompt_digest);
                      INSERT INTO member_launch VALUES ('s', 'm', 'x', x'00', x'00')";
        for (name, version, fill) in [("up-broken", 18, broken), ("up-hidden", 14, hidden)] {
            let dir = ledger_at(name, version, fill);
            let e = serve(&dir).unwrap_err();
            let version = u32::try_from(version).unwrap();
            assert_eq!(e, OpenError::DamagedUpgrade(version));
            assert!(e.to_string().contains("the ledger is damaged"), "{e}");
            let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
            let now: u32 = c
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(now, version, "{name}");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// A passphrase whose owner cannot be told is not "no passphrase": the operator would act
    /// without an approval and could set another one (SPEC §15.11, defect F of #970).
    #[cfg(unix)]
    #[test]
    fn a_passphrase_of_nobody_is_not_no_passphrase() {
        use swarm_kernel_core::operator::OperatorStore as _;
        const A: &str = "op_2123456789ABCDEFGHJKMNPQRS";
        const B: &str = "op_3123456789ABCDEFGHJKMNPQRS";
        const DRIVER: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
        let passphrase =
            |of: &str| format!("INSERT INTO operator_passphrase VALUES ({of}, 'p', 'r', 1, 1, 1);");
        let principals = format!(
            "PRAGMA foreign_keys = OFF;
             INSERT INTO principals (principal_id, kind, epoch, token_hash, revoked)
             VALUES ('{A}', 'operator', 1, zeroblob(32), 0), ('{B}', 'operator', 1, NULL, 1);
             INSERT INTO principals (principal_id, kind, operator, epoch, token_hash, revoked)
             VALUES ('{DRIVER}', 'driver', '{A}', 1, randomblob(32), 0);"
        );
        let other = |of: &str| {
            format!("PRAGMA foreign_keys = OFF; UPDATE operator_passphrase SET principal_id = {of}")
        };
        let has = |s: &SqliteStore| s.has_passphrase(&A.parse().unwrap());
        let version = crate::schema::MIGRATIONS.len();
        let mine = format!("'{A}'");
        let nobody = [
            "''",
            "'x y'",
            "CAST(x'ff' AS TEXT)",
            "'op_9'",
            &format!("'{B}'"),
            &format!("'{DRIVER}'"),
        ];
        for (n, of) in nobody.into_iter().enumerate() {
            let fill = principals.clone() + &passphrase(&mine);
            let dir = ledger_at(&format!("phrase-{n}"), version, &fill);
            let store = serve(&dir).unwrap();
            assert_eq!(has(&store), Ok(true));
            // While the kernel runs, and at the next start.
            store.conn.execute_batch(&other(of)).unwrap();
            assert_eq!(has(&store), Err(StoreError::corrupt()), "{of}");
            assert!(store.passphrase(&A.parse().unwrap()).is_err(), "{of}");
            drop(store);
            assert_eq!(
                serve(&dir).unwrap_err(),
                OpenError::NobodysPassphrase,
                "{of}"
            );
            std::fs::remove_dir_all(&dir).unwrap();

            // It is of nobody who acts when the operator has its own.
            let fill = principals.clone() + &passphrase(&mine) + &passphrase(of);
            let dir = ledger_at(&format!("phrases-{n}"), version, &fill);
            let mut store = serve(&dir).unwrap();
            assert_eq!(has(&store), Ok(true));
            assert_eq!(store.take_start_notes(), [row_note("passphrase")], "{of}");
            std::fs::remove_dir_all(dir).unwrap();
        }
        // An operator whose own row is damaged does not log in, and its passphrase stays its
        // own: the damage stops no other operator, who has none.
        let damaged = principals.clone()
            + &passphrase(&mine)
            + "PRAGMA ignore_check_constraints = ON;"
            + &format!("UPDATE principals SET kind = 'x' WHERE principal_id = '{A}';")
            + "INSERT INTO principals (principal_id, kind, epoch, token_hash, revoked)
               VALUES ('op_4123456789ABCDEFGHJKMNPQRS', 'operator', 1, randomblob(32), 0)";
        let dir = ledger_at("phrase-kind", version, &damaged);
        let store = serve(&dir).unwrap();
        let other = "op_4123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        assert_eq!(store.has_passphrase(&other), Ok(false));
        std::fs::remove_dir_all(dir).unwrap();
        let dir = ledger_at("phrase-none", version, &principals);
        assert_eq!(has(&serve(&dir).unwrap()), Ok(false));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// An approval of an older kernel does not say what the human was shown, so it counts for
    /// nothing after the upgrade. A new one for an operation always says it.
    #[cfg(unix)]
    #[test]
    fn an_upgrade_keeps_no_approval() {
        let grant = "INSERT INTO operator_grants (grant_id, principal_id, node_id, instance_id,
                         kind, method, request_digest, issued_at, expires_at)
                     VALUES (zeroblob(32), 'op', 'n', 'i', 'operation', 'policy.commit',
                         zeroblob(32), 1, 2)";
        let dir = ledger_at("grants", 18, grant);
        let store = serve(&dir).unwrap();
        let left: i64 = store
            .conn
            .query_row("SELECT count(*) FROM operator_grants", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0);
        let refused = store.conn.execute_batch(grant).unwrap_err().to_string();
        assert!(refused.contains("facts_digest"), "{refused}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Every start deletes all approvals, also one that does not say whose kernel it is of.
    #[cfg(unix)]
    #[test]
    fn a_start_deletes_an_approval_of_no_instance() {
        use swarm_kernel_core::operator::OperatorStore as _;
        let dir = ledger_at("purge", crate::schema::MIGRATIONS.len(), "");
        let mut store = serve(&dir).unwrap();
        let sql = "PRAGMA writable_schema = ON;
             UPDATE sqlite_schema SET sql = replace(sql, 'instance_id TEXT NOT NULL', 'instance_id TEXT')
                 WHERE name = 'operator_grants';
             PRAGMA schema_version = 999;";
        store.conn.execute_batch(sql).unwrap();
        let grant = "INSERT INTO operator_grants (grant_id, principal_id, node_id, instance_id,
                         kind, method, issued_at, expires_at)
                     VALUES (zeroblob(32), 'op', 'n', NULL, 'read', 'paseo.shadow.report', 1, 2)";
        store.conn.execute_batch(grant).unwrap();
        let instance = "inst_2123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        assert_eq!(
            store.purge_grants(instance, swarm_kernel_core::traits::WallMs(1)),
            Ok(1)
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// What an older kernel left out is written out by the upgrade and reads as before.
    #[cfg(unix)]
    #[test]
    fn an_upgrade_writes_out_that_there_is_no_list() {
        use swarm_kernel_core::credential::CredentialStore as _;
        use swarm_kernel_core::lineage::LifecycleStore as _;
        const S: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";
        const N: &str = "node_2123456789ABCDEFGHJKMNPQRS";
        const OP: &str = "op_2123456789ABCDEFGHJKMNPQRS";
        let mut fill = format!(
            "INSERT INTO swarms VALUES ('{S}', 'p', 'l', 't');
             INSERT INTO meta VALUES ('node_id', '{N}');"
        );
        let list = "CAST('[]' AS BLOB)";
        for (n, stored) in [(1, "NULL"), (2, list)] {
            fill += &format!(
                "INSERT INTO lineage VALUES ('{S}', 'gen{n}', 1, 'lead', 'p', {stored}, 1,
                     'active', '{N}', 1, 1, 1, NULL, NULL, NULL);
                 INSERT INTO credentials VALUES ('cred_{n}123456789ABCDEFGHJKMNPQRS', '{S}', 'm',
                     'sess_2123456789ABCDEFGHJKMNPQRS', 1, {stored}, '{OP}', 1000, 2000,
                     randomblob(32), 'live', NULL, NULL);"
            );
        }
        fill +=
            &format!("INSERT INTO spawn_history VALUES ('{S}', 'gen1', 1), ('{S}', 'gone', 1);");
        let dir = ledger_at("up-lists", 18, &fill);
        let mut s = serve(&dir).unwrap();
        assert_eq!(s.take_start_notes(), Vec::<String>::new());
        assert!(s.damage.borrow().is_empty());
        for (n, list) in [(1, None), (2, Some(b"[]".to_vec()))] {
            let id = format!("cred_{n}123456789ABCDEFGHJKMNPQRS")
                .parse()
                .unwrap();
            assert_eq!(s.credential(&id).unwrap().unwrap().ceiling, list);
            let member = format!("gen{n}").parse().unwrap();
            let m = s.latest_lineage(&S.parse().unwrap(), &member).unwrap();
            assert_eq!(m.unwrap().grants_json, list);
        }
        // An earlier kernel removed `gone`, and not the record of its spawn.
        let history: String = s
            .conn
            .query_row(
                "SELECT group_concat(member_id) FROM spawn_history",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(history, "gen1");
        for sql in [
            "UPDATE credentials SET ceiling = NULL",
            "UPDATE lineage SET grants = NULL",
        ] {
            assert!(s.conn.execute(sql, []).is_err(), "{sql}");
        }
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A start needs the schema that the migrations make. The offline commands compare
    /// nothing.
    #[cfg(unix)]
    #[test]
    fn another_schema_refuses_the_start() {
        for (n, change) in [
            "DROP INDEX lineage_live",
            "DROP TRIGGER audit_no_delete",
            "CREATE TRIGGER t AFTER DELETE ON grants BEGIN DELETE FROM swarms; END",
            "CREATE TABLE t (x)",
            "PRAGMA writable_schema = ON; UPDATE sqlite_schema
                 SET sql = replace(sql, 'epoch >= 1', 'epoch >= 0') WHERE name = 'credentials'",
        ]
        .into_iter()
        .enumerate()
        {
            let version = crate::schema::MIGRATIONS.len();
            let dir = ledger_at(&format!("schema-{n}"), version, change);
            assert_eq!(serve(&dir).unwrap_err(), OpenError::OtherSchema, "{change}");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// An operation under a broken key is found by no repeat, so the log says that there
    /// is one. It marks nothing.
    #[cfg(unix)]
    #[test]
    fn a_broken_key_of_an_operation_gets_one_line() {
        let rows = |keys: &[(&str, &str)]| -> String {
            let row = |(n, (who, method)): (usize, &(&str, &str))| {
                format!(
                    "INSERT INTO operations (principal, method, operation_id, params_digest,
                         result, at) VALUES ('{who}', '{method}', 'o{n}', x'00', x'00', 1);"
                )
            };
            keys.iter().enumerate().map(row).collect()
        };
        let op = "op_2123456789ABCDEFGHJKMNPQRS";
        for (n, (keys, lines)) in [
            (vec![(op, "policy.commit"), (op, "swarm.downgrade")], 0),
            (vec![(op, "policy.commix")], 1),
            (vec![("op_2", "policy.commit")], 1),
            (vec![(op, "x"), ("", "policy.commit")], 1),
        ]
        .into_iter()
        .enumerate()
        {
            let version = crate::schema::MIGRATIONS.len();
            let dir = ledger_at(&format!("operation-{n}"), version, &rows(&keys));
            let mut s = serve(&dir).unwrap();
            let notes = s.take_start_notes();
            assert_eq!(notes.len(), lines, "{notes:?}");
            assert!(
                notes
                    .iter()
                    .all(|l| l.starts_with("a stored operation row is damaged"))
            );
            assert!(s.damage.borrow().is_empty());
            drop(s);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    const S: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_2123456789ABCDEFGHJKMNPQRS";

    /// Statements for a ledger with one Swarm, whose policy has `lead`.
    fn one_swarm() -> String {
        let policy = r#"{"format":1,"members":[{"member_id":"lead"}]}"#;
        format!(
            "INSERT INTO swarms VALUES ('{S}', 'p', 'l', 't');
             INSERT INTO meta VALUES ('node_id', '{NODE}');
             INSERT INTO counters VALUES ('admission_order', 9), ('lease_order', 9);
             INSERT INTO policies (swarm_id, revision, digest, policy_digest, policy, committed_at)
               VALUES ('{S}', 1, 'd', '{}', CAST('{policy}' AS BLOB), 1);",
            policy_digest(policy.as_bytes())
        )
    }

    fn delivery(sender: &str, recipient: &str, state: &str) -> String {
        let over = if terminal_states().contains(state) {
            "2"
        } else {
            "NULL"
        };
        format!(
            "INSERT INTO messages VALUES ('{S}', '{NODE}', 1, 'dlv_2123456789ABCDEFGHJKMNPQRS', 1,
                 x'00');
             INSERT INTO seqs VALUES ('{S}', '{NODE}', 1);
             INSERT INTO deliveries (delivery_id, swarm, node, seq, sender, recipient, state,
                 outcome_unknown, lease_epoch, lease_open, holder_idempotent, expires_at,
                 admission_order, terminal_at)
               VALUES ('dlv_2123456789ABCDEFGHJKMNPQRS', '{S}', '{NODE}', 1, '{sender}',
                 '{recipient}', '{state}', 0, 0, 0, 0, 9, 3, {over});"
        )
    }

    fn generated(name: &str, parent: &str, state: &str) -> String {
        let over = if state == "terminated" {
            "2, 'removed', 'x'"
        } else {
            "NULL, NULL, NULL"
        };
        format!(
            "INSERT INTO lineage VALUES ('{S}', '{name}', 1, '{parent}', 'p', NULL, 1, '{state}',
                 '{NODE}', 1, 1, 1, {over});"
        )
    }

    fn proposal(name: &str, parent: &str, state: &str) -> String {
        let over = if state == "pending" {
            "NULL, NULL"
        } else {
            "2, 'op_2123456789ABCDEFGHJKMNPQRS'"
        };
        format!(
            "INSERT INTO proposals VALUES ('prop_2123456789ABCDEFGHJKMNPQRS', '{S}', '{parent}',
                 '{name}', 'p', CAST('null' AS BLOB), 1, zeroblob(32), zeroblob(32), zeroblob(32),
                 'r', 'count', zeroblob(32), '{state}', 0, {}, {over}, NULL, NULL);",
            PROPOSAL_LIFETIME_MS
        )
    }

    fn used_in(dir: &std::path::Path) -> String {
        let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
        let sql = "SELECT group_concat(member_id) FROM (SELECT member_id FROM used_members
                   ORDER BY member_id)";
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// The upgrade collects every name that some record still has, whatever became of its
    /// member, and among them the spawns whose member is gone, before it deletes their
    /// records. Each record here is the only one with its name;
    /// a policy replaces the one before, so whoever only that one had is not known. Only proposed is not used.
    #[cfg(unix)]
    #[test]
    fn an_upgrade_collects_every_used_id() {
        let intent = format!(
            "INSERT INTO intents (intent_id, swarm_id, seq, kind, member_id, generation, origin,
                 depends_on, replay_key, state, lease_epoch, outcome_unknown, issued_at,
                 expires_at, settled_at, exempt)
               VALUES ('intent_2123456789ABCDEFGHJKMNPQRS', '{S}', 1, 'create', 'kid', 1, 'commit',
                 '[]', 'r', 'cancelled', 0, 0, 1, 9, 2, 0);"
        );
        let session = format!(
            "INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, binding, ended_at,
                 end_reason)
               VALUES ('sess_2123456789ABCDEFGHJKMNPQRS', '{S}', 'kid', 1,
                 'drv_2123456789ABCDEFGHJKMNPQRS', x'00', 2, 'archived');"
        );
        for (name, fill, used) in [
            ("policy", String::new(), "lead"),
            (
                "lineage",
                generated("kid", "lead", "terminated"),
                "kid,lead",
            ),
            (
                "parent",
                generated("kid", "old", "terminated"),
                "kid,lead,old",
            ),
            ("proposer", proposal("wish", "old", "rejected"), "lead,old"),
            (
                "history",
                format!("INSERT INTO spawn_history VALUES ('{S}', 'kid', 1);"),
                "kid,lead",
            ),
            ("intent", intent, "kid,lead"),
            ("session", session, "kid,lead"),
            ("sender", delivery("kid", "lead", "failed"), "kid,lead"),
            ("recipient", delivery("lead", "kid", "failed"), "kid,lead"),
            (
                "lane",
                format!("INSERT INTO lanes VALUES ('{S}', 'to', 'from', 1);"),
                "from,lead,to",
            ),
        ] {
            let dir = ledger_at(&format!("used-{name}"), 18, &(one_swarm() + &fill));
            // Not the start that serves, which would add a name too.
            let faults = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
            drop(SqliteStore::open(&dir, faults).unwrap());
            assert_eq!(used_in(&dir), used, "{name}");
            let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
            let orphans: i64 = c
                .query_row("SELECT count(*) FROM spawn_history", [], |r| r.get(0))
                .unwrap();
            assert_eq!(orphans, 0, "{name}");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// An `intents` row of an earlier kernel for one that is over.
    fn launched(seq: u32, member: &str, generation: &str, kind: &str, state: &str) -> String {
        format!(
            "INSERT INTO intents (intent_id, swarm_id, seq, kind, member_id, generation, origin,
                 depends_on, replay_key, state, lease_epoch, outcome_unknown, issued_at,
                 expires_at, settled_at, exempt, launch_digest, prompt_digest, binding_kind)
               VALUES ('int_{seq}123456789ABCDEFGHJKMNPQRS', '{S}', {seq}, '{kind}', '{member}',
                 {generation}, 'apply', '', 'r{seq}', '{state}', 0, 0, 1, 9, 2, 0,
                 zeroblob(32), zeroblob(32), 'paseo');"
        )
    }

    /// The launches of `kid` for these generations.
    fn launches(of: &[u32]) -> String {
        let one = |g: &u32| {
            format!(
                "INSERT INTO member_launch VALUES ('{S}', 'kid', {g}, zeroblob(32),
                     zeroblob(32), 'paseo');"
            )
        };
        of.iter().map(one).collect()
    }

    fn launches_left(s: &SqliteStore) -> String {
        let sql = "SELECT group_concat(generation) FROM (SELECT generation FROM member_launch
                   ORDER BY generation)";
        s.conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// Of the launches that an older kernel kept for each generation of a member, the first
    /// start that serves the Swarm keeps the one that the newest `done` `create` or `reset`
    /// names. The ledger passes the check of the start.
    #[cfg(unix)]
    #[test]
    fn an_upgrade_keeps_the_launch_of_the_last_bind() {
        let intent = launched;
        for (n, (stored, intents, kept)) in [
            (
                &[0, 1][..],
                intent(1, "kid", "1", "create", "done")
                    + &intent(2, "kid", "NULL", "reset", "done"),
                "0",
            ),
            (
                &[0, 1],
                intent(1, "kid", "NULL", "create", "done")
                    + &intent(2, "kid", "1", "create", "done"),
                "1",
            ),
            // Nothing says which was the last.
            (&[0, 1], String::new(), "0,1"),
            (
                &[0, 1],
                intent(1, "kid", "1", "create", "failed")
                    + &intent(2, "other", "1", "create", "done"),
                "0,1",
            ),
            (&[0, 1], intent(1, "kid", "2", "create", "done"), "0,1"),
            (&[1], intent(1, "kid", "1", "create", "done"), "1"),
        ]
        .into_iter()
        .enumerate()
        {
            let fill = one_swarm() + &launches(stored) + &intents;
            let dir = ledger_at(&format!("launch-{n}"), 18, &fill);
            let s = serve(&dir).unwrap();
            assert!(s.damage.borrow().is_empty(), "{n}: {:?}", s.damage.borrow());
            assert_eq!(launches_left(&s), kept, "{n}");
            drop(s);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    fn change(dir: &std::path::Path, sql: &str) {
        let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
        c.execute_batch("PRAGMA ignore_check_constraints = ON")
            .unwrap();
        assert_eq!(c.execute(sql, []).unwrap(), 1, "{sql}");
    }

    /// While the newest intent of a member cannot be read, the older one does not speak for
    /// it: both launches stay, and the start after the repair keeps the right one.
    #[cfg(unix)]
    #[test]
    fn a_damaged_intent_keeps_the_launches_until_its_repair() {
        for (n, (column, broken)) in [
            ("state", "'x'"),
            ("kind", "'x'"),
            ("member_id", "''"),
            ("generation", "-1"),
            ("seq", "-1"),
        ]
        .into_iter()
        .enumerate()
        {
            let sound = [
                ("state", "'done'"),
                ("kind", "'reset'"),
                ("member_id", "'kid'"),
                ("generation", "NULL"),
                ("seq", "2"),
            ][n];
            let fill = one_swarm()
                + &launches(&[0, 1])
                + &launched(1, "kid", "1", "create", "done")
                + &launched(2, "kid", "NULL", "reset", "done");
            let dir = ledger_at(&format!("launch-damaged-{n}"), 18, &fill);
            let set = |value: &str| {
                let row = "intent_id = 'int_2123456789ABCDEFGHJKMNPQRS'";
                change(
                    &dir,
                    &format!("UPDATE intents SET {column} = {value} WHERE {row}"),
                );
            };
            assert_eq!(sound.0, column);
            set(broken);
            for _ in 0..2 {
                let s = serve(&dir).unwrap();
                assert!(!s.damage.borrow().is_empty(), "{column}: not marked");
                assert_eq!(launches_left(&s), "0,1", "{column}");
            }
            set(sound.1);
            let s = serve(&dir).unwrap();
            assert!(
                s.damage.borrow().is_empty(),
                "{column}: {:?}",
                s.damage.borrow()
            );
            assert_eq!(launches_left(&s), "0", "{column}");
            drop(s);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// The upgrade removes the record of a spawn only when its member is gone, not when the
    /// name in either of the two rows cannot be read. After the repair the spawn counts for
    /// the rate again.
    #[cfg(unix)]
    #[test]
    fn a_damaged_name_keeps_the_record_of_the_spawn() {
        for (n, table) in ["lineage", "spawn_history"].into_iter().enumerate() {
            for broken in ["", "no name"] {
                let fill = one_swarm()
                    + &generated("kid", "lead", "terminated")
                    + &format!("INSERT INTO spawn_history VALUES ('{S}', 'kid', 1);");
                let dir = ledger_at(&format!("spawn-{n}-{}", broken.len()), 18, &fill);
                change(&dir, &format!("UPDATE {table} SET member_id = '{broken}'"));
                let s = serve(&dir).unwrap();
                assert!(
                    !s.damage.borrow().is_empty(),
                    "{table} {broken:?}: not marked"
                );
                drop(s);
                change(&dir, &format!("UPDATE {table} SET member_id = 'kid'"));
                let s = serve(&dir).unwrap();
                assert!(
                    s.damage.borrow().is_empty(),
                    "{table}: {:?}",
                    s.damage.borrow()
                );
                let sql = "SELECT count(*) FROM spawn_history WHERE member_id = 'kid'";
                let kept: i64 = s.conn.query_row(sql, [], |r| r.get(0)).unwrap();
                assert_eq!(kept, 1, "{table} {broken:?}");
                drop(s);
                std::fs::remove_dir_all(dir).unwrap();
            }
        }
    }

    /// The upgrade waits for the repair of a name in a row that is not over, and says where it
    /// is. A row that is over does not stop it, and a start after its repair adds the name.
    #[cfg(unix)]
    #[test]
    fn an_upgrade_needs_the_names_in_open_rows() {
        for (n, (table, column, open, over)) in [
            (
                "deliveries",
                "sender",
                delivery("no name", "lead", "queued"),
                delivery("no name", "lead", "failed"),
            ),
            (
                "deliveries",
                "recipient",
                delivery("lead", "no name", "uncertain"),
                delivery("lead", "no name", "expired"),
            ),
            (
                "proposals",
                "parent_member_id",
                proposal("wish", "no name", "pending"),
                proposal("wish", "no name", "rejected"),
            ),
            (
                "lineage",
                "parent_member_id",
                generated("kid", "no name", "active"),
                generated("kid", "no name", "terminated"),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let repair = |dir: &std::path::Path| {
                let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
                let sql = format!("UPDATE {table} SET {column} = 'late'");
                assert_eq!(c.execute(&sql, []).unwrap(), 1);
            };
            let dir = ledger_at(&format!("names-open-{n}"), 18, &(one_swarm() + &open));
            let e = serve(&dir).unwrap_err();
            let text = e.to_string();
            assert!(
                matches!(
                    e,
                    OpenError::DamagedName {
                        version: 18,
                        row: 1,
                        ..
                    }
                ),
                "{e:?}"
            );
            for part in [table, "rowid 1,", S, "schema version 18"] {
                assert!(text.contains(part), "{part}: {text}");
            }
            assert!(!text.contains("no name"), "{text}");
            let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
            let now: u32 = c
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(now, 18);
            drop(c);
            repair(&dir);
            let s = serve(&dir).unwrap();
            assert!(s.damage.borrow().is_empty(), "{table}");
            drop(s);
            assert!(used_in(&dir).contains("late"), "{table}");
            std::fs::remove_dir_all(dir).unwrap();

            let dir = ledger_at(&format!("names-over-{n}"), 18, &(one_swarm() + &over));
            drop(serve(&dir).unwrap());
            assert!(!used_in(&dir).contains("late"), "{table}");
            repair(&dir);
            let s = serve(&dir).unwrap();
            assert!(s.damage.borrow().is_empty(), "{table}");
            drop(s);
            assert!(used_in(&dir).contains("late"), "{table}");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// A name in an open row that the Swarm never used marks it. The start does not record the
    /// name first, neither this one nor the next.
    #[cfg(unix)]
    #[test]
    fn a_name_that_nobody_had_is_damage() {
        for (n, (table, column, open)) in [
            ("deliveries", "sender", delivery("lead", "lead", "queued")),
            (
                "deliveries",
                "recipient",
                delivery("lead", "lead", "dispatching"),
            ),
            (
                "proposals",
                "parent_member_id",
                proposal("wish", "lead", "pending"),
            ),
            (
                "lineage",
                "parent_member_id",
                generated("kid", "lead", "active"),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let dir = ledger_at(&format!("nobody-{n}"), 18, &(one_swarm() + &open));
            let marked = || {
                let marked = serve(&dir).unwrap().damage.into_inner();
                !marked.is_empty()
            };
            assert!(!marked(), "{table}");
            let before = used_in(&dir);
            let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
            let set = |name: &str| {
                let sql = format!("UPDATE {table} SET {column} = '{name}'");
                assert_eq!(c.execute(&sql, []).unwrap(), 1);
            };
            set("zed");
            assert!(marked() && marked(), "{table} {column}");
            assert_eq!(used_in(&dir), before);
            set("lead");
            assert!(!marked(), "{table} {column}");
            drop(c);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}
