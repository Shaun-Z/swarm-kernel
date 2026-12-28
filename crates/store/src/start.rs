//! What a kernel that starts to serve does about broken values (SPEC §15.11).
//!
//! `PRAGMA quick_check` refuses the whole file for one value that breaks a `CHECK` or a
//! `NOT NULL`. Such a value stops only what rests on its row, so this finds the rows and
//! whose they are. Everything else the check reports, and every broken value whose
//! owner stays unknown, still refuses the start. The offline commands do not come here:
//! they refuse a ledger that fails the check.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use rusqlite::{Connection, OptionalExtension};
use swarm_kernel_core::asked::{self, AskedBy, Used};
use swarm_kernel_core::authority::Authority;
use swarm_kernel_core::availability::EXPIRY_MAX_MS;
use swarm_kernel_core::credential::TTL_MAX_MS;
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::ids::{MemberId, NodeId, SwarmId};
use swarm_kernel_core::lineage::{IntentState, LineageState, PROPOSAL_LIFETIME_MS, ProposalState};
use swarm_kernel_core::traits::{
    AdmittedOnce, Damage, Epochs, OpenRows, PrincipalRef, StoreError, Whose, policy_digest,
};

use crate::codec::{MAX_NUMBER, NO_POOL, Row, sql_err};
use crate::damage::Of;
use crate::ext_paseo::start::{
    EXT_BROUGHT, EXT_DECODED, EXT_METHODS, EXT_PARENTS, EXT_TABLES, EXT_WORDS, ext_contradictions,
    unexplained,
};
use crate::{OpenError, SqliteStore, live, parse_principal};

/// Whose the rows of a table are, and what rests on them.
pub(crate) struct Table {
    name: &'static str,
    /// A row, as the log names it.
    kind: &'static str,
    owner: Owner,
    /// What a broken row without a readable Swarm means.
    other: Other,
}

/// How a row names its Swarm.
#[derive(Clone, Copy)]
pub(crate) enum Owner {
    /// It names none.
    None,
    /// In this column.
    Swarm(&'static str),
    /// Through the row of the table (second) with the same key in this column (first).
    Through(&'static str, &'static str),
}

#[derive(Clone, Copy)]
pub(crate) enum Other {
    /// Nobody knows what rests on it.
    Refuse,
    /// One principal, in this column.
    Principal(&'static str),
    /// Only what reads the row itself, which is then refused or passes it over.
    Row,
}

pub(crate) const fn of_swarm(name: &'static str, kind: &'static str, owner: Owner) -> Table {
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

pub(crate) const SWARM_ID: Owner = Owner::Swarm("swarm_id");
const SWARM: Owner = Owner::Swarm("swarm");

/// Every table of the kernel.
const TABLES: &[Table] = &[
    of("audit", "audit", Other::Row),
    of_swarm("availability", "availability", SWARM_ID),
    of("counters", "counter", Other::Refuse),
    of_swarm("credentials", "credential", SWARM_ID),
    of_swarm("deliveries", "delivery", SWARM),
    Table {
        name: "grants",
        kind: "grant",
        owner: SWARM_ID,
        other: Other::Principal("principal"),
    },
    of_swarm("idempotency", "idempotency", SWARM),
    of_swarm("intents", "intent", SWARM_ID),
    of_swarm("lanes", "lane", SWARM),
    of_swarm("lineage", "lineage member", SWARM_ID),
    of_swarm("member_launch", "launch", SWARM_ID),
    of_swarm("messages", "message", SWARM),
    of("meta", "meta", Other::Refuse),
    of("operations", "operation", Other::Row),
    // An approval counts only for the kernel that it was given to, and every start deletes the
    // earlier ones. So a damaged one stops no Swarm, whatever Swarm it names.
    of("operator_grants", "approval", Other::Row),
    of("operator_passphrase", "passphrase", Other::Row),
    of_swarm("past_sessions", "past session", SWARM_ID),
    of_swarm("policies", "policy", SWARM_ID),
    of("principals", "principal", Other::Principal("principal_id")),
    of_swarm("proposals", "proposal", SWARM_ID),
    of_swarm("seqs", "message counter", SWARM),
    of_swarm("sessions", "session", SWARM_ID),
    of_swarm("spawn_history", "spawn history", SWARM_ID),
    of_swarm("swarm_authority", "authority", SWARM_ID),
    of_swarm("swarms", "swarm", SWARM_ID),
    of_swarm("used_members", "used member ID", SWARM_ID),
];

/// Every table of the schema, by name.
fn tables() -> Vec<&'static Table> {
    let mut all: Vec<&Table> = TABLES.iter().chain(EXT_TABLES).collect();
    all.sort_unstable_by_key(|t| t.name);
    all
}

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
pub(crate) struct Word {
    table: &'static str,
    column: &'static str,
    known: fn(&str) -> bool,
}

pub(crate) const fn word(
    table: &'static str,
    column: &'static str,
    known: fn(&str) -> bool,
) -> Word {
    Word {
        table,
        column,
        known,
    }
}

const WORDS: &[Word] = &[
    word("deliveries", "state", |w| DeliveryState::parse(w).is_some()),
    word("intents", "state", |w| IntentState::parse(w).is_some()),
    word("lineage", "state", |w| LineageState::parse(w).is_some()),
    word("proposals", "state", |w| ProposalState::parse(w).is_some()),
    word("swarm_authority", "authority", |w| {
        Authority::parse(w).is_some()
    }),
    word("used_members", "member_id", |w| MemberId::parse(w).is_ok()),
    word("used_members", "asked_by", |w| {
        asked::from_text(w).is_some()
    }),
    word("proposals", "asked_by", |w| asked::from_text(w).is_some()),
];

/// The methods of the core protocol.
const METHODS: [&str; 40] = [
    "hello",
    "auth",
    "policy.commit",
    "policy.get",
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
    "capability.check",
    "swarm.status",
];

/// From here on a kernel does not start: far from the last number SQLite has, and far more
/// than any kernel writes from the largest number of the protocol on.
const AUDIT_NUMBERS_END: u64 = 1 << 62;

/// `'a', 'b'` for a SQL `IN`.
pub(crate) fn list(words: impl Iterator<Item = &'static str>) -> String {
    let quoted: Vec<String> = words.map(|w| format!("'{w}'")).collect();
    quoted.join(", ")
}

/// Rows that a read decodes: their table with its alias, the columns, the kind that the log
/// names, the column of their Swarm, and whether a row can be read.
pub(crate) type Decoded<'a> = (
    &'a str,
    &'a str,
    &'static str,
    usize,
    fn(&rusqlite::Row<'_>) -> bool,
);

pub(crate) fn read<T>(row: rusqlite::Result<Result<T, StoreError>>) -> bool {
    matches!(row, Ok(Ok(_)))
}

/// The rows that a check looks at.
#[derive(Clone, Copy)]
pub(crate) enum Look<'a> {
    /// All of them, at a start.
    Ledger,
    /// The unsettled ones of one Swarm, by the tables of [`MEMBER_ROWS`]. A row whose state
    /// cannot be read is one of them. And all its past sessions.
    Open(&'a SwarmId),
}

/// How many used IDs without a record a start names for each Swarm.
const NAMED_AT_START: usize = 10;

/// The tables whose rows name members and wait for something.
const MEMBER_ROWS: [&str; 5] = ["deliveries", "intents", "lineage", "proposals", "sessions"];

impl Look<'_> {
    /// SQL for whether this looks at a row of `table`.
    pub(crate) fn at(self, table: &str) -> String {
        match self {
            Self::Ledger => "TRUE".to_owned(),
            Self::Open(_) => format!("{} AND {}", self.of(table), unsettled(table)),
        }
    }

    /// Whether this looks at `table` at all.
    fn takes(self, table: &str) -> bool {
        // The end of a past session can be damaged so that nobody can say that it is over.
        matches!(self, Self::Ledger) || MEMBER_ROWS.contains(&table) || table == "past_sessions"
    }

    /// SQL for whether a row of `table` is of the Swarm that this looks at, unsettled or not.
    pub(crate) fn of(self, table: &str) -> String {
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
/// over. Every row of `sessions` does: a session that is over is not there. A settled word alone
/// does not say it: damage can make one of any state.
pub(crate) fn unsettled(table: &str) -> String {
    let over = match settled(table) {
        Some((words, time)) => format!("state IN ({words}) AND {time} IS NOT NULL"),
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
        for table in tables() {
            self.owners_and_words(table, &swarms, &mut notes)?;
        }
        self.swarms_with_authority(&swarms)?;
        self.policies_as_hashed(&swarms)?;
        self.rows_without_end(&swarms, Look::Ledger)?;
        self.deliveries_without_end(&swarms, Look::Ledger)?;
        self.rows_as_read(&swarms, Look::Ledger)?;
        self.states_with_times(&swarms, Look::Ledger)?;
        self.extension_as_switched(&swarms)?;
        self.native_from_the_beginning(&mut notes)?;
        self.members_as_approved(Look::Ledger)?;
        self.members_as_answered(Look::Ledger)?;
        self.members_as_asked(Look::Ledger)?;
        self.spawns_as_admitted(Look::Ledger)?;
        self.parents_with_rows(Look::Ledger)?;
        self.launches_as_approved(Look::Ledger)?;
        self.creates_as_approved(Look::Ledger)?;
        self.launches_as_bound()?;
        self.credentials_of_sessions(&swarms, Look::Ledger)?;
        self.names_as_used(&swarms, Look::Ledger, &mut notes)?;
        self.epochs_as_counted(&swarms, Look::Ledger, &mut notes)?;
        self.found_by_index(&swarms, &mut notes)?;
        self.message_numbers(&swarms)?;
        self.open_deliveries_as_indexed(&swarms, &mut notes)?;
        self.principals_and_scopes(&swarms, &mut notes)?;
        self.operation_keys(&mut notes)?;
        if self.last_audit_number()? > MAX_NUMBER {
            notes.push(
                "a stored audit row has a damaged number; new audit rows are numbered after it"
                    .to_owned(),
            );
        }
        self.rows_as_logged(&swarms, &mut notes)?;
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
        self.members_as_asked(look)?;
        self.spawns_as_admitted(look)?;
        self.parents_with_rows(look)?;
        self.launches_as_approved(look)?;
        self.creates_as_approved(look)?;
        self.credentials_of_sessions(&swarms, look)?;
        self.names_as_used(&swarms, look, &mut Vec::new())?;
        self.epochs_as_counted(&swarms, look, &mut Vec::new())?;
        // It may be the record of any ID.
        let sql = format!(
            "SELECT {}, asked_by FROM used_members WHERE {}",
            crate::schema::is_member_id!("member_id"),
            look.of("used_members"),
        );
        let kind = table("used_members")?.kind;
        self.each(&sql, |row| {
            let list = row.get::<_, String>(1);
            let list = list.is_ok_and(|l| asked::from_text(&l).is_some());
            if !list || row.get(0) != Ok(true) {
                self.damaged(Some(*swarm), kind);
            }
            Ok(())
        })?;
        Ok(None)
    }

    /// Records the Swarms with a value that breaks a `CHECK` or a `NOT NULL` in the tables of
    /// [`MEMBER_ROWS`] or in the records of used IDs. A start learns that from SQLite, which can
    /// only check the whole ledger.
    fn values_as_declared(&self, swarms: &Swarms, look: Look<'_>) -> Result<(), OpenError> {
        for name in MEMBER_ROWS.into_iter().chain(["used_members"]) {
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

    /// Records the Swarms with a row that names a member without a record of its ID, whatever
    /// the state of the row: the ID was changed into another one, or its record is lost (SPEC
    /// §15.11). An ID is recorded with the first row that names it, and nothing removes the
    /// record. The start adds none: nobody could say who asked for the member.
    fn names_as_used(
        &self,
        swarms: &Swarms,
        look: Look<'_>,
        notes: &mut Vec<String>,
    ) -> Result<(), OpenError> {
        let mut used: BTreeSet<(String, String)> = BTreeSet::new();
        let sql = format!(
            "SELECT swarm_id, member_id FROM used_members WHERE {}",
            look.of("used_members")
        );
        self.each(&sql, |row| {
            if let (Ok(swarm), Ok(member)) = (row.get(0), row.get(1)) {
                used.insert((swarm, member));
            }
            Ok(())
        })?;
        // The IDs without a record, with a row that names each.
        let mut missing: BTreeMap<(SwarmId, String), (&'static str, i64)> = BTreeMap::new();
        let mut names = |swarm: Option<SwarmId>, name: Option<MemberId>, table, row| {
            // A name that does not read was marked by `rows_as_read`.
            if let (Some(swarm), Some(name)) = (swarm, name.map(|n| n.to_string()))
                && !used.contains(&(swarm.to_string(), name.clone()))
            {
                missing.entry((swarm, name)).or_insert((table, row));
            }
        };
        for (table, owner, columns) in crate::used::NAMING_ROWS {
            if !look.takes(table) {
                continue;
            }
            for column in columns {
                let sql = format!(
                    "SELECT {owner}, {column}, min(rowid) FROM {table} NOT INDEXED
                     WHERE {} GROUP BY 1, 2",
                    look.at(table)
                );
                self.each(&sql, |row| {
                    let id = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
                    let at = row.get(2).map_err(|e| open_err(&e))?;
                    names(Some(id), readable::<MemberId>(row, 1), table, at);
                    Ok(())
                })?;
            }
        }
        if matches!(look, Look::Ledger) {
            let sql = "SELECT t.swarm_id, CASE WHEN m.type = 'object'
                         THEN json_extract(m.value, '$.member_id') END, t.rowid
                     FROM policies AS t NOT INDEXED,
                         json_each(CASE WHEN json_valid(CAST(t.policy AS TEXT))
                             THEN CAST(t.policy AS TEXT) ELSE '{}' END, '$.members') AS m";
            self.each(sql, |row| {
                let at = row.get(2).map_err(|e| open_err(&e))?;
                let swarm = swarms.registered_at(row, 0);
                names(swarm, readable::<MemberId>(row, 1), "policies", at);
                Ok(())
            })?;
        }
        let kind = self::table("used_members")?.kind;
        let mut of: BTreeMap<SwarmId, Vec<String>> = BTreeMap::new();
        for ((swarm, name), (table, row)) in missing {
            self.damaged(Some(swarm), kind);
            of.entry(swarm)
                .or_default()
                .push(format!("{name:?} (named by row {row} of {table})"));
        }
        for (swarm, names) in of {
            let more = names.len().saturating_sub(NAMED_AT_START);
            let mut shown = names;
            shown.truncate(NAMED_AT_START);
            let mut line = format!(
                "swarm {swarm}: used_members has no row for {}",
                shown.join(", ")
            );
            if more > 0 {
                line.push_str(&format!(" and {more} more"));
            }
            notes.push(line);
        }
        Ok(())
    }

    /// Records the Swarms where the epochs of a member are not 1, 2 and so on up to `last_epoch`,
    /// each once, with the current session as the last one. Every bind takes the next number and
    /// nothing deletes a session, so a row that is lost, added or changed shows here. And those
    /// with a session ID that is stored twice (SPEC §15.11).
    fn epochs_as_counted(
        &self,
        swarms: &Swarms,
        look: Look<'_>,
        notes: &mut Vec<String>,
    ) -> Result<(), OpenError> {
        #[derive(Default)]
        struct Of {
            live: Vec<i64>,
            past: Vec<i64>,
            last: Option<i64>,
        }
        let mut members: BTreeMap<(SwarmId, String), Of> = BTreeMap::new();
        let mut ids: BTreeMap<String, SwarmId> = BTreeMap::new();
        let mut twice: BTreeSet<SwarmId> = BTreeSet::new();
        for (table, over) in [("sessions", false), ("past_sessions", true)] {
            let sql = format!(
                "SELECT swarm_id, session_id, member, epoch FROM {table} NOT INDEXED WHERE {}",
                look.of(table)
            );
            self.each(&sql, |row| {
                let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
                if let Ok(id) = row.get(1)
                    && let Some(other) = ids.insert(id, swarm)
                {
                    twice.extend([swarm, other]);
                }
                // What does not read was marked by `rows_as_read`.
                if let (Ok(member), Ok(epoch)) = (row.get(2), row.get(3)) {
                    let of = members.entry((swarm, member)).or_default();
                    let epochs = if over { &mut of.past } else { &mut of.live };
                    epochs.push(epoch);
                }
                Ok(())
            })?;
        }
        let sql = format!(
            "SELECT swarm_id, member_id, last_epoch FROM used_members WHERE {}",
            look.of("used_members")
        );
        self.each(&sql, |row| {
            if let (Some(swarm), Ok(member), Ok(last)) =
                (swarms.registered_at(row, 0), row.get(1), row.get(2))
            {
                members.entry((swarm, member)).or_default().last = Some(last);
            }
            Ok(())
        })?;
        for ((swarm, member), mut of) in members {
            of.past.sort_unstable();
            let all = of.past.iter().chain(&of.live);
            let counted = all.zip(1_i64..).all(|(epoch, n)| *epoch == n)
                && i64::try_from(of.past.len().saturating_add(of.live.len())).ok() == of.last;
            if counted && of.live.len() < 2 {
                continue;
            }
            self.damaged(Some(swarm), "session");
            // A name that does not read is not shown, and one without a record has its own line.
            if let (Ok(member), Some(last)) = (member.parse(), of.last) {
                let shown = |n: Option<&i64>| n.and_then(|n| u64::try_from(*n).ok());
                let epochs = Epochs {
                    member,
                    live: shown(of.live.iter().max()),
                    past: shown(of.past.last()),
                    last: shown(Some(&last)),
                };
                let stored = of.past.len().saturating_add(of.live.len());
                notes.push(format!(
                    "swarm {swarm}: {epochs} (stored sessions: {stored})"
                ));
            }
        }
        for swarm in twice {
            self.damaged(Some(swarm), "session");
            notes.push(format!("swarm {swarm}: a session ID is stored twice"));
        }
        Ok(())
    }

    /// Records the Swarms with a row of `past_sessions` or `used_members` that the kernel would
    /// not find, because an index does not have it, or has another row in its place. A search
    /// by the key of `used_members` can also miss a sound row, when the key of another one
    /// was changed on the disk: `quick_check` says nothing of it.
    fn found_by_index(&self, swarms: &Swarms, notes: &mut Vec<String>) -> Result<(), OpenError> {
        type Entry = Vec<rusqlite::types::Value>;
        let mut wrong: BTreeSet<(SwarmId, &'static str)> = BTreeSet::new();
        for (index, columns) in [
            ("past_sessions_by_id", "session_id"),
            ("past_sessions_by_member", "swarm_id, member, epoch"),
        ] {
            let width = columns.split(',').count();
            let entry = |row: &rusqlite::Row<'_>| -> rusqlite::Result<Entry> {
                (1..=width).map(|at| row.get(at)).collect()
            };
            let mut rows: HashMap<i64, Entry> = HashMap::new();
            let sql = format!("SELECT rowid, {columns} FROM past_sessions NOT INDEXED");
            self.each(&sql, |row| {
                let at = row.get(0).map_err(|e| open_err(&e))?;
                rows.insert(at, entry(row).map_err(|e| open_err(&e))?);
                Ok(())
            })?;
            let mut other = BTreeSet::new();
            // SQLite answers this from the entries alone and reads no row for it.
            let sql = format!("SELECT rowid, {columns} FROM past_sessions INDEXED BY {index}");
            self.each(&sql, |row| {
                let at: i64 = row.get(0).map_err(|e| open_err(&e))?;
                let entry = entry(row).map_err(|e| open_err(&e))?;
                if rows.remove(&at) != Some(entry) {
                    other.insert(at);
                }
                Ok(())
            })?;
            other.extend(rows.into_keys());
            for at in other {
                let sql = "SELECT swarm_id FROM past_sessions NOT INDEXED WHERE rowid = ?1";
                let row = self
                    .conn
                    .query_row(sql, [at], |r| Ok(swarms.registered_at(r, 0)));
                match row.optional().map_err(|e| open_err(&e))? {
                    Some(swarm) => {
                        wrong.insert((swarm.ok_or(OpenError::Corrupt)?, index));
                    }
                    // Whose the lost row was, the epochs of its member say.
                    None => notes.push(format!(
                        "the index {index} has an entry without a row of past_sessions"
                    )),
                }
            }
        }
        let missed = "SELECT u.swarm_id FROM used_members AS u \
             WHERE NOT EXISTS (SELECT 1 FROM used_members AS f \
                     WHERE f.member_id = u.member_id AND f.swarm_id = u.swarm_id)";
        self.each(missed, |row| {
            let swarm = swarms.registered_at(row, 0).ok_or(OpenError::Corrupt)?;
            wrong.insert((swarm, "used_members"));
            Ok(())
        })?;
        for (swarm, index) in wrong {
            let (table, kind) = match index {
                "used_members" => ("used_members", "used member ID"),
                _ => ("past_sessions", "past session"),
            };
            self.damaged(Some(swarm), kind);
            notes.push(if index == table {
                format!("swarm {swarm}: a row of {table} is not found by its key")
            } else {
                format!("swarm {swarm}: the index {index} does not have the rows of {table}")
            });
        }
        Ok(())
    }

    /// The check of a command that a damaged value must not stop, because it may be the way out:
    /// `PRAGMA quick_check`, and what the log says is over. No Swarm is marked. What a command
    /// may not go on from, it asks for.
    pub(crate) fn check_to_command(&mut self) -> Result<(), OpenError> {
        self.integrity()?;
        let mut notes = Vec::new();
        let swarms = self.swarms_that_read()?;
        self.rows_as_logged(&swarms, &mut notes)?;
        let unlike = self.authorities_unlike_the_last_change(&swarms)?;
        self.outdated.ext.older_authorities(unlike.older);
        for (swarm, kernel) in unlike.unexplained {
            if kernel && !self.outdated.ext.authority(&swarm) {
                notes.push(unexplained(&swarm));
            }
        }
        self.damage.take();
        self.start_notes = notes;
        Ok(())
    }

    /// The Swarms whose IDs can be read. One that cannot is damage that stops a start.
    fn swarms_that_read(&self) -> Result<Swarms, OpenError> {
        let mut swarms = Swarms::default();
        self.each("SELECT swarm_id FROM swarms NOT INDEXED", |row| {
            swarms.registered.extend(readable::<SwarmId>(row, 0));
            Ok(())
        })?;
        Ok(swarms)
    }

    /// What even a revocation needs: tables that can be read. The opening has compared their
    /// schema, so that no trigger would undo it.
    pub(crate) fn check_to_revoke(&self) -> Result<(), OpenError> {
        self.broken_values().map(drop)
    }

    /// The tables of the damaged rows met since the last [`DamageStore::take_damage`], for
    /// the message of a command.
    pub fn damaged_tables(&self) -> Vec<&'static str> {
        let met = self.damage.borrow();
        let named = |t: &&Table| met.iter().any(|d| d.kind == t.kind);
        tables().into_iter().filter(named).map(|t| t.name).collect()
    }

    /// What the check of the start passed over without marking a Swarm: one line for each
    /// principal and each kind of row, never the content of a row. And for each Swarm that it
    /// marked because used member IDs have no record: which IDs, and a row that names each.
    pub fn take_start_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.start_notes)
    }

    /// The key of a stored operation: who did it, and the method. Under a broken one no
    /// repeat finds the operation, and nothing else would tell (SPEC §15.11).
    fn operation_keys(&self, notes: &mut Vec<String>) -> Result<(), OpenError> {
        let sql = "SELECT DISTINCT principal, method FROM operations NOT INDEXED";
        self.each(sql, |row| {
            let known = row
                .get::<_, String>(1)
                .is_ok_and(|m| METHODS.iter().chain(&EXT_METHODS).any(|k| *k == m));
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
        for owner in EXT_PARENTS {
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
        let words: Vec<&Word> = WORDS
            .iter()
            .chain(EXT_WORDS)
            .filter(|w| w.table == table.name)
            .collect();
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
        // A start compares the sessions with each other in `epochs_as_counted`.
        let sessions = match look {
            Look::Ledger => live::ALONE,
            Look::Open(_) => live::To::Act.columns_of_many(),
        };
        let deliveries = format!("{}, terminal_at", crate::DELIVERY_COLUMNS);
        let authority = crate::authority::authority_columns();
        let tables: [Decoded<'_>; 10] = [
            (
                "credentials AS t",
                crate::credential::COLUMNS,
                "credential",
                1,
                |r| crate::credential::decode(r).is_ok(),
            ),
            ("sessions AS s", sessions, "session", 1, |r| {
                read(live::record(r))
            }),
            ("past_sessions AS s", live::PAST, "past session", 1, |r| {
                read(live::record(r))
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
                |r| read(crate::lifecycle::intent_row(r)),
            ),
            (
                "member_launch AS t",
                crate::lifecycle::LAUNCH_COLUMNS,
                "launch",
                0,
                |r| read(crate::lifecycle::launch_from(r)),
            ),
            (
                "availability AS t",
                crate::availability::COLUMNS,
                "availability",
                0,
                |r| crate::availability::record(r).is_ok(),
            ),
            (
                // Both tables whole: `swarm_id` is the only column that both have.
                "swarm_authority AS t NOT INDEXED NATURAL LEFT JOIN paseo_swarms",
                &authority,
                "authority",
                crate::authority::AUTHORITY_SWARM,
                crate::authority::authority_reads,
            ),
            ("deliveries AS t", &deliveries, "delivery", 1, |r| {
                Row::delivery(r).is_ok()
            }),
        ];
        let of_the_extension: [Decoded<'_>; 3] = EXT_DECODED;
        for (table, columns, kind, owner, reads) in tables.into_iter().chain(of_the_extension) {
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
        self.parts_as_marked(swarms, look)?;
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
        })
    }

    /// Records the Swarms with a delivery, an intent, a member, a proposal or a switch whose
    /// state and time contradict each other: an end without its time, or a time without its
    /// end. Every kernel wrote the two together. And those with an intent that waits to be leased for
    /// the first time and is pinned to a driver already: a lease pins it, and what proves
    /// that the lease had no effect ends the pin (SPEC §15.8). A `cleanup` is born pinned.
    /// And those with a row of a comparison that has no number from 1 on.
    fn states_with_times(&self, swarms: &Swarms, look: Look<'_>) -> Result<(), OpenError> {
        let states = [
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
        ];
        for (table, kind, owner, contradiction) in states.into_iter().chain(ext_contradictions()) {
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

    /// Records the Swarms with a member that an approved proposal admitted, but with
    /// another parent, pool or list of grants. The approval gave both rows one time.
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
        let sql = "SELECT swarm_id, member_id, decided_at, parent_member_id, pool, grants
                   FROM proposals NOT INDEXED WHERE state = 'approved'";
        self.each(sql, |row| {
            // What does not read here was marked by `rows_as_read`.
            approved.extend(of(row).ok());
            Ok(())
        })?;
        // More than one generation may have been admitted within a millisecond.
        let mut found: BTreeMap<Admitted, bool> = BTreeMap::new();
        let sql = format!(
            "SELECT swarm_id, member_id, admitted_at, parent_member_id, pool, grants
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
        type Facts = (String, Option<String>, Option<String>, i64, i64);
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
            "member.pool",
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
            "SELECT swarm_id, member_id, generation, parent_member_id,
                nullif(pool, '{NO_POOL}'),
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

    /// Records the Swarms with a live generated member or a pending proposal that the list of
    /// who asked for it does not fit (SPEC §12.2 "A leaked token"): it has the drivers that
    /// asked, and those of its parent. One that the extension brought has at least those of its
    /// parent: nobody need have asked for it, and a proposal of an earlier member says nothing
    /// of it. A parent can gain drivers while its Swarm is `native`, so only a live member of a
    /// `kernel` Swarm is compared with it.
    fn members_as_asked(&self, look: Look<'_>) -> Result<(), OpenError> {
        let mut used: BTreeMap<(String, String), Used> = BTreeMap::new();
        let sql = format!(
            "SELECT swarm_id, member_id, asked_by, restored FROM used_members
             WHERE {}",
            look.of("used_members")
        );
        self.each(&sql, |row| {
            if let (Ok(swarm), Ok(member)) = (row.get(0), row.get(1)) {
                used.insert((swarm, member), crate::used::read(row, 2));
            }
            Ok(())
        })?;
        let sql = format!(
            "SELECT swarm_id, parent_member_id, asked_by FROM proposals NOT INDEXED
             WHERE {} AND state = 'pending'",
            look.of("proposals")
        );
        self.each(&sql, |row| {
            let (Ok(swarm), Ok(parent), Ok(list)) = (
                row.get::<_, String>(0),
                row.get::<_, String>(1),
                row.get::<_, String>(2),
            ) else {
                return Ok(());
            };
            // A list that does not read and a parent without a row were marked already.
            let (Some(list), Some(above)) =
                (asked::from_text(&list), used.get(&(swarm.clone(), parent)))
            else {
                return Ok(());
            };
            let holds = above.asked_by.as_ref().is_some_and(|a| a.is_subset(&list));
            if list.is_empty() || !(holds || above.restored.is_some()) {
                let swarm = swarm.parse().map_err(|_| OpenError::Corrupt)?;
                self.damaged(Some(swarm), "proposal or used member ID");
            }
            Ok(())
        })?;
        let mut approved: BTreeMap<(String, String, i64), AskedBy> = BTreeMap::new();
        let sql = "SELECT swarm_id, member_id, decided_at, asked_by FROM proposals NOT INDEXED
                   WHERE state = 'approved'";
        self.each(sql, |row| {
            if let (Ok(swarm), Ok(member), Ok(at)) = (row.get(0), row.get(1), row.get(2)) {
                let list = row.get::<_, String>(3).ok();
                let list = list.and_then(|l| asked::from_text(&l));
                approved.insert((swarm, member, at), list);
            }
            Ok(())
        })?;
        let sql = format!(
            "SELECT swarm_id, member_id, admitted_at, parent_member_id,
                 {} AND EXISTS (SELECT 1 FROM swarm_authority NOT INDEXED
                     WHERE swarm_authority.swarm_id = t.swarm_id AND authority = '{}'),
                 {EXT_BROUGHT}
             FROM lineage AS t NOT INDEXED WHERE {}",
            unsettled("lineage"),
            Authority::Kernel.as_str(),
            look.at("lineage")
        );
        self.each(&sql, |row| {
            let (Ok(swarm), Ok(member), Ok(at), Ok(parent)) = (
                row.get::<_, String>(0),
                row.get::<_, String>(1),
                row.get::<_, i64>(2),
                row.get::<_, String>(3),
            ) else {
                return Ok(());
            };
            // One without a row was marked by `names_as_used`.
            let Some(own) = used.get(&(swarm.clone(), member.clone())) else {
                return Ok(());
            };
            // A list that nobody can say gives nobody anything.
            let Some(list) = &own.asked_by else {
                return Ok(());
            };
            let holds = |askers: &AskedBy| askers.as_ref().is_some_and(|a| a.is_subset(list));
            let above = used.get(&(swarm.clone(), parent));
            // The parent can have come back since.
            let below = row.get(4) != Ok(true)
                || above.is_some_and(|p| p.restored.is_some() || holds(&p.asked_by));
            let proposal = approved.get(&(swarm.clone(), member, at));
            let brought = row.get(5) == Ok(true);
            let asked = brought || (!list.is_empty() && proposal.is_none_or(holds));
            if !below || !asked {
                let swarm = swarm.parse().map_err(|_| OpenError::Corrupt)?;
                self.damaged(Some(swarm), "lineage or used member ID");
            }
            Ok(())
        })
    }

    /// Records the Swarms in which the spawns that count for the rate are not the members whose
    /// admission says that it counts. One transaction writes both and one ends both, so a clock
    /// has no part in it.
    fn spawns_as_admitted(&self, look: Look<'_>) -> Result<(), OpenError> {
        type Spawn = (String, String, i64);
        let of = |sql: &str| -> Result<BTreeSet<Spawn>, OpenError> {
            let mut out = BTreeSet::new();
            self.each(sql, |row| {
                // What does not read here was marked by `rows_as_read`.
                if let (Ok(swarm), Ok(member), Ok(at)) = (row.get(0), row.get(1), row.get(2)) {
                    out.insert((swarm, member, at));
                }
                Ok(())
            })?;
            Ok(out)
        };
        let spawns = of(&format!(
            "SELECT swarm_id, member_id, at FROM spawn_history NOT INDEXED WHERE {}",
            look.of("spawn_history")
        ))?;
        let counted = of(&format!(
            "SELECT swarm_id, member_id, admitted_at FROM lineage NOT INDEXED
             WHERE counted <> 0 AND {}",
            look.of("lineage")
        ))?;
        for (swarm, ..) in spawns.symmetric_difference(&counted) {
            let swarm = swarm.parse().map_err(|_| OpenError::Corrupt)?;
            self.damaged(Some(swarm), "spawn history or lineage");
        }
        Ok(())
    }

    /// Records the Swarms with the authority `kernel` in which the row of a generated member is
    /// gone while a live member is below it. The end of a member above it would not reach
    /// those below. Retention keeps the row as long as there is a live child. A member that
    /// nobody asked for was brought by a policy only, and needs no row. A child that the policy
    /// names does not end with its parent, so it can outlive the row.
    fn parents_with_rows(&self, look: Look<'_>) -> Result<(), OpenError> {
        type Name = (String, String);
        let of = |sql: &str| -> Result<BTreeSet<Name>, OpenError> {
            let mut out = BTreeSet::new();
            self.each(sql, |row| {
                if let (Ok(swarm), Ok(member)) = (row.get(0), row.get(1)) {
                    out.insert((swarm, member));
                }
                Ok(())
            })?;
            Ok(out)
        };
        let policy = of(&format!(
            "SELECT t.swarm_id, CASE WHEN m.type = 'object'
                 THEN json_extract(m.value, '$.member_id') END
             FROM policies AS t NOT INDEXED,
                 json_each(CASE WHEN json_valid(CAST(t.policy AS TEXT))
                     THEN CAST(t.policy AS TEXT) ELSE '{{}}' END, '$.members') AS m
             WHERE {}",
            look.of("policies")
        ))?;
        let mut known = of(&format!(
            "SELECT swarm_id, member_id FROM lineage NOT INDEXED WHERE {}",
            look.of("lineage")
        ))?;
        known.extend(of(&format!(
            "SELECT swarm_id, member_id FROM used_members
             WHERE asked_by = '[]' AND {}",
            look.of("used_members")
        ))?);
        known.extend(policy.iter().cloned());
        let sql = format!(
            "SELECT swarm_id, member_id, parent_member_id FROM lineage NOT INDEXED WHERE {}",
            look.of("lineage") + " AND " + &unsettled("lineage")
        );
        let mut named: BTreeSet<Name> = BTreeSet::new();
        self.each(&sql, |row| {
            // What does not read here was marked by `rows_as_read`.
            if let (Ok(swarm), Ok(member), Ok(parent)) = (row.get(0), row.get(1), row.get(2)) {
                let child: Name = (swarm, member);
                if !policy.contains(&child) {
                    named.insert((child.0, parent));
                }
            }
            Ok(())
        })?;
        let mut kernel: BTreeSet<String> = BTreeSet::new();
        let sql = format!(
            "SELECT swarm_id FROM swarm_authority NOT INDEXED WHERE authority = '{}'",
            Authority::Kernel.as_str()
        );
        self.each(&sql, |row| {
            kernel.extend(row.get::<_, String>(0).ok());
            Ok(())
        })?;
        for (swarm, _) in named.difference(&known) {
            if kernel.contains(swarm) {
                let swarm = swarm.parse().map_err(|_| OpenError::Corrupt)?;
                self.damaged(Some(swarm), "lineage member");
            }
        }
        Ok(())
    }

    /// Records the Swarms with a `create` intent that an approval issued with another
    /// launch than the one of its proposal. Only an approval gives an intent the origin
    /// `approve`, and it gives both rows one time.
    fn launches_as_approved(&self, look: Look<'_>) -> Result<(), OpenError> {
        type Issued = (String, String, i64);
        type Launch = (Vec<u8>, Vec<u8>, String);
        let of = |row: &rusqlite::Row<'_>| -> rusqlite::Result<(Issued, Launch)> {
            Ok((
                (row.get(0)?, row.get(1)?, row.get(2)?),
                (row.get(3)?, row.get(4)?, row.get(5)?),
            ))
        };
        // What does not read here was marked by `rows_as_read`.
        let mut approved: BTreeMap<Issued, BTreeSet<Launch>> = BTreeMap::new();
        let sql = "SELECT swarm_id, member_id, decided_at, launch_digest, prompt_digest,
                          binding_kind
                   FROM proposals NOT INDEXED WHERE state = 'approved'";
        self.each(sql, |row| {
            if let Ok((issued, launch)) = of(row) {
                approved.entry(issued).or_default().insert(launch);
            }
            Ok(())
        })?;
        let sql = "SELECT swarm_id, member_id, issued_at, launch_digest, prompt_digest,
                          binding_kind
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
        let mut sql = format!(
            "SELECT swarm_id, session_id, member, driver FROM sessions NOT INDEXED WHERE {}",
            look.at("sessions")
        );
        if matches!(look, Look::Ledger) {
            sql.push_str(
                " UNION ALL SELECT swarm_id, session_id, member, driver
                 FROM past_sessions NOT INDEXED",
            );
        }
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

    /// Records the Swarms for which the index `deliveries_open` and its table do not have the
    /// same open deliveries (SPEC §15.11). The kernel finds them by the index: one that it
    /// lost would wait for ever, and no limit would count it. Equal numbers prove nothing,
    /// because a stale entry can stand in for a lost one.
    fn open_deliveries_as_indexed(
        &self,
        swarms: &Swarms,
        notes: &mut Vec<String>,
    ) -> Result<(), OpenError> {
        type Entry = (Option<String>, Option<i64>);
        let entry = |row: &rusqlite::Row<'_>| -> Entry { (row.get(1).ok(), row.get(2).ok()) };
        let mut of: BTreeSet<SwarmId> = BTreeSet::new();
        let mut open: BTreeMap<i64, Entry> = BTreeMap::new();
        let rows = concat!(
            "SELECT rowid, swarm, admission_order FROM deliveries NOT INDEXED WHERE ",
            crate::schema::not_settled!()
        );
        self.each(rows, |row| {
            open.insert(row.get(0).map_err(|e| open_err(&e))?, entry(row));
            Ok(())
        })?;
        // SQLite answers this from the entries alone and reads no row for it.
        let entries = rows.replace("NOT INDEXED", "INDEXED BY deliveries_open");
        self.each(&entries, |row| {
            let at: i64 = row.get(0).map_err(|e| open_err(&e))?;
            if open.get(&at) == Some(&entry(row)) {
                open.remove(&at);
            } else {
                of.insert(swarms.registered_at(row, 1).ok_or(OpenError::Corrupt)?);
            }
            Ok(())
        })?;
        for (swarm, _) in open.into_values() {
            let swarm = swarm.and_then(|s| s.parse().ok());
            of.insert(swarm.ok_or(OpenError::Corrupt)?);
        }
        for swarm in of {
            self.damaged(Some(swarm), "delivery");
            notes.push(format!(
                "swarm {swarm}: the index deliveries_open does not have the open rows of \
                 deliveries"
            ));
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
        self.attachments_as_given(swarms, &known)
    }

    /// An attachment is part of the grant of a live driver, and its number comes from the
    /// `driver_epoch` of the Swarm. So no lease has a number above that of its driver, unless a
    /// row was lost or put back: a worker or a lease that is over could count again.
    fn attachments_as_given(
        &self,
        swarms: &Swarms,
        known: &BTreeMap<String, Known>,
    ) -> Result<(), OpenError> {
        let mut given: BTreeMap<SwarmId, i64> = BTreeMap::new();
        let sql = "SELECT swarm_id, driver_epoch FROM swarm_authority NOT INDEXED";
        self.each(sql, |row| {
            if let (Some(swarm), Ok(epoch)) = (swarms.registered_at(row, 0), row.get(1)) {
                given.insert(swarm, epoch);
            }
            Ok(())
        })?;
        let mut attached: BTreeMap<(SwarmId, String), i64> = BTreeMap::new();
        let sql = "SELECT swarm_id, principal, attach_epoch FROM grants NOT INDEXED";
        self.each(sql, |row| {
            // A grant that names no Swarm grants nothing.
            let Some(swarm) = swarms.registered_at(row, 0) else {
                return Ok(());
            };
            let (who, epoch) = (row.get::<_, String>(1).ok(), row.get::<_, i64>(2).ok());
            // Revoking a driver deletes its grants. Without an attachment they give nothing.
            let sound = epoch == Some(0)
                || match who.as_ref().and_then(|w| known.get(w)) {
                    Some(Known::Live(PrincipalRef::Driver(_), _)) => {
                        epoch.is_some_and(|e| given.get(&swarm).is_some_and(|g| e <= *g))
                    }
                    Some(Known::Damaged) => true,
                    _ => false,
                };
            if !sound {
                self.damaged(Some(swarm), "attachment");
            }
            if let (Some(who), Some(epoch)) = (who, epoch) {
                attached.insert((swarm, who), epoch);
            }
            Ok(())
        })?;
        for (sql, kind) in [
            (
                "SELECT swarm, holder, max(holder_attach_epoch) FROM deliveries NOT INDEXED
                 WHERE holder_attach_epoch IS NOT NULL GROUP BY swarm, holder",
                "delivery",
            ),
            (
                "SELECT swarm_id, lease_driver, max(lease_attach_epoch) FROM intents NOT INDEXED
                 WHERE lease_attach_epoch IS NOT NULL GROUP BY swarm_id, lease_driver",
                "intent",
            ),
        ] {
            self.each(sql, |row| {
                let Some(swarm) = swarms.registered_at(row, 0) else {
                    return Ok(());
                };
                let (who, epoch) = (row.get::<_, String>(1).ok(), row.get::<_, i64>(2).ok());
                // The kernel reads a lease before it uses it, so a broken one is found there.
                let (Some(who), Some(epoch)) = (who, epoch) else {
                    return Ok(());
                };
                if given.get(&swarm).is_none_or(|g| epoch > *g) {
                    self.damaged(Some(swarm), kind);
                }
                // The grants of a driver go when it is revoked, and no lease of it counts. Nor does
                // one of a driver that never attached (0), as a repair by hand leaves it.
                let live = matches!(known.get(&who), Some(Known::Live(..)));
                let own = attached.get(&(swarm, who));
                if live && own.is_none_or(|own| *own > 0 && epoch > *own) {
                    self.damaged(Some(swarm), "attachment");
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Records the Swarms without a row that says who has the authority over them. One
    /// transaction makes the Swarm and that row, and nothing deletes it.
    fn swarms_with_authority(&self, swarms: &Swarms) -> Result<(), OpenError> {
        let mut without = swarms.registered.clone();
        let sql = "SELECT swarm_id FROM swarm_authority NOT INDEXED";
        self.each(sql, |row| {
            if let Some(swarm) = swarms.registered_at(row, 0) {
                without.remove(&swarm);
            }
            Ok(())
        })?;
        for swarm in without {
            self.damaged(Some(swarm), "authority");
        }
        Ok(())
    }

    /// A passphrase that names nobody. If it could be the one of an operator that seems to
    /// have none, nobody knows who has to be asked for an approval, and nothing is served.
    ///
    /// And an operator that says something else of its passphrase than the table of them. Only
    /// its own requests are refused.
    fn passphrases_as_owned(&self, notes: &mut Vec<String>) -> Result<(), OpenError> {
        let sql = format!(
            "SELECT principal_id FROM principals AS t NOT INDEXED
             WHERE (t.revoked = 1 AND t.token_hash IS NULL) IS NOT TRUE AND NOT ({})",
            crate::operator::PASSPHRASE_AS_SAID
        );
        self.each(&sql, |row| {
            if let Some(who @ PrincipalRef::Operator(_)) = principal_at(row, 0) {
                notes.push(format!(
                    "{who}: its row and the table operator_passphrase disagree on whether it has a \
                     passphrase; what needs an approval is refused until `principal rotate` of \
                     this operator"
                ));
            }
            Ok(())
        })?;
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
        if !node && !swarms.registered.is_empty() {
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
            if last.remove(name).is_none_or(|n| n < highest) {
                return Err(OpenError::Corrupt);
            }
        }
        // A rotation never gives a number twice, whatever this counter says, so one that is
        // too low is damage of the Swarm that has the higher number.
        let given = last.remove("suspension").ok_or(OpenError::Corrupt)?;
        let sql = format!(
            "SELECT swarm_id FROM sessions NOT INDEXED WHERE suspended > {given}
                 UNION SELECT swarm_id FROM past_sessions NOT INDEXED WHERE suspended > {given}"
        );
        self.each(&sql, |row| {
            if let Some(swarm) = swarms.registered_at(row, 0) {
                self.damaged(Some(swarm), "session");
            }
            Ok(())
        })?;
        if last.is_empty() {
            Ok(())
        } else {
            Err(OpenError::Corrupt)
        }
    }

    pub(crate) fn each(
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
pub(crate) struct Swarms {
    registered: BTreeSet<SwarmId>,
    /// By table and key, the Swarm of each row of [`EXT_PARENTS`].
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

    pub(crate) fn registered_at(&self, row: &rusqlite::Row<'_>, at: usize) -> Option<SwarmId> {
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

type Each<'a> = &'a mut dyn FnMut(&rusqlite::Row<'_>);

/// Gives every row of `sql` to `f`. Only a failed read is an error: what a row says, `f`
/// has to answer for, so that one damaged row never ends the check of the others.
pub(crate) fn table_rows(
    c: &rusqlite::Connection,
    sql: &str,
    f: Each<'_>,
) -> Result<(), StoreError> {
    let mut stmt = c.prepare(sql).map_err(|e| sql_err(&e))?;
    let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
    while let Some(row) = rows.next().map_err(|e| sql_err(&e))? {
        f(row);
    }
    Ok(())
}

pub(crate) fn open_err(e: &rusqlite::Error) -> OpenError {
    OpenError::from(sql_err(e))
}

/// Column `at` if it can be read; a value of another type or form counts as none. An ID has
/// only one spelling, so one that is read here is also found by its text.
pub(crate) fn readable<T: std::str::FromStr>(row: &rusqlite::Row<'_>, at: usize) -> Option<T> {
    row.get::<_, String>(at).ok()?.parse().ok()
}

fn table(name: &str) -> Result<&'static Table, OpenError> {
    tables()
        .into_iter()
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
        crate::schema::make(&c, crate::schema::VERSION).unwrap();
        c
    }

    /// A method that is new in the protocol must not count as damage.
    #[test]
    fn the_methods_are_those_of_the_protocol() {
        let methods = swarm_kernel_proto::envelope::Method::ALL.map(|m| m.as_str());
        let offline = swarm_kernel_proto::ext_paseo::handback::DOWNGRADE_METHOD;
        let known: BTreeSet<&str> = methods.into_iter().chain([offline]).collect();
        let here = METHODS.into_iter().chain(EXT_METHODS);
        assert_eq!(here.collect::<BTreeSet<_>>(), known);
        assert_eq!(METHODS.len() + EXT_METHODS.len(), known.len());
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
        let known: Vec<&str> = tables().iter().map(|t| t.name).collect();
        assert_eq!(names, known);
        for t in tables() {
            let (owner, principal) = t.columns();
            c.prepare(&format!("SELECT {owner}, {principal} FROM {} AS t", t.name))
                .unwrap();
        }
        for w in WORDS.iter().chain(EXT_WORDS) {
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
                 INSERT INTO principals (principal_id, kind, epoch, revoked, has_passphrase)
                 VALUES ('op_1A23456789ABCDEFGHJKMNPQRS', 'x', 0, 0, 0),
                        ('op_2123456789ABCDEFGHJKMNPQRS', 'y', 0, 0, 0)",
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
        for t in tables() {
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
            // The table is its own index: there is nothing beside it to read.
            if table.starts_with("used_members") {
                continue;
            }
            // This one compares the index itself with the table.
            if rest.starts_with("INDEXED BY {index}") {
                continue;
            }
            assert!(rest.starts_with("NOT INDEXED"), "{table} {rest:.40}");
            found = found.checked_add(1).unwrap();
        }
        assert!(found >= 10, "{found}");
    }

    /// A sound ledger starts, with rows in the tables that the check compares, and so does one
    /// that no kernel has served yet.
    #[cfg(unix)]
    #[test]
    fn every_sound_ledger_starts() {
        use swarm_kernel_core::traits::{NoFaults, PrincipalStore as _};

        const SWARM: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";
        const NODE: &str = "node_2123456789ABCDEFGHJKMNPQRS";
        let faults = || std::sync::Arc::new(NoFaults);
        let policy = r#"{"format":2,"members":[]}"#;
        for empty in [false, true] {
            let dir = ledger_at(if empty { "sound-empty" } else { "sound" }, "");
            let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
            if empty {
                // `principal create` before the first `serve`: no identity yet.
                c.execute_batch(
                    "INSERT INTO principals (principal_id, kind, epoch, token_hash,
                     revoked, has_passphrase)
                     VALUES ('op_2123456789ABCDEFGHJKMNPQRS', 'operator', 1, zeroblob(32), 0, 0)",
                )
                .unwrap();
            } else {
                c.execute_batch(&format!(
                    "INSERT INTO swarms VALUES ('{SWARM}', 'p', 'l', 't');
                     INSERT INTO swarm_authority (swarm_id, authority, driver_epoch,
                         worker_generation, placement_revision, registered_at, lineage_revision,
                         origin, created_title, created_placement)
                       VALUES ('{SWARM}', 'kernel', 0, 0, 0, 1, 0, 'created', '', '');
                     INSERT INTO policies (swarm_id, revision, digest, policy_digest, policy,
                         committed_at, committed_by)
                       VALUES ('{SWARM}', 1, 'd', '{}', CAST('{policy}' AS BLOB), 1,
                         'op_2123456789ABCDEFGHJKMNPQRS');
                     INSERT INTO messages VALUES ('{SWARM}', '{NODE}', 1, 'dlv_2123456789ABCDEFGHJKMNPQRS',
                         1, x'00');
                     INSERT INTO deliveries (delivery_id, swarm, node, seq, sender, recipient,
                         state, outcome_unknown, lease_epoch, lease_open, holder_idempotent,
                         expires_at, admission_order)
                       VALUES ('dlv_2123456789ABCDEFGHJKMNPQRS', '{SWARM}', '{NODE}', 1, 'a', 'b', 'queued', 0, 0, 0, 0, 9, 3);
                     INSERT INTO lanes VALUES ('{SWARM}', 'b', 'a', 2);
                     REPLACE INTO counters VALUES ('admission_order', 3), ('lease_order', 2);
                     INSERT INTO seqs VALUES ('{SWARM}', '{NODE}', 1);",
                    policy_digest(policy.as_bytes())
                ))
                .unwrap();
                let used = "INSERT INTO used_members VALUES (?1, 'a', '[]', NULL, 0), (?1, 'b', '[]', NULL, 0)";
                c.execute(used, [SWARM]).unwrap();
                c.execute("INSERT INTO meta VALUES ('node_id', ?1)", [NODE])
                    .unwrap();
            }
            drop(c);
            let mut s = SqliteStore::open_to_serve(&dir, faults()).unwrap();
            assert_eq!(s.take_start_notes(), Vec::<String>::new());
            assert!(s.damage.borrow().is_empty());
            let node = s.node_id(NodeId::from_u128(7)).unwrap();
            assert_eq!(node.to_string() == NODE, !empty);
            drop(s);
            let mut s = SqliteStore::open_to_serve(&dir, faults()).unwrap();
            assert_eq!(s.node_id(NodeId::from_u128(8)).unwrap(), node);
            drop(s);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// A home with a ledger and what `fill` puts into it.
    #[cfg(unix)]
    fn ledger_at(name: &str, fill: &str) -> std::path::PathBuf {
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
        let version = crate::schema::VERSION;
        crate::schema::make(&c, version).unwrap();
        c.execute_batch(&format!("PRAGMA user_version = {version}; {fill}"))
            .unwrap();
        dir
    }

    #[cfg(unix)]
    fn serve(dir: &std::path::Path) -> Result<SqliteStore, OpenError> {
        let faults = std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
        SqliteStore::open_to_serve(dir, faults)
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
        let passphrase = |of: &str| {
            format!("INSERT INTO operator_passphrase VALUES ({of}, 'p', 'r', 1, 1, 1, 0, 0, NULL);")
        };
        let own = |of: &str| {
            passphrase(of)
                + &format!("UPDATE principals SET has_passphrase = 1 WHERE principal_id = {of};")
        };
        let principals = format!(
            "PRAGMA foreign_keys = OFF;
             INSERT INTO principals (principal_id, kind, epoch, token_hash,
                     revoked, has_passphrase)
             VALUES ('{A}', 'operator', 1, zeroblob(32), 0, 0), ('{B}', 'operator', 1, NULL, 1, 0);
             INSERT INTO principals (principal_id, kind, operator, epoch, token_hash,
                     revoked, has_passphrase)
             VALUES ('{DRIVER}', 'driver', '{A}', 1, randomblob(32), 0, 0);"
        );
        let other = |of: &str| {
            format!("PRAGMA foreign_keys = OFF; UPDATE operator_passphrase SET principal_id = {of}")
        };
        let has = |s: &SqliteStore| s.has_passphrase(&A.parse().unwrap());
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
            let fill = principals.clone() + &own(&mine);
            let dir = ledger_at(&format!("phrase-{n}"), &fill);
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
            let fill = principals.clone() + &own(&mine) + &passphrase(of);
            let dir = ledger_at(&format!("phrases-{n}"), &fill);
            let mut store = serve(&dir).unwrap();
            assert_eq!(has(&store), Ok(true));
            assert_eq!(store.take_start_notes(), [row_note("passphrase")], "{of}");
            std::fs::remove_dir_all(dir).unwrap();
        }
        // An operator whose own row is damaged does not log in, and its passphrase stays its
        // own: the damage stops no other operator, who has none.
        let damaged = principals.clone()
            + &own(&mine)
            + "PRAGMA ignore_check_constraints = ON;"
            + &format!("UPDATE principals SET kind = 'x' WHERE principal_id = '{A}';")
            + "INSERT INTO principals (principal_id, kind, epoch, token_hash,
                     revoked, has_passphrase)
               VALUES ('op_4123456789ABCDEFGHJKMNPQRS', 'operator', 1, randomblob(32), 0, 0)";
        let dir = ledger_at("phrase-kind", &damaged);
        let store = serve(&dir).unwrap();
        let other = "op_4123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        assert_eq!(store.has_passphrase(&other), Ok(false));
        std::fs::remove_dir_all(dir).unwrap();
        let dir = ledger_at("phrase-none", &principals);
        assert_eq!(has(&serve(&dir).unwrap()), Ok(false));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A Swarm whose authority nobody knows is marked, and the other one is served.
    #[cfg(unix)]
    #[test]
    fn a_swarm_without_its_authority_is_marked() {
        let dir = ledger_at("authority", &one_swarm());
        assert!(serve(&dir).unwrap().damage.borrow().is_empty());
        change(&dir, "DELETE FROM swarm_authority");
        let s = serve(&dir).unwrap();
        let found: Vec<_> = s.damage.borrow().iter().cloned().collect();
        let swarm = S.parse().unwrap();
        assert!(
            found
                .iter()
                .any(|d| d.whose == Whose::Swarm(swarm) && d.kind == "authority"),
            "{found:?}"
        );
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Every start deletes all approvals, also one that does not say whose kernel it is of.
    #[cfg(unix)]
    #[test]
    fn a_start_deletes_an_approval_of_no_instance() {
        use swarm_kernel_core::operator::OperatorStore as _;
        let dir = ledger_at("purge", "");
        let mut store = serve(&dir).unwrap();
        let sql = "PRAGMA writable_schema = ON;
             UPDATE sqlite_schema SET sql = replace(sql, 'instance_id TEXT NOT NULL', 'instance_id TEXT')
                 WHERE name = 'operator_grants';
             PRAGMA schema_version = 999;";
        store.conn.execute_batch(sql).unwrap();
        let grant = "INSERT INTO operator_grants (grant_id, principal_id, node_id, instance_id,
                         kind, method, used, issued_at, expires_at)
                     VALUES (zeroblob(32), 'op', 'n', NULL, 'read', 'paseo.shadow.report', 0, 1, 2)";
        store.conn.execute_batch(grant).unwrap();
        let instance = "inst_2123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        assert_eq!(
            store.purge_grants(instance, swarm_kernel_core::traits::WallMs(1)),
            Ok(1)
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A start needs the schema that this kernel makes.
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
            let dir = ledger_at(&format!("schema-{n}"), change);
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
                         request_digest, auth_method, grant_id, result, at)
                     VALUES ('{who}', '{method}', 'o{n}', x'00', x'', 'none', '', x'00', 1);"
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
            let dir = ledger_at(&format!("operation-{n}"), &rows(&keys));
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

    #[cfg(unix)]
    const S: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";
    #[cfg(unix)]
    const NODE: &str = "node_2123456789ABCDEFGHJKMNPQRS";

    /// Statements for a ledger with one Swarm, whose policy has `lead`.
    #[cfg(unix)]
    fn one_swarm() -> String {
        let policy = r#"{"format":2,"members":[{"member_id":"lead"}]}"#;
        format!(
            "INSERT INTO swarms VALUES ('{S}', 'p', 'l', 't');
             INSERT INTO swarm_authority (swarm_id, authority, driver_epoch,
                 worker_generation, placement_revision, registered_at, lineage_revision,
                 origin, created_title, created_placement)
               VALUES ('{S}', 'native', 0, 0, 0, 1, 0, 'registered', '', '');
             INSERT INTO paseo_swarms VALUES
               ('{S}', 'off', 0, '', '', '', '', '', '', 0);
             INSERT INTO meta VALUES ('node_id', '{NODE}');
             REPLACE INTO counters VALUES ('admission_order', 9), ('lease_order', 9);
             INSERT INTO used_members VALUES ('{S}', 'lead', '[]', NULL, 0);
             INSERT INTO policies (swarm_id, revision, digest, policy_digest, policy, committed_at,
                 committed_by)
               VALUES ('{S}', 1, 'd', '{}', CAST('{policy}' AS BLOB), 1,
                 'op_2123456789ABCDEFGHJKMNPQRS');",
            policy_digest(policy.as_bytes())
        )
    }

    /// [`one_swarm`] after a switch and a hand-back, so that it can have rows of the kernel.
    #[cfg(unix)]
    fn handed_back() -> String {
        one_swarm()
            + &format!(
                "UPDATE paseo_swarms SET mode_revision = 2 WHERE swarm_id = '{S}';
                 INSERT INTO paseo_swarm_transitions VALUES ('trn_2123456789ABCDEFGHJKMNPQRS',
                     '{S}', 'op', 'kernel', 'native', 'committed', 0, 0, 1, NULL,
                     'op_2123456789ABCDEFGHJKMNPQRS', NULL, CAST(json_object('swarm_id', '{S}',
                         'operation_id', 'op', 'to', 'native', 'drain_timeout_ms', 0,
                         'expected_mode_revision', 1, 'expected_policy_revision', 1,
                         'expected_lineage_revision', 0, 'expected_placement_revision', 0) AS BLOB),
                     1, 1, 0, 0, 1, NULL,
                     (SELECT policy_digest FROM policies WHERE swarm_id = '{S}'));
                 INSERT INTO paseo_switch_settlements
                     (transition_id, item_ref, kind, disposition, recorded_at)
                   VALUES ('trn_2123456789ABCDEFGHJKMNPQRS', 'i', 'message', 'delivered', 0);"
            )
    }

    #[cfg(unix)]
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

    #[cfg(unix)]
    fn generated(name: &str, parent: &str, state: &str) -> String {
        let over = if state == "terminated" {
            "2, 'removed', 'x'"
        } else {
            "NULL, NULL, NULL"
        };
        format!(
            "INSERT INTO used_members VALUES ('{S}', '{name}', '[\"drv_2123456789ABCDEFGHJKMNPQRS\"]', NULL, 0);
             INSERT INTO lineage VALUES ('{S}', '{name}', 1, '{parent}', 'p',
                 CAST('null' AS BLOB), 1, '{state}', '{NODE}', 1, 1, 1, {over}, 0);"
        )
    }

    #[cfg(unix)]
    fn proposal(name: &str, parent: &str, state: &str) -> String {
        let over = if state == "pending" {
            "NULL, NULL"
        } else {
            "2, 'op_2123456789ABCDEFGHJKMNPQRS'"
        };
        format!(
            "INSERT INTO proposals VALUES ('prop_2123456789ABCDEFGHJKMNPQRS', '{S}', '{parent}',
                 '{name}', 'p', 'acme.chat', CAST('null' AS BLOB), 1, zeroblob(32), zeroblob(32), zeroblob(32),
                 'r', 'count', zeroblob(32), '{state}', 0, {}, {over}, NULL, NULL, '[\"drv_2123456789ABCDEFGHJKMNPQRS\"]');",
            PROPOSAL_LIFETIME_MS
        )
    }

    #[cfg(unix)]
    fn used_in(dir: &std::path::Path) -> String {
        let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
        let sql = "SELECT group_concat(member_id) FROM (SELECT member_id FROM used_members
                   ORDER BY member_id)";
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    #[cfg(unix)]
    fn change(dir: &std::path::Path, sql: &str) {
        let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
        c.execute_batch("PRAGMA ignore_check_constraints = ON")
            .unwrap();
        assert_eq!(c.execute(sql, []).unwrap(), 1, "{sql}");
    }

    /// The record of a spawn stays when its name or that of its member cannot be read. After the repair the spawn counts for
    /// the rate again.
    #[cfg(unix)]
    #[test]
    fn a_damaged_name_keeps_the_record_of_the_spawn() {
        for (n, table) in ["lineage", "spawn_history"].into_iter().enumerate() {
            for broken in ["", "no name"] {
                let fill = handed_back()
                    + &generated("kid", "lead", "terminated")
                    + &format!(
                        "UPDATE lineage SET counted = 1;
                         INSERT INTO spawn_history VALUES ('{S}', 'kid', 1);"
                    );
                let dir = ledger_at(&format!("spawn-{n}-{}", broken.len()), &fill);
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

    /// The Swarms that a start marks, and its notes on used IDs and open deliveries.
    #[cfg(unix)]
    fn started(dir: &std::path::Path) -> (Vec<&'static str>, Vec<String>) {
        let mut s = serve(dir).unwrap();
        let mut notes = s.take_start_notes();
        notes.retain(|n| n.contains("used_members") || n.contains("deliveries_open"));
        let marks = s.damage.into_inner();
        (marks.iter().map(|d| d.kind).collect(), notes)
    }

    /// The number of the last suspension is never "none given".
    #[cfg(unix)]
    #[test]
    fn a_lost_counter_of_suspensions_refuses_the_start() {
        let dir = ledger_at("suspension", &one_swarm());
        change(&dir, "DELETE FROM counters WHERE name = 'suspension'");
        assert!(matches!(serve(&dir), Err(OpenError::Corrupt)));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Under a native host the parent of a member can be one that the kernel has no row of. Only
    /// where the kernel ends members does a lost parent keep an end from its children.
    #[cfg(unix)]
    #[test]
    fn a_parent_without_a_row_marks_only_under_the_kernel() {
        let fill = handed_back()
            + &generated("up", "lead", "active")
            + &generated("down", "up", "active")
            + "DELETE FROM lineage WHERE member_id = 'up'";
        let dir = ledger_at("no-parent", &fill);
        assert_eq!(started(&dir), (vec![], vec![]));
        change(&dir, "UPDATE swarm_authority SET authority = 'kernel'");
        assert!(started(&dir).0.contains(&"lineage member"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A name that the Swarm never used marks it, in whichever table and also in a row that is
    /// settled. The start names it with the row, and does not record it, neither at this start
    /// nor at the next. So does a name whose record is lost.
    #[cfg(unix)]
    #[test]
    fn a_name_that_nobody_had_is_damage() {
        let over = handed_back()
            + &delivery("lead", "lead", "consumed")
            + &proposal("wish", "lead", "rejected")
            + &generated("kid", "lead", "terminated")
            + &format!(
                "INSERT INTO lanes VALUES ('{S}', 'lead', 'lead', 1);
                 INSERT INTO spawn_history VALUES ('{S}', 'kid', 1);
                 UPDATE lineage SET counted = 1;
                 INSERT INTO past_sessions VALUES ('sess_2123456789ABCDEFGHJKMNPQRS', '{S}', 'lead', 1,
                     'drv_2123456789ABCDEFGHJKMNPQRS',
                     CAST('{{\"kind\":\"paseo\",\"handle\":\"h\"}}' AS BLOB), 0, 2, 'exited', NULL);
                 INSERT INTO sessions VALUES ('sess_3123456789ABCDEFGHJKMNPQRS', '{S}', 'lead', 2,
                     'drv_2123456789ABCDEFGHJKMNPQRS',
                     CAST('{{\"kind\":\"paseo\",\"handle\":\"h\"}}' AS BLOB), 0);
                 UPDATE used_members SET last_epoch = 2 WHERE member_id = 'lead';
                 INSERT INTO intents (intent_id, swarm_id, seq, kind, member_id, generation, origin,
                     depends_on, replay_key, state, lease_epoch, outcome_unknown, issued_at,
                     expires_at, settled_at, reason, exempt, binding_kind, placement, has_part)
                   VALUES ('int_2123456789ABCDEFGHJKMNPQRS', '{S}', 1, 'create', 'lead', 1, 'apply',
                     '', 'r', 'cancelled', 0, 0, 1, 2, 2, 'superseded', 0, 'paseo', '', 0);"
            );
        let open = [
            handed_back() + &delivery("lead", "lead", "queued"),
            handed_back() + &proposal("wish", "lead", "pending"),
            handed_back() + &generated("kid", "lead", "active"),
        ];
        let settled = crate::used::NAMING_ROWS.map(|(table, _, columns)| (table, columns, &over));
        let [delivery, proposal, lineage] = &open;
        let waiting = [
            ("deliveries", &["sender", "recipient"][..], delivery),
            ("proposals", &["parent_member_id"][..], proposal),
            ("lineage", &["member_id", "parent_member_id"][..], lineage),
        ];
        for (n, (table, columns, fill)) in settled.into_iter().chain(waiting).enumerate() {
            let dir = ledger_at(&format!("nobody-{n}"), fill);
            assert_eq!(started(&dir), (vec![], vec![]), "{table}");
            let before = used_in(&dir);
            let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
            for column in columns {
                let name = |sql: &str| -> String { c.query_row(sql, [], |r| r.get(0)).unwrap() };
                let was = name(&format!("SELECT {column} FROM {table}"));
                let set = |name: &str| {
                    let sql = format!("UPDATE {table} SET {column} = '{name}'");
                    assert_eq!(c.execute(&sql, []).unwrap(), 1);
                };
                set("zed");
                let note = format!(
                    "swarm {S}: used_members has no row for \"zed\" (named by row 1 of {table})"
                );
                for _ in 0..2 {
                    let (marks, notes) = started(&dir);
                    assert!(!marks.is_empty(), "{table} {column}");
                    assert_eq!(notes, std::slice::from_ref(&note), "{table} {column}");
                }
                assert_eq!(used_in(&dir), before);
                set(&was);
                assert_eq!(started(&dir), (vec![], vec![]), "{table} {column}");
                // The record of the name is lost instead.
                let kept: String = name(&format!(
                    "SELECT asked_by FROM used_members WHERE member_id = '{was}'"
                ));
                let last = "SELECT last_epoch FROM used_members WHERE member_id = ?1";
                let last: i64 = c.query_row(last, [&was], |r| r.get(0)).unwrap();
                c.execute("DELETE FROM used_members WHERE member_id = ?1", [&was])
                    .unwrap();
                let (marks, notes) = started(&dir);
                assert!(!marks.is_empty() && notes.len() == 1, "{table} {column}");
                assert!(
                    notes
                        .concat()
                        .contains(&format!("{was:?} (named by row 1 of "))
                );
                c.execute(
                    "INSERT INTO used_members VALUES (?1, ?2, ?3, NULL, ?4)",
                    rusqlite::params![S, &was, &kept, last],
                )
                .unwrap();
                assert_eq!(started(&dir), (vec![], vec![]), "{table} {column}");
            }
            drop(c);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// A start names ten IDs of a Swarm and counts the others.
    #[cfg(unix)]
    #[test]
    fn a_start_counts_the_names_beyond_ten() {
        for lost in [10, 12] {
            let rows: Vec<String> = (0..lost)
                .map(|n| format!("INSERT INTO spawn_history VALUES ('{S}', 'kid{n:02}', 1);"))
                .collect();
            let dir = ledger_at(&format!("many-{lost}"), &(one_swarm() + &rows.concat()));
            let (_, notes) = started(&dir);
            let [note] = &notes[..] else {
                panic!("{notes:?}");
            };
            assert_eq!(note.matches("named by row").count(), 10, "{note}");
            assert_eq!(note.ends_with(" and 2 more"), lost == 12, "{note}");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// The index of the open deliveries lost entries, has a stale one, or both (N33). Each marks
    /// the Swarm, and `REINDEX` repairs it. A stale entry of no Swarm refuses the start.
    #[cfg(unix)]
    #[test]
    fn a_stale_index_of_the_open_deliveries_is_damage() {
        const OTHER: &str = "swarm_3123456789ABCDEFGHJKMNPQRS";
        let id = |n: usize| format!("dlv_{n}123456789ABCDEFGHJKMNPQRS");
        const NOBODY: &str = "swarm_4123456789ABCDEFGHJKMNPQRS";
        // Two open deliveries and a settled one, and a Swarm beside them.
        let beside = handed_back()
            .replace(S, OTHER)
            .replace("trn_2", "trn_3")
            .replace("'l', 't'", "'m', 't'")
            .replace("INSERT INTO meta", "REPLACE INTO meta");
        let mut fill = handed_back() + &beside;
        fill += &format!("INSERT INTO seqs VALUES ('{S}', '{NODE}', 3), ('{OTHER}', '{NODE}', 3);");
        for (n, state) in [(1, "queued"), (2, "queued"), (3, "consumed")] {
            let of = delivery("lead", "lead", state)
                .replace(&id(2), &id(n))
                .replace(&format!("'{NODE}', 1,"), &format!("'{NODE}', {n},"))
                .replace(" 9, 3,", &format!(" 9, {n},"));
            let own = |l: &&str| !l.contains("INTO seqs");
            fill += &of.lines().filter(own).collect::<Vec<_>>().join("\n");
        }
        // After `first`, rebuilds the index with other entries than its text says, and runs
        // `then` beside it.
        let index = |dir: &std::path::Path, first: &str, entries: &str, then: &str| {
            let open = || {
                let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
                c.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
                c
            };
            let find = "SELECT sql FROM sqlite_schema WHERE name = 'deliveries_open'";
            let text: String = open().query_row(find, [], |r| r.get(0)).unwrap();
            let (head, _) = text.split_once("WHERE").unwrap();
            let says = |sql: &str| {
                let c = open();
                c.execute_batch("PRAGMA writable_schema = ON").unwrap();
                let set = "UPDATE sqlite_schema SET sql = ?1 WHERE name = 'deliveries_open'";
                assert_eq!(c.execute(set, [sql]).unwrap(), 1);
            };
            open().execute_batch(first).unwrap();
            if !entries.is_empty() {
                says(&format!("{head}WHERE {entries}"));
                open().execute_batch("REINDEX deliveries_open").unwrap();
            }
            says(&format!("{head}WHERE delivery_id = ''"));
            open().execute_batch(then).unwrap();
            says(&text);
        };
        let (a, b, c) = (id(1), id(2), id(3));
        let to = |swarm: &str| {
            format!("UPDATE deliveries SET swarm = '{swarm}' WHERE delivery_id = '{a}'")
        };
        let gone = format!("DELETE FROM deliveries WHERE delivery_id = '{a}'");
        let one_for_one = format!("delivery_id IN ('{a}', '{c}')");
        // What it is, `first`, the entries, `then`, and the marked Swarms or no start.
        type Case<'a> = (&'a str, &'a str, &'a str, &'a str, Option<&'a [&'a str]>);
        let cases: [Case<'_>; 8] = [
            ("as it is", "", "", "", Some(&[])),
            ("all gone", "", "delivery_id = ''", "", Some(&[S])),
            (
                "one gone",
                "",
                &format!("delivery_id = '{b}'"),
                "",
                Some(&[S]),
            ),
            ("one stale", "", "delivery_id <> ''", "", Some(&[S])),
            ("one gone, one stale", "", &one_for_one, "", Some(&[S])),
            ("one without a row", "", "", &gone, Some(&[S])),
            (
                "one of the other Swarm",
                "",
                "",
                &to(OTHER),
                Some(&[S, OTHER]),
            ),
            ("one of no Swarm", &to(NOBODY), "", &to(S), None),
        ];
        for (n, (what, first, entries, then, whose)) in cases.into_iter().enumerate() {
            let dir = ledger_at(&format!("index-{n}"), &fill);
            index(&dir, first, entries, then);
            if let Some(whose) = whose {
                let (marks, notes) = started(&dir);
                assert_eq!(marks, vec!["delivery"; whose.len()], "{what}: {notes:?}");
                let note = |s: &&str| {
                    format!(
                        "swarm {s}: the index deliveries_open does not have the open rows of \
                         deliveries"
                    )
                };
                assert_eq!(notes, whose.iter().map(note).collect::<Vec<_>>(), "{what}");
            } else {
                assert!(matches!(serve(&dir), Err(OpenError::Corrupt)), "{what}");
            }
            let c = Connection::open(dir.join(crate::DB_FILE)).unwrap();
            c.execute_batch("REINDEX deliveries_open").unwrap();
            drop(c);
            let after = started(&dir).1;
            assert_eq!(after, [""; 0], "{what}");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}
