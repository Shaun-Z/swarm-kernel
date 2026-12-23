//! What a kernel that starts to serve does about broken values (SPEC §15.11).
//!
//! `PRAGMA quick_check` refuses the whole file for one value that breaks a `CHECK` or a
//! `NOT NULL`. Such a value stops only what rests on its row, so this finds the rows and
//! whose they are. Everything else the check reports, and every broken value whose
//! owner stays unknown, still refuses the start. The offline commands do not come here:
//! they refuse a ledger that fails the check.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension};
use swarm_kernel_core::authority::{Authority, HandbackPart, NativeMode, TransitionPhase};
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::ids::SwarmId;
use swarm_kernel_core::lineage::{IntentState, LineageState, ProposalState};

use crate::codec::{MAX_NUMBER, sql_err};
use crate::{OpenError, SqliteStore, parse_principal};

/// Whose the rows of a table are, and what rests on them.
struct Table {
    name: &'static str,
    /// A row, as the log names it.
    kind: &'static str,
    /// SQL for the Swarm of a row `t`.
    swarm: Option<&'static str>,
    /// What a broken row without a readable Swarm means.
    other: Other,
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

const fn of_swarm(name: &'static str, kind: &'static str, swarm: &'static str) -> Table {
    Table {
        name,
        kind,
        swarm: Some(swarm),
        other: Other::Refuse,
    }
}

const fn of(name: &'static str, kind: &'static str, other: Other) -> Table {
    Table {
        name,
        kind,
        swarm: None,
        other,
    }
}

const WINDOW: &str = "(SELECT w.swarm_id FROM shadow_windows AS w WHERE w.window_id = t.window_id)";
const TRANSITION: &str =
    "(SELECT s.swarm_id FROM swarm_transitions AS s WHERE s.transition_id = t.transition_id)";
const HANDBACK: &str =
    "(SELECT h.swarm_id FROM handbacks AS h WHERE h.handback_id = t.handback_id)";

/// Every table of the schema.
const TABLES: &[Table] = &[
    of("audit", "audit", Other::Row),
    of_swarm("availability", "availability", "t.swarm_id"),
    of("counters", "counter", Other::Refuse),
    of_swarm("credentials", "credential", "t.swarm_id"),
    of_swarm("deliveries", "delivery", "t.swarm"),
    of_swarm("driver_attachments", "attachment", "t.swarm_id"),
    Table {
        name: "grants",
        kind: "grant",
        swarm: Some("t.swarm_id"),
        other: Other::Principal("principal"),
    },
    of_swarm("handback_items", "handback item", HANDBACK),
    of_swarm("handbacks", "handback", "t.swarm_id"),
    of_swarm("idempotency", "idempotency", "t.swarm"),
    of_swarm("intents", "intent", "t.swarm_id"),
    of_swarm("lanes", "lane", "t.swarm"),
    of_swarm("lineage", "lineage member", "t.swarm_id"),
    of_swarm("member_launch", "launch", "t.swarm_id"),
    of_swarm("messages", "message", "t.swarm"),
    of("meta", "meta", Other::Refuse),
    of("operations", "operation", Other::Row),
    of("operator_attempts", "attempt counter", Other::Refuse),
    Table {
        name: "operator_grants",
        kind: "approval",
        swarm: Some("t.swarm_id"),
        other: Other::Row,
    },
    of("operator_passphrase", "passphrase", Other::Row),
    of_swarm("policies", "policy", "t.swarm_id"),
    of("principals", "principal", Other::Principal("principal_id")),
    of_swarm("proposals", "proposal", "t.swarm_id"),
    of_swarm("seqs", "message counter", "t.swarm"),
    of_swarm("sessions", "session", "t.swarm_id"),
    of_swarm("shadow_aggregates", "shadow aggregate", WINDOW),
    of_swarm("shadow_aliases", "shadow alias", WINDOW),
    of_swarm("shadow_attempts", "shadow attempt", WINDOW),
    of_swarm("shadow_captures", "shadow capture", WINDOW),
    of_swarm("shadow_gaps", "shadow gap", WINDOW),
    of_swarm("shadow_lineage", "shadow lineage", WINDOW),
    of_swarm("shadow_observations", "shadow observation", WINDOW),
    of_swarm("shadow_proposals", "shadow proposal", WINDOW),
    of_swarm("shadow_scope_changes", "shadow scope change", WINDOW),
    of_swarm("shadow_windows", "shadow window", "t.swarm_id"),
    of_swarm("spawn_history", "spawn history", "t.swarm_id"),
    of_swarm("swarm_authority", "authority", "t.swarm_id"),
    of_swarm("swarm_transitions", "transition", "t.swarm_id"),
    of_swarm("swarms", "swarm", "t.swarm_id"),
    of_swarm("switch_manifest", "manifest item", TRANSITION),
    of_swarm("switch_settlements", "settlement", TRANSITION),
];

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

/// From here on a kernel does not start: far from the last number SQLite has, and far more
/// than any kernel writes from the largest number of the protocol on.
const AUDIT_NUMBERS_END: u64 = 1 << 62;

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
        let mut notes = Vec::new();
        for (name, broken) in self.broken_values()? {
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
                self.owners(table, &failed.join(" OR "), broken.checks, &mut notes)?;
            }
            for (column, count) in broken.nulls {
                if !columns.contains(&column) {
                    return Err(OpenError::Corrupt);
                }
                // SQLite takes `IS NULL` to be false for a `NOT NULL` column.
                let missing = format!("typeof(t.{column}) = 'null'");
                self.owners(table, &missing, count, &mut notes)?;
            }
        }
        for word in WORDS {
            self.unknown_words(word)?;
        }
        if self.last_audit_number()? > MAX_NUMBER {
            notes.push(
                "a stored audit row has a damaged number; new audit rows are numbered after it"
                    .to_owned(),
            );
        }
        notes.sort_unstable();
        notes.dedup();
        self.start_notes = notes;
        Ok(())
    }

    /// What the check of the start passed over without marking a Swarm: one line for
    /// each principal and each kind of row, never the content of a row.
    pub fn take_start_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.start_notes)
    }

    /// The number after which SQLite numbers the next audit row. Every write of every
    /// Swarm adds one, so nothing could be written once the numbers are used up.
    fn last_audit_number(&self) -> Result<u64, OpenError> {
        // A number that is no integer is as good as used up: SQLite's own table has no type.
        let sql = "SELECT max(coalesce((SELECT max(id) FROM audit), 0),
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
        notes: &mut Vec<String>,
    ) -> Result<(), OpenError> {
        let name = table.name;
        let sql = format!("SELECT count(*) FROM {name} AS t WHERE {condition}");
        let found: i64 = self
            .conn
            .query_row(&sql, [], |r| r.get(0))
            .map_err(|e| open_err(&e))?;
        if found != expected {
            return Err(OpenError::Corrupt);
        }
        let (swarm, principal) = table.owner();
        let sql =
            format!("SELECT DISTINCT {swarm}, {principal} FROM {name} AS t WHERE {condition}");
        let mut stmt = self.conn.prepare(&sql).map_err(|e| open_err(&e))?;
        let mut rows = stmt.query([]).map_err(|e| open_err(&e))?;
        while let Some(row) = rows.next().map_err(|e| open_err(&e))? {
            if let Some(swarm) = readable::<SwarmId>(row, 0) {
                self.damaged(Some(swarm), table.kind);
                continue;
            }
            let principal = readable::<String>(row, 1).and_then(|p| parse_principal(&p).ok());
            match (table.other, principal) {
                (Other::Principal(_), Some(p)) => notes.push(format!(
                    "{p}: a stored {} row is damaged; what rests on it is refused until it is \
                     repaired",
                    table.kind
                )),
                (Other::Row, _) => notes.push(format!(
                    "a stored {} row is damaged; it marks no swarm and is passed over",
                    table.kind
                )),
                (Other::Refuse | Other::Principal(_), _) => return Err(OpenError::Corrupt),
            }
        }
        Ok(())
    }

    /// Records the Swarms with a word that this kernel does not know.
    fn unknown_words(&self, word: &Word) -> Result<(), OpenError> {
        let table = table(word.table)?;
        let (swarm, _) = table.owner();
        let sql = format!(
            "SELECT DISTINCT {swarm}, t.{column} FROM {name} AS t WHERE t.{column} IS NOT NULL",
            column = word.column,
            name = table.name
        );
        let mut stmt = self.conn.prepare(&sql).map_err(|e| open_err(&e))?;
        let mut rows = stmt.query([]).map_err(|e| open_err(&e))?;
        while let Some(row) = rows.next().map_err(|e| open_err(&e))? {
            if readable::<String>(row, 1).is_some_and(|w| (word.known)(&w)) {
                continue;
            }
            let swarm = readable::<SwarmId>(row, 0).ok_or(OpenError::Corrupt)?;
            self.damaged(Some(swarm), table.kind);
        }
        Ok(())
    }
}

impl Table {
    /// SQL for the Swarm and the principal of a row `t`.
    fn owner(&self) -> (&'static str, &'static str) {
        let principal = match self.other {
            Other::Principal(column) => column,
            Other::Refuse | Other::Row => "NULL",
        };
        (self.swarm.unwrap_or("NULL"), principal)
    }
}

fn open_err(e: &rusqlite::Error) -> OpenError {
    OpenError::from(sql_err(e))
}

/// Column `at` if it can be read; a value of another type or form counts as none.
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
        let schema = include_str!("../../../protocol/schema/shadow.json");
        let schema: Value = serde_json::from_str(schema).unwrap();
        let filter = &schema["$defs"]["shadow.stages.params"]["properties"];
        for (name, known) in [
            ("operation", &OPERATIONS[..]),
            ("stage", &STAGES),
            ("classification", &CLASSIFICATIONS),
        ] {
            assert_eq!(filter[name]["enum"], serde_json::json!(known));
        }
        let facts = schema["$defs"]["fact_observation"]["oneOf"].as_array();
        let facts = facts.unwrap().iter();
        let facts: Vec<&Value> = facts.map(|f| &f["properties"]["fact"]["const"]).collect();
        assert_eq!(facts, FACTS);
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
            let (swarm, principal) = t.owner();
            c.prepare(&format!("SELECT {swarm}, {principal} FROM {} AS t", t.name))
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
            let owners = s.owners(principals, broken, expected, &mut notes);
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
}
