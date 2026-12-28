//! The reads of deliveries that the kernel makes all the time (SPEC §15.11 "What a running
//! kernel notices"): for a lease, a status, a wake, the limits of an admission and the
//! timer. They pass over what is settled, by the index `deliveries_open`, so that they do not
//! get slower with the history. None of them names the index: without it they are slow, and
//! still right.

use crate::DELIVERY_COLUMNS;
use crate::damage::served;
use crate::schema::not_settled;

/// The open deliveries of the Swarm ?1. `by` is what [`crate::Lookups`] puts after the table.
pub(crate) fn of_swarm(by: &str) -> String {
    format!(
        "SELECT {DELIVERY_COLUMNS}, terminal_at FROM deliveries {by}
         WHERE swarm = ?1 AND {} ORDER BY admission_order",
        not_settled!()
    )
}

/// What the timer settles at ?1, of the Swarms that are not in the list ?2. The `+` keeps
/// SQLite from reading the whole history in the order that is asked for.
pub(crate) fn due() -> String {
    format!(
        "SELECT {DELIVERY_COLUMNS}, terminal_at FROM deliveries
         WHERE (state IN ('queued', 'dispatching') OR (state = 'uncertain' AND stranded = 1))
           AND expires_at <= ?1 AND {} AND {}
         ORDER BY +admission_order",
        not_settled!(),
        served!("swarm", "?2")
    )
}

/// The Swarms with something that a timer pass can have to end, one question for each table and
/// none for each Swarm. What is left out is named, so a state that nobody can read is found.
/// Proposals are read by their state alone, here as everywhere.
pub(crate) fn with_work() -> [(&'static str, &'static str); 4] {
    [
        (
            "delivery",
            concat!(
                "SELECT DISTINCT swarm FROM deliveries WHERE ",
                not_settled!(),
                " AND (state IN ('queued', 'uncertain')) IS NOT 1"
            ),
        ),
        (
            "intent",
            // Without the name SQLite takes `intents_by_state`, with every intent that is over.
            "SELECT DISTINCT swarm_id FROM intents INDEXED BY intents_open
             WHERE state NOT IN ('done', 'failed', 'cancelled')",
        ),
        (
            "proposal",
            "SELECT DISTINCT swarm_id FROM proposals WHERE state = 'pending'",
        ),
        (
            "lineage",
            "SELECT DISTINCT swarm_id FROM lineage WHERE state != 'terminated' AND state != 'active'",
        ),
    ]
}

macro_rules! count {
    ($($of:tt)+) => {
        concat!(
            "SELECT COUNT(*) FROM deliveries
             WHERE state IN ('queued', 'dispatching', 'uncertain') AND ",
            $($of)+
        )
    };
}

/// How many deliveries count for a limit: of the kernel, of the Swarm ?1, of its sender ?2 and
/// of its recipient ?2. Those of one Swarm go by the index of the states.
pub(crate) const OF_KERNEL: &str = count!(not_settled!());
pub(crate) const OF_SWARM: &str = count!("swarm = ?1");
pub(crate) const OF_SENDER: &str = count!("swarm = ?1 AND sender = ?2");
pub(crate) const OF_RECIPIENT: &str = count!("swarm = ?1 AND recipient = ?2");

/// After the columns and the table: the first ?4 messages of the Swarm ?1 behind the message
/// (?2, ?3), settled ones too. It reads neither what is before nor what is after them.
pub(crate) const PAGE: &str =
    "WHERE swarm = ?1 AND (node, seq) > (?2, ?3) ORDER BY node, seq LIMIT ?4";

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use rusqlite::Connection;
    use swarm_kernel_core::delivery::DeliveryState;

    fn ledger() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        crate::schema::make(&db, crate::schema::VERSION).unwrap();
        db
    }

    /// How SQLite carries out `sql`.
    fn plan(db: &Connection, sql: &str) -> String {
        let mut stmt = db.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let steps = stmt.raw_query().mapped(|r| r.get::<_, String>(3));
        steps.map(Result::unwrap).collect::<Vec<_>>().join("; ")
    }

    /// A change of a WHERE clause would bring the scan of the history back unseen.
    #[test]
    fn no_read_goes_through_what_is_settled() {
        let db = ledger();
        let page = format!("SELECT {DELIVERY_COLUMNS} FROM deliveries {PAGE}");
        let of_state = "INDEX deliveries_by_state (swarm=? AND state=?)";
        let all = [
            (of_swarm(""), "INDEX deliveries_open (swarm=?)"),
            (due(), "INDEX deliveries_open"),
            (OF_KERNEL.to_owned(), "INDEX deliveries_open"),
            (OF_SWARM.to_owned(), of_state),
            (OF_SENDER.to_owned(), of_state),
            (OF_RECIPIENT.to_owned(), of_state),
            (page.clone(), "(swarm=? AND (node,seq)>(?,?))"),
        ];
        for (sql, by) in all {
            let plan = plan(&db, &sql);
            assert!(plan.contains(by), "{sql}: {plan}");
        }
        let indexes = [
            "deliveries_open",
            "intents_open",
            "proposals_pending",
            "lineage_live",
        ];
        for ((_, sql), by) in with_work().into_iter().zip(indexes) {
            let plan = plan(&db, sql);
            assert!(plan.contains(&format!("INDEX {by}")), "{sql}: {plan}");
            assert!(!plan.contains("TEMP B-TREE"), "{sql}: {plan}");
        }
        // In the order of the index, without a sort.
        for sql in [of_swarm(""), page] {
            assert!(!plan(&db, &sql).contains("TEMP B-TREE"), "{sql}");
        }
        // They still work without it.
        db.execute_batch("DROP INDEX deliveries_open").unwrap();
        db.prepare(&of_swarm("")).unwrap();
        db.prepare(&due()).unwrap();
        db.prepare(OF_KERNEL).unwrap();
    }

    /// Only a row that readably says that it is settled, and when, is left out.
    #[test]
    fn the_index_leaves_out_only_what_is_readably_settled() {
        let db = ledger();
        let find = "SELECT sql FROM sqlite_schema WHERE name = 'deliveries_open'";
        let sql: String = db.query_row(find, [], |r| r.get(0)).unwrap();
        let (_, condition) = sql.split_once("WHERE ").unwrap();
        assert_eq!(condition, not_settled!());
        let open = |state: &str, end: &str| -> Option<bool> {
            let sql =
                format!("SELECT {condition} FROM (SELECT {state} AS state, {end} AS terminal_at)");
            db.query_row(&sql, [], |r| r.get(0)).unwrap()
        };
        let mut settled = 0;
        for s in DeliveryState::ALL {
            let word = format!("'{}'", s.as_str());
            settled += usize::from(s.is_terminal());
            assert_eq!(open(&word, "5"), Some(!s.is_terminal()), "{word}");
            for end in ["NULL", "'5'", "x'05'", "5.5"] {
                assert_eq!(open(&word, end), Some(true), "{word} {end}");
            }
        }
        assert!(settled > 0);
        for word in [
            "NULL",
            "''",
            "'other'",
            "'Expired'",
            "x'65787069726564'",
            "7",
        ] {
            for end in ["5", "NULL", "'x'"] {
                assert_eq!(open(word, end), Some(true), "{word} {end}");
            }
        }
    }
}
