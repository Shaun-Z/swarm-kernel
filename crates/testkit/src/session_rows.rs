//! SQL for tests that change or read the rows of sessions in a ledger (SPEC §15.4). A current
//! session is in `sessions`, one that is over in `past_sessions`. This is plain SQL and goes
//! past the store on purpose: a fault of the store's own move must not hide here too.
//!
//! Each function returns statements for `Connection::execute_batch`. `filter` is a SQL condition
//! on the columns of the table that the rows are in now.

/// Both tables as one, for `FROM`: the columns of a session, `ended_at`, `end_reason` and
/// `replaced_at` (all NULL for a current one), and `row`, the row number in its own table.
pub const EVERY_SESSION: &str = "(SELECT rowid AS row, session_id, swarm_id, member, epoch, driver,
        binding, suspended, NULL AS ended_at, NULL AS end_reason, NULL AS replaced_at
    FROM sessions
    UNION ALL SELECT rowid, session_id, swarm_id, member, epoch, driver, binding, suspended,
        ended_at, end_reason, replaced_at
    FROM past_sessions)";

const COLUMNS: &str = "session_id, swarm_id, member, epoch, driver, binding, suspended";

/// An old page of `sessions` is back: the rows are current again, and `past_sessions` still has
/// them. The kernel notices that at the first read that would give power.
#[must_use]
pub fn old_page(filter: &str) -> String {
    format!("INSERT INTO sessions ({COLUMNS}) SELECT {COLUMNS} FROM past_sessions WHERE {filter};")
}

/// The rows are current again, and nothing in the ledger says that they were over: the events of
/// their end say something else. It stands for a session that was never ended.
#[must_use]
pub fn reopened(filter: &str) -> String {
    let unsaid = format!(
        "UPDATE audit SET kind = 'member.probing' WHERE kind = 'session.ended' AND EXISTS (
             SELECT 1 FROM past_sessions WHERE ({filter})
                 AND substr(audit.detail, 1, length(session_id) + 9)
                     = 'session ' || session_id || ' ');"
    );
    format!(
        "{} {} DELETE FROM past_sessions WHERE {filter};",
        in_log(&unsaid),
        old_page(filter)
    )
}

/// `sql` may change and delete events: the log refuses that otherwise.
#[must_use]
pub fn in_log(sql: &str) -> String {
    // The start compares the text of the schema.
    let guard = |change: &str| {
        format!(
            "CREATE TRIGGER audit_no_{} BEFORE {change} ON audit
BEGIN
    SELECT RAISE(ABORT, 'audit is append-only');
END;",
            change.to_lowercase()
        )
    };
    format!(
        "DROP TRIGGER audit_no_update; DROP TRIGGER audit_no_delete; {sql} {} {}",
        guard("UPDATE"),
        guard("DELETE")
    )
}

/// No delivery of these is stranded, and no event says that one was: a kernel before SPEC §15.9
/// "Stranded" left the ledger like that.
#[must_use]
pub fn never_stranded(filter: &str) -> String {
    let unsaid = "UPDATE audit SET detail = replace(detail, ' stranded reason owner_changed', ''),
             kind = iif(kind = 'delivery.stranded', 'member.probing', kind)
         WHERE (kind = 'delivery.stranded' OR detail LIKE '% stranded reason owner_changed%')
             AND delivery_id IN (SELECT delivery_id FROM deliveries WHERE stranded = 0);";
    format!(
        "UPDATE deliveries SET stranded = 0 WHERE {filter}; {}",
        in_log(unsaid)
    )
}

/// The current sessions are over at `at` because of `reason`, without anything else that belongs
/// to an end.
#[must_use]
pub fn ended(filter: &str, at: u64, reason: &str) -> String {
    over(filter, &format!("{at}, '{reason}', NULL"))
}

/// The current sessions are over because another one replaced them at `at`.
#[must_use]
pub fn replaced(filter: &str, at: u64) -> String {
    over(filter, &format!("NULL, NULL, {at}"))
}

/// The current sessions are also in `past_sessions`, where only `columns` say `values` of the
/// end: whether they are over cannot be read, although their own rows read.
#[must_use]
pub fn also_over(filter: &str, columns: &str, values: &str) -> String {
    format!(
        "INSERT INTO past_sessions ({COLUMNS}, {columns})
             SELECT {COLUMNS}, {values} FROM sessions WHERE {filter};"
    )
}

fn over(filter: &str, how: &str) -> String {
    format!(
        "INSERT INTO past_sessions ({COLUMNS}, ended_at, end_reason, replaced_at)
             SELECT {COLUMNS}, {how} FROM sessions WHERE {filter};
         DELETE FROM sessions WHERE {filter};"
    )
}

/// `used_members.last_epoch` is what the two tables say, for every member: after a test has
/// added or removed sessions as a whole, so that only its own damage is left.
pub const COUNT_EPOCHS: &str = "UPDATE used_members SET last_epoch = coalesce((SELECT max(s.epoch)
        FROM (SELECT swarm_id, member, epoch FROM sessions
              UNION ALL SELECT swarm_id, member, epoch FROM past_sessions) AS s
        WHERE s.swarm_id = used_members.swarm_id AND s.member = used_members.member_id), 0);";
