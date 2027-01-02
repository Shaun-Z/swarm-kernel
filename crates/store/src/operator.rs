//! Operator passphrases, the attempt counter and grants (SPEC §12.4, store v7).
//!
//! Hashes are stored as PHC strings and never leave this module except to the CLI
//! that verifies them. A row that does not decode is [`StoreError::Corrupt`].

use rusqlite::{Connection, OptionalExtension, params};
use swarm_kernel_core::ids::{KernelInstanceId, OperatorId, SwarmId};
use swarm_kernel_core::operator::{
    Acceptance, Attempts, Booking, Grant, GrantId, GrantKind, GrantWithdrawal, OperatorStore,
    PassphraseRecord, Secret, SeenSession, StoredHash, Verified,
};
use swarm_kernel_core::traits::{AuditEvent, PrincipalRef, StoreError, WallMs};

use crate::codec::{corrupt, int, parse, sql_err, uint};
use crate::damage::Of;
use crate::{AuditCtx, SqliteStore, points, push_audit, stored_principal};

fn audit(tx: &crate::Tx<'_>, at: WallMs, event: &AuditEvent) -> Result<(), StoreError> {
    push_audit(
        tx,
        AuditCtx {
            at,
            swarm: None,
            delivery: None,
        },
        event,
    )
}

/// [`check_operator`], and it still has the passphrase that approved this
/// ([`OperatorStore::rely_on_secret`]). A recovery code approves nothing but a new passphrase.
pub(crate) fn check_approval(
    tx: &Connection,
    op: &OperatorId,
    epoch: u64,
    by: &Verified,
) -> Result<(), StoreError> {
    check_operator(tx, op, epoch)?;
    if by.operator == *op && by.secret == Secret::Passphrase {
        check_secret(tx, by)
    } else {
        Err(StoreError::SecretChanged)
    }
}

/// The hash of `secret`, or None when the stored one is gone or damaged. A read that only failed
/// just now is an error, so that nobody counts a try against it.
fn stored_hash(
    tx: &Connection,
    op: &OperatorId,
    secret: Secret,
) -> Result<Option<StoredHash>, StoreError> {
    let record = match read_passphrase(tx, op) {
        Err(e) if e.is_passing() => return Err(e),
        record => record.ok().flatten(),
    };
    Ok(record.map(|r| {
        StoredHash(match secret {
            Secret::Passphrase => r.phc,
            Secret::Recovery => r.recovery_phc,
        })
    }))
}

fn read_passphrase(
    c: &Connection,
    operator: &OperatorId,
) -> Result<Option<PassphraseRecord>, StoreError> {
    type Row = (String, String, i64, i64, i64);
    let row: Option<Row> = c
        .query_row(
            "SELECT phc, recovery_phc, format, set_at, changed_at
             FROM operator_passphrase NOT INDEXED WHERE principal_id = ?1",
            [operator.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    as_said(c, operator, row.is_some())?;
    row.map(|(phc, recovery_phc, format, set, changed)| {
        Ok(PassphraseRecord {
            principal: *operator,
            phc,
            recovery_phc,
            format: u32::try_from(format).map_err(|_| corrupt())?,
            set_at: WallMs(uint(set)?),
            changed_at: WallMs(uint(changed)?),
        })
    })
    .transpose()
}

fn check_secret(tx: &Connection, by: &Verified) -> Result<(), StoreError> {
    let column = match by.secret {
        Secret::Passphrase => "phc",
        Secret::Recovery => "recovery_phc",
    };
    let same: bool = tx
        .query_row(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM operator_passphrase NOT INDEXED
                 WHERE principal_id = ?1 AND {column} = ?2)"
            ),
            [&by.operator.to_string(), &by.hash.0],
            |r| r.get(0),
        )
        .map_err(|e| sql_err(&e))?;
    if same {
        Ok(())
    } else {
        Err(StoreError::SecretChanged)
    }
}

/// The operator must exist, be live and still be at `epoch`.
fn check_operator(tx: &Connection, op: &OperatorId, epoch: u64) -> Result<(), StoreError> {
    let row: Option<(i64, bool)> = tx
        .query_row(
            "SELECT epoch, revoked FROM principals WHERE principal_id = ?1 AND kind = 'operator'",
            [op.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    match row {
        Some((e, false)) if uint(e)? == epoch => Ok(()),
        _ => Err(StoreError::Conflict),
    }
}

fn read_attempts(c: &Connection, op: &OperatorId) -> Result<Option<Attempts>, StoreError> {
    let row: Option<(i64, i64, Option<i64>)> = c
        .query_row(
            "SELECT failures, booked, last_attempt_at FROM operator_passphrase NOT INDEXED
             WHERE principal_id = ?1",
            [op.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    let Some((failures, booked, last)) = row else {
        return Ok(None);
    };
    let attempts = Attempts {
        failures: u32::try_from(failures).map_err(|_| corrupt())?,
        booked: uint(booked)?,
        last: last.map(uint).transpose()?.map(WallMs),
    };
    if attempts.is_consistent() {
        Ok(Some(attempts))
    } else {
        Err(corrupt())
    }
}

/// Refuses the passphrase that has `over` as its `changed_at`: the log knows of a later one, or
/// that it was taken away.
fn not_over(c: &Connection, op: &OperatorId, over: Option<u64>) -> Result<(), StoreError> {
    let Some(over) = over else { return Ok(()) };
    let stored: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM operator_passphrase NOT INDEXED
                           WHERE principal_id = ?1 AND changed_at = ?2)",
            params![op.to_string(), int(over)?],
            |r| r.get(0),
        )
        .map_err(|e| sql_err(&e))?;
    if stored { Err(corrupt()) } else { Ok(()) }
}

fn set_attempts(tx: &Connection, op: &OperatorId, attempts: Attempts) -> Result<(), StoreError> {
    let last = attempts.last.map(|t| int(t.0)).transpose()?;
    let known = tx
        .execute(
            "UPDATE operator_passphrase
             SET failures = ?2, booked = ?3, last_attempt_at = ?4 WHERE principal_id = ?1",
            params![
                op.to_string(),
                attempts.failures,
                int(attempts.booked)?,
                last
            ],
        )
        .map_err(|e| sql_err(&e))?;
    if known == 1 { Ok(()) } else { Err(corrupt()) }
}

/// Deletes the passphrase and every grant of `operator`, and every passphrase of nobody that
/// could be of nobody else (rotation and revocation, inside their transaction). Not for a
/// driver or an observer: a passphrase that bears its ID is an operator's with a damaged name.
pub(crate) fn forget_operator(
    tx: &crate::Tx<'_>,
    operator: &OperatorId,
    at: WallMs,
) -> Result<(), StoreError> {
    let principal = operator.to_string();
    tx.execute(
        "DELETE FROM operator_passphrase NOT INDEXED WHERE principal_id = ?1",
        [&principal],
    )
    .map_err(|e| sql_err(&e))?;
    tx.execute(
        "UPDATE principals NOT INDEXED SET has_passphrase = 0 WHERE principal_id = ?1",
        [&principal],
    )
    .map_err(|e| sql_err(&e))?;
    tx.execute(
        "DELETE FROM operator_grants NOT INDEXED WHERE principal_id = ?1",
        [&principal],
    )
    .map_err(|e| sql_err(&e))?;
    forget_nobodys(tx, operator, at)
}

/// SQL for a passphrase that is nobody's: only operators have one, and the ID says who is one
/// also when the column `kind` is damaged. A revocation deletes the passphrase with the token,
/// so the name in this row is damaged, or the row that it named is lost.
const NOBODYS_PASSPHRASE: &str = "SELECT 1 FROM operator_passphrase AS o NOT INDEXED
    WHERE NOT EXISTS (SELECT 1 FROM principals AS p NOT INDEXED
        WHERE p.principal_id = o.principal_id AND substr(p.principal_id, 1, 3) = 'op_'
          AND NOT (p.revoked = 1 AND p.token_hash IS NULL))";

/// Whether a passphrase is stored that is nobody's, and whether it could be the one of an
/// operator that is not revoked and has none.
pub(crate) fn nobodys_passphrase(c: &Connection) -> rusqlite::Result<(bool, bool)> {
    c.query_row(
        &format!(
            "SELECT EXISTS ({NOBODYS_PASSPHRASE}),
                    EXISTS ({NOBODYS_PASSPHRASE}) AND EXISTS (
                        SELECT 1 FROM principals AS p NOT INDEXED
                        WHERE p.kind = 'operator' AND p.revoked = 0 AND NOT EXISTS (
                            SELECT 1 FROM operator_passphrase AS o NOT INDEXED
                            WHERE o.principal_id = p.principal_id))"
        ),
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
}

/// Why a passphrase of nobody may be the one of a stored principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    /// An operator without a passphrase.
    Operator(OperatorId),
    /// Its ID reads, but its row does not say clearly what it is.
    Damaged(PrincipalRef),
    /// Its ID does not read. The number of its row.
    Unreadable(i64),
}

/// The passphrases that are nobody's, as their row and the principal that they name, if that
/// reads.
type Nobodys = Vec<(i64, Option<PrincipalRef>)>;

/// The passphrases of nobody, and every principal other than `target` that one of them could
/// be of. Each principal counts as an operator without a passphrase, unless it is readably
/// revoked, its ID and its kind both say that it is a driver or an observer, or it has a
/// passphrase under its own readable ID (SPEC §12.4).
fn nobodys_and_holders(
    c: &Connection,
    target: &OperatorId,
) -> Result<(Nobodys, Vec<Holder>), StoreError> {
    fn all<T>(
        c: &Connection,
        sql: &str,
        read: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, StoreError> {
        let mut stmt = c.prepare(sql).map_err(|e| sql_err(&e))?;
        let rows = stmt.query_map([], read).map_err(|e| sql_err(&e))?;
        rows.collect::<Result<_, _>>().map_err(|e| sql_err(&e))
    }
    let sql = "SELECT rowid, principal_id FROM operator_passphrase NOT INDEXED ORDER BY rowid";
    let mut nobodys: Nobodys = all(c, sql, |r| Ok((r.get(0)?, stored_principal(r, 1))))?;
    let sql = "SELECT rowid, principal_id, kind, revoked = 1 AND token_hash IS NULL
               FROM principals NOT INDEXED ORDER BY rowid";
    let principals = all(c, sql, |r| {
        let kind = r.get::<_, String>(2).unwrap_or_default();
        let revoked = r.get::<_, bool>(3).unwrap_or(false);
        Ok((r.get(0)?, stored_principal(r, 1), kind, revoked))
    })?;
    let mut holders = Vec::new();
    for (row, id, kind, revoked) in principals {
        if revoked {
            continue;
        }
        let holder = match id {
            None => Holder::Unreadable(row),
            Some(PrincipalRef::Operator(o)) => {
                let own = nobodys.len();
                nobodys.retain(|(_, name)| *name != id);
                if o == *target || nobodys.len() < own {
                    continue;
                }
                if kind == "operator" {
                    Holder::Operator(o)
                } else {
                    Holder::Damaged(PrincipalRef::Operator(o))
                }
            }
            Some(_) if kind == "driver" || kind == "observer" => continue,
            Some(other) => Holder::Damaged(other),
        };
        holders.push(holder);
    }
    Ok((nobodys, holders))
}

/// Deletes every passphrase that is nobody's when `operator` has just lost its own by a
/// rotation or a revocation, unless it could be the one of another principal.
fn forget_nobodys(tx: &crate::Tx<'_>, operator: &OperatorId, at: WallMs) -> Result<(), StoreError> {
    let (nobodys, holders) = nobodys_and_holders(tx, operator)?;
    if !holders.is_empty() {
        return Ok(());
    }
    for (row, name) in nobodys {
        tx.execute(
            "DELETE FROM operator_passphrase NOT INDEXED WHERE rowid = ?1",
            [row],
        )
        .map_err(|e| sql_err(&e))?;
        let name = name.map_or("unreadable".to_owned(), |p| p.to_string());
        audit(
            tx,
            at,
            &AuditEvent {
                kind: "operator.passphrase.nobodys_deleted",
                detail: format!("rowid {row} stored principal_id {name} with {operator}"),
            },
        )?;
    }
    Ok(())
}

/// A passphrase of nobody that a rotation or a revocation left.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NobodysLeft {
    /// Whom it could be of.
    pub holders: Vec<Holder>,
    /// No kernel starts with it ([`crate::OpenError::NobodysPassphrase`]).
    pub refused: bool,
}

impl SqliteStore {
    /// Withdraws a CLI grant unless the kernel already consumed it. Returns true
    /// only when it removed an unused grant and no other approval could have
    /// authorized the same request.
    pub fn withdraw_unused_grant(&mut self, id: &GrantId, at: WallMs) -> Result<bool, StoreError> {
        self.write(
            points::GRANT,
            points::GRANT_COMMIT,
            Of::Nobody("approval"),
            |tx, _| {
                let other: bool = tx
                    .query_row(
                        "SELECT EXISTS (
                        SELECT 1 FROM operator_grants AS ours
                        JOIN operator_grants AS other ON other.request_digest = ours.request_digest
                        WHERE ours.grant_id = ?1 AND ours.used = 0
                          AND other.grant_id <> ours.grant_id
                    )",
                        [&id.as_bytes()[..]],
                        |row| row.get(0),
                    )
                    .map_err(|e| sql_err(&e))?;
                let removed = tx
                    .execute(
                        "DELETE FROM operator_grants WHERE grant_id = ?1 AND used = 0",
                        [&id.as_bytes()[..]],
                    )
                    .map_err(|e| sql_err(&e))?;
                if removed != 0 {
                    audit(
                        tx,
                        at,
                        &AuditEvent {
                            kind: "operator.grant.deleted",
                            detail: format!("grant_id {id} reason request_finished"),
                        },
                    )?;
                }
                Ok(removed != 0 && !other)
            },
        )
    }

    /// Whether a passphrase of nobody is left after `operator` was rotated or revoked.
    pub fn nobodys_left(&self, operator: &OperatorId) -> Result<Option<NobodysLeft>, StoreError> {
        self.read(Of::Nobody("passphrase"), |c| {
            let (nobodys, holders) = nobodys_and_holders(c, operator)?;
            let (_, refused) = nobodys_passphrase(c).map_err(|e| sql_err(&e))?;
            Ok((!nobodys.is_empty()).then_some(NobodysLeft { holders, refused }))
        })
    }
}

/// SQL for whether the principal `t` says of its passphrase what the table of them says.
pub(crate) const PASSPHRASE_AS_SAID: &str = "t.has_passphrase IS EXISTS (
    SELECT 1 FROM operator_passphrase AS o NOT INDEXED WHERE o.principal_id = t.principal_id)";

/// Compares whether a passphrase of `operator` is `stored` with what its principal says: a lost
/// row must not read as an operator that never had one.
fn as_said(c: &Connection, operator: &OperatorId, stored: bool) -> Result<(), StoreError> {
    let said: Option<bool> = c
        .query_row(
            &format!(
                "SELECT {PASSPHRASE_AS_SAID} FROM principals AS t NOT INDEXED
                 WHERE t.principal_id = ?1"
            ),
            [operator.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    // One that is not stored has none.
    if !said.unwrap_or(!stored) {
        return Err(corrupt());
    }
    if stored { Ok(()) } else { surely_none(c) }
}

/// Without a passphrase an operator needs no approval on a `native` Swarm and may set one, so
/// "none" is answered only when no stored one could be this operator's.
fn surely_none(c: &Connection) -> Result<(), StoreError> {
    match nobodys_passphrase(c).map_err(|e| sql_err(&e))? {
        (false, _) => Ok(()),
        (true, _) => Err(corrupt()),
    }
}

const GRANT_COLUMNS: &str = "grant_id, principal_id, node_id, instance_id, kind, method, swarm_id,
    operation_id, request_digest, issued_at, expires_at, consumed_at, facts_digest, used";

type GrantRow = (
    Vec<u8>,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<Vec<u8>>,
    i64,
    i64,
    Option<i64>,
    Option<Vec<u8>>,
    bool,
);

fn grant_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<GrantRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
        r.get(11)?,
        r.get(12)?,
        r.get(13)?,
    ))
}

fn digest(bytes: &[u8]) -> Result<[u8; 32], StoreError> {
    <[u8; 32]>::try_from(bytes).map_err(|_| corrupt())
}

fn grant(row: GrantRow) -> Result<Grant, StoreError> {
    let (
        id,
        principal,
        node,
        instance,
        kind,
        method,
        swarm,
        op,
        request,
        issued,
        expires,
        consumed,
        facts,
        used,
    ) = row;
    let kind = GrantKind::parse(&kind).ok_or_else(corrupt)?;
    let request_digest = request.as_deref().map(digest).transpose()?;
    let facts_digest = facts.as_deref().map(digest).transpose()?;
    // An operation grant is bound to one request; a read grant to one Swarm.
    let consistent = match kind {
        GrantKind::Operation => request_digest.is_some() && facts_digest.is_some(),
        GrantKind::Read => {
            swarm.is_some() && request_digest.is_none() && op.is_none() && facts_digest.is_none()
        }
    };
    if !consistent || used != consumed.is_some() {
        return Err(corrupt());
    }
    Ok(Grant {
        grant_id: GrantId::from_bytes(digest(&id)?),
        principal: parse(&principal)?,
        node: parse(&node)?,
        instance: parse(&instance)?,
        kind,
        method,
        swarm: swarm.as_deref().map(parse).transpose()?,
        operation_id: op.as_deref().map(parse).transpose()?,
        request_digest,
        facts_digest,
        issued_at: WallMs(uint(issued)?),
        expires_at: WallMs(uint(expires)?),
        consumed_at: consumed.map(uint).transpose()?.map(WallMs),
    })
}

fn grants(
    c: &Connection,
    filter: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Vec<Grant>, StoreError> {
    let mut stmt = c
        .prepare(&format!(
            "SELECT {GRANT_COLUMNS} FROM operator_grants WHERE used = 0 AND {filter}
             ORDER BY issued_at, grant_id"
        ))
        .map_err(|e| sql_err(&e))?;
    let rows = stmt
        .query_map(args, grant_row)
        .map_err(|e| sql_err(&e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| sql_err(&e))?;
    rows.into_iter().map(grant).collect()
}

/// The Swarm that the approvals of a request are for: its digest covers the Swarm.
const GRANT_SWARM: &str = "SELECT swarm_id FROM operator_grants WHERE request_digest = ?1";

impl OperatorStore for SqliteStore {
    fn has_passphrase(&self, operator: &OperatorId) -> Result<bool, StoreError> {
        self.read(Of::Nobody("passphrase"), |c| {
            let stored = c
                .query_row(
                    "SELECT 1 FROM operator_passphrase NOT INDEXED WHERE principal_id = ?1",
                    [operator.to_string()],
                    |_| Ok(()),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            as_said(c, operator, stored.is_some())?;
            Ok(stored.is_some())
        })
    }

    fn passphrase(&self, operator: &OperatorId) -> Result<Option<PassphraseRecord>, StoreError> {
        self.read(Of::Nobody("passphrase"), |c| {
            let found = read_passphrase(c, operator)?;
            // The log knows of a later one, so the old one approves nothing.
            match found {
                Some(p) if self.outdated.passphrase(&p) => Err(corrupt()),
                found => Ok(found),
            }
        })
    }

    fn attempts(&self, operator: &OperatorId) -> Result<Option<Attempts>, StoreError> {
        // Before anybody is asked for a secret that approves nothing.
        let over = self.outdated.passphrase_from(operator);
        self.read(Of::Nobody("passphrase"), |c| {
            not_over(c, operator, over)?;
            read_attempts(c, operator)
        })
    }

    fn set_passphrase(
        &mut self,
        record: PassphraseRecord,
        expected_epoch: u64,
        event: AuditEvent,
    ) -> Result<(), StoreError> {
        self.write(
            points::PASSPHRASE,
            points::PASSPHRASE_COMMIT,
            Of::Nobody("principal or passphrase"),
            |tx, _| {
                check_operator(tx, &record.principal, expected_epoch)?;
                let inserted = tx
                    .execute(
                        "INSERT INTO operator_passphrase
                        (principal_id, phc, recovery_phc, format, set_at, changed_at,
                         failures, booked, last_attempt_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, NULL) ON CONFLICT DO NOTHING",
                        params![
                            record.principal.to_string(),
                            record.phc,
                            record.recovery_phc,
                            record.format,
                            int(record.set_at.0)?,
                            int(record.changed_at.0)?,
                        ],
                    )
                    .map_err(|e| sql_err(&e))?;
                if inserted != 1 {
                    return Err(StoreError::Conflict);
                }
                let first = tx
                    .execute(
                        "UPDATE principals SET has_passphrase = 1
                         WHERE principal_id = ?1 AND has_passphrase = 0",
                        [record.principal.to_string()],
                    )
                    .map_err(|e| sql_err(&e))?;
                // The row of the earlier one is lost.
                if first != 1 {
                    return Err(corrupt());
                }
                audit(tx, record.set_at, &event)
            },
        )
    }

    fn replace_passphrase(
        &mut self,
        phc: String,
        recovery_phc: Option<String>,
        expected_epoch: u64,
        by: Verified,
        event: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError> {
        self.write(
            points::PASSPHRASE,
            points::PASSPHRASE_COMMIT,
            Of::Nobody("principal or passphrase"),
            |tx, _| {
                let operator = &by.operator;
                check_operator(tx, operator, expected_epoch)?;
                check_secret(tx, &by)?;
                let changed = tx
                    .execute(
                        "UPDATE operator_passphrase
                     SET phc = ?2, recovery_phc = COALESCE(?3, recovery_phc), changed_at = ?4
                     WHERE principal_id = ?1",
                        params![operator.to_string(), phc, recovery_phc, int(at.0)?],
                    )
                    .map_err(|e| sql_err(&e))?;
                if changed != 1 {
                    return Err(StoreError::Conflict);
                }
                as_said(tx, operator, true)?;
                tx.execute(
                    "DELETE FROM operator_grants WHERE principal_id = ?1 AND used = 0",
                    [operator.to_string()],
                )
                .map_err(|e| sql_err(&e))?;
                audit(tx, at, &event)
            },
        )
    }

    fn book_attempt(
        &mut self,
        operator: &OperatorId,
        secret: Secret,
        command: &str,
        now: &dyn Fn() -> WallMs,
    ) -> Result<Booking, StoreError> {
        let over = self.outdated.passphrase_from(operator);
        self.write(
            points::PASSPHRASE,
            points::PASSPHRASE_COMMIT,
            Of::Nobody("passphrase"),
            |tx, _| {
                not_over(tx, operator, over)?;
                let Some(mut attempts) = read_attempts(tx, operator)? else {
                    return Ok(Booking::Nothing);
                };
                let (before, now) = (attempts, now());
                let done = attempts.book(now);
                if attempts != before {
                    set_attempts(tx, operator, attempts)?;
                }
                match done {
                    Err(ms) => Ok(Booking::Wait(ms)),
                    Ok(b) => {
                        audit(tx, now, &b.booked_by(operator, command))?;
                        Ok(Booking::Booked(b, stored_hash(tx, operator, secret)?))
                    }
                }
            },
        )
    }

    fn rely_on_secret(&mut self, attempt: u64, by: &Verified) -> Result<(), StoreError> {
        self.write(
            points::PASSPHRASE,
            points::PASSPHRASE_COMMIT,
            Of::Nobody("passphrase"),
            |tx, _| {
                check_secret(tx, by)?;
                let attempts = read_attempts(tx, &by.operator)?.ok_or_else(corrupt)?;
                set_attempts(tx, &by.operator, attempts.after_success(attempt))
            },
        )?;
        self.actor = self.actor.verified(by.operator);
        Ok(())
    }

    fn issue_grant(
        &mut self,
        g: Grant,
        expected_epoch: u64,
        by: Verified,
        event: AuditEvent,
    ) -> Result<(), StoreError> {
        self.write(
            points::GRANT,
            points::GRANT_COMMIT,
            Of::Nobody("principal or approval"),
            |tx, faults| {
                check_approval(tx, &g.principal, expected_epoch, &by)?;
                tx.execute(
                    &format!(
                        "INSERT INTO operator_grants ({GRANT_COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, ?12, 0)"
                    ),
                    params![
                        &g.grant_id.as_bytes()[..],
                        g.principal.to_string(),
                        g.node.to_string(),
                        g.instance.to_string(),
                        g.kind.as_str(),
                        g.method,
                        g.swarm.map(|s| s.to_string()),
                        g.operation_id.as_ref().map(|o| o.as_str().to_owned()),
                        g.request_digest.as_ref().map(|d| d.to_vec()),
                        int(g.issued_at.0)?,
                        int(g.expires_at.0)?,
                        g.facts_digest.as_ref().map(|d| d.to_vec()),
                    ],
                )
                .map_err(|e| sql_err(&e))?;
                faults.check(points::GRANT_AFTER_ROW)?;
                audit(tx, g.issued_at, &event)
            },
        )
    }

    fn accept_sessions(
        &mut self,
        operator: &OperatorId,
        expected_epoch: u64,
        by: Verified,
        swarm: &SwarmId,
        seen: &[SeenSession],
        at: WallMs,
    ) -> Result<Acceptance, StoreError> {
        crate::sessions::accept(self, operator, expected_epoch, &by, swarm, seen, at)
    }

    fn delete_grant(
        &mut self,
        id: &GrantId,
        event: AuditEvent,
        at: WallMs,
    ) -> Result<GrantWithdrawal, StoreError> {
        self.write(
            points::GRANT,
            points::GRANT_COMMIT,
            Of::Nobody("approval"),
            |tx, _| {
                let removed = tx
                    .execute(
                        "DELETE FROM operator_grants WHERE grant_id = ?1 AND used = 0",
                        [&id.as_bytes()[..]],
                    )
                    .map_err(|e| sql_err(&e))?;
                if removed != 0 {
                    audit(tx, at, &event)?;
                    return Ok(GrantWithdrawal::Withdrawn);
                }
                let exists: bool = tx
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM operator_grants WHERE grant_id = ?1)",
                        [&id.as_bytes()[..]],
                        |row| row.get(0),
                    )
                    .map_err(|e| sql_err(&e))?;
                Ok(if exists {
                    GrantWithdrawal::Used
                } else {
                    GrantWithdrawal::Missing
                })
            },
        )
    }

    fn purge_grants(&mut self, instance: KernelInstanceId, at: WallMs) -> Result<u64, StoreError> {
        self.write(
            points::GRANT,
            points::GRANT_COMMIT,
            Of::Nobody("approval"),
            |tx, _| {
                let removed = tx
                    .execute(
                        "DELETE FROM operator_grants NOT INDEXED WHERE instance_id IS NOT ?1",
                        [instance.to_string()],
                    )
                    .map_err(|e| sql_err(&e))?;
                let removed = u64::try_from(removed).map_err(|_| StoreError::Exhausted)?;
                // One event per start, carrying the count even when it is zero (SPEC §12.4).
                audit(
                    tx,
                    at,
                    &AuditEvent {
                        kind: "operator.grant.purged",
                        detail: format!("kernel_instance_id {instance} count {removed}"),
                    },
                )?;
                Ok(removed)
            },
        )
    }

    fn operation_grants(
        &self,
        operator: &OperatorId,
        request_digest: &[u8; 32],
    ) -> Result<Vec<Grant>, StoreError> {
        self.read(
            Of::Row("approval", GRANT_SWARM, &&request_digest[..]),
            |c| {
                grants(
                    c,
                    "principal_id = ?1 AND kind = 'operation' AND request_digest = ?2",
                    &[&operator.to_string(), &&request_digest[..]],
                )
            },
        )
    }

    fn read_grants(
        &self,
        operator: &OperatorId,
        swarm: &SwarmId,
    ) -> Result<Vec<Grant>, StoreError> {
        self.read(Of::Swarm(swarm, "approval"), |c| {
            grants(
                c,
                "principal_id = ?1 AND kind = 'read' AND swarm_id = ?2",
                &[&operator.to_string(), &swarm.to_string()],
            )
        })
    }

    fn consume_grant(
        &mut self,
        id: &GrantId,
        event: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError> {
        self.write(
            points::GRANT_CONSUME,
            points::GRANT_CONSUME_COMMIT,
            Of::Nobody("approval"),
            |tx, faults| {
                let changed = tx
                    .execute(
                        "UPDATE operator_grants SET used = 1, consumed_at = ?2
                         WHERE grant_id = ?1 AND used = 0 AND kind = 'operation'",
                        params![&id.as_bytes()[..], int(at.0)?],
                    )
                    .map_err(|e| sql_err(&e))?;
                if changed != 1 {
                    return Err(StoreError::Conflict);
                }
                faults.check(points::GRANT_CONSUME_AFTER_CAS)?;
                audit(tx, at, &event)
            },
        )
    }

    fn operator_audit(&mut self, event: AuditEvent, at: WallMs) -> Result<(), StoreError> {
        self.write(
            points::AUDIT,
            points::AUDIT_COMMIT,
            Of::All("audit"),
            |tx, _| audit(tx, at, &event),
        )
    }
}

#[cfg(feature = "test-fixtures")]
impl SqliteStore {
    /// Inserts a grant exactly as given (test-only: any row, including expired,
    /// future-issued, over-long or foreign ones).
    pub fn seed_grant(&mut self, g: &Grant) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(|e| sql_err(&e))?;
        tx.execute(
            &format!(
                "INSERT INTO operator_grants ({GRANT_COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?12 IS NOT NULL)"
            ),
            params![
                &g.grant_id.as_bytes()[..],
                g.principal.to_string(),
                g.node.to_string(),
                g.instance.to_string(),
                g.kind.as_str(),
                g.method,
                g.swarm.map(|s| s.to_string()),
                g.operation_id.as_ref().map(|o| o.as_str().to_owned()),
                g.request_digest.as_ref().map(|d| d.to_vec()),
                int(g.issued_at.0)?,
                int(g.expires_at.0)?,
                g.consumed_at.map(|t| int(t.0)).transpose()?,
                g.facts_digest.as_ref().map(|d| d.to_vec()),
            ],
        )
        .map_err(|e| sql_err(&e))?;
        tx.commit().map_err(|e| sql_err(&e))
    }

    /// Stores a passphrase record without checks (test-only).
    pub fn seed_passphrase(&mut self, r: &PassphraseRecord) -> Result<(), StoreError> {
        self.conn
            .execute(
                "UPDATE principals SET has_passphrase = 1 WHERE principal_id = ?1",
                [r.principal.to_string()],
            )
            .map_err(|e| sql_err(&e))?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO operator_passphrase
                    (principal_id, phc, recovery_phc, format, set_at, changed_at,
                     failures, booked, last_attempt_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, NULL)",
                params![
                    r.principal.to_string(),
                    r.phc,
                    r.recovery_phc,
                    r.format,
                    int(r.set_at.0)?,
                    int(r.changed_at.0)?,
                ],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// Every grant, consumed or not (test-only inspection).
    pub fn all_grants(&self) -> Result<Vec<Grant>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {GRANT_COLUMNS} FROM operator_grants ORDER BY issued_at, grant_id"
            ))
            .map_err(|e| sql_err(&e))?;
        let rows = stmt
            .query_map([], grant_row)
            .map_err(|e| sql_err(&e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| sql_err(&e))?;
        rows.into_iter().map(grant).collect()
    }
}
