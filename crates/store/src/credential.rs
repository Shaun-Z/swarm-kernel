//! Session credentials (SPEC §15.3, store v17).
//!
//! The token hash is read only by [`CredentialStore::credential_by_token`], which
//! returns it for the caller's constant-time comparison; it never goes into an
//! audit event, an error or a log. A row that does not decode is
//! [`StoreError::Corrupt`].

use rusqlite::{Connection, OptionalExtension, params};
use swarm_kernel_core::credential::{
    Credential, CredentialState, CredentialStore, DEAD_PER_SWARM, NewCredential, PER_SESSION,
    PER_SWARM, Revoke,
};
use swarm_kernel_core::ids::{CredentialId, Epoch, SessionId, SwarmId};
use swarm_kernel_core::traits::{AuditEvent, PrincipalRef, StoreError, WallMs};

use crate::codec::{corrupt, int, parse, principal, sql_err, uint};
use crate::{
    AuditCtx, SqliteStore, fence_principal, parse_principal, points, push_audit, record_operation,
};

const COLUMNS: &str = "credential_id, swarm_id, member, session_id, epoch, ceiling, issued_by,
    issued_at, expires_at, state, state_at";

fn decode(r: &rusqlite::Row<'_>) -> Result<Credential, StoreError> {
    let g = |e: rusqlite::Error| sql_err(&e);
    let text = |i: usize| r.get::<_, String>(i).map_err(g);
    let num = |i: usize| r.get::<_, i64>(i).map_err(g).and_then(uint);
    let state_at = r
        .get::<_, Option<i64>>(10)
        .map_err(g)?
        .map(uint)
        .transpose()?;
    let state = match (text(9)?.as_str(), state_at) {
        ("live", None) => CredentialState::Live,
        ("revoked", Some(at)) => CredentialState::Revoked { at: WallMs(at) },
        ("expired", Some(at)) => CredentialState::Expired { at: WallMs(at) },
        _ => return Err(corrupt()),
    };
    let issued_by = parse_principal(&text(6)?)?;
    // Only an operator or a driver issues (SPEC §15.3); a credential never issues one.
    if !matches!(
        issued_by,
        PrincipalRef::Operator(_) | PrincipalRef::Driver(_)
    ) {
        return Err(corrupt());
    }
    let issued_at = WallMs(num(7)?);
    let expires_at = WallMs(num(8)?);
    if expires_at.0 <= issued_at.0 {
        return Err(corrupt());
    }
    Ok(Credential {
        credential_id: parse(&text(0)?)?,
        swarm: parse(&text(1)?)?,
        member: parse(&text(2)?)?,
        session: parse(&text(3)?)?,
        epoch: Epoch::new(num(4)?).map_err(|_| corrupt())?,
        ceiling: r.get::<_, Option<Vec<u8>>>(5).map_err(g)?,
        issued_by,
        issued_at,
        expires_at,
        state,
    })
}

fn by_id(c: &Connection, id: &CredentialId) -> Result<Option<Credential>, StoreError> {
    c.query_row(
        &format!("SELECT {COLUMNS} FROM credentials WHERE credential_id = ?1"),
        [id.to_string()],
        |r| Ok(decode(r)),
    )
    .optional()
    .map_err(|e| sql_err(&e))?
    .transpose()
}

/// Whether `session` at `epoch` is its member's latest session in `swarm` and has
/// not ended (SPEC §15.4). A removed member's rows are gone, so it is not current.
pub(crate) fn session_current_in(
    c: &Connection,
    swarm: &SwarmId,
    session: &SessionId,
    epoch: Epoch,
) -> Result<bool, StoreError> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM sessions AS s
            WHERE s.session_id = ?1 AND s.swarm_id = ?2 AND s.epoch = ?3
              AND s.ended_at IS NULL
              AND s.epoch = (SELECT MAX(epoch) FROM sessions
                             WHERE swarm_id = s.swarm_id AND member = s.member))",
        params![session.to_string(), swarm.to_string(), int(epoch.get())?],
        |r| r.get(0),
    )
    .map_err(|e| sql_err(&e))
}

/// Whether the credential works at the time of the read, apart from expiry, which
/// the caller compares with its own clock: stored live, its session current and
/// its issuer not revoked (SPEC §15.3 revocation table). The write fence of a
/// `session` principal reads this inside each write transaction.
pub(crate) fn credential_usable_in(c: &Connection, id: &CredentialId) -> Result<bool, StoreError> {
    let Some(cred) = by_id(c, id)? else {
        return Ok(false);
    };
    if cred.state != CredentialState::Live {
        return Ok(false);
    }
    if !session_current_in(c, &cred.swarm, &cred.session, cred.epoch)? {
        return Ok(false);
    }
    match fence_principal(c, &cred.issued_by) {
        Ok(()) => Ok(true),
        Err(StoreError::Revoked) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Live credentials that still count against the limits at `now`: not expired,
/// their session current, their issuer not revoked.
const COUNTED: &str = "c.state = 'live' AND c.expires_at > ?2
    AND EXISTS (SELECT 1 FROM sessions AS s
        WHERE s.session_id = c.session_id AND s.swarm_id = c.swarm_id AND s.epoch = c.epoch
          AND s.ended_at IS NULL AND s.replaced_at IS NULL)
    AND NOT EXISTS (SELECT 1 FROM principals AS p
        WHERE p.principal_id = c.issued_by AND p.revoked)";

fn count(c: &Connection, filter: &str, key: &str, now: WallMs) -> Result<u64, StoreError> {
    let n: i64 = c
        .query_row(
            &format!("SELECT COUNT(*) FROM credentials AS c WHERE {filter} = ?1 AND {COUNTED}"),
            params![key, int(now.0)?],
            |r| r.get(0),
        )
        .map_err(|e| sql_err(&e))?;
    uint(n)
}

fn issue_in(tx: &Connection, new: &NewCredential, now: WallMs) -> Result<(), StoreError> {
    let c = &new.credential;
    if c.state != CredentialState::Live || c.expires_at.0 <= c.issued_at.0 {
        return Err(StoreError::Conflict);
    }
    // The issuer is read again under the write lock (`principal revoke` runs in
    // another process), and so is the session.
    fence_principal(tx, &c.issued_by)?;
    if !session_current_in(tx, &c.swarm, &c.session, c.epoch)? {
        return Err(StoreError::Conflict);
    }
    if count(tx, "c.session_id", &c.session.to_string(), now)? >= PER_SESSION
        || count(tx, "c.swarm_id", &c.swarm.to_string(), now)? >= PER_SWARM
    {
        return Err(StoreError::Exhausted);
    }
    tx.execute(
        &format!(
            "INSERT INTO credentials ({COLUMNS}, token_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'live', NULL, ?10)"
        ),
        params![
            c.credential_id.to_string(),
            c.swarm.to_string(),
            c.member.as_str(),
            c.session.to_string(),
            int(c.epoch.get())?,
            c.ceiling.as_deref(),
            principal(&c.issued_by),
            int(c.issued_at.0)?,
            int(c.expires_at.0)?,
            &new.token_hash[..],
        ],
    )
    .map_err(|e| sql_err(&e))?;
    push_audit(
        tx,
        AuditCtx {
            at: c.issued_at,
            swarm: Some(&c.swarm),
            delivery: None,
        },
        &new.audit,
    )?;
    if let Some(op) = &new.operation {
        record_operation(tx, op)?;
    }
    Ok(())
}

impl CredentialStore for SqliteStore {
    fn credential(&self, id: &CredentialId) -> Result<Option<Credential>, StoreError> {
        self.read(|c| by_id(c, id))
    }

    fn credential_by_token(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<(Credential, [u8; 32])>, StoreError> {
        self.read(|c| {
            let row = c
                .query_row(
                    &format!("SELECT {COLUMNS}, token_hash FROM credentials WHERE token_hash = ?1"),
                    [&token_hash[..]],
                    |r| {
                        Ok(decode(r).and_then(|cred| {
                            let hash: Vec<u8> = r.get(11).map_err(|e| sql_err(&e))?;
                            let hash: [u8; 32] = hash.try_into().map_err(|_| corrupt())?;
                            Ok((cred, hash))
                        }))
                    },
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            row.transpose()
        })
    }

    fn session_current(
        &self,
        swarm: &SwarmId,
        session: &SessionId,
        epoch: Epoch,
    ) -> Result<bool, StoreError> {
        self.read(|c| session_current_in(c, swarm, session, epoch))
    }

    fn issue_credential(&mut self, new: NewCredential, now: WallMs) -> Result<(), StoreError> {
        self.write(
            points::CREDENTIAL,
            points::CREDENTIAL_COMMIT,
            |tx, faults| {
                issue_in(tx, &new, now)?;
                faults.check(points::CREDENTIAL_AFTER_ROW)?;
                Ok(())
            },
        )
    }

    fn revoke_credentials(
        &mut self,
        swarm: &SwarmId,
        which: Revoke,
        at: WallMs,
        audit: &dyn Fn(&Credential) -> AuditEvent,
    ) -> Result<Vec<CredentialId>, StoreError> {
        self.write(
            points::CREDENTIAL,
            points::CREDENTIAL_COMMIT,
            |tx, faults| {
                let (filter, key) = match which {
                    Revoke::One(id) => ("credential_id", id.to_string()),
                    Revoke::Session(s) => ("session_id", s.to_string()),
                };
                let mut stmt = tx
                    .prepare(&format!(
                        "SELECT {COLUMNS} FROM credentials
                     WHERE {filter} = ?1 AND swarm_id = ?2 AND state = 'live'
                     ORDER BY credential_id"
                    ))
                    .map_err(|e| sql_err(&e))?;
                let live = stmt
                    .query_map(params![key, swarm.to_string()], |r| Ok(decode(r)))
                    .map_err(|e| sql_err(&e))?
                    .map(|r| r.map_err(|e| sql_err(&e))?)
                    .collect::<Result<Vec<_>, _>>()?;
                drop(stmt);
                let mut moved = Vec::with_capacity(live.len());
                for cred in live {
                    let changed = tx
                        .execute(
                            "UPDATE credentials SET state = 'revoked', state_at = ?2
                         WHERE credential_id = ?1 AND state = 'live'",
                            params![cred.credential_id.to_string(), int(at.0)?],
                        )
                        .map_err(|e| sql_err(&e))?;
                    if changed != 1 {
                        return Err(StoreError::Conflict);
                    }
                    push_audit(
                        tx,
                        AuditCtx {
                            at,
                            swarm: Some(swarm),
                            delivery: None,
                        },
                        &audit(&cred),
                    )?;
                    faults.check(points::CREDENTIAL_AFTER_ROW)?;
                    moved.push(cred.credential_id);
                }
                Ok(moved)
            },
        )
    }

    fn expire_credential(
        &mut self,
        id: &CredentialId,
        at: WallMs,
        audit: AuditEvent,
    ) -> Result<bool, StoreError> {
        self.write(points::CREDENTIAL, points::CREDENTIAL_COMMIT, |tx, _| {
            let Some(cred) = by_id(tx, id)? else {
                return Ok(false);
            };
            if cred.state != CredentialState::Live || !cred.expired_at(at) {
                return Ok(false);
            }
            tx.execute(
                "UPDATE credentials SET state = 'expired', state_at = ?2
                 WHERE credential_id = ?1 AND state = 'live'",
                params![id.to_string(), int(at.0)?],
            )
            .map_err(|e| sql_err(&e))?;
            push_audit(
                tx,
                AuditCtx {
                    at,
                    swarm: Some(&cred.swarm),
                    delivery: None,
                },
                &audit,
            )?;
            Ok(true)
        })
    }

    fn credentials_expiring(&self, now: WallMs, max: usize) -> Result<Vec<Credential>, StoreError> {
        let max = i64::try_from(max).unwrap_or(i64::MAX);
        self.read(|c| {
            let mut stmt = c
                .prepare(&format!(
                    "SELECT {COLUMNS} FROM credentials
                     WHERE state = 'live' AND expires_at <= ?1
                     ORDER BY expires_at, credential_id LIMIT ?2"
                ))
                .map_err(|e| sql_err(&e))?;
            stmt.query_map(params![int(now.0)?, max], |r| Ok(decode(r)))
                .map_err(|e| sql_err(&e))?
                .map(|r| r.map_err(|e| sql_err(&e))?)
                .collect()
        })
    }

    fn prune_credentials(&mut self, before: WallMs, max: usize) -> Result<usize, StoreError> {
        let max = i64::try_from(max).unwrap_or(i64::MAX);
        self.write(points::PRUNE, points::PRUNE_COMMIT, |tx, _| {
            let old = tx
                .execute(
                    "DELETE FROM credentials WHERE credential_id IN (
                        SELECT credential_id FROM credentials
                        WHERE state <> 'live' AND state_at < ?1
                        ORDER BY state_at, credential_id LIMIT ?2)",
                    params![int(before.0)?, max],
                )
                .map_err(|e| sql_err(&e))?;
            let left = max.saturating_sub(i64::try_from(old).unwrap_or(i64::MAX));
            let over = tx
                .execute(
                    "DELETE FROM credentials WHERE credential_id IN (
                        SELECT credential_id FROM (
                            SELECT credential_id, state_at, ROW_NUMBER() OVER (
                                PARTITION BY swarm_id
                                ORDER BY state_at DESC, credential_id DESC) AS n
                            FROM credentials WHERE state <> 'live')
                        WHERE n > ?1 ORDER BY state_at, credential_id LIMIT ?2)",
                    params![int(DEAD_PER_SWARM)?, left],
                )
                .map_err(|e| sql_err(&e))?;
            Ok(old.saturating_add(over))
        })
    }
}
