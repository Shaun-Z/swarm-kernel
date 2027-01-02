//! Session credentials (SPEC §15.3, store v17).
//!
//! The token hash is read only by [`CredentialStore::credential_by_token`], which
//! returns it for the caller's constant-time comparison; it never goes into an
//! audit event, an error or a log. A row that does not decode is
//! [`StoreError::Corrupt`].

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, params};
use swarm_kernel_core::credential::{
    Credential, CredentialState, CredentialStore, DEAD_PER_SWARM, EndCause, NewCredential,
    PER_SESSION, PER_SWARM, Revoke, ended_event, expired_event, lasts, leaked_event,
};
use swarm_kernel_core::ids::{CredentialId, Epoch, MemberId, SessionId, SwarmId};
use swarm_kernel_core::lineage::{LineageMember, LineageState};
use swarm_kernel_core::traits::{AuditEvent, PrincipalRef, SessionRecord, StoreError, WallMs};

use crate::codec::{corrupt, int, list_from, list_text, missing, parse, principal, sql_err, uint};
use crate::damage::Of;
use crate::damage::served;
use crate::live::{self, To};
use crate::{
    AuditCtx, SqliteStore, live_principal_in, parse_principal, points, principal_in,
    principal_live_in, push_audit, record_operation,
};

pub(crate) const COLUMNS: &str =
    "credential_id, swarm_id, member, session_id, epoch, ceiling, issued_by,
    issued_at, expires_at, state, state_at, end_cause";

pub(crate) fn decode(r: &rusqlite::Row<'_>) -> Result<Credential, StoreError> {
    let g = |e: rusqlite::Error| sql_err(&e);
    let text = |i: usize| r.get::<_, String>(i).map_err(g);
    let num = |i: usize| r.get::<_, i64>(i).map_err(g).and_then(uint);
    let state_at = r
        .get::<_, Option<i64>>(10)
        .map_err(g)?
        .map(uint)
        .transpose()?;
    let cause = r
        .get::<_, Option<String>>(11)
        .map_err(g)?
        .map(|c| EndCause::parse(&c).ok_or_else(corrupt))
        .transpose()?;
    let state = match (text(9)?.as_str(), state_at, cause) {
        ("live", None, None) => CredentialState::Live,
        ("revoked", Some(at), Some(cause)) => CredentialState::Revoked {
            at: WallMs(at),
            cause,
        },
        ("expired", Some(at), None) => CredentialState::Expired { at: WallMs(at) },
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
    // No credential lasts longer than the protocol allows (SPEC §15.3).
    if !lasts(issued_at, expires_at) {
        return Err(corrupt());
    }
    Ok(Credential {
        credential_id: parse(&text(0)?)?,
        swarm: parse(&text(1)?)?,
        member: parse(&text(2)?)?,
        session: parse(&text(3)?)?,
        epoch: Epoch::new(num(4)?).map_err(|_| corrupt())?,
        ceiling: list_from(r.get(5).map_err(g)?),
        issued_by,
        issued_at,
        expires_at,
        state,
    })
}

fn by_id(c: &Connection, by: &str, id: &CredentialId) -> Result<Option<Credential>, StoreError> {
    c.query_row(
        &format!("SELECT {COLUMNS} FROM credentials {by} WHERE credential_id = ?1"),
        [id.to_string()],
        |r| Ok(decode(r)),
    )
    .optional()
    .map_err(|e| sql_err(&e))?
    .transpose()
}

/// The session `session` at `epoch` in `swarm`, if it is current ([`live`], SPEC §15.4) and
/// in force ([`SessionRecord::in_force`]): the write fence, the credentials
/// and their issue ask this. A removed member's rows are gone, so it is not current; neither is a row
/// that cannot be read: nothing rests on it.
fn in_force_in(
    c: &Connection,
    swarm: &SwarmId,
    session: &SessionId,
    epoch: Epoch,
) -> Result<Option<SessionRecord>, StoreError> {
    let current = live::with_id(c, To::Act, &session.to_string())?;
    Ok(current.filter(|s| s.swarm == *swarm && s.epoch == epoch && s.in_force()))
}

/// What cannot be read does not hold: a damaged record refuses instead of failing.
fn uncertain_is_none<T>(row: Result<Option<T>, StoreError>) -> Result<Option<T>, StoreError> {
    match row {
        Err(StoreError::Corrupt(_)) => Ok(None),
        row => row,
    }
}

pub(crate) fn session_in_force_in(
    c: &Connection,
    swarm: &SwarmId,
    session: &SessionId,
    epoch: Epoch,
) -> Result<bool, StoreError> {
    Ok(uncertain_is_none(in_force_in(c, swarm, session, epoch))?.is_some())
}

/// Whether the session of `cred` is current and is its member's.
fn session_holds_in(c: &Connection, cred: &Credential) -> Result<bool, StoreError> {
    let session = in_force_in(c, &cred.swarm, &cred.session, cred.epoch)?;
    Ok(session.is_some_and(|s| s.member == cred.member))
}

/// Whether what `cred` rests on holds now: its session is current and is its member's,
/// and its issuer may act ([`principal_live_in`], SPEC §15.3).
fn stands_in(c: &Connection, cred: &Credential) -> Result<bool, StoreError> {
    Ok(
        uncertain_is_none(session_holds_in(c, cred).map(Some))? == Some(true)
            && uncertain_is_none(live_principal_in(c, &cred.issued_by))?.is_some(),
    )
}

/// Records the end of every live credential of `swarm` that the writes made so far in
/// this transaction ended, at `at`, with one audit event for all of them (SPEC §15.3
/// "Revocation"). Every transaction that can end a session, a member, an issuer or a
/// Swarm's `kernel` authority calls this once, after its last such write. It reads
/// the resulting state instead of being told what ended, so no caller can name too
/// little; what still holds is left alone. A credential ends for good, so none ends
/// because a row cannot be read or is not there: that fails the write ([`proven`],
/// SPEC §15.11). A write that does nothing but take power away (`past_damage`) goes on:
/// such a credential stays live and refused, and the answer says that damage was met.
/// `before` are the members that this write can have ended itself: those whose generation it
/// terminates, and the [`configured`] ones before it, if it commits a policy.
/// `principal revoke` uses [`settle_revoked_in`] instead.
pub(crate) fn settle_in(
    tx: &crate::Tx<'_>,
    swarm: &SwarmId,
    at: WallMs,
    before: &BTreeSet<String>,
    past_damage: bool,
) -> Result<bool, StoreError> {
    // The first cause in the order of `EndCause` wins.
    settle_by(
        tx,
        swarm,
        at,
        &format!(
            "WITH {ALL_PRINCIPALS},
             active AS MATERIALIZED (
                SELECT member_id, activated_epoch FROM lineage NOT INDEXED
                WHERE swarm_id = ?1 AND state = 'active'),
             configured AS MATERIALIZED (
                SELECT json_extract(m.value, '$.member_id') AS member
                FROM policies AS p, json_each(CASE WHEN json_valid(CAST(p.policy AS TEXT))
                    THEN CAST(p.policy AS TEXT) ELSE '{{}}' END, '$.members') AS m
                WHERE p.swarm_id = ?1)
             SELECT * FROM (
                SELECT c.rowid AS id, c.expires_at, CASE
                    WHEN NOT EXISTS (SELECT 1 FROM swarm_authority AS a
                        WHERE a.swarm_id = c.swarm_id AND a.authority = 'kernel')
                        THEN 'authority_left'
                    {ISSUER_REVOKED}
                    WHEN c.member NOT IN (SELECT member FROM configured WHERE member IS NOT NULL)
                        AND NOT EXISTS (SELECT 1 FROM active AS l
                            WHERE l.member_id = c.member AND l.activated_epoch <= c.epoch)
                        THEN 'member_ended'
                    {SESSION_ENDED}
                    END AS cause
                FROM credentials AS c NOT INDEXED
                WHERE c.swarm_id = ?1 AND c.state = 'live')
             WHERE cause IS NOT NULL"
        ),
        before,
        past_damage,
    )
}

/// [`settle_in`] for the revocation of `targets`, whose sessions ended in
/// `swarms`: only what a revocation can end, the credentials of a revoked issuer and
/// those of a session that ended. It reads neither the policy nor the authority nor the
/// lineage, so a damaged row of one Swarm never keeps a principal alive (SPEC §12.2
/// "Revocation still always succeeds"). A credential that rests on such a row stays
/// `live` here and is refused at every request.
///
/// It looks at every Swarm where a target issued a live credential or owned the session
/// of one, and compares the stored names as they are, so a name that cannot be read
/// stops nothing (Lead #399). In those Swarms a credential whose own session or issuer
/// has no readable record ends too, whoever issued it.
pub(crate) fn settle_revoked_in(
    tx: &crate::Tx<'_>,
    targets: &[PrincipalRef],
    swarms: &BTreeSet<SwarmId>,
    at: WallMs,
) -> Result<(), StoreError> {
    // IDs hold letters, digits and `_` only, so they need no escaping.
    fn json<T: std::fmt::Display>(ids: impl IntoIterator<Item = T>) -> String {
        let quoted: Vec<String> = ids.into_iter().map(|id| format!("\"{id}\"")).collect();
        format!("[{}]", quoted.join(","))
    }
    let (targets, swarms) = (json(targets), json(swarms));
    let mut stmt = tx
        .prepare(&format!(
            "WITH {ALL_PRINCIPALS},
             targets AS MATERIALIZED (SELECT value FROM json_each(?1)),
             touched AS MATERIALIZED (
                SELECT value AS swarm FROM json_each(?2)
                UNION SELECT swarm_id FROM credentials NOT INDEXED
                    WHERE state = 'live' AND issued_by IN targets
                UNION SELECT l.swarm_id FROM credentials AS l NOT INDEXED
                    WHERE l.state = 'live' AND l.session_id IN (
                        SELECT session_id FROM sessions WHERE driver IN targets
                        UNION ALL SELECT session_id FROM past_sessions NOT INDEXED
                            WHERE driver IN targets))
             SELECT * FROM (
                SELECT c.rowid AS id, c.expires_at, CASE
                    {ISSUER_REVOKED}
                    {SESSION_ENDED}
                    END AS cause, c.swarm_id
                FROM credentials AS c NOT INDEXED
                WHERE c.swarm_id IN touched AND c.state = 'live')
             WHERE cause IS NOT NULL"
        ))
        .map_err(|e| sql_err(&e))?;
    let mut ended: BTreeMap<Option<SwarmId>, Vec<Ended>> = BTreeMap::new();
    let mut rows = stmt.query([targets, swarms]).map_err(|e| sql_err(&e))?;
    while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
        let swarm = r.get::<_, String>(3).ok().and_then(|s| s.parse().ok());
        let row = ended_row(r).map_err(|e| sql_err(&e))?;
        ended.entry(swarm).or_default().push(row);
    }
    drop(rows);
    for (swarm, rows) in ended {
        mark_ended(tx, swarm.as_ref(), at, rows)?;
    }
    Ok(())
}

/// A live credential that ends: its row, `expires_at` and cause.
type Ended = (i64, i64, String);

fn ended_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Ended> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
}

/// The issuer has a record and is not revoked. One without a record is uncertain, so it
/// counts as gone (SPEC §15.3). One whose operator is gone may not act
/// ([`principal_live_in`]) but has not ended: a repair brings it back.
macro_rules! issuer_stored {
    ($from:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM ",
            $from,
            " AS p WHERE p.principal_id = c.issued_by AND p.revoked = 0)"
        )
    };
}
/// SQL: the session of the credential `c` is current.
macro_rules! own_session_current {
    () => {
        "EXISTS (SELECT 1 FROM sessions AS s WHERE s.session_id = c.session_id
                  AND s.swarm_id = c.swarm_id AND s.epoch = c.epoch)
          AND NOT EXISTS (SELECT 1 FROM past_sessions AS p INDEXED BY past_sessions_by_id
                  WHERE p.session_id = c.session_id)"
    };
}
/// What ends a credential for good. Requests refused it before ([`stands_in`] is false
/// whenever one of the two holds), so no revocation ends a credential that worked.
const ISSUER_REVOKED: &str = concat!(
    "WHEN NOT ",
    issuer_stored!("all_principals"),
    " THEN 'issuer_revoked'"
);
const SESSION_ENDED: &str = concat!(
    "WHEN NOT (",
    own_session_current!(),
    ") THEN 'session_ended'"
);
/// SQL, in a `WITH`: every principal, read from the table and not through an index. What takes
/// power away finds its rows this way: an index that lost a row must not leave anything alive
/// that the answer says has ended (SPEC §15.11).
const ALL_PRINCIPALS: &str = "all_principals AS MATERIALIZED (
    SELECT principal_id, revoked FROM principals NOT INDEXED)";

/// Marks the live credentials of `swarm` that `query` (row, `expires_at`, cause) selects.
/// The answer is whether it met a damaged row and went on (`past_damage`).
fn settle_by(
    tx: &crate::Tx<'_>,
    swarm: &SwarmId,
    at: WallMs,
    query: &str,
    before: &BTreeSet<String>,
    past_damage: bool,
) -> Result<bool, StoreError> {
    let swarm_key = swarm.to_string();
    let any: bool = tx
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM credentials NOT INDEXED
             WHERE swarm_id = ?1 AND state = 'live')",
            [&swarm_key],
            |r| r.get(0),
        )
        .map_err(|e| sql_err(&e))?;
    if !any {
        return Ok(false);
    }
    let mut stmt = tx.prepare(query).map_err(|e| sql_err(&e))?;
    let ended = stmt
        .query_map([&swarm_key], ended_row)
        .map_err(|e| sql_err(&e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| sql_err(&e))?;
    drop(stmt);
    let mut met_damage = false;
    let mut policy_read = false;
    let mut out = Vec::with_capacity(ended.len());
    for (row, expires_at, cause) in ended {
        match proven(
            tx,
            swarm,
            (row, &cause),
            before,
            past_damage,
            &mut policy_read,
            at,
        ) {
            Ok(true) => out.push((row, expires_at, cause)),
            // Its issuer cannot be read, but it may be over for another reason. Left alive,
            // it would lack the proof of that once the issuer reads again.
            Ok(false) => match over_without_issuer(tx, swarm, row, at, before) {
                Ok(Some(cause)) => out.push((row, expires_at, cause.as_str().to_owned())),
                // Nothing proves an end, so it stays as it is.
                Ok(None) | Err(StoreError::Corrupt(_)) => {}
                Err(e) => return Err(e),
            },
            Err(e @ StoreError::Corrupt(_)) if past_damage => {
                // A missing row is no damage.
                met_damage |= !e.is_missing();
                if session_ended_at(tx, row, at)? {
                    out.push((row, expires_at, EndCause::SessionEnded.as_str().to_owned()));
                }
            }
            Err(e) => return Err(e),
        }
    }
    mark_ended(tx, Some(swarm), at, out)?;
    Ok(met_damage)
}

/// Whether this write, at `at`, ended the session of the credential in `row`. That proves
/// the end of the credential, whatever else cannot be read.
fn session_ended_at(tx: &Connection, row: i64, at: WallMs) -> Result<bool, StoreError> {
    let sql = "SELECT session_id FROM credentials WHERE rowid = ?1";
    let session = tx.query_row(sql, [row], |r| Ok(r.get::<_, String>(0).ok()));
    match session.map_err(|e| sql_err(&e))? {
        Some(session) => live::ended_at(tx, &session, at),
        None => Ok(false),
    }
}

/// The ID of the credential in `row`, if it can be read.
fn id_of(tx: &Connection, row: i64) -> Option<CredentialId> {
    let sql = "SELECT credential_id FROM credentials WHERE rowid = ?1";
    let id: String = tx.query_row(sql, [row], |r| r.get(0)).ok()?;
    id.parse().ok()
}

/// What else than its issuer ended the credential in `row`: this write ended its member or
/// its session, or the session is over.
fn over_without_issuer(
    tx: &Connection,
    swarm: &SwarmId,
    row: i64,
    at: WallMs,
    before: &BTreeSet<String>,
) -> Result<Option<EndCause>, StoreError> {
    if session_ended_at(tx, row, at)? {
        return Ok(Some(EndCause::SessionEnded));
    }
    let (member, session, epoch): (String, String, i64) = tx
        .query_row(
            "SELECT member, session_id, epoch FROM credentials WHERE rowid = ?1",
            [row],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| sql_err(&e))?;
    match session_over(tx, swarm, &member, &session, epoch) {
        Ok(()) => return Ok(Some(EndCause::SessionEnded)),
        Err(StoreError::Corrupt(_)) => {}
        Err(e) => return Err(e),
    }
    let gone = before.contains(&member)
        && !configured(tx, swarm)?.contains(&member)
        && !crate::lifecycle::generations(tx, swarm, &member)?
            .iter()
            .any(|m| m.state == LineageState::Active);
    Ok(gone.then_some(EndCause::MemberEnded))
}

/// Whether the rows prove that the credential in `row` ended by `cause`. The query compares
/// stored values, and a damaged one compares like an end: a policy without members, a
/// lineage state nobody knows, an epoch that is no longer the session's. Such a row of the
/// Swarm is an error. A principal belongs to no Swarm: a credential whose issuer cannot be
/// read stays as it is, and every request refuses it. An issuer without a record counts
/// as gone (SPEC §15.3).
fn proven(
    tx: &Connection,
    swarm: &SwarmId,
    (row, cause): (i64, &str),
    before: &BTreeSet<String>,
    past_damage: bool,
    policy_read: &mut bool,
    at: WallMs,
) -> Result<bool, StoreError> {
    let (member, session, epoch, issuer): (String, String, i64, String) = tx
        .query_row(
            "SELECT member, session_id, epoch, issued_by FROM credentials WHERE rowid = ?1",
            [row],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(|e| sql_err(&e))?;
    // What is missing belongs to this credential, so revoking it is a way out.
    let named = |e: StoreError| e.unproven(id_of(tx, row));
    match EndCause::parse(cause).ok_or_else(corrupt)? {
        EndCause::AuthorityLeft => {
            let record = crate::authority::read(tx, swarm)?.ok_or_else(missing)?;
            if record.is_kernel() {
                return Err(corrupt());
            }
        }
        EndCause::IssuerRevoked => {
            let issuer = parse_principal(&issuer)?;
            match principal_in(tx, &issuer) {
                Ok(None) => {}
                Ok(Some(p)) if p.record.revoked => {}
                Ok(Some(_)) | Err(StoreError::Corrupt(_)) => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        EndCause::MemberEnded => {
            if !*policy_read {
                policy_reads(tx, swarm)?;
                *policy_read = true;
            }
            match own_session(tx, &session).map(|(s, _)| s) {
                Ok(s) if s.member.as_str() == member && s.epoch.get() == uint(epoch)? => {}
                Ok(_) => return Err(corrupt()),
                // The row does not matter: this write ended the session.
                Err(StoreError::Corrupt(_)) if live::ended_again(tx, &session, at)? => {}
                // The member is over, whatever its session says: nobody may use the
                // credential after a repair.
                Err(StoreError::Corrupt(_)) if past_damage => {}
                Err(e) => return Err(named(e)),
            }
            // A configured member leaves no generation behind, so a later write finds the
            // proof only in the session: a session that is over serves nobody.
            if !before.contains(&member) {
                match session_over(tx, swarm, &member, &session, epoch) {
                    Ok(()) => {}
                    Err(StoreError::Corrupt(_)) => {
                        generation_over(tx, swarm, &member, uint(epoch)?).map_err(named)?;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        EndCause::SessionEnded => match session_over(tx, swarm, &member, &session, epoch) {
            Err(StoreError::Corrupt(_)) if live::ended_again(tx, &session, at)? => {}
            over => over.map_err(named)?,
        },
        EndCause::Revoked => return Err(corrupt()),
    }
    Ok(true)
}

/// The members of the stored policy of `swarm`: whoever is missing after a commit was
/// taken out by it.
pub(crate) fn configured(c: &Connection, swarm: &SwarmId) -> Result<BTreeSet<String>, StoreError> {
    match policy_reads(c, swarm) {
        Ok(()) => {}
        Err(e) if e.is_missing() => return Ok(BTreeSet::new()),
        Err(e) => return Err(e),
    }
    c.prepare(
        "SELECT json_extract(m.value, '$.member_id')
         FROM policies AS p, json_each(CAST(p.policy AS TEXT), '$.members') AS m
         WHERE p.swarm_id = ?1",
    )
    .and_then(|mut s| s.query_map([swarm.to_string()], |r| r.get(0))?.collect())
    .map_err(|e| sql_err(&e))
}

/// Whether a stored generation of `member` proves that the one which had a session at
/// `epoch` is over. It stays stored beside its live credentials, so an absent one is a
/// missing row. An active one that began later contradicts the credential: the write
/// that ended the generation before it ended its credentials.
fn generation_over(
    c: &Connection,
    swarm: &SwarmId,
    member: &str,
    epoch: u64,
) -> Result<(), StoreError> {
    let all = crate::lifecycle::generations(c, swarm, member)?;
    if all.iter().any(|m| m.state == LineageState::Active) {
        return Err(corrupt());
    }
    let over = |m: &LineageMember| {
        m.state == LineageState::Terminated && m.activated_epoch.is_some_and(|e| e <= epoch)
    };
    if all.iter().any(over) {
        Ok(())
    } else {
        Err(missing())
    }
}

fn policy_reads(c: &Connection, swarm: &SwarmId) -> Result<(), StoreError> {
    let sound = c
        .query_row(
            "SELECT policy_digest, policy FROM policies WHERE swarm_id = ?1",
            [swarm.to_string()],
            |r| Ok(crate::start::policy_as_hashed(r, 0, 1)),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    if sound.ok_or_else(missing)? {
        Ok(())
    } else {
        Err(corrupt())
    }
}

/// The session a credential names, and whether it is over. No kernel deletes one.
fn own_session(c: &Connection, session: &str) -> Result<(SessionRecord, bool), StoreError> {
    if let Some(live) = live::with_id(c, To::Act, session)? {
        return Ok((live, false));
    }
    let past = live::past_with_id(c, session)?;
    past.map(|s| (s, true)).ok_or_else(missing)
}

/// Whether the session of a credential reads as the one it was given for, and is over.
fn session_over(
    c: &Connection,
    swarm: &SwarmId,
    member: &str,
    session: &str,
    epoch: i64,
) -> Result<(), StoreError> {
    let (own, over) = own_session(c, session)?;
    let given_for = own.swarm == *swarm && own.member.as_str() == member;
    if given_for && own.epoch.get() == uint(epoch)? && over {
        Ok(())
    } else {
        Err(corrupt())
    }
}

/// Whether the member of the credential `c` is a name that somebody may see
/// ([`CredentialStore::named_member`]): in the audit, and in the lists of credentials.
macro_rules! member_named {
    () => {
        concat!(
            "COALESCE(
    (SELECT s.member = c.member FROM sessions AS s
        WHERE s.session_id = c.session_id AND s.swarm_id = c.swarm_id),
    (SELECT s.member = c.member FROM ",
            $crate::live::past_rows!("c.session_id"),
            " AND s.swarm_id = c.swarm_id),
    EXISTS (SELECT 1 FROM used_members AS u
        WHERE u.swarm_id = c.swarm_id AND u.member_id = c.member))"
        )
    };
}
pub(crate) use member_named;

const MEMBER_NAMED: &str = member_named!();

/// Writes the event of the credential in `row`, whose time had passed at `expires_at` before
/// the write that noticed it. The rest of the row need not be readable.
pub(crate) fn note_expired(
    tx: &crate::Tx<'_>,
    ctx: AuditCtx<'_>,
    row: i64,
    expires_at: WallMs,
) -> Result<(), StoreError> {
    let event = named_in(tx, row, |id, member, session, epoch| {
        expired_event(id, member, session, epoch, expires_at)
    })?;
    push_audit(tx, ctx, &event)
}

/// Writes the event of the credential in `row`, which ends because a token leaked. A start
/// knows an older row of it by this event (SPEC §15.11). The row need not be readable.
pub(crate) fn note_leaked(
    tx: &crate::Tx<'_>,
    ctx: AuditCtx<'_>,
    row: i64,
) -> Result<(), StoreError> {
    let event = named_in(tx, row, leaked_event)?;
    push_audit(tx, ctx, &event)
}

/// `event` of what the credential in `row` names, as far as it can be read.
fn named_in(
    tx: &crate::Tx<'_>,
    row: i64,
    event: impl FnOnce(
        Option<&CredentialId>,
        Option<&MemberId>,
        Option<&SessionId>,
        Option<Epoch>,
    ) -> AuditEvent,
) -> Result<AuditEvent, StoreError> {
    fn read<T: std::str::FromStr>(r: &rusqlite::Row<'_>, i: usize) -> Option<T> {
        r.get::<_, String>(i).ok()?.parse().ok()
    }
    tx.query_row(
        &format!(
            "SELECT c.credential_id, CASE WHEN {MEMBER_NAMED} THEN c.member END,
                    c.session_id, c.epoch
                 FROM credentials AS c WHERE c.rowid = ?1"
        ),
        [row],
        |r| {
            let epoch = r.get::<_, i64>(3).ok().and_then(|e| uint(e).ok());
            Ok(event(
                read(r, 0).as_ref(),
                read(r, 1).as_ref(),
                read(r, 2).as_ref(),
                epoch.and_then(|e| Epoch::new(e).ok()),
            ))
        },
    )
    .map_err(|e| sql_err(&e))
}

/// Ends the credentials `ended`, all of `swarm` (`None`: it cannot be read), with one
/// audit event for all of them, and one for each whose time had passed before.
fn mark_ended(
    tx: &crate::Tx<'_>,
    swarm: Option<&SwarmId>,
    at: WallMs,
    ended: Vec<Ended>,
) -> Result<(), StoreError> {
    let ctx = AuditCtx {
        at,
        swarm,
        delivery: None,
    };
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    for (id, expires_at, cause) in ended {
        let cause = EndCause::parse(&cause).ok_or_else(corrupt)?;
        // Its time had already passed: the end is the expiry, seen here first. A time that
        // cannot be read never keeps a credential alive, and it is no expiry either.
        let expired = uint(expires_at).ok().filter(|end| at.0 >= *end);
        let (state, stored) = match expired {
            Some(_) => ("expired", None),
            None => ("revoked", Some(cause.as_str())),
        };
        let changed = tx
            .execute(
                "UPDATE credentials SET state = ?2, state_at = ?3, end_cause = ?4
                 WHERE rowid = ?1 AND state = 'live'",
                params![id, state, int(at.0)?, stored],
            )
            .map_err(|e| sql_err(&e))?;
        if changed != 1 {
            return Err(StoreError::Conflict);
        }
        if let Some(end) = expired {
            note_expired(tx, ctx, id, WallMs(end))?;
            continue;
        }
        let n = counts.entry(cause.as_str()).or_default();
        *n = n.saturating_add(1);
    }
    if let Some(event) = ended_event(&counts) {
        push_audit(tx, ctx, &event)?;
    }
    Ok(())
}

/// Whether the credential works at the time of the read, apart from expiry, which
/// the caller compares with its own clock: stored live, its session current and its
/// issuer live. The end of its member and of the Swarm's `kernel` authority are on
/// the row ([`settle_in`]). The write fence of a `session` principal reads this
/// inside each write transaction.
pub(crate) fn credential_usable_in(c: &Connection, id: &CredentialId) -> Result<bool, StoreError> {
    let Some(cred) = by_id(c, "", id)? else {
        return Ok(false);
    };
    if cred.state != CredentialState::Live {
        return Ok(false);
    }
    stands_in(c, &cred)
}

/// Live credentials that still count against the limits at `now`: not expired, and
/// nothing has ended them. One that only waits for a repair counts.
const COUNTED: &str = concat!(
    "c.state = 'live' AND c.expires_at > ?2 AND ",
    own_session_current!(),
    " AND ",
    issuer_stored!("principals")
);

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

pub(crate) fn issue_in(
    tx: &crate::Tx<'_>,
    new: &NewCredential,
    now: WallMs,
) -> Result<(), StoreError> {
    let c = &new.credential;
    if c.state != CredentialState::Live || c.expires_at.0 <= c.issued_at.0 {
        return Err(StoreError::Conflict);
    }
    // The issuer is read again under the write lock (`principal revoke` runs in
    // another process), and so is the session.
    if principal_live_in(tx, &c.issued_by)? != Some(true) {
        return Err(StoreError::Revoked);
    }
    if !session_in_force_in(tx, &c.swarm, &c.session, c.epoch)? {
        return Err(StoreError::Conflict);
    }
    if count(tx, "c.session_id", &c.session.to_string(), now)? >= PER_SESSION
        || count(tx, "c.swarm_id", &c.swarm.to_string(), now)? >= PER_SWARM
    {
        return Err(StoreError::CredentialLimit);
    }
    tx.execute(
        &format!(
            "INSERT INTO credentials ({COLUMNS}, token_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'live', NULL, NULL, ?10)"
        ),
        params![
            c.credential_id.to_string(),
            c.swarm.to_string(),
            c.member.as_str(),
            c.session.to_string(),
            int(c.epoch.get())?,
            list_text(c.ceiling.as_deref()),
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

const CREDENTIAL_SWARM: &str = "SELECT swarm_id FROM credentials WHERE credential_id = ?1";

impl CredentialStore for SqliteStore {
    fn credential(&self, id: &CredentialId) -> Result<Option<Credential>, StoreError> {
        self.read_by_id("credential", CREDENTIAL_SWARM, &id.to_string(), |c| {
            by_id(c, self.by(), id)
        })
    }

    fn ended_in_log(&self, id: &CredentialId) -> bool {
        self.outdated.credential(id)
    }

    fn credential_by_token(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<(Credential, [u8; 32])>, StoreError> {
        self.read_at_login("credential", |c| {
            let row = c
                .query_row(
                    &format!("SELECT {COLUMNS}, token_hash FROM credentials WHERE token_hash = ?1"),
                    [&token_hash[..]],
                    |r| {
                        Ok(decode(r).and_then(|cred| {
                            let hash: Vec<u8> = r.get(12).map_err(|e| sql_err(&e))?;
                            let hash: [u8; 32] = hash.try_into().map_err(|_| corrupt())?;
                            // The log says that it ended.
                            if cred.state == CredentialState::Live
                                && self.outdated.credential(&cred.credential_id)
                            {
                                return Err(corrupt());
                            }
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
        // Damage is recorded, then refuses as in a write.
        let current = self.read_for(swarm, "session", |c| {
            Ok(in_force_in(c, swarm, session, epoch)?.is_some())
        });
        Ok(uncertain_is_none(current.map(Some))? == Some(true))
    }

    fn named_member(&self, credential: &Credential) -> Result<Option<MemberId>, StoreError> {
        let named = self.look(|c| {
            let sql =
                format!("SELECT {MEMBER_NAMED} FROM credentials AS c WHERE c.credential_id = ?1");
            let id = credential.credential_id.to_string();
            (c.query_row(&sql, [id], |r| r.get::<_, bool>(0))).optional()
        });
        let named = named?.map_err(|e| sql_err(&e))?;
        Ok((named == Some(true)).then(|| credential.member.clone()))
    }

    fn credential_stands(&self, credential: &Credential) -> Result<bool, StoreError> {
        // As `stands_in`, with the damage recorded: a session row is its Swarm's, an
        // issuer's nobody's.
        let session = self.read_for(&credential.swarm, "session", |c| {
            session_holds_in(c, credential)
        });
        if uncertain_is_none(session.map(Some))? != Some(true) {
            return Ok(false);
        }
        let issuer = self.read(Of::Nobody("principal"), |c| {
            live_principal_in(c, &credential.issued_by)
        });
        Ok(uncertain_is_none(issuer)?.is_some())
    }

    fn issue_credential(&mut self, new: NewCredential, now: WallMs) -> Result<(), StoreError> {
        self.write(
            points::CREDENTIAL,
            points::CREDENTIAL_COMMIT,
            Of::Swarm(&new.credential.swarm, "session, member or credential"),
            |tx, faults| {
                issue_in(tx, &new, now).map_err(|e| match e {
                    StoreError::CredentialLimit => StoreError::Exhausted,
                    e => e,
                })?;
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
            Of::Swarm(swarm, "credential"),
            |tx, faults| {
                let (filter, key) = match which {
                    Revoke::One(id) => ("credential_id", id.to_string()),
                    Revoke::Session(s) => ("session_id", s.to_string()),
                };
                let mut stmt = tx
                    .prepare(&format!(
                        "SELECT {COLUMNS}, rowid FROM credentials NOT INDEXED
                     WHERE {filter} = ?1 AND swarm_id = ?2 AND state = 'live'
                     ORDER BY credential_id"
                    ))
                    .map_err(|e| sql_err(&e))?;
                let live = stmt
                    .query_map(params![key, swarm.to_string()], |r| {
                        let row: i64 = r.get(12)?;
                        Ok(decode(r).map(|c| (row, c)))
                    })
                    .map_err(|e| sql_err(&e))?
                    .map(|r| r.map_err(|e| sql_err(&e))?)
                    .collect::<Result<Vec<_>, _>>()?;
                drop(stmt);
                let mut moved = Vec::with_capacity(live.len());
                for (row, cred) in live {
                    // An expiry observed here first is recorded as one (SPEC §15.3).
                    let expired = cred.expired_at(at);
                    let (state, cause) = if expired {
                        ("expired", None)
                    } else {
                        ("revoked", Some(EndCause::Revoked.as_str()))
                    };
                    let changed = tx
                        .execute(
                            "UPDATE credentials SET state = ?2, state_at = ?3, end_cause = ?4
                         WHERE rowid = ?1 AND state = 'live'",
                            params![row, state, int(at.0)?, cause],
                        )
                        .map_err(|e| sql_err(&e))?;
                    if changed != 1 {
                        return Err(StoreError::Conflict);
                    }
                    let ctx = AuditCtx {
                        at,
                        swarm: Some(swarm),
                        delivery: None,
                    };
                    if expired {
                        note_expired(tx, ctx, row, cred.expires_at)?;
                    } else {
                        push_audit(tx, ctx, &audit(&cred))?;
                    }
                    faults.check(points::CREDENTIAL_AFTER_ROW)?;
                    if !expired {
                        moved.push(cred.credential_id);
                    }
                }
                Ok(moved)
            },
        )
    }

    fn revoke_damaged_credentials(
        &mut self,
        swarm: &SwarmId,
        session: &SessionId,
        at: WallMs,
        audit: &dyn Fn(Option<CredentialId>) -> AuditEvent,
    ) -> Result<Vec<CredentialId>, StoreError> {
        let mut found = false;
        let out = self.write(
            points::CREDENTIAL,
            points::CREDENTIAL_COMMIT,
            Of::Swarm(swarm, "credential"),
            |tx, faults| {
                // By the session alone: a row whose Swarm or state cannot be read may be one
                // that a repair brings back.
                let mut stmt = tx
                    .prepare(&format!(
                        "SELECT {COLUMNS}, c.rowid FROM credentials AS c NOT INDEXED WHERE c.session_id = ?1
                           AND COALESCE(c.state, '') NOT IN ('revoked', 'expired')"
                    ))
                    .map_err(|e| sql_err(&e))?;
                let mut rows = stmt.query([session.to_string()]).map_err(|e| sql_err(&e))?;
                let mut damaged: Vec<(i64, Option<CredentialId>)> = Vec::new();
                while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
                    match decode(r) {
                        Ok(c) if c.swarm == *swarm => {}
                        Ok(_) | Err(StoreError::Corrupt(_)) => damaged.push((
                            r.get(12).map_err(|e| sql_err(&e))?,
                            r.get::<_, String>(0).ok().and_then(|s| s.parse().ok()),
                        )),
                        Err(e) => return Err(e),
                    }
                }
                drop(rows);
                found = !damaged.is_empty();
                let mut moved = Vec::new();
                for (row, id) in damaged {
                    tx.execute(
                        "UPDATE credentials SET state = 'revoked', state_at = ?2, end_cause = ?3
                         WHERE rowid = ?1",
                        params![row, int(at.0)?, EndCause::Revoked.as_str()],
                    )
                    .map_err(|e| sql_err(&e))?;
                    let ctx = AuditCtx {
                        at,
                        swarm: Some(swarm),
                        delivery: None,
                    };
                    push_audit(tx, ctx, &audit(id))?;
                    faults.check(points::CREDENTIAL_AFTER_ROW)?;
                    moved.extend(id);
                }
                Ok(moved)
            },
        )?;
        if found {
            self.damaged(Some(*swarm), "credential");
        }
        Ok(out)
    }

    fn expire_credential(
        &mut self,
        id: &CredentialId,
        at: WallMs,
        audit: AuditEvent,
    ) -> Result<bool, StoreError> {
        self.write(
            points::CREDENTIAL,
            points::CREDENTIAL_COMMIT,
            Of::Row("credential", CREDENTIAL_SWARM, &id.to_string()),
            |tx, _| {
                let Some(cred) = by_id(tx, "", id)? else {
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
            },
        )
    }

    fn live_credentials(
        &self,
        swarm: &SwarmId,
        session: &SessionId,
    ) -> Result<Vec<Credential>, StoreError> {
        let sql = format!(
            "SELECT {COLUMNS} FROM credentials
             WHERE state = 'live' AND swarm_id = ?1 AND session_id = ?2 ORDER BY credential_id"
        );
        let args: [&dyn rusqlite::ToSql; 2] = [&swarm.to_string(), &session.to_string()];
        self.list_of(swarm, "credential", &sql, &args, |r| Ok(decode(r)))
    }

    fn credentials_expiring(&self, now: WallMs, max: usize) -> Result<Vec<Credential>, StoreError> {
        self.read(Of::All("credential"), |c| {
            // Every Swarm, also one that is no longer served: an expiry only removes power.
            let mut stmt = c
                .prepare(&format!(
                    "SELECT {COLUMNS} FROM credentials
                     WHERE state = 'live' AND expires_at <= ?1
                     ORDER BY expires_at, credential_id"
                ))
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map(params![int(now.0)?], |r| Ok((r.get(1).ok(), decode(r))))
                .map_err(|e| sql_err(&e))?;
            self.readable("credential", rows, max)
        })
    }

    fn prune_credentials(&mut self, before: WallMs, max: usize) -> Result<usize, StoreError> {
        let max = i64::try_from(max).unwrap_or(i64::MAX);
        let left_out = self.left_out.clone();
        self.write(
            points::PRUNE,
            points::PRUNE_COMMIT,
            Of::All("credential"),
            |tx, _| {
                let old = tx
                    .execute(
                        concat!(
                            "DELETE FROM credentials WHERE credential_id IN (
                            SELECT credential_id FROM credentials
                            WHERE state <> 'live' AND state_at < ?1 AND ",
                            served!("swarm_id", "?3"),
                            " ORDER BY state_at, credential_id LIMIT ?2)"
                        ),
                        params![int(before.0)?, max, left_out],
                    )
                    .map_err(|e| sql_err(&e))?;
                let left = max.saturating_sub(i64::try_from(old).unwrap_or(i64::MAX));
                let over = tx
                    .execute(
                        concat!(
                            "DELETE FROM credentials WHERE credential_id IN (
                            SELECT credential_id FROM (
                                SELECT credential_id, state_at, ROW_NUMBER() OVER (
                                    PARTITION BY swarm_id
                                    ORDER BY state_at DESC, credential_id DESC) AS n
                                FROM credentials WHERE state <> 'live' AND ",
                            served!("swarm_id", "?3"),
                            ") WHERE n > ?1 ORDER BY state_at, credential_id LIMIT ?2)"
                        ),
                        params![int(DEAD_PER_SWARM)?, left, left_out],
                    )
                    .map_err(|e| sql_err(&e))?;
                Ok(old.saturating_add(over))
            },
        )
    }
}
