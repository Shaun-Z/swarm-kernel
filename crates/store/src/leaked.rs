//! `principal rotate --leaked` (SPEC §12.2 "A leaked token") and `credential list`
//! (SPEC §12.3): the end of every credential that whoever held a stolen token may have
//! issued, and the list of all of them.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, params};
use swarm_kernel_core::credential::{
    CredentialState, EndCause, LEAKED_LISTED, Leaked, LeakedSwarm, NotCovered, ended_event,
};
use swarm_kernel_core::ids::{CredentialId, Epoch, MemberId, SessionId, SwarmId};
use swarm_kernel_core::traits::{AuditEvent, FaultInjector, PrincipalRef, StoreError, WallMs};

use crate::codec::{int, list_from, principal, sql_err, uint};
use crate::damage::Of;
use crate::{AuditCtx, SqliteStore, parse_principal, points, push_audit, stored_principal};

/// A principal that can issue a credential (SPEC §15.3): any other name is damage.
fn issuer(text: &str) -> Option<PrincipalRef> {
    parse_principal(text)
        .ok()
        .filter(|p| matches!(p, PrincipalRef::Operator(_) | PrincipalRef::Driver(_)))
}

/// The IDs of all stored principals, as they are.
fn stored_ids(c: &Connection) -> Result<BTreeSet<String>, StoreError> {
    let mut stmt = c
        .prepare("SELECT principal_id FROM principals NOT INDEXED")
        .map_err(|e| sql_err(&e))?;
    let ids = stmt
        .query_map([], |r| Ok(r.get::<_, String>(0).ok()))
        .map_err(|e| sql_err(&e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| sql_err(&e))?;
    Ok(ids.into_iter().flatten().collect())
}

/// What the ledger says of the issuer of a credential.
enum Issued {
    By(PrincipalRef),
    /// The name cannot be read, or no stored principal has it: a repair could show anybody.
    Unknown,
}

fn issued(r: &rusqlite::Row<'_>, column: usize, stored: &BTreeSet<String>) -> Issued {
    match r.get::<_, String>(column) {
        Ok(text) if stored.contains(&text) => issuer(&text).map_or(Issued::Unknown, Issued::By),
        _ => Issued::Unknown,
    }
}

/// A credential that ends.
struct Ends {
    row: i64,
    session: Option<String>,
    expired: bool,
    unknown: bool,
}

/// The state that the columns `at`, `at + 1` (`state_at`) and `at + 2` (`end_cause`) say
/// together, or `None` when they contradict each other or one cannot be read.
fn state(r: &rusqlite::Row<'_>, at: usize) -> Option<CredentialState> {
    let time = |i: usize| {
        let ms = r.get::<_, i64>(i).ok().and_then(|v| uint(v).ok());
        ms.map(WallMs)
    };
    let ended = r.get::<_, Option<i64>>(at.saturating_add(1));
    let cause = r.get::<_, Option<String>>(at.saturating_add(2));
    match (r.get::<_, String>(at).as_deref(), ended, cause) {
        (Ok("live"), Ok(None), Ok(None)) => Some(CredentialState::Live),
        (Ok("revoked"), Ok(Some(_)), Ok(Some(cause))) => EndCause::parse(&cause)
            .zip(time(at.saturating_add(1)))
            .map(|(cause, at)| CredentialState::Revoked { at, cause }),
        (Ok("expired"), Ok(Some(_)), Ok(None)) => {
            time(at.saturating_add(1)).map(|at| CredentialState::Expired { at })
        }
        _ => None,
    }
}

/// Ends every credential that `id` issued and that has not readably ended, and every one whose issuer
/// nobody can name now. No damage keeps one alive: a repair must not bring back what the
/// holder of a stolen token issued (the exception of SPEC §15.11 "ends no credential").
/// A driver's stored worker generations go back to 0 in every Swarm.
pub(crate) fn end_leaked(
    tx: &Connection,
    faults: &dyn FaultInjector,
    id: &PrincipalRef,
    at: WallMs,
) -> Result<Leaked, StoreError> {
    let stored = stored_ids(tx)?;
    let mut ending: BTreeMap<Option<SwarmId>, Vec<Ends>> = BTreeMap::new();
    // Live credentials that stay, by issuer.
    let mut others: BTreeMap<PrincipalRef, u64> = BTreeMap::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT c.rowid, c.swarm_id, c.session_id, c.expires_at, c.issued_by,
                    c.state, c.state_at, c.end_cause
                 FROM credentials AS c NOT INDEXED ORDER BY c.rowid",
            )
            .map_err(|e| sql_err(&e))?;
        let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
        while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
            // Only an end that reads as a whole is one: one damaged value makes a live row
            // say `revoked`, and its repair would bring the credential back.
            if state(r, 5).is_some_and(|s| s != CredentialState::Live) {
                continue;
            }
            // A time that cannot be read is no expiry.
            let expires = r.get::<_, i64>(3).ok().and_then(|e| uint(e).ok());
            let expired = expires.is_some_and(|e| at.0 >= e);
            let unknown = match issued(r, 4, &stored) {
                Issued::By(p) if p == *id => false,
                Issued::By(p) => {
                    if !expired {
                        let n = others.entry(p).or_default();
                        *n = n.saturating_add(1);
                    }
                    continue;
                }
                Issued::Unknown => true,
            };
            let swarm = r.get::<_, String>(1).ok().and_then(|s| s.parse().ok());
            ending.entry(swarm).or_default().push(Ends {
                row: r.get(0).map_err(|e| sql_err(&e))?,
                session: r.get(2).ok(),
                expired,
                unknown,
            });
        }
    }
    let mut out = Leaked::default();
    for (swarm, rows) in ending {
        let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
        let mut sessions = BTreeSet::new();
        for e in rows {
            let (state, cause, name) = if e.expired {
                ("expired", None, "expired")
            } else {
                let cause = EndCause::Revoked.as_str();
                ("revoked", Some(cause), cause)
            };
            let changed = tx
                .execute(
                    "UPDATE credentials SET state = ?2, state_at = ?3, end_cause = ?4
                     WHERE rowid = ?1",
                    params![e.row, state, int(at.0)?, cause],
                )
                .map_err(|e| sql_err(&e))?;
            if changed != 1 {
                return Err(StoreError::Conflict);
            }
            faults.check(points::CREDENTIAL_AFTER_ROW)?;
            let n = counts.entry(name).or_default();
            *n = n.saturating_add(1);
            // One whose time had passed worked for nobody.
            if e.expired {
                continue;
            }
            sessions.insert(e.session);
            let total = if e.unknown {
                &mut out.unknown_issuer
            } else {
                &mut out.issued
            };
            *total = total.saturating_add(1);
        }
        if let Some(event) = ended_event(&counts) {
            let ctx = AuditCtx {
                at,
                swarm: swarm.as_ref(),
                delivery: None,
            };
            push_audit(tx, ctx, &event)?;
        }
        let ended = counts.get(EndCause::Revoked.as_str()).copied().unwrap_or(0);
        if ended == 0 {
            continue;
        }
        out.swarm_count = out.swarm_count.saturating_add(1);
        out.unreadable_swarm |= swarm.is_none();
        if out.swarms.len() < LEAKED_LISTED {
            out.swarms.push(LeakedSwarm {
                swarm,
                ended,
                sessions: u64::try_from(sessions.len()).unwrap_or(u64::MAX),
            });
        }
    }
    if let PrincipalRef::Operator(_) = id {
        not_covered(tx, id, &stored, &others, &mut out)?;
    }
    // The number only keeps an older worker with the same token out, and that token is dead.
    // The holder may have attached with the largest one, which nobody could go above
    // (SPEC §15.4). Leases and reports are held to `attach_epoch`, which stays.
    let attachments = tx
        .execute(
            "UPDATE driver_attachments NOT INDEXED SET worker_generation = 0 WHERE driver = ?1",
            [principal(id)],
        )
        .map_err(|e| sql_err(&e))?;
    let detail = format!(
        "{} credentials {} unknown_issuer {} attachments {attachments}",
        principal(id),
        out.issued,
        out.unknown_issuer
    );
    let ctx = AuditCtx {
        at,
        swarm: None,
        delivery: None,
    };
    let kind = "principal.leaked";
    push_audit(tx, ctx, &AuditEvent { kind, detail })?;
    Ok(out)
}

/// The drivers and observers that are not readably revoked (a revocation leaves no token
/// hash, as in `is_revoked`) and stand under `operator`, or may: the
/// operator of theirs cannot be read or is not stored. Their tokens are not the leaked one.
fn not_covered(
    tx: &Connection,
    operator: &PrincipalRef,
    stored: &BTreeSet<String>,
    live: &BTreeMap<PrincipalRef, u64>,
    out: &mut Leaked,
) -> Result<(), StoreError> {
    let mut stmt = tx
        .prepare(
            "SELECT principal_id, operator, kind FROM principals NOT INDEXED
             WHERE (revoked = 1 AND token_hash IS NULL) IS NOT 1
             ORDER BY principal_id",
        )
        .map_err(|e| sql_err(&e))?;
    let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
    while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
        let who = stored_principal(r, 0);
        let above = stored_principal(r, 1)
            .filter(|o| matches!(o, PrincipalRef::Operator(_)) && stored.contains(&principal(o)));
        let none = matches!(r.get(1), Ok(None::<String>));
        match who {
            // An operator stands under nobody; neither does a row that names none and whose
            // own ID cannot be read.
            Some(PrincipalRef::Operator(_)) => continue,
            None if none => continue,
            _ => {}
        }
        if above.is_some_and(|o| o != *operator) {
            continue;
        }
        out.not_covered_count = out.not_covered_count.saturating_add(1);
        out.unreadable_principals |= who.is_none() || above.is_none();
        if out.not_covered.len() < LEAKED_LISTED {
            out.not_covered.push(NotCovered {
                live_credentials: who.map(|p| live.get(&p).copied().unwrap_or(0)),
                principal: who,
                operator_known: above.is_some(),
            });
        }
    }
    Ok(())
}

/// A stored credential as far as its row can be read (`credential list`). A field that does
/// not read as what it should be is `None` and named in `damaged`; what is stored there is
/// left out, because it could be anything, also a token.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShownCredential {
    pub credential_id: Option<CredentialId>,
    pub swarm: Option<SwarmId>,
    pub member: Option<MemberId>,
    pub session: Option<SessionId>,
    pub epoch: Option<Epoch>,
    /// Canonical JSON of a grant list, not checked here; `None` follows the member.
    pub ceiling: Option<Vec<u8>>,
    pub issued_by: Option<PrincipalRef>,
    /// The issuer reads as one, but no stored principal has that ID.
    pub issuer_unknown: bool,
    pub issued_at: Option<WallMs>,
    pub expires_at: Option<WallMs>,
    /// With `ended_at` and `cause`, or none of them.
    pub state: Option<CredentialState>,
    /// The damaged fields, by the names of `credential list`.
    pub damaged: Vec<&'static str>,
}

/// Which credentials `credential list` shows. A row whose field cannot be read passes the
/// filter for it: it may be the one that is looked for.
#[derive(Clone, Copy, Debug)]
pub struct Shown {
    pub swarm: Option<SwarmId>,
    pub issuer: Option<PrincipalRef>,
    /// Also those that have ended, or whose time had passed at `now`.
    pub all: bool,
    pub now: WallMs,
}

impl SqliteStore {
    /// The credentials that `which` asks for, by Swarm, member and ID. No damaged row hides
    /// itself or another one, and nothing here tells the hash of a token.
    pub fn show_credentials(&self, which: &Shown) -> Result<Vec<ShownCredential>, StoreError> {
        let mut out = self.read(Of::Nobody("credential"), |c| {
            let stored = stored_ids(c)?;
            let mut stmt = c
                .prepare(
                    "SELECT c.credential_id, c.swarm_id, c.member, c.session_id, c.epoch,
                        c.ceiling, c.issued_by, c.issued_at, c.expires_at, c.state, c.state_at,
                        c.end_cause,
                        typeof(c.token_hash) = 'blob' AND length(c.token_hash) = 32,
                        EXISTS (SELECT 1 FROM sessions AS s
                            WHERE s.session_id = c.session_id AND s.member <> c.member)
                     FROM credentials AS c NOT INDEXED",
                )
                .map_err(|e| sql_err(&e))?;
            let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
            let mut out = Vec::new();
            while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
                let shown = shown(r, &stored)?;
                if which.takes(&shown) {
                    out.push(shown);
                }
            }
            Ok(out)
        })?;
        out.sort_by(|a, b| {
            let key = |c: &ShownCredential| (c.swarm, c.member.clone(), c.credential_id);
            key(a).cmp(&key(b))
        });
        Ok(out)
    }
}

impl Shown {
    fn takes(&self, c: &ShownCredential) -> bool {
        let over = match c.state {
            Some(CredentialState::Live) => c.expires_at.is_some_and(|e| self.now.0 >= e.0),
            Some(_) => true,
            None => false,
        };
        (self.all || !over)
            && self.swarm.is_none_or(|s| c.swarm.is_none_or(|x| x == s))
            && self
                .issuer
                .is_none_or(|i| c.issuer_unknown || c.issued_by.is_none_or(|x| x == i))
    }
}

fn shown(r: &rusqlite::Row<'_>, stored: &BTreeSet<String>) -> Result<ShownCredential, StoreError> {
    /// The text of column `i`, if it reads as `T`.
    fn read<T: std::str::FromStr>(r: &rusqlite::Row<'_>, i: usize) -> Option<T> {
        r.get::<_, String>(i).ok()?.parse().ok()
    }
    let time = |i: usize| {
        let ms = r.get::<_, i64>(i).ok().and_then(|v| uint(v).ok());
        ms.map(WallMs)
    };
    let flag = |i: usize| r.get::<_, Option<bool>>(i).map_err(|e| sql_err(&e));
    let mut c = ShownCredential {
        credential_id: read(r, 0),
        swarm: read(r, 1),
        member: read(r, 2),
        session: read(r, 3),
        epoch: r
            .get::<_, i64>(4)
            .ok()
            .and_then(|v| Epoch::new(uint(v).ok()?).ok()),
        issued_by: r.get::<_, String>(6).ok().and_then(|t| issuer(&t)),
        issued_at: time(7),
        expires_at: time(8),
        ..ShownCredential::default()
    };
    let ceiling = r.get::<_, Vec<u8>>(5);
    let ceiling_read = ceiling.is_ok();
    c.ceiling = ceiling.ok().and_then(list_from);
    c.issuer_unknown = c
        .issued_by
        .is_some_and(|p| !stored.contains(&principal(&p)));
    // Any text is a name of a member, so the session has to agree.
    if flag(13)? == Some(true) {
        c.member = None;
    }
    if let (Some(from), Some(to)) = (c.issued_at, c.expires_at)
        && !swarm_kernel_core::credential::lasts(from, to)
    {
        (c.issued_at, c.expires_at) = (None, None);
    }
    c.state = state(r, 9);
    for (bad, field) in [
        (c.credential_id.is_none(), "credential_id"),
        (c.swarm.is_none(), "swarm_id"),
        (c.member.is_none(), "member_id"),
        (c.session.is_none(), "session_id"),
        (c.epoch.is_none(), "epoch"),
        (!ceiling_read, "ceiling"),
        (c.issued_by.is_none(), "issued_by"),
        (c.issued_at.is_none(), "issued_at_ms"),
        (c.expires_at.is_none(), "expires_at_ms"),
        (c.state.is_none(), "state"),
        (flag(12)? != Some(true), "token_hash"),
    ] {
        if bad {
            c.damaged.push(field);
        }
    }
    Ok(c)
}
