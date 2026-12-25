//! `principal rotate --leaked` (SPEC §12.2 "A leaked token") and `credential list`
//! (SPEC §12.3): the end of every credential that whoever held a stolen token may have
//! issued, and the list of all of them.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension as _, Row, params};
use swarm_kernel_core::authority::Authority;
use swarm_kernel_core::binding::{EffectDomain, SessionEndReason, SessionOwner};
use swarm_kernel_core::credential::{
    CredentialState, EndCause, LEAKED_LISTED, Leaked, LeakedSwarm, NotCovered, ended_event,
};
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::ids::{
    BindingKind, CredentialId, DriverId, Epoch, IntentId, MemberId, SessionId, SwarmId,
};
use swarm_kernel_core::leaked::{
    self, Change, CredentialRow, DeliveryRow, Found, IntentRow, LastLease, MemberRow, Origin,
    ProposalRow, SessionRow, SpawnRow, StoredForms, Theirs, WorkRow,
};
use swarm_kernel_core::lineage::{
    IntentState, IntentUpsert, LineageState, ProposalState, TerminationReason,
};
use swarm_kernel_core::traits::{AuditEvent, FaultInjector, PrincipalRef, StoreError, WallMs};

use crate::codec::{Flag, MAX_NUMBER, int, list_from, principal, sql_err, uint};
use crate::damage::Of;
use crate::ext_paseo::intents::{PLACED_COLUMNS, placed};
use crate::{
    ALL_SESSIONS, AuditCtx, SqliteStore, lifecycle, parse_principal, points, push_audit,
    readably_ended, stored_principal,
};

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

/// Why a credential ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Why {
    Issued,
    /// Its issuer cannot be read.
    Unknown,
    /// Another principal issued it for a session of the driver.
    Session,
}

/// A credential that ends.
struct Ends {
    row: i64,
    session: Option<String>,
    expired: bool,
    why: Why,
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
/// A driver's stored worker generations go back to 0 in every Swarm. For a driver it also
/// ends what [`leaked::plan`] says, and the credentials for its sessions.
pub(crate) fn end_leaked(
    tx: &Connection,
    faults: &dyn FaultInjector,
    id: &PrincipalRef,
    at: WallMs,
    forms: &dyn StoredForms,
) -> Result<Leaked, StoreError> {
    let stored = stored_ids(tx)?;
    let mut out = Leaked::default();
    let mut swarms: BTreeMap<Option<SwarmId>, LeakedSwarm> = BTreeMap::new();
    let theirs = match id {
        PrincipalRef::Driver(d) => {
            let found = found(tx, &stored, forms)?;
            let (plan, theirs) = leaked::plan(*d, at, &found, forms, &mut out)?;
            for (swarm, also) in &plan.counts {
                swarms.entry(*swarm).or_default().also = *also;
            }
            apply(tx, faults, plan, at)?;
            Some(theirs)
        }
        _ => None,
    };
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
            let session: Option<String> = r.get(2).ok();
            let of_theirs = |t: &Theirs| {
                let id = session.as_ref().and_then(|s| s.parse().ok());
                t.ends(id.as_ref())
            };
            let why = match issued(r, 4, &stored) {
                Issued::By(p) if p == *id => Why::Issued,
                Issued::By(_) if theirs.as_ref().is_some_and(of_theirs) => Why::Session,
                Issued::By(p) => {
                    if !expired {
                        let n = others.entry(p).or_default();
                        *n = n.saturating_add(1);
                    }
                    continue;
                }
                Issued::Unknown => Why::Unknown,
            };
            let swarm = r.get::<_, String>(1).ok().and_then(|s| s.parse().ok());
            ending.entry(swarm).or_default().push(Ends {
                row: r.get(0).map_err(|e| sql_err(&e))?,
                session,
                expired,
                why,
            });
        }
    }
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
            let total = match e.why {
                Why::Issued => &mut out.issued,
                Why::Unknown => &mut out.unknown_issuer,
                Why::Session => &mut out.for_sessions,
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
        let entry = swarms.entry(swarm).or_default();
        entry.ended = ended;
        entry.sessions = u64::try_from(sessions.len()).unwrap_or(u64::MAX);
    }
    out.list(
        swarms
            .into_iter()
            .map(|(swarm, s)| LeakedSwarm { swarm, ..s }),
    );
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

/// The value of column `i`, if it reads as `T`.
fn read<T: std::str::FromStr>(r: &Row<'_>, i: usize) -> Option<T> {
    r.get::<_, String>(i).ok()?.parse().ok()
}

fn number(r: &Row<'_>, i: usize) -> Option<u64> {
    r.get::<_, i64>(i).ok().and_then(|v| uint(v).ok())
}

/// Whether column `i` holds nothing, or `None` for a value that is no number.
fn absent(r: &Row<'_>, i: usize) -> Option<bool> {
    match r.get::<_, Option<i64>>(i) {
        Ok(None) => Some(true),
        Ok(Some(v)) => uint(v).ok().map(|_| false),
        Err(_) => None,
    }
}

fn each(
    tx: &Connection,
    sql: &str,
    mut row: impl FnMut(&Row<'_>) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(sql).map_err(|e| sql_err(&e))?;
    let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
    while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
        row(r)?;
    }
    Ok(())
}

fn key(r: &Row<'_>) -> Result<i64, StoreError> {
    r.get(0).map_err(|e| sql_err(&e))
}

fn principals(stored: &BTreeSet<String>) -> Found<i64> {
    let ids = stored.iter().filter_map(|p| parse_principal(p).ok());
    Found {
        principals: ids.collect(),
        ..Found::default()
    }
}

/// The rows that the rotation of a driver looks at, by row and as far as each can be read:
/// damage hides none and stops nothing. Beside an index that lost a row the rotation is
/// complete, or fails and changes nothing.
fn found(
    tx: &Connection,
    stored: &BTreeSet<String>,
    forms: &dyn StoredForms,
) -> Result<Found<i64>, StoreError> {
    let mut out = principals(stored);
    each(
        tx,
        "SELECT swarm_id, authority FROM swarm_authority NOT INDEXED",
        |r| {
            let authority = r.get::<_, String>(1).ok();
            let authority = authority.and_then(|a| Authority::parse(&a));
            out.authority.extend(read(r, 0).zip(authority));
            Ok(())
        },
    )?;
    each(
        tx,
        "SELECT swarm_id, policy FROM policies NOT INDEXED",
        |r| {
            let policy = r.get::<_, Vec<u8>>(1).ok();
            let members = policy.and_then(|p| forms.policy_members(&p));
            out.policies.extend(read(r, 0).zip(members));
            Ok(())
        },
    )?;
    sessions(tx, &mut out)?;
    each(
        tx,
        "SELECT credential_id, issued_by, session_id FROM credentials NOT INDEXED",
        |r| {
            if let Some(id) = read(r, 0) {
                let issuer = match issued(r, 1, stored) {
                    Issued::By(p) => Some(p),
                    Issued::Unknown => None,
                };
                let session = read(r, 2);
                out.credentials
                    .insert(id, CredentialRow { issuer, session });
            }
            Ok(())
        },
    )?;
    deliveries(tx, forms, &mut out)?;
    intents(tx, &mut out)?;
    members(tx, forms, &mut out)?;
    Ok(out)
}

fn sessions(tx: &Connection, out: &mut Found<i64>) -> Result<(), StoreError> {
    let sql = format!(
        "WITH {ALL_SESSIONS}
         SELECT s.rowid, s.session_id, s.swarm_id, s.member, s.epoch, s.driver, s.ended_at,
            s.end_reason, s.replaced_at IS NULL OR {}
         FROM sessions AS s NOT INDEXED ORDER BY s.swarm_id, s.member, s.rowid",
        crate::session_latest!("all_sessions")
    );
    each(tx, &sql, |r| {
        let latest: Option<bool> = r.get(8).map_err(|e| sql_err(&e))?;
        out.sessions.push(SessionRow {
            key: key(r)?,
            id: read(r, 1),
            swarm: read(r, 2),
            member: read(r, 3),
            epoch: number(r, 4).and_then(|e| Epoch::new(e).ok()),
            owner: (r.get::<_, String>(5).ok()).and_then(|o| SessionOwner::parse(&o)),
            // An epoch that cannot be compared may be the latest one.
            current: latest != Some(false) && !readably_ended(r, 6),
        });
        Ok(())
    })
}

/// The deliveries that are not settled or are `handed_off`, each with the content of its
/// message. The key of `messages` finds it; one that it does not find is looked for in the
/// table, because the index can have lost it.
fn deliveries(
    tx: &Connection,
    forms: &dyn StoredForms,
    out: &mut Found<i64>,
) -> Result<(), StoreError> {
    let mut by_key = tx
        .prepare(
            "SELECT content FROM messages
             WHERE swarm = ?1 AND node = ?2 AND seq = ?3 AND delivery_id = ?4",
        )
        .map_err(|e| sql_err(&e))?;
    let mut by_row = tx
        .prepare(
            "SELECT content FROM messages NOT INDEXED
             WHERE swarm = ?1 AND node = ?2 AND seq = ?3 AND delivery_id = ?4",
        )
        .map_err(|e| sql_err(&e))?;
    each(
        tx,
        "SELECT rowid, delivery_id, swarm, recipient, state, outcome_unknown, stranded,
            terminal_at, node, seq, withdrawn, sender
         FROM deliveries NOT INDEXED ORDER BY swarm, admission_order, rowid",
        |r| {
            let state = r.get::<_, String>(4).ok();
            let state = state.and_then(|s| DeliveryState::parse(&s));
            // The time of the end comes with the end.
            let state = state.filter(|s| absent(r, 7) == Some(!s.is_terminal()));
            if state.is_some_and(|s| s.is_terminal() && s != DeliveryState::HandedOff) {
                return Ok(());
            }
            // An earlier rotation took it out of the inbox. A mark that cannot be read did not.
            let withdrawn = r.get(10).map(|Flag(f)| f).ok();
            if state == Some(DeliveryState::HandedOff) && withdrawn == Some(true) {
                return Ok(());
            }
            let text = |i: usize| r.get::<_, String>(i).ok();
            let mut content = None;
            if let (Some(id), Some(swarm), Some(node), Ok(seq)) =
                (text(1), text(2), text(8), r.get::<_, i64>(9))
            {
                for stmt in [&mut by_key, &mut by_row] {
                    let found = stmt.query_row(params![swarm, node, seq, id], |m| {
                        Ok(m.get::<_, Vec<u8>>(0).ok())
                    });
                    content = found.optional().map_err(|e| sql_err(&e))?.flatten();
                    if content.is_some() {
                        break;
                    }
                }
            }
            out.deliveries.push(DeliveryRow {
                key: key(r)?,
                id: read(r, 1),
                swarm: read(r, 2),
                from: read(r, 11),
                recipient: read(r, 3),
                state,
                outcome_unknown: r.get(5).map(|Flag(f)| f).ok(),
                stranded: r.get(6).map(|Flag(f)| f).ok(),
                sender: content.and_then(|c| forms.sender(&c)),
            });
            Ok(())
        },
    )
}

fn intents(tx: &Connection, out: &mut Found<i64>) -> Result<(), StoreError> {
    each(
        tx,
        &format!(
            "SELECT rowid, intent_id, swarm_id, kind, origin, state, outcome_unknown, lease_epoch,
            lease_driver, pin_driver, pin_kind, member_id, generation, replay_key, binding_kind,
            depends_on, settled_at, seq, expected_session, {PLACED_COLUMNS}
         FROM intents NOT INDEXED ORDER BY swarm_id, seq, rowid"
        ),
        |r| {
            let text = |i: usize| r.get::<_, String>(i).ok();
            let (id, swarm): (Option<IntentId>, Option<SwarmId>) = (read(r, 1), read(r, 2));
            let kind = text(3).and_then(|k| swarm_kernel_core::lineage::IntentKind::parse(&k));
            let member: Option<MemberId> = read(r, 11);
            let generation = absent(r, 12).and_then(|none| {
                let g = number(r, 12).filter(|g| *g > 0);
                if none { Some(None) } else { g.map(Some) }
            });
            if let (Some(swarm), Some(seq)) = (swarm, number(r, 17)) {
                let last = out.last_seq.entry(swarm).or_insert(0);
                *last = seq.max(*last);
            }
            if let (Some(id), Some(swarm), Some(member), Some(generation)) =
                (id, swarm, &member, generation)
            {
                let of = (swarm, member.clone(), generation);
                out.creates.insert(id, of);
            }
            let state = text(5).and_then(|s| IntentState::parse(&s));
            let state = state.filter(|s| absent(r, 16) == Some(!s.is_terminal()));
            let lease = match r.get::<_, Option<String>>(8) {
                Ok(None) => LastLease::None,
                Ok(Some(d)) => d
                    .parse::<DriverId>()
                    .map_or(LastLease::Unreadable, LastLease::By),
                Err(_) => LastLease::Unreadable,
            };
            let lease_epoch = number(r, 7);
            // An empty text is a list of nothing.
            let depends_on = text(15).and_then(|on| {
                let on = on.split(',').filter(|_| !on.is_empty());
                on.map(|d| d.parse().ok())
                    .collect::<Option<Vec<IntentId>>>()
            });
            if let Some(id) = id {
                let row = WorkRow {
                    state,
                    lease_epoch,
                    lease,
                    depends_on: depends_on.clone(),
                };
                out.work.insert(id, row);
            }
            if state.is_some_and(IntentState::is_terminal) {
                return Ok(());
            }
            let kind_at = |i: usize| text(i).and_then(|k| BindingKind::parse(&k).ok());
            out.intents.push(IntentRow {
                key: key(r)?,
                id,
                swarm,
                kind,
                origin: text(4).and_then(|o| swarm_kernel_core::lineage::IntentOrigin::parse(&o)),
                state,
                outcome_unknown: r.get(6).map(|Flag(f)| f).ok(),
                lease_epoch,
                lease,
                pin: read(r, 9)
                    .zip(kind_at(10))
                    .map(|(principal, kind)| EffectDomain { principal, kind }),
                member,
                generation,
                replay_key: read(r, 13),
                binding_kind: kind_at(14),
                session: read(r, 18),
                depends_on,
                placed: placed(r, 19),
            });
            Ok(())
        },
    )
}

/// All generations and proposals, and who asked for them.
fn members(
    tx: &Connection,
    forms: &dyn StoredForms,
    out: &mut Found<i64>,
) -> Result<(), StoreError> {
    let text = |r: &Row<'_>, i: usize| r.get::<_, String>(i).ok();
    each(
        tx,
        "SELECT rowid, swarm_id, member_id, generation, state, admitted_at, activated_at,
            activated_epoch, terminated_at, terminated_reason IS NULL, parent_member_id,
            terminated_reason
         FROM lineage NOT INDEXED ORDER BY swarm_id, member_id, generation, rowid",
        |r| {
            let bound = absent(r, 6) == Some(false) && absent(r, 7) == Some(false);
            let unbound = absent(r, 6) == Some(true) && absent(r, 7) == Some(true);
            let over = absent(r, 8) == Some(false) && r.get::<_, bool>(9) == Ok(false);
            let live = absent(r, 8) == Some(true) && r.get::<_, bool>(9) == Ok(true);
            // Only a state that the other columns bear out is one.
            let state = text(r, 4)
                .and_then(|s| LineageState::parse(&s))
                .filter(|s| match s {
                    LineageState::Admitted => unbound && live,
                    LineageState::Active => bound && live,
                    LineageState::Terminated => over,
                });
            out.members.push(MemberRow {
                key: key(r)?,
                swarm: read(r, 1),
                member: read(r, 2),
                generation: number(r, 3).filter(|g| *g > 0),
                parent: read(r, 10),
                state,
                admitted_at: number(r, 5).map(WallMs),
                bound: (bound || unbound).then_some(bound),
                retired: state == Some(LineageState::Terminated)
                    && text(r, 11).as_deref() == Some(TerminationReason::SwitchRetired.as_str()),
            });
            Ok(())
        },
    )?;
    each(
        tx,
        "SELECT rowid, proposal_id, swarm_id, member_id, state, decided_at,
            parent_member_id
         FROM proposals NOT INDEXED ORDER BY swarm_id, created_at, proposal_id, rowid",
        |r| {
            let state = text(r, 4).and_then(|s| ProposalState::parse(&s));
            let pending = |s: &ProposalState| *s == ProposalState::Pending;
            out.proposals.push(ProposalRow {
                key: key(r)?,
                id: read(r, 1),
                swarm: read(r, 2),
                member: read(r, 3),
                parent: read(r, 6),
                state: state.filter(|s| absent(r, 5) == Some(pending(s))),
                decided_at: number(r, 5).map(WallMs),
            });
            Ok(())
        },
    )?;
    each(
        tx,
        "SELECT principal, result FROM operations NOT INDEXED WHERE method = 'member.spawn'",
        |r| {
            let answer = r.get::<_, Vec<u8>>(1).ok().and_then(|a| forms.asked(&a));
            out.spawns.push(SpawnRow {
                by: stored_principal(r, 0),
                answer,
            });
            Ok(())
        },
    )?;
    out.imports = crate::ext_paseo::switch::last_imports(tx, forms)?;
    out.placed = crate::ext_paseo::switch::placed(tx)?;
    Ok(())
}

/// The number for the sessions that this rotation suspends. The counter never repeats one,
/// and a damaged counter does not stop the rotation.
fn suspension(tx: &Connection) -> Result<u64, StoreError> {
    let last: Option<i64> = tx
        .query_row(
            "SELECT max(value) FROM (
                SELECT value FROM counters NOT INDEXED WHERE name = 'suspension'
                UNION ALL SELECT suspended FROM sessions NOT INDEXED)
             WHERE typeof(value) = 'integer' AND value BETWEEN 0 AND ?1",
            [int(MAX_NUMBER.saturating_sub(1))?],
            |r| r.get(0),
        )
        .map_err(|e| sql_err(&e))?;
    let next = uint(last.unwrap_or(0))?.saturating_add(1);
    let set = params![int(next)?];
    let known = tx
        .execute(
            "UPDATE counters NOT INDEXED SET value = ?1 WHERE name = 'suspension'",
            set,
        )
        .map_err(|e| sql_err(&e))?;
    if known == 0 {
        tx.execute(
            "INSERT INTO counters (name, value) VALUES ('suspension', ?1)",
            set,
        )
        .map_err(|e| sql_err(&e))?;
    }
    Ok(next)
}

/// Writes the plan, by row.
fn apply(
    tx: &Connection,
    faults: &dyn FaultInjector,
    plan: leaked::Plan<i64>,
    at: WallMs,
) -> Result<(), StoreError> {
    let time = int(at.0)?;
    let mut number = None;
    for step in plan.steps {
        let changed = match step.change {
            Change::Suspend(row) => {
                let n = match number {
                    Some(n) => n,
                    None => *number.insert(int(suspension(tx)?)?),
                };
                tx.execute(
                    "UPDATE sessions NOT INDEXED SET suspended = ?2 WHERE rowid = ?1",
                    params![row, n],
                )
            }
            Change::EndSession(row) => tx.execute(
                "UPDATE sessions NOT INDEXED SET ended_at = ?2, end_reason = ?3 WHERE rowid = ?1",
                params![row, time, SessionEndReason::Revoked.as_str()],
            ),
            Change::Expire(row, status) => tx.execute(
                "UPDATE deliveries NOT INDEXED SET state = ?2, outcome_unknown = ?3,
                    terminal_at = ?4, withdrawn = 0
                 WHERE rowid = ?1",
                params![row, status.state.as_str(), status.outcome_unknown, time],
            ),
            Change::Withdraw(row) => tx.execute(
                "UPDATE deliveries NOT INDEXED SET withdrawn = 1 WHERE rowid = ?1",
                [row],
            ),
            Change::Strand(row) => tx.execute(
                "UPDATE deliveries NOT INDEXED SET state = ?2, outcome_unknown = 1, stranded = 1
                 WHERE rowid = ?1",
                params![row, DeliveryState::Uncertain.as_str()],
            ),
            Change::SettleIntent(row, state, reason) => tx.execute(
                "UPDATE intents NOT INDEXED SET state = ?2, reason = ?3, settled_at = ?4
                 WHERE rowid = ?1",
                params![row, state.as_str(), reason.as_str(), time],
            ),
            Change::IssueIntent(intent) => {
                let new = IntentUpsert {
                    intent: *intent,
                    expected: None,
                };
                lifecycle::upsert_intent(tx, &new)?;
                Ok(1)
            }
            Change::Terminate(row, reason) => tx.execute(
                "UPDATE lineage NOT INDEXED SET state = ?2, terminated_at = ?3,
                    terminated_reason = ?4, terminated_by = 'kernel'
                 WHERE rowid = ?1",
                params![
                    row,
                    LineageState::Terminated.as_str(),
                    time,
                    reason.as_str()
                ],
            ),
            Change::Reject(row) => tx.execute(
                "UPDATE proposals NOT INDEXED SET state = ?2, decided_at = ?3 WHERE rowid = ?1",
                params![row, ProposalState::Rejected.as_str(), time],
            ),
        };
        if changed.map_err(|e| sql_err(&e))? != 1 {
            return Err(StoreError::Conflict);
        }
        faults.check(points::LEAKED_AFTER_ROW)?;
        let ctx = AuditCtx {
            at,
            swarm: step.swarm.as_ref(),
            delivery: step.delivery.as_ref(),
        };
        push_audit(tx, ctx, &step.event)?;
    }
    for swarm in plan.lineage {
        // One that is damaged has no revision to raise.
        tx.execute(
            "UPDATE swarm_authority NOT INDEXED SET lineage_revision = lineage_revision + 1
             WHERE swarm_id = ?1 AND lineage_revision BETWEEN 0 AND ?2 - 1",
            params![swarm.to_string(), int(MAX_NUMBER)?],
        )
        .map_err(|e| sql_err(&e))?;
        faults.check(points::LEAKED_AFTER_ROW)?;
    }
    Ok(())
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
    /// Where each live generated member of `swarm` comes from (`session list`, SPEC §12.3).
    pub fn show_origins(
        &self,
        swarm: &SwarmId,
        forms: &dyn StoredForms,
    ) -> Result<BTreeMap<MemberId, Origin>, StoreError> {
        self.read(Of::Nobody("lineage member"), |c| {
            let mut found = principals(&stored_ids(c)?);
            intents(c, &mut found)?;
            members(c, forms, &mut found)?;
            Ok(leaked::origins(&found, swarm))
        })
    }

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
