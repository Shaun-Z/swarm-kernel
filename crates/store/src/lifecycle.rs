//! Lineage, proposals, spawn history, intents and approved launches (SPEC
//! §14.4–§14.7, store v8). One [`LifecycleWrite`] is one transaction: the
//! `lineage_revision` compare-and-set on the authority record first, then the rows,
//! delivery settlements, an optional bind and policy revision, audit and the
//! operation record.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, Row, params};
use swarm_kernel_core::asked;
use swarm_kernel_core::authority::AuthMethod;
use swarm_kernel_core::binding::EffectDomain;
use swarm_kernel_core::ids::{
    BindingKind, DriverId, IntentId, MemberId, NodeId, OperatorId, ProposalId, ReplayKey,
    SessionId, SwarmId,
};
use swarm_kernel_core::lineage::{
    ApprovedLaunch, Intent, IntentFilter, IntentKind, IntentLease, IntentOrigin, IntentState,
    IntentUpsert, LaunchDigests, LifecycleStore, LifecycleWrite, LineageMember, LineageState,
    PROPOSAL_LIFETIME_MS, Proposal, ProposalState, SessionPin, SettlementReason, SpawnReason,
    TerminationReason, is_stop_all, proposed_in,
};
use swarm_kernel_core::operator::GrantId;
use swarm_kernel_core::traits::{Lookups, SessionRecord, StoreError, WallMs};

use crate::codec::{
    Flag, corrupt, int, kind_from, list_from, list_text, parse, pool_from, pool_text, some,
    sql_err, uint,
};
use crate::damage::Of;
use crate::damage::served;
use crate::ext_paseo::intents::{
    PART_COLUMNS, columns as part_columns, part_from, with_parts, write as write_part,
};
use crate::ext_paseo::swarms::set_placement;
use crate::ext_paseo::switch::last_authority_change;
use crate::{
    AuditCtx, SqliteStore, apply_transitions, bind_session_in, commit_policy_in, points,
    push_audit, push_audit_of, record_operation,
};

pub(crate) fn bytes32(v: Vec<u8>) -> Result<[u8; 32], StoreError> {
    <[u8; 32]>::try_from(v).map_err(|_| corrupt())
}

fn opt_wall(v: Option<i64>) -> Result<Option<WallMs>, StoreError> {
    v.map(|t| uint(t).map(WallMs)).transpose()
}

fn opt_int(v: Option<u64>) -> Result<Option<i64>, StoreError> {
    v.map(int).transpose()
}

fn join<T: std::fmt::Display>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn split<T: std::str::FromStr>(text: &str) -> Result<Vec<T>, StoreError> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    text.split(',').map(parse).collect()
}

// ---------------------------------------------------------------- lineage rows

pub(crate) const LINEAGE_COLUMNS: &str = "swarm_id, member_id, generation, parent_member_id, pool, \
    grants, depth, state, origin_node, admitted_at, activated_at, activated_epoch, \
    terminated_at, terminated_reason, terminated_by";

/// Every stored generation of `member`.
pub(crate) fn generations(
    c: &Connection,
    swarm: &SwarmId,
    member: &str,
) -> Result<Vec<LineageMember>, StoreError> {
    let sql =
        format!("SELECT {LINEAGE_COLUMNS} FROM lineage WHERE swarm_id = ?1 AND member_id = ?2");
    let mut stmt = c.prepare(&sql).map_err(|e| sql_err(&e))?;
    let rows = stmt
        .query_map(params![swarm.to_string(), member], lineage_row)
        .map_err(|e| sql_err(&e))?;
    rows.map(|row| lineage_from(row.map_err(|e| sql_err(&e))?))
        .collect()
}

pub(crate) type LineageRow = (
    String,
    String,
    i64,
    String,
    String,
    Vec<u8>,
    i64,
    String,
    String,
    i64,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<String>,
    Option<String>,
);

pub(crate) fn lineage_row(r: &Row<'_>) -> rusqlite::Result<LineageRow> {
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
        r.get(14)?,
    ))
}

pub(crate) fn lineage_from(row: LineageRow) -> Result<LineageMember, StoreError> {
    let (swarm, member, generation, parent, pool, grants, depth, state, node, admitted) = (
        row.0, row.1, row.2, row.3, row.4, row.5, row.6, row.7, row.8, row.9,
    );
    let generation = uint(generation)?;
    if generation == 0 {
        return Err(corrupt());
    }
    let terminated_reason = row
        .13
        .as_deref()
        .map(|t| TerminationReason::parse(t).ok_or_else(corrupt))
        .transpose()?;
    let state = LineageState::parse(&state).ok_or_else(corrupt)?;
    // A terminated record always says why; a live one never does.
    if (state == LineageState::Terminated) != terminated_reason.is_some() {
        return Err(corrupt());
    }
    let activated = (row.10.is_some(), row.11.is_some());
    // The activation writes its time and its epoch with the state.
    let sound = match state {
        LineageState::Admitted => activated == (false, false),
        LineageState::Active => activated == (true, true),
        LineageState::Terminated => true,
    };
    if !sound {
        return Err(corrupt());
    }
    Ok(LineageMember {
        swarm: parse::<SwarmId>(&swarm)?,
        member_id: parse::<MemberId>(&member)?,
        generation,
        parent: parse::<MemberId>(&parent)?,
        pool: pool_from(&pool)?,
        grants_json: list_from(grants),
        depth: u32::try_from(uint(depth)?).map_err(|_| corrupt())?,
        state,
        origin_node: parse::<NodeId>(&node)?,
        admitted_at: WallMs(uint(admitted)?),
        activated_at: opt_wall(row.10)?,
        activated_epoch: row.11.map(uint).transpose()?,
        terminated_at: opt_wall(row.12)?,
        terminated_reason,
        terminated_by: row.14,
    })
}

fn upsert_lineage(tx: &Connection, m: &LineageMember) -> Result<(), StoreError> {
    // The row that ends is found in the table: beside an index that lost it, the statement
    // below would add a second one and leave the first alive.
    if m.state == LineageState::Terminated {
        let ended = tx
            .execute(
                "UPDATE lineage NOT INDEXED SET state = ?4, activated_at = ?5,
                   activated_epoch = ?6, terminated_at = ?7, terminated_reason = ?8,
                   terminated_by = ?9
                 WHERE swarm_id = ?1 AND member_id = ?2 AND generation = ?3",
                params![
                    m.swarm.to_string(),
                    m.member_id.as_str(),
                    int(m.generation)?,
                    m.state.as_str(),
                    opt_int(m.activated_at.map(|t| t.0))?,
                    opt_int(m.activated_epoch)?,
                    opt_int(m.terminated_at.map(|t| t.0))?,
                    m.terminated_reason.map(TerminationReason::as_str),
                    m.terminated_by,
                ],
            )
            .map_err(|e| sql_err(&e))?;
        if ended == 1 {
            return Ok(());
        }
    }
    tx.execute(
        &format!(
            "INSERT INTO lineage ({LINEAGE_COLUMNS}, counted)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 0)
             ON CONFLICT (swarm_id, member_id, generation) DO UPDATE SET
               state = excluded.state, activated_at = excluded.activated_at,
               activated_epoch = excluded.activated_epoch,
               terminated_at = excluded.terminated_at,
               terminated_reason = excluded.terminated_reason,
               terminated_by = excluded.terminated_by"
        ),
        params![
            m.swarm.to_string(),
            m.member_id.as_str(),
            int(m.generation)?,
            m.parent.as_str(),
            pool_text(m.pool.as_ref()),
            list_text(m.grants_json.as_deref()),
            i64::from(m.depth),
            m.state.as_str(),
            m.origin_node.to_string(),
            int(m.admitted_at.0)?,
            opt_int(m.activated_at.map(|t| t.0))?,
            opt_int(m.activated_epoch)?,
            opt_int(m.terminated_at.map(|t| t.0))?,
            m.terminated_reason.map(TerminationReason::as_str),
            m.terminated_by,
        ],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

// ---------------------------------------------------------------- launches

pub(crate) const LAUNCH_COLUMNS: &str =
    "swarm_id, member_id, generation, launch_digest, prompt_digest, binding_kind";

pub(crate) fn launch_from(r: &Row<'_>) -> rusqlite::Result<Result<ApprovedLaunch, StoreError>> {
    let raw = (
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, i64>(2)?,
        r.get::<_, Vec<u8>>(3)?,
        r.get::<_, Vec<u8>>(4)?,
        r.get::<_, String>(5)?,
    );
    Ok((|| {
        Ok(ApprovedLaunch {
            swarm: parse(&raw.0)?,
            member_id: parse(&raw.1)?,
            generation: uint(raw.2)?,
            launch: LaunchDigests {
                launch: bytes32(raw.3)?,
                prompt: bytes32(raw.4)?,
            },
            binding_kind: BindingKind::parse(&raw.5).map_err(|_| corrupt())?,
        })
    })())
}

// ---------------------------------------------------------------- proposals

pub(crate) const PROPOSAL_COLUMNS: &str = "proposal_id, swarm_id, parent_member_id, member_id, pool, \
    binding_kind, \
    grants, depth, request_digest, launch_digest, prompt_digest, replay_key, reasons, \
    proposal_digest, state, created_at, expires_at, decided_at, decided_by, decision_auth, \
    decision_grant, asked_by";

pub(crate) fn proposal_from(r: &Row<'_>) -> rusqlite::Result<Result<Proposal, StoreError>> {
    let raw = (
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, String>(2)?,
        r.get::<_, String>(3)?,
        r.get::<_, String>(4)?,
        r.get::<_, String>(5)?,
        r.get::<_, Vec<u8>>(6)?,
        r.get::<_, i64>(7)?,
        r.get::<_, Vec<u8>>(8)?,
        r.get::<_, Vec<u8>>(9)?,
        r.get::<_, Vec<u8>>(10)?,
    );
    let rest = (
        r.get::<_, String>(11)?,
        r.get::<_, String>(12)?,
        r.get::<_, Vec<u8>>(13)?,
        r.get::<_, String>(14)?,
        r.get::<_, i64>(15)?,
        r.get::<_, i64>(16)?,
        r.get::<_, Option<i64>>(17)?,
        r.get::<_, Option<String>>(18)?,
        r.get::<_, Option<String>>(19)?,
        r.get::<_, Option<String>>(20)?,
        r.get::<_, String>(21)?,
    );
    Ok((|| {
        let reasons: Vec<SpawnReason> = rest
            .1
            .split(',')
            .map(|t| SpawnReason::parse(t).ok_or_else(corrupt))
            .collect::<Result<_, _>>()?;
        if reasons.is_empty() {
            return Err(corrupt());
        }
        let (created_at, expires_at) = (uint(rest.4)?, uint(rest.5)?);
        if !(1..=PROPOSAL_LIFETIME_MS).contains(&expires_at.saturating_sub(created_at)) {
            return Err(corrupt());
        }
        let state = ProposalState::parse(&rest.3).ok_or_else(corrupt)?;
        // The time of the decision comes with it.
        if rest.6.is_some() != (state != ProposalState::Pending) {
            return Err(corrupt());
        }
        Ok(Proposal {
            proposal_id: parse::<ProposalId>(&raw.0)?,
            swarm: parse::<SwarmId>(&raw.1)?,
            parent: parse::<MemberId>(&raw.2)?,
            member_id: parse::<MemberId>(&raw.3)?,
            pool: pool_from(&raw.4)?,
            binding_kind: kind_from(&raw.5)?,
            grants_json: raw.6,
            depth: u32::try_from(uint(raw.7)?).map_err(|_| corrupt())?,
            request_digest: bytes32(raw.8)?,
            launch: LaunchDigests {
                launch: bytes32(raw.9)?,
                prompt: bytes32(raw.10)?,
            },
            replay_key: parse::<ReplayKey>(&rest.0)?,
            reasons,
            proposal_digest: bytes32(rest.2)?,
            state,
            created_at: WallMs(created_at),
            expires_at: WallMs(expires_at),
            decided_at: opt_wall(rest.6)?,
            decided_by: rest.7.as_deref().map(parse::<OperatorId>).transpose()?,
            decision_auth: rest
                .8
                .as_deref()
                .map(|t| AuthMethod::parse(t).ok_or_else(corrupt))
                .transpose()?,
            decision_grant: rest
                .9
                .as_deref()
                .map(|t| GrantId::parse(t).ok_or_else(corrupt))
                .transpose()?,
            asked_by: Some(asked::from_text(&rest.10).ok_or_else(corrupt)?),
        })
    })())
}

/// Only a stored proposal that is still pending changes: a `--leaked` command can have rejected
/// it since it was read.
fn upsert_proposal(tx: &Connection, p: &Proposal) -> Result<(), StoreError> {
    let written = tx
        .execute(
            &format!(
                "INSERT INTO proposals ({PROPOSAL_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20, ?21, ?22)
             ON CONFLICT (proposal_id) DO UPDATE SET state = excluded.state,
               decided_at = excluded.decided_at, decided_by = excluded.decided_by,
               decision_auth = excluded.decision_auth, decision_grant = excluded.decision_grant,
               asked_by = excluded.asked_by
             WHERE proposals.state = 'pending'"
            ),
            params![
                p.proposal_id.to_string(),
                p.swarm.to_string(),
                p.parent.as_str(),
                p.member_id.as_str(),
                pool_text(p.pool.as_ref()),
                p.binding_kind.as_str(),
                p.grants_json,
                i64::from(p.depth),
                p.request_digest.to_vec(),
                p.launch.launch.to_vec(),
                p.launch.prompt.to_vec(),
                p.replay_key.as_str(),
                join(&p.reasons),
                p.proposal_digest.to_vec(),
                p.state.as_str(),
                int(p.created_at.0)?,
                int(p.expires_at.0)?,
                opt_int(p.decided_at.map(|t| t.0))?,
                p.decided_by.map(|o| o.to_string()),
                p.decision_auth.map(AuthMethod::as_str),
                p.decision_grant.map(|g| g.to_string()),
                crate::used::to_store(&p.asked_by)?,
            ],
        )
        .map_err(|e| sql_err(&e))?;
    match written {
        0 => Err(StoreError::Conflict),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------- intents

/// The columns of `intents` itself, which [`intent_row`] reads.
pub(crate) const INTENT_COLUMNS: &str = "intent_id, swarm_id, seq, kind, member_id, generation, origin, \
    expected_session, expected_epoch, binding, launch_digest, prompt_digest, depends_on, \
    replay_key, state, lease_epoch, outcome_unknown, lease_driver_epoch, lease_idempotent, \
    issued_at, expires_at, settled_at, reason, exempt, binding_kind, lease_driver, \
    lease_attach_epoch, pin_driver, pin_kind, placement, has_part";

/// `SELECT … FROM intents` with the part of each. `by`: how the table is read.
fn select_intents(by: &str) -> String {
    format!(
        "SELECT {INTENT_COLUMNS}, {PART_COLUMNS} FROM intents {by}{}",
        with_parts!()
    )
}

/// An intent of [`select_intents`].
fn intent_from(r: &Row<'_>) -> rusqlite::Result<Result<Intent, StoreError>> {
    let (mut intent, has) = match intent_row(r)? {
        Ok(row) => row,
        Err(e) => return Ok(Err(e)),
    };
    Ok(part_from(r, 31, has)?.map(|(placement, part)| {
        intent.placement = intent.placement.or(placement);
        intent.ext = part;
        intent
    }))
}

/// An intent from its own columns, and whether it has a part in the table of the extension.
#[allow(clippy::type_complexity)]
pub(crate) fn intent_row(r: &Row<'_>) -> rusqlite::Result<Result<(Intent, bool), StoreError>> {
    let a = (
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, i64>(2)?,
        r.get::<_, String>(3)?,
        r.get::<_, Option<String>>(4)?,
        r.get::<_, Option<i64>>(5)?,
        r.get::<_, String>(6)?,
        r.get::<_, Option<String>>(7)?,
        r.get::<_, Option<i64>>(8)?,
        r.get::<_, Option<Vec<u8>>>(9)?,
    );
    let b = (
        r.get::<_, Option<Vec<u8>>>(10)?,
        r.get::<_, Option<Vec<u8>>>(11)?,
        r.get::<_, String>(12)?,
        r.get::<_, String>(13)?,
        r.get::<_, String>(14)?,
    );
    let c = (
        r.get::<_, i64>(15)?,
        r.get::<_, Flag>(16)?,
        r.get::<_, Option<i64>>(17)?,
        r.get::<_, Option<Flag>>(18)?,
        r.get::<_, i64>(19)?,
        r.get::<_, i64>(20)?,
        r.get::<_, Option<i64>>(21)?,
        r.get::<_, Option<String>>(22)?,
        r.get::<_, Flag>(23)?,
    );
    let d = (
        r.get::<_, String>(24)?,
        r.get::<_, Option<String>>(25)?,
        r.get::<_, Option<i64>>(26)?,
        r.get::<_, Option<String>>(27)?,
        r.get::<_, Option<String>>(28)?,
    );
    let (placement, has) = (some(r.get(29)?), r.get::<_, Flag>(30)?.0);
    Ok((|| {
        let expected_session = match (a.7, a.8) {
            (Some(s), Some(e)) => Some(SessionPin {
                session_id: parse::<SessionId>(&s)?,
                epoch: uint(e)?,
            }),
            (None, None) => None,
            _ => return Err(corrupt()),
        };
        let launch = match (b.0, b.1) {
            (Some(l), Some(p)) => Some(LaunchDigests {
                launch: bytes32(l)?,
                prompt: bytes32(p)?,
            }),
            (None, None) => None,
            _ => return Err(corrupt()),
        };
        // The pair of the extension and the opaque text exclude each other.
        if has && placement.is_some() {
            return Err(corrupt());
        }
        // The four values of a lease come together, and an `attach_epoch` is never 0
        // (Lead #141 item 2).
        let lease = match (c.2, c.3, d.1.as_deref(), d.2) {
            (Some(e), Some(Flag(idempotent)), Some(principal), Some(attach_epoch))
                if attach_epoch != 0 =>
            {
                Some(IntentLease {
                    driver_epoch: uint(e)?,
                    idempotent,
                    principal: parse::<DriverId>(principal)?,
                    attach_epoch: uint(attach_epoch)?,
                })
            }
            (None, None, None, None) => None,
            _ => return Err(corrupt()),
        };
        let kind = |t: &str| BindingKind::parse(t).map_err(|_| corrupt());
        let pin = match (&d.3, &d.4) {
            (Some(principal), Some(k)) => Some(EffectDomain {
                principal: parse::<DriverId>(principal)?,
                kind: kind(k)?,
            }),
            (None, None) => None,
            _ => return Err(corrupt()),
        };
        let depends_on: Vec<IntentId> = split(&b.2)?;
        if depends_on.len() > 2 {
            return Err(corrupt());
        }
        // Only these two are for no member (SPEC §14.7).
        let intent_kind = IntentKind::parse(&a.3).ok_or_else(corrupt)?;
        if a.4.is_none() && !matches!(intent_kind, IntentKind::Publish | IntentKind::Workspace) {
            return Err(corrupt());
        }
        let state = IntentState::parse(&b.4).ok_or_else(corrupt)?;
        // Generations count from 1; a configured member has none.
        if a.5 == Some(0) {
            return Err(corrupt());
        }
        // The time of the end comes with the end.
        if c.6.is_some() != state.is_terminal() {
            return Err(corrupt());
        }
        let intent = Intent {
            intent_id: parse::<IntentId>(&a.0)?,
            swarm: parse::<SwarmId>(&a.1)?,
            seq: uint(a.2)?,
            kind: intent_kind,
            member: a.4.as_deref().map(parse::<MemberId>).transpose()?,
            generation: a.5.map(uint).transpose()?,
            origin: IntentOrigin::parse(&a.6).ok_or_else(corrupt)?,
            expected_session,
            binding: a.9,
            launch,
            placement: placement.map(swarm_kernel_core::authority::PlacementRecord::Opaque),
            ext: Default::default(),
            depends_on,
            replay_key: parse::<ReplayKey>(&b.3)?,
            state,
            lease_epoch: uint(c.0)?,
            outcome_unknown: c.1.0,
            lease,
            binding_kind: kind(&d.0)?,
            pin,
            issued_at: WallMs(uint(c.4)?),
            expires_at: WallMs(uint(c.5)?),
            settled_at: opt_wall(c.6)?,
            reason: c
                .7
                .as_deref()
                .map(|t| SettlementReason::parse(t).ok_or_else(corrupt))
                .transpose()?,
            exempt: c.8.0,
        };
        // The rules of the table: these values say none only where there is none.
        let replaces = matches!(
            intent.kind,
            IntentKind::Archive | IntentKind::Reset | IntentKind::Rebind
        );
        let may_have_run = intent.outcome_unknown || intent.kind == IntentKind::Cleanup;
        let generated = matches!(intent.origin, IntentOrigin::Spawn | IntentOrigin::Approve);
        let archives = intent.kind == IntentKind::Archive;
        if (replaces && intent.expected_session.is_none())
            || (may_have_run && intent.pin.is_none())
            || (generated && intent.generation.is_none())
            || (generated && intent.kind == IntentKind::Create && intent.launch.is_none())
            || (archives && intent.binding.is_none())
        {
            return Err(corrupt());
        }
        Ok((intent, has))
    })())
}

pub(crate) fn upsert_intent(tx: &Connection, u: &IntentUpsert) -> Result<(), StoreError> {
    let i = &u.intent;
    let stored: Option<(String, i64, Flag)> = tx
        .query_row(
            "SELECT state, lease_epoch, has_part FROM intents WHERE intent_id = ?1",
            [i.intent_id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    let had = matches!(stored, Some((_, _, Flag(true))));
    match (&u.expected, stored) {
        (None, None) => {}
        (Some((state, epoch)), Some((s, e, _)))
            if IntentState::parse(&s) == Some(*state) && uint(e)? == *epoch => {}
        _ => return Err(StoreError::Conflict),
    }
    let (has_part, placement) = part_columns(i);
    tx.execute(
        &format!(
            "INSERT INTO intents ({INTENT_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31)
             ON CONFLICT (intent_id) DO UPDATE SET state = excluded.state,
               lease_epoch = excluded.lease_epoch, outcome_unknown = excluded.outcome_unknown,
               lease_driver_epoch = excluded.lease_driver_epoch,
               lease_idempotent = excluded.lease_idempotent,
               expires_at = excluded.expires_at, settled_at = excluded.settled_at,
               reason = excluded.reason, lease_driver = excluded.lease_driver,
               lease_attach_epoch = excluded.lease_attach_epoch,
               pin_driver = excluded.pin_driver, pin_kind = excluded.pin_kind,
               has_part = excluded.has_part"
        ),
        params![
            i.intent_id.to_string(),
            i.swarm.to_string(),
            int(i.seq)?,
            i.kind.as_str(),
            i.member.as_ref().map(MemberId::as_str),
            opt_int(i.generation)?,
            i.origin.as_str(),
            i.expected_session.map(|p| p.session_id.to_string()),
            opt_int(i.expected_session.map(|p| p.epoch))?,
            i.binding,
            i.launch.map(|l| l.launch.to_vec()),
            i.launch.map(|l| l.prompt.to_vec()),
            join(&i.depends_on),
            i.replay_key.as_str(),
            i.state.as_str(),
            int(i.lease_epoch)?,
            i.outcome_unknown,
            opt_int(i.lease.map(|l| l.driver_epoch))?,
            i.lease.map(|l| l.idempotent),
            int(i.issued_at.0)?,
            int(i.expires_at.0)?,
            opt_int(i.settled_at.map(|t| t.0))?,
            i.reason.map(SettlementReason::as_str),
            i.exempt,
            i.binding_kind.as_str(),
            i.lease.map(|l| l.principal.to_string()),
            opt_int(i.lease.map(|l| l.attach_epoch))?,
            i.pin.as_ref().map(|p| p.principal.to_string()),
            i.pin.as_ref().map(|p| p.kind.as_str()),
            placement,
            has_part,
        ],
    )
    .map_err(|e| sql_err(&e))?;
    write_part(tx, i, had)
}

// ---------------------------------------------------------------- transaction

fn lineage_revision(tx: &Connection, swarm: &SwarmId) -> Result<u64, StoreError> {
    crate::authority::read(tx, swarm)?
        .map(|a| a.lineage_revision)
        .ok_or(StoreError::Conflict)
}

/// What a revocation still does in a Swarm whose records are damaged: it ends the
/// sessions and writes the audit events, and reads nothing else ([`LifecycleWrite`]
/// `sessions_only`).
pub(crate) fn end_sessions_in(tx: &crate::Tx<'_>, w: &LifecycleWrite) -> Result<(), StoreError> {
    for end in &w.ended_sessions {
        crate::end_session_in(tx, end, w.at)?;
    }
    audit_in(tx, w)
}

fn audit_in(tx: &crate::Tx<'_>, w: &LifecycleWrite) -> Result<(), StoreError> {
    let ctx = AuditCtx {
        at: w.at,
        swarm: Some(&w.swarm),
        delivery: None,
    };
    for event in &w.found {
        push_audit_of(tx, swarm_kernel_core::traits::Actor::Kernel, ctx, event)?;
    }
    for event in &w.audit {
        push_audit(tx, ctx, event)?;
    }
    Ok(())
}

pub(crate) fn commit_in(
    tx: &crate::Tx<'_>,
    faults: &dyn swarm_kernel_core::traits::FaultInjector,
    w: &LifecycleWrite,
) -> Result<(), StoreError> {
    if w.sessions_only {
        return Err(StoreError::Conflict);
    }
    if let Some(create) = &w.create {
        if create.swarm.swarm_id != w.swarm || w.expected_lineage_revision != 0 {
            return Err(StoreError::Conflict);
        }
        let auth = w.operation.as_ref().and_then(|o| o.auth.as_ref());
        crate::create_swarm_in(tx, faults, create, w.at, auth)?;
    }
    if lineage_revision(tx, &w.swarm)? != w.expected_lineage_revision
        || w.lineage_revision < w.expected_lineage_revision
    {
        return Err(StoreError::Conflict);
    }
    if w.lineage_revision != w.expected_lineage_revision {
        tx.execute(
            "UPDATE swarm_authority SET lineage_revision = ?2 WHERE swarm_id = ?1",
            params![w.swarm.to_string(), int(w.lineage_revision)?],
        )
        .map_err(|e| sql_err(&e))?;
    }
    faults.check(points::LIFECYCLE_AFTER_CAS)?;
    for m in &w.lineage {
        if m.swarm != w.swarm {
            return Err(StoreError::Conflict);
        }
        // One that nobody asked for here has its row since the policy that named it.
        let askers = w.asked.get(&m.member_id).cloned().flatten();
        match crate::used::record_member_in(tx, m, &askers) {
            // Its record is lost, and an end takes power away whatever else is damaged. The
            // next start finds the ID without a record.
            Err(StoreError::Corrupt(_)) if m.state == LineageState::Terminated => {}
            done => done?,
        }
        upsert_lineage(tx, m)?;
    }
    for member in &w.restored {
        crate::used::restore_in(tx, &w.swarm, member)?;
    }
    for p in &w.proposals {
        if p.swarm != w.swarm {
            return Err(StoreError::Conflict);
        }
        if p.state == ProposalState::Pending {
            // Whoever stands above the member that asks does so now. A later `create` of the
            // parent does not change who asked for this one.
            let mut p = p.clone();
            p.asked_by = crate::used::below_in(tx, &p.swarm, &p.parent, &p.asked_by)?;
            upsert_proposal(tx, &p)?;
        } else {
            upsert_proposal(tx, p)?;
        }
    }
    for h in &w.spawn_history {
        tx.execute(
            "INSERT INTO spawn_history (swarm_id, member_id, at) VALUES (?1, ?2, ?3)",
            params![h.swarm.to_string(), h.member_id.as_str(), int(h.at.0)?],
        )
        .map_err(|e| sql_err(&e))?;
        // Both say it, so that neither can be lost alone without a word (SPEC §15.11).
        let counted = tx
            .execute(
                "UPDATE lineage SET counted = 1
                 WHERE swarm_id = ?1 AND member_id = ?2 AND admitted_at = ?3
                   AND generation = (SELECT max(generation) FROM lineage
                     WHERE swarm_id = ?1 AND member_id = ?2)",
                params![h.swarm.to_string(), h.member_id.as_str(), int(h.at.0)?],
            )
            .map_err(|e| sql_err(&e))?;
        if counted != 1 {
            return Err(StoreError::Conflict);
        }
    }
    for u in &w.intents {
        if u.intent.swarm != w.swarm {
            return Err(StoreError::Conflict);
        }
        if let Some(pin) = u.needs_session()
            && !crate::live::is_there(tx, &w.swarm, pin)?
        {
            return Err(StoreError::Conflict);
        }
        upsert_intent(tx, u)?;
    }
    if let Some(l) = &w.launch {
        // The member has the launch of its latest bind and no other, so that no intent has to
        // say which one counts (SPEC §14.8 `member.reset`). No `ON CONFLICT`: it finds the old
        // row only through the index, and beside a lost entry there would be two launches, of
        // which the reader could take the old one.
        let launch = params![
            l.swarm.to_string(),
            l.member_id.as_str(),
            int(l.generation)?,
            l.launch.launch.to_vec(),
            l.launch.prompt.to_vec(),
            l.binding_kind.as_str()
        ];
        let known = tx
            .execute(
                "UPDATE member_launch NOT INDEXED
                 SET generation = ?3, launch_digest = ?4, prompt_digest = ?5, binding_kind = ?6
                 WHERE swarm_id = ?1 AND member_id = ?2",
                launch,
            )
            .map_err(|e| sql_err(&e))?;
        if known == 0 {
            tx.execute(
                "INSERT INTO member_launch (swarm_id, member_id, generation, launch_digest,
                   prompt_digest, binding_kind) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                launch,
            )
            .map_err(|e| sql_err(&e))?;
        }
    }
    if let Some(pw) = &w.placement {
        let current: i64 = tx
            .query_row(
                "SELECT placement_revision FROM swarm_authority WHERE swarm_id = ?1",
                [w.swarm.to_string()],
                |r| r.get(0),
            )
            .map_err(|e| sql_err(&e))?;
        let next = pw.expected.checked_add(1).ok_or(StoreError::Exhausted)?;
        if current != int(pw.expected)? {
            return Err(StoreError::Conflict);
        }
        tx.execute(
            "UPDATE swarm_authority SET placement_revision = ?2 WHERE swarm_id = ?1",
            params![w.swarm.to_string(), int(next)?],
        )
        .map_err(|e| sql_err(&e))?;
        set_placement(tx, &w.swarm, &pw.placement, pw.by)?;
    }
    faults.check(points::LIFECYCLE_AFTER_ROWS)?;
    apply_transitions(tx, faults, &w.deliveries)?;
    faults.check(points::LIFECYCLE_AFTER_DELIVERIES)?;
    for end in &w.ended_sessions {
        crate::end_session_in(tx, end, w.at)?;
    }
    for end in &w.damaged_ends {
        crate::still_damaged_in(tx, &w.swarm, end)?;
    }
    // Two rows can be damage only beside each other, so all are compared before one ends.
    for end in &w.damaged_ends {
        crate::live::end_damaged(tx, &end.session, Some(&w.swarm), end.reason, w.at)?;
    }
    if let Some(session) = &w.session {
        bind_session_in(tx, faults, session, w.same_agent, w.at)?;
    }
    if let Some(new) = &w.credential {
        crate::credential::issue_in(tx, new, w.at)?;
    }
    if let Some(policy) = &w.policy {
        let op = w.operation.as_ref().ok_or(StoreError::Conflict)?;
        commit_policy_in(tx, faults, policy, w.at, op, w.keep_policy_committer)?;
    }
    crate::availability::write_in(tx, &w.availability)?;
    audit_in(tx, w)?;
    if let Some(op) = &w.operation {
        record_operation(tx, op)?;
    }
    Ok(())
}

impl SqliteStore {
    /// Rows returned by the counted reads since the store was opened: lineage,
    /// proposal, intent and session reads (P3-10b3), and the delivery, operation and
    /// transition point reads and manifest and settlement pages (P3-17).
    pub fn rows_read(&self) -> u64 {
        self.rows_counter.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn count_rows(&self, n: usize) {
        let n = u64::try_from(n).unwrap_or(u64::MAX);
        self.rows_counter
            .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }

    fn lineage_query(
        &self,
        swarm: &SwarmId,
        sql: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<LineageMember>, StoreError> {
        let rows: Vec<LineageMember> = self.read_for(swarm, "lineage member", |c| {
            let mut stmt = c.prepare(sql).map_err(|e| sql_err(&e))?;
            let rows = stmt.query_map(args, lineage_row).map_err(|e| sql_err(&e))?;
            rows.map(|r| lineage_from(r.map_err(|e| sql_err(&e))?))
                .collect()
        })?;
        self.count_rows(rows.len());
        Ok(rows)
    }

    fn intent_query(
        &self,
        swarm: &SwarmId,
        sql: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<Intent>, StoreError> {
        let rows = self.list_of(swarm, "intent", sql, args, intent_from)?;
        self.count_rows(rows.len());
        Ok(rows)
    }
}

#[cfg(feature = "test-fixtures")]
impl SqliteStore {
    /// Stores an intent as it is, also one that no request could issue any more.
    pub fn seed_intent(&mut self, u: &IntentUpsert) -> Result<(), StoreError> {
        upsert_intent(&self.conn, u)
    }

    /// Adds the lineage records of ended members, and their IDs as used ones in one step.
    /// `commit_lifecycle` reads both tables for each member that ends, which takes minutes
    /// for a history of 50,000. Test fixtures only.
    pub fn seed_ended_lineage(&mut self, members: &[LineageMember]) -> Result<(), StoreError> {
        let tx = self.conn.transaction().map_err(|e| sql_err(&e))?;
        {
            let mut insert = tx
                .prepare(&format!(
                    "INSERT INTO lineage ({LINEAGE_COLUMNS}, counted)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 0)"
                ))
                .map_err(|e| sql_err(&e))?;
            for m in members {
                if m.state != LineageState::Terminated {
                    return Err(StoreError::Conflict);
                }
                insert
                    .execute(params![
                        m.swarm.to_string(),
                        m.member_id.as_str(),
                        int(m.generation)?,
                        m.parent.as_str(),
                        pool_text(m.pool.as_ref()),
                        list_text(m.grants_json.as_deref()),
                        i64::from(m.depth),
                        m.state.as_str(),
                        m.origin_node.to_string(),
                        int(m.admitted_at.0)?,
                        opt_int(m.activated_at.map(|t| t.0))?,
                        opt_int(m.activated_epoch)?,
                        opt_int(m.terminated_at.map(|t| t.0))?,
                        m.terminated_reason.map(TerminationReason::as_str),
                        m.terminated_by,
                    ])
                    .map_err(|e| sql_err(&e))?;
            }
        }
        let every = crate::used::to_store(&crate::used::every_driver(&tx)?)?;
        tx.execute(
            "INSERT INTO used_members (swarm_id, member_id, asked_by, last_epoch)
             SELECT swarm_id, member_id, ?1, 0 FROM (SELECT swarm_id, member_id
                     FROM lineage NOT INDEXED WHERE state = 'terminated'
                 EXCEPT SELECT swarm_id, member_id FROM used_members)",
            [every],
        )
        .map_err(|e| sql_err(&e))?;
        tx.commit().map_err(|e| sql_err(&e))
    }

    /// What is stored with a used member ID: test assertions only.
    pub fn used_row(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<asked::Used>, StoreError> {
        crate::used::of(&self.conn, swarm, member)
    }

    /// Nobody can say who asked for the member, as when its list was lost: fixtures only.
    pub fn forget_askers(&mut self, swarm: &SwarmId, member: &MemberId) -> Result<(), StoreError> {
        let sql = "UPDATE used_members SET asked_by = '', restored = NULL
                   WHERE swarm_id = ?1 AND member_id = ?2";
        let of = [swarm.to_string(), member.to_string()];
        self.conn
            .execute(sql, of)
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// Every lineage record of the Swarm, unbounded, uncounted: test assertions only.
    pub fn all_lineage(&self, swarm: &SwarmId) -> Result<Vec<LineageMember>, StoreError> {
        self.read(Of::Swarm(swarm, "lineage member"), |c| {
            let mut stmt = c
                .prepare(&format!(
                    "SELECT {LINEAGE_COLUMNS} FROM lineage WHERE swarm_id = ?1
                     ORDER BY member_id, generation"
                ))
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([swarm.to_string()], lineage_row)
                .map_err(|e| sql_err(&e))?;
            rows.map(|r| lineage_from(r.map_err(|e| sql_err(&e))?))
                .collect()
        })
    }

    /// Every intent of the Swarm in issue order, unbounded, uncounted: test
    /// assertions only.
    pub fn all_intents(&self, swarm: &SwarmId) -> Result<Vec<Intent>, StoreError> {
        self.read(Of::Swarm(swarm, "intent"), |c| {
            let mut stmt = c
                .prepare(&format!(
                    "{} WHERE swarm_id = ?1 ORDER BY seq",
                    select_intents("")
                ))
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([swarm.to_string()], intent_from)
                .map_err(|e| sql_err(&e))?;
            rows.map(|r| r.map_err(|e| sql_err(&e))?).collect()
        })
    }

    /// Every proposal of the Swarm by `created_at`, then ID, unbounded, uncounted:
    /// test assertions only.
    pub fn all_proposals(&self, swarm: &SwarmId) -> Result<Vec<Proposal>, StoreError> {
        self.read(Of::Swarm(swarm, "proposal"), |c| {
            let mut stmt = c
                .prepare(&format!(
                    "SELECT {PROPOSAL_COLUMNS} FROM proposals WHERE swarm_id = ?1
                     ORDER BY created_at, proposal_id"
                ))
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([swarm.to_string()], proposal_from)
                .map_err(|e| sql_err(&e))?;
            rows.map(|r| r.map_err(|e| sql_err(&e))?).collect()
        })
    }
}

impl LifecycleStore for SqliteStore {
    fn live_lineage(&self, swarm: &SwarmId) -> Result<Vec<LineageMember>, StoreError> {
        // `lineage_live` (V11) holds only non-terminated rows.
        self.lineage_query(
            swarm,
            &format!(
                "SELECT {LINEAGE_COLUMNS} FROM lineage {}
                 WHERE swarm_id = ?1 AND state != 'terminated'
                 ORDER BY member_id, generation",
                self.by()
            ),
            &[&swarm.to_string()],
        )
    }

    fn used_ids(
        &self,
        swarm: &SwarmId,
        members: &[&MemberId],
    ) -> Result<Vec<swarm_kernel_core::traits::UsedId>, StoreError> {
        self.look(|c| crate::used::among(c, swarm, members))?
    }

    fn open_rows(
        &self,
        swarm: &SwarmId,
    ) -> Result<swarm_kernel_core::traits::OpenRows, StoreError> {
        self.at_one_commit(|| self.open_rows_of(swarm))?
    }

    fn latest_lineage(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<LineageMember>, StoreError> {
        let mut rows = self.lineage_query(
            swarm,
            &format!(
                "SELECT {LINEAGE_COLUMNS} FROM lineage {}
                 WHERE swarm_id = ?1 AND member_id = ?2
                 ORDER BY generation DESC LIMIT 1",
                self.by()
            ),
            &[&swarm.to_string(), &member.as_str()],
        )?;
        Ok(rows.pop())
    }

    fn sessions_left_over(&self, swarm: &SwarmId) -> Result<Vec<SessionRecord>, StoreError> {
        self.read_for(swarm, "session", |c| {
            let changed = last_authority_change(c, swarm)?;
            let mut stmt = c
                .prepare(&format!(
                    "SELECT {} FROM sessions AS s
                     WHERE s.swarm_id = ?1
                       AND (s.driver IN (SELECT principal_id FROM principals NOT INDEXED
                                WHERE revoked = 1 AND token_hash IS NULL)
                         OR EXISTS (SELECT 1 FROM lineage AS l
                            WHERE l.swarm_id = s.swarm_id AND l.member_id = s.member
                              AND l.state = 'terminated'
                              AND l.terminated_reason <> 'switch_retired'
                              AND l.generation = (SELECT MAX(g.generation) FROM lineage AS g
                                WHERE g.swarm_id = l.swarm_id AND g.member_id = l.member_id
                                  AND g.activated_epoch <= s.epoch)
                              AND (?2 > l.terminated_at) IS NOT TRUE))
                     ORDER BY s.member",
                    self.to().columns_of_many()
                ))
                .map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map(params![swarm.to_string(), changed], crate::live::record)
                .map_err(|e| sql_err(&e))?;
            rows.map(|r| r.map_err(|e| sql_err(&e)).flatten()).collect()
        })
    }

    fn lineage_generations(
        &self,
        swarm: &SwarmId,
        pairs: &[(MemberId, u64)],
    ) -> Result<Vec<LineageMember>, StoreError> {
        let sql = format!(
            "SELECT {LINEAGE_COLUMNS} FROM lineage
             WHERE swarm_id = ?1 AND member_id = ?2 AND generation = ?3"
        );
        let mut out = Vec::new();
        for (member, generation) in pairs {
            let g = int(*generation)?;
            out.extend(self.lineage_query(
                swarm,
                &sql,
                &[&swarm.to_string(), &member.as_str(), &g],
            )?);
        }
        Ok(out)
    }

    fn pending_proposals(&self, swarm: &SwarmId) -> Result<Vec<Proposal>, StoreError> {
        let sql = format!(
            "SELECT {PROPOSAL_COLUMNS} FROM proposals {}
             WHERE swarm_id = ?1 AND state = 'pending' ORDER BY created_at, proposal_id",
            self.by()
        );
        let rows = self.list_of(
            swarm,
            "proposal",
            &sql,
            &[&swarm.to_string()],
            proposal_from,
        )?;
        self.count_rows(rows.len());
        Ok(rows)
    }

    fn proposals_at_start(&self) -> Result<Vec<Proposal>, StoreError> {
        self.read(Of::All("proposal"), |c| {
            // `NOT INDEXED`: an index that lost a row must not hide it.
            let sql = format!(
                "SELECT {PROPOSAL_COLUMNS} FROM proposals NOT INDEXED WHERE state = 'pending'"
            );
            let mut stmt = c.prepare(&sql).map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map([], |r| {
                    let row = proposal_from(r).unwrap_or_else(|e| Err(sql_err(&e)));
                    Ok((r.get(1).ok(), row))
                })
                .map_err(|e| sql_err(&e))?;
            self.readable("proposal", rows, usize::MAX)
        })
    }

    fn proposed_since_stop(&self) -> Result<BTreeMap<SwarmId, BTreeSet<ProposalId>>, StoreError> {
        self.read(Of::All("audit"), |c| {
            // `NOT INDEXED`: an index that lost a row must not hide it.
            let mut stmt = c
                .prepare(
                    "SELECT swarm, kind, detail FROM audit NOT INDEXED
                     WHERE kind IN ('member.terminate', 'member.spawn') AND swarm IS NOT NULL
                     ORDER BY id",
                )
                .map_err(|e| sql_err(&e))?;
            let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
            let mut out: BTreeMap<SwarmId, BTreeSet<ProposalId>> = BTreeMap::new();
            while let Some(row) = rows.next().map_err(|e| sql_err(&e))? {
                // A damaged row costs nobody the start (SPEC §15.11). The start names it in the log.
                let text = |n: usize| row.get::<_, String>(n).ok();
                let Some(swarm) = text(0).and_then(|s| s.parse().ok()) else {
                    continue;
                };
                let detail = text(2);
                if text(1).as_deref() == Some("member.terminate") {
                    if is_stop_all(detail.as_deref()) {
                        out.insert(swarm, BTreeSet::new());
                    }
                } else if let Some(since) = out.get_mut(&swarm)
                    && let Some(id) = detail.as_deref().and_then(proposed_in)
                {
                    since.insert(id);
                }
            }
            Ok(out)
        })
    }

    fn proposals_page(
        &self,
        swarm: &SwarmId,
        state: Option<ProposalState>,
        before: Option<(WallMs, &str)>,
        limit: usize,
    ) -> Result<Vec<Proposal>, StoreError> {
        let limit = i64::try_from(limit).map_err(|_| corrupt())?;
        let state = state.map(ProposalState::as_str);
        let (at, id) = match before {
            Some((at, id)) => (Some(int(at.0)?), Some(id)),
            None => (None, None),
        };
        // `proposals_swarm (swarm_id, created_at)` orders the walk and seeks to the
        // cursor; text compares bytewise, as the service compared proposal IDs.
        let swarm_text = swarm.to_string();
        let mut sql = format!("SELECT {PROPOSAL_COLUMNS} FROM proposals WHERE swarm_id = ?1");
        let mut args: Vec<&dyn rusqlite::ToSql> = vec![&swarm_text];
        if let Some(state) = &state {
            args.push(state);
            sql.push_str(&format!(" AND state = ?{}", args.len()));
        }
        if let (Some(at), Some(id)) = (&at, &id) {
            args.push(at);
            let a = args.len();
            args.push(id);
            let b = args.len();
            sql.push_str(&format!(
                " AND (created_at < ?{a} OR (created_at = ?{a} AND proposal_id < ?{b}))"
            ));
        }
        args.push(&limit);
        sql.push_str(&format!(
            " ORDER BY created_at DESC, proposal_id DESC LIMIT ?{}",
            args.len()
        ));
        let rows: Vec<Proposal> = self.read_for(swarm, "proposal", |c| {
            let mut stmt = c.prepare(&sql).map_err(|e| sql_err(&e))?;
            let rows = stmt
                .query_map(args.as_slice(), proposal_from)
                .map_err(|e| sql_err(&e))?;
            rows.map(|r| r.map_err(|e| sql_err(&e))?).collect()
        })?;
        self.count_rows(rows.len());
        Ok(rows)
    }

    fn proposal(&self, id: &ProposalId) -> Result<Option<Proposal>, StoreError> {
        let row = self.read_by_id(
            "proposal",
            "SELECT swarm_id FROM proposals WHERE proposal_id = ?1",
            &id.to_string(),
            |c| {
                c.query_row(
                    &format!("SELECT {PROPOSAL_COLUMNS} FROM proposals WHERE proposal_id = ?1"),
                    [id.to_string()],
                    proposal_from,
                )
                .optional()
                .map_err(|e| sql_err(&e))?
                .transpose()
            },
        )?;
        self.count_rows(usize::from(row.is_some()));
        Ok(row)
    }

    fn spawns_since(&self, swarm: &SwarmId, since: WallMs) -> Result<usize, StoreError> {
        self.read_for(swarm, "spawn history", |c| {
            let n: i64 = c
                .query_row(
                    "SELECT COUNT(*) FROM spawn_history WHERE swarm_id = ?1 AND at >= ?2",
                    params![swarm.to_string(), int(since.0)?],
                    |r| r.get(0),
                )
                .map_err(|e| sql_err(&e))?;
            usize::try_from(uint(n)?).map_err(|_| corrupt())
        })
    }

    fn spawn_since_at(
        &self,
        swarm: &SwarmId,
        since: WallMs,
        older: usize,
    ) -> Result<Option<WallMs>, StoreError> {
        let older = i64::try_from(older).map_err(|_| StoreError::Exhausted)?;
        self.read_for(swarm, "spawn history", |c| {
            let at: Option<i64> = c
                .query_row(
                    "SELECT at FROM spawn_history WHERE swarm_id = ?1 AND at >= ?2
                     ORDER BY at LIMIT 1 OFFSET ?3",
                    params![swarm.to_string(), int(since.0)?, older],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| sql_err(&e))?;
            at.map(|at| uint(at).map(WallMs)).transpose()
        })
    }

    fn open_intents(&self, swarm: &SwarmId) -> Result<Vec<Intent>, StoreError> {
        // `intents_open` (V11) holds only non-terminal rows.
        self.intent_query(
            swarm,
            &format!(
                "{} WHERE swarm_id = ?1 AND state NOT IN ('done', 'failed', 'cancelled')
                 ORDER BY seq",
                select_intents(self.by())
            ),
            &[&swarm.to_string()],
        )
    }

    fn intent_max_seq(&self, swarm: &SwarmId) -> Result<Option<u64>, StoreError> {
        if self.lookups == Lookups::PastDamage {
            // A number that cannot be read stops nothing that only removes power, and the
            // next one after the readable ones is free all the same.
            let sql = format!(
                "SELECT swarm_id, swarm_id, seq FROM intents {} WHERE swarm_id = ?1",
                self.by()
            );
            let all = self.list_of(swarm, "intent", &sql, &[&swarm.to_string()], |r| {
                Ok(r.get::<_, i64>(2).map_err(|e| sql_err(&e)).and_then(uint))
            })?;
            return Ok(all.into_iter().max());
        }
        self.read_for(swarm, "intent", |c| {
            let sql = format!(
                "SELECT MAX(seq) FROM intents {} WHERE swarm_id = ?1",
                self.by()
            );
            let n: Option<i64> = c
                .query_row(&sql, [swarm.to_string()], |r| r.get(0))
                .map_err(|e| sql_err(&e))?;
            n.map(uint).transpose()
        })
    }

    fn intents_page(
        &self,
        swarm: &SwarmId,
        filter: &IntentFilter,
        limit: usize,
    ) -> Result<Vec<Intent>, StoreError> {
        let before = filter.before.map(int).transpose()?;
        let after = filter.after.map(int).transpose()?;
        let state = filter.state.map(IntentState::as_str);
        let member = filter.member.as_ref().map(MemberId::as_str);
        let limit = i64::try_from(limit).map_err(|_| corrupt())?;
        // The walk is ordered by `seq` and seeks to the cursor on `intents_seq`
        // (no filter), `intents_by_state`, `intents_by_member` or
        // `intents_by_member_state` (V12): every filter is an equality on the
        // index's leading columns, so non-matching retained rows are never read.
        let swarm_text = swarm.to_string();
        let mut sql = format!("{} WHERE swarm_id = ?1", select_intents(""));
        let mut args: Vec<&dyn rusqlite::ToSql> = vec![&swarm_text];
        if let Some(before) = &before {
            args.push(before);
            sql.push_str(&format!(" AND seq < ?{}", args.len()));
        }
        if let Some(after) = &after {
            args.push(after);
            sql.push_str(&format!(" AND seq > ?{}", args.len()));
        }
        if let Some(state) = &state {
            args.push(state);
            sql.push_str(&format!(" AND state = ?{}", args.len()));
        }
        if let Some(member) = &member {
            args.push(member);
            sql.push_str(&format!(" AND member_id = ?{}", args.len()));
        }
        if filter.kernel_only {
            // Their rows are passed over. A change of placement gives at most one for each
            // member, a plan at most two.
            let hidden = IntentKind::ALL.iter().filter(|k| k.is_extension());
            let names: Vec<String> = hidden.map(|k| format!("'{}'", k.as_str())).collect();
            sql.push_str(&format!(
                " AND origin <> '{}' AND kind NOT IN ({})",
                IntentOrigin::Placement,
                names.join(", ")
            ));
        }
        args.push(&limit);
        let direction = if after.is_some() { "ASC" } else { "DESC" };
        sql.push_str(&format!(" ORDER BY seq {direction} LIMIT ?{}", args.len()));
        self.intent_query(swarm, &sql, &args)
    }

    fn intent(&self, id: &IntentId) -> Result<Option<Intent>, StoreError> {
        let row = self.read_by_id(
            "intent",
            "SELECT swarm_id FROM intents WHERE intent_id = ?1",
            &id.to_string(),
            |c| {
                c.query_row(
                    &format!("{} WHERE intent_id = ?1", select_intents("")),
                    [id.to_string()],
                    intent_from,
                )
                .optional()
                .map_err(|e| sql_err(&e))?
                .transpose()
            },
        )?;
        self.count_rows(usize::from(row.is_some()));
        Ok(row)
    }

    fn approved_launch(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
        generation: u64,
    ) -> Result<Option<ApprovedLaunch>, StoreError> {
        self.read_for(swarm, "launch", |c| {
            c.query_row(
                &format!(
                    "SELECT {LAUNCH_COLUMNS} FROM member_launch NOT INDEXED
                     WHERE swarm_id = ?1 AND member_id = ?2 AND generation = ?3"
                ),
                params![swarm.to_string(), member.as_str(), int(generation)?],
                launch_from,
            )
            .optional()
            .map_err(|e| sql_err(&e))?
            .transpose()
        })
    }

    fn commit_lifecycle(&mut self, write: LifecycleWrite) -> Result<(), StoreError> {
        let past_damage = write.only_removes_power();
        let met_damage = self.write(
            points::LIFECYCLE,
            points::LIFECYCLE_COMMIT,
            Of::Swarm(
                &write.swarm,
                "member, intent, session, delivery, policy or credential",
            ),
            |tx, faults| {
                let mut over = match &write.policy {
                    Some(_) => crate::credential::configured(tx, &write.swarm)?,
                    None => BTreeSet::new(),
                };
                // The write itself ends these, whatever epoch their generation has.
                let ended = write.lineage.iter();
                let ended = ended.filter(|m| m.state == LineageState::Terminated);
                over.extend(ended.map(|m| m.member_id.to_string()));
                commit_in(tx, faults, &write)?;
                crate::credential::settle_in(tx, &write.swarm, write.at, &over, past_damage)
            },
        )?;
        if met_damage {
            self.damaged(Some(write.swarm), "member, session, policy or credential");
        }
        Ok(())
    }

    fn prune_lifecycle(
        &mut self,
        before: WallMs,
        history_before: WallMs,
        max: usize,
    ) -> Result<usize, StoreError> {
        let limit = i64::try_from(max).unwrap_or(i64::MAX);
        let left_out = self.left_out.clone();
        self.write(
            points::LIFECYCLE_PRUNE,
            points::LIFECYCLE_PRUNE_COMMIT,
            Of::All("lineage member, proposal or intent"), |tx, _| {
                let before = int(before.0)?;
                let mut removed = 0usize;
                let statements = [
                    concat!("DELETE FROM proposals WHERE proposal_id IN (SELECT proposal_id FROM proposals
                       WHERE state <> 'pending' AND decided_at < ?1 AND ", served!("swarm_id", "?3"), " LIMIT ?2)"),
                    // The newest `done` `create` or `reset` of a member says which launch
                    // it was bound with (SPEC §15.11). It stays as long as an older one does,
                    // whatever the clock said when each was settled.
                    concat!("DELETE FROM intents WHERE intent_id IN (SELECT intent_id FROM intents AS i
                       WHERE state IN ('done', 'failed', 'cancelled') AND settled_at < ?1 AND ", served!("swarm_id", "?3"), "
                         AND NOT (state = 'done' AND kind IN ('create', 'reset') AND EXISTS (
                           SELECT 1 FROM intents AS o
                           WHERE o.swarm_id = i.swarm_id AND o.member_id = i.member_id
                             AND o.seq < i.seq AND o.generation IS i.generation
                             AND o.state = 'done' AND o.kind IN ('create', 'reset')
                             AND o.settled_at >= ?1))
                       ORDER BY i.rowid LIMIT ?2)"),
                    // A member stays as long as its spawn counts for the rate and its `create`
                    // is stored, whatever the clock said when each ended: both are compared
                    // with it (SPEC §15.11), and the `create` would speak for a later member
                    // with its name. The latest generation stays also while a live member names it as
                    // its parent: a start ends that one, and must still know the parent
                    // (SPEC §15.11).
                    concat!("DELETE FROM lineage WHERE rowid IN (SELECT rowid FROM lineage AS m
                       WHERE state = 'terminated' AND terminated_at < ?1 AND ", served!("swarm_id", "?3"), "
                         AND counted = 0
                         AND NOT EXISTS (SELECT 1 FROM intents AS i
                           WHERE i.swarm_id = m.swarm_id AND i.member_id = m.member_id
                             AND i.generation = m.generation AND i.kind = 'create')
                         AND (EXISTS (SELECT 1 FROM lineage AS n
                             WHERE n.swarm_id = m.swarm_id AND n.member_id = m.member_id
                               AND n.generation > m.generation)
                           OR NOT EXISTS (SELECT 1 FROM lineage AS c
                             WHERE c.swarm_id = m.swarm_id AND c.parent_member_id = m.member_id
                               AND c.state <> 'terminated'))
                       LIMIT ?2)"),
                ];
                for sql in statements {
                    let left = limit.saturating_sub(i64::try_from(removed).unwrap_or(i64::MAX));
                    if left <= 0 {
                        return Ok(removed);
                    }
                    let n = tx
                        .execute(sql, params![before, left, left_out])
                        .map_err(|e| sql_err(&e))?;
                    removed = removed.saturating_add(n);
                }
                let left = limit.saturating_sub(i64::try_from(removed).unwrap_or(i64::MAX));
                if left > 0 {
                    // The rows that the statement after it removes.
                    const OLD: &str = concat!("SELECT rowid FROM spawn_history
                        WHERE at < ?1 AND ", served!("swarm_id", "?3"), " ORDER BY rowid LIMIT ?2");
                    let old = params![int(history_before.0)?, left, left_out];
                    tx.execute(
                        &format!(
                            "UPDATE lineage SET counted = 0
                             WHERE (swarm_id, member_id, admitted_at) IN (
                               SELECT swarm_id, member_id, at FROM spawn_history
                               WHERE rowid IN ({OLD}))"
                        ),
                        old,
                    )
                    .map_err(|e| sql_err(&e))?;
                    let n = tx
                        .execute(&format!("DELETE FROM spawn_history WHERE rowid IN ({OLD})"), old)
                        .map_err(|e| sql_err(&e))?;
                    removed = removed.saturating_add(n);
                }
                Ok(removed)
            },
        )
    }
}
