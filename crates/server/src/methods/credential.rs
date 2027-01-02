//! `session.credential.issue` and `session.credential.revoke` (SPEC §15.3).
//!
//! The token exists only in the fresh issue result: it is drawn from the service's
//! random source, hashed for the store, and never written to the operation store,
//! the audit log, a note or an error.

use std::collections::BTreeMap;

use swarm_kernel_core::authz::{Decision, ceiling_delegable, effective_grants};
use swarm_kernel_core::binding::SessionOwner;
use swarm_kernel_core::credential::{
    Credential, CredentialState, DEAD_RETENTION_MS, NewCredential, Revoke, TTL_DEFAULT_MS,
};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{CredentialId, MemberId, SwarmId};
use swarm_kernel_core::lineage::{Effective, LineageState};
use swarm_kernel_core::policy::Grant;
use swarm_kernel_core::traits::{
    AuditEvent, MonoMs, PrincipalRef, ReliedSession, SessionRecord, StoreError, WallMs,
};
use swarm_kernel_proto::b64;
use swarm_kernel_proto::credential::{
    SessionCredentialIssueParams, SessionCredentialIssueResult, SessionCredentialRevokeParams,
    SessionCredentialRevokeResult, SessionInfoResult, SessionMembersParams, SessionMembersResult,
    Withheld,
};
use swarm_kernel_proto::envelope::{Method, Params};
use swarm_kernel_proto::text::{Positive, Str, Uint53};
use swarm_kernel_proto::wire::{GrantWire, SessionRef, grant_from_core, grant_to_core};

use super::Outcome;
use super::page::{ENVELOPE, PageBudget, encoded_len};
use super::sending::Sending;
use crate::auth::token_hash;
use crate::caller::Caller;
use crate::members::{Members, lineage_grants};
use crate::service::{Service, Store, audit, invalid, not_found, to_object};

fn refused(reason: Reason) -> KernelError {
    KernelError::Refused(reason)
}

fn random_error(_: swarm_kernel_core::traits::RandomError) -> KernelError {
    KernelError::Internal
}

/// The ceiling as the audit records it: every entry (SPEC §15.3 "The event holds
/// every field"; bounded by the 32 entries and the request frame), or `none`.
fn ceiling_text(ceiling: Option<&[GrantWire]>) -> Result<String, KernelError> {
    match ceiling {
        None => Ok("none".to_owned()),
        Some(c) => serde_json::to_string(c).map_err(|_| KernelError::Internal),
    }
}

/// The entries as grants (SPEC §15.7).
pub(super) fn ceiling_grants(entries: &[GrantWire]) -> Result<Vec<Grant>, KernelError> {
    entries
        .iter()
        .map(grant_to_core)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid("a ceiling entry is not a valid grant"))
}

/// What a new credential is drawn from.
pub(super) struct Issuing<'a> {
    pub caller: &'a Caller,
    pub session: &'a SessionRecord,
    pub ceiling: Option<&'a [GrantWire]>,
    pub ttl: u64,
    pub now: WallMs,
}

/// A drawn credential. `token` goes into the one fresh result and nowhere else.
pub(super) struct Issued {
    pub id: Str<CredentialId>,
    pub token: String,
    pub expires_at_ms: Uint53,
    pub new: NewCredential,
}

impl<S: Store> Service<S> {
    /// SPEC §15.3 checks 1–2 of `session.credential.issue`, before the replay and
    /// the gate: the shape (`operation_id` exactly on an operator call) and the
    /// caller's scope. A request that fails here consumes no grant.
    pub(crate) fn credential_pre_gate(
        &self,
        caller: &Caller,
        params: &Params,
    ) -> Result<(), KernelError> {
        let p = match params {
            Params::SessionCredentialIssue(p) => p,
            // `session.open` is gated in the same order (SPEC §15.3, R2 item 7).
            Params::SessionOpen(p) => {
                self.in_scope(caller, &p.swarm_id.0)?;
                // A registered Swarm needs the `ext.paseo` echo. Refused here, so that
                // no grant is spent on it (Lead #395).
                return if caller.extension || self.authority_of(&p.swarm_id.0)?.is_created() {
                    Ok(())
                } else {
                    Err(KernelError::Forbidden)
                };
            }
            _ => return Ok(()),
        };
        let operator = matches!(caller.principal, PrincipalRef::Operator(_));
        if operator != p.operation_id.is_some() {
            return Err(invalid(if operator {
                "operation_id is required on an operator call"
            } else {
                "operation_id is not accepted on a driver call"
            }));
        }
        self.in_scope(caller, &p.swarm_id.0)
    }

    /// `session.credential.issue` (SPEC §15.3). The role, shape and scope checks and
    /// the gate ran before ([`Self::credential_pre_gate`], `operator_gate`).
    pub(crate) fn session_credential_issue(
        &mut self,
        caller: &Caller,
        p: SessionCredentialIssueParams,
    ) -> Outcome {
        let swarm = p.swarm_id.0;
        // 3. Replay of an operator call: the stored result, without the token.
        let op = match &p.operation_id {
            Some(id) => {
                let key = Self::op_key(caller, Method::SessionCredentialIssue, &id.0);
                let digest = Self::params_digest(&p)?;
                if let Some(result) = self.replay(caller, &key, &digest)? {
                    return Ok((result, Vec::new()));
                }
                Some((key, digest))
            }
            None => None,
        };
        // 5. Swarm state: `kernel` authority; a driver on its attached connection.
        let record = self.kernel_record(&swarm)?;
        if caller.driver_id().is_some() {
            self.check_attached(caller, &record)?;
        }
        // 6. The session; 7. its member.
        let members = self.members(&swarm)?.ok_or_else(not_found)?;
        let session = self.credential_session(caller, &swarm, &p.session, &members)?;
        if !members.reachable(&session.member) {
            return Err(refused(Reason::NotLive));
        }
        // 8. The ceiling is delegable from the member's effective grants now.
        let ceiling = p.ceiling.as_deref();
        if let Some(entries) = ceiling {
            self.check_ceiling(&members, &swarm, &session.member, entries)?;
        }
        // 9, the result size, then the write, which counts the limits of 10.
        let now = self.now();
        let ttl = p.ttl_ms.map_or(TTL_DEFAULT_MS, Uint53::get);
        let issued = self.new_credential(&Issuing {
            caller,
            session: &session,
            ceiling,
            ttl,
            now,
        })?;
        let fresh = SessionCredentialIssueResult {
            credential_id: issued.id,
            token: Some(issued.token),
            expires_at_ms: issued.expires_at_ms,
            ceiling: p.ceiling.clone(),
            credential_withheld: None,
        };
        let size = encoded_len(&fresh)?.saturating_add(ENVELOPE);
        if size > self.config.max_frame {
            return Err(invalid(
                "the session.credential.issue result would exceed max_frame",
            ));
        }
        let operation = match op {
            Some((key, digest)) => {
                let stored = to_object(&SessionCredentialIssueResult {
                    token: None,
                    credential_withheld: Some(Withheld),
                    ..fresh.clone()
                })?;
                Some(self.operation(key, digest, &stored)?)
            }
            None => None,
        };
        let new = NewCredential {
            operation,
            ..issued.new
        };
        match self.store.issue_credential(new, now) {
            Ok(()) => {}
            Err(StoreError::Exhausted) => return Err(refused(Reason::CredentialLimit)),
            // The session or the operation changed since the checks above: answer
            // as those checks would now.
            Err(StoreError::Conflict) => {
                if let Some(id) = &p.operation_id {
                    let key = Self::op_key(caller, Method::SessionCredentialIssue, &id.0);
                    if let Some(result) = self.replay(caller, &key, &Self::params_digest(&p)?)? {
                        return Ok((result, Vec::new()));
                    }
                }
                return Err(KernelError::Conflict("the session epoch is not current"));
            }
            // The ceiling rested on a session that has ended: the member's own one, as
            // check 6 answers, or an ancestor's, as check 8 does.
            Err(StoreError::NotLive) => {
                let own = self
                    .store
                    .session_current(&swarm, &session.session_id, session.epoch)?;
                return Err(if own {
                    refused(Reason::CeilingExceeds)
                } else {
                    KernelError::Conflict("the session epoch is not current")
                });
            }
            Err(e) => return Err(e.into()),
        }
        self.committed()?;
        Ok((to_object(&fresh)?, Vec::new()))
    }

    /// Draws a credential for `session` with a fresh token. Nothing is stored yet.
    pub(super) fn new_credential(&self, i: &Issuing<'_>) -> Result<Issued, KernelError> {
        let expires_at = WallMs(i.now.0.checked_add(i.ttl).ok_or(KernelError::Internal)?);
        let credential_id = CredentialId::generate(self.random.as_ref()).map_err(random_error)?;
        let mut token = [0u8; 32];
        self.random.fill(&mut token).map_err(random_error)?;
        let ceiling = i
            .ceiling
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|_| KernelError::Internal)?;
        let detail = format!(
            "credential {credential_id} member {} session {}/{} issued_by {} ttl_ms {} expires_at_ms {} ceiling {}{}",
            i.session.member,
            i.session.session_id,
            i.session.epoch.get(),
            Self::who(i.caller),
            i.ttl,
            expires_at.0,
            ceiling_text(i.ceiling)?,
            self.authorized()
        );
        Ok(Issued {
            id: Str(credential_id),
            token: b64::encode(&token),
            expires_at_ms: Uint53::try_from(expires_at.0).map_err(|_| KernelError::Internal)?,
            new: NewCredential {
                credential: Credential {
                    credential_id,
                    swarm: i.session.swarm,
                    member: i.session.member.clone(),
                    session: i.session.session_id,
                    epoch: i.session.epoch,
                    ceiling,
                    issued_by: i.caller.principal,
                    issued_at: i.now,
                    expires_at,
                    state: CredentialState::Live,
                },
                token_hash: token_hash(&token),
                audit: audit("credential.issued", detail),
                operation: None,
            },
        })
    }

    /// SPEC §15.3 check 6: the named session, bound in `swarm` and current. A driver
    /// sees only the sessions it owns (others are `not_found`, §7.1); an operator
    /// sees every session of a Swarm in its scope.
    fn credential_session(
        &mut self,
        caller: &Caller,
        swarm: &SwarmId,
        reference: &SessionRef,
        members: &Members,
    ) -> Result<SessionRecord, KernelError> {
        if caller.driver_id().is_some() {
            return self.attested_session(caller, swarm, reference);
        }
        let session = self
            .store
            .session(&reference.session_id.0)?
            .filter(|s| s.swarm == *swarm)
            .ok_or_else(not_found)?;
        let current = self.store.current_session(swarm, &session.member)?;
        let is_current = current.is_some_and(|c| c.session_id == session.session_id);
        if !is_current || session.ended.is_some() || session.epoch.get() != reference.epoch.get() {
            return Err(KernelError::Conflict("the session epoch is not current"));
        }
        if !members.owns(&session) {
            if self.store.latest_lineage(swarm, &session.member)?.is_none() {
                return Err(refused(Reason::NotLive));
            }
            return Err(KernelError::Conflict("the session epoch is not current"));
        }
        if !session.in_force() {
            return Err(refused(Reason::NotLive));
        }
        Ok(session)
    }

    /// SPEC §15.3 check 8, §15.7: every entry belongs to the policy's grant format
    /// and is delegable from `member`'s effective grants along its chain.
    fn check_ceiling(
        &mut self,
        members: &Members,
        swarm: &SwarmId,
        member: &MemberId,
        entries: &[GrantWire],
    ) -> Result<(), KernelError> {
        let grants = ceiling_grants(entries)?;
        let live = self.live(swarm)?;
        match ceiling_delegable(&members.effective(), &live, member, &grants) {
            Decision::Allow => {
                self.rely_on(&live, member);
                Ok(())
            }
            Decision::Deny(_) => Err(refused(Reason::CeilingExceeds)),
        }
    }

    /// [`Self::check_ceiling`] for the session that `session.open` is about to make:
    /// `member` counts as live, and as `active` if it is `admitted`. Returns the
    /// sessions the decision relied on.
    pub(super) fn open_ceiling(
        &mut self,
        members: &Members,
        swarm: &SwarmId,
        member: &MemberId,
        entries: &[GrantWire],
    ) -> Result<Vec<ReliedSession>, KernelError> {
        let grants = ceiling_grants(entries)?;
        let live = self.live(swarm)?.assuming(member);
        let mut lineage = members.entries.clone();
        if let Some(e) = lineage.get_mut(member) {
            e.state = LineageState::Active;
        }
        let after = Effective::new(&members.policy, lineage);
        match ceiling_delegable(&after, &live, member, &grants) {
            Decision::Allow => Ok(live.relied()),
            Decision::Deny(_) => Err(refused(Reason::CeilingExceeds)),
        }
    }

    /// `session.credential.revoke` (SPEC §15.3 "Revocation"). Not gated: it only
    /// removes power. An unknown credential or session, one of another Swarm, and
    /// (for a driver) one of a session it does not own are the same `not_found`.
    pub(crate) fn session_credential_revoke(
        &mut self,
        caller: &Caller,
        p: SessionCredentialRevokeParams,
    ) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope_to_end(caller, &swarm)?;
        let which = match (&p.credential_id, &p.session) {
            (Some(id), None) => {
                let credential = self
                    .store
                    .credential(&id.0)?
                    .filter(|c| c.swarm == swarm)
                    .ok_or_else(not_found)?;
                // The operator needs nothing but the credential itself.
                if caller.driver_id().is_some() {
                    self.revoker_owns(caller, &swarm, &credential.session, None)?;
                }
                Revoke::One(credential.credential_id)
            }
            (None, Some(reference)) => {
                self.revoker_owns(
                    caller,
                    &swarm,
                    &reference.session_id.0,
                    Some(reference.epoch.get()),
                )?;
                Revoke::Session(reference.session_id.0)
            }
            _ => return Err(invalid("name exactly one of credential_id and session")),
        };
        let who = Self::who(caller);
        let now = self.now();
        // A damaged row stops neither its own revocation nor that of the others (SPEC
        // §15.3). It goes first, so what is left can be read.
        let mut damaged = match which {
            Revoke::One(_) => Vec::new(),
            Revoke::Session(s) => {
                self.store
                    .revoke_damaged_credentials(&swarm, &s, now, &|id| {
                        let id = id.map_or_else(|| "unreadable".to_owned(), |id| id.to_string());
                        audit(
                            "credential.revoked",
                            format!("credential {id} session {s} by {who}, its record is damaged"),
                        )
                    })?
            }
        };
        // A name that cannot be told apart from something pasted into the column is not shown,
        // and it does not stop the revocation.
        let ending = match which {
            Revoke::One(id) => self.store.credential(&id).map(|c| c.into_iter().collect()),
            Revoke::Session(s) => self.store.live_credentials(&swarm, &s),
        };
        let named: BTreeMap<_, _> = ending
            .unwrap_or_default()
            .iter()
            .filter_map(|c| Some((c.credential_id, self.store.named_member(c).ok()??)))
            .collect();
        let mut revoked = self.store.revoke_credentials(&swarm, which, now, &|c| {
            let member = named.get(&c.credential_id).map(MemberId::as_str);
            audit(
                "credential.revoked",
                format!(
                    "credential {} member {} session {}/{} by {who}",
                    c.credential_id,
                    member.unwrap_or("unreadable"),
                    c.session,
                    c.epoch.get()
                ),
            )
        })?;
        revoked.append(&mut damaged);
        revoked.sort();
        self.committed()?;
        let result = to_object(&SessionCredentialRevokeResult {
            revoked: revoked.into_iter().map(Str).collect(),
        })?;
        Ok((result, Vec::new()))
    }

    /// The session exists in `swarm` (at `epoch`, when named) and, for a driver, the
    /// caller owns it; otherwise `not_found`. Only these columns count: a revocation
    /// takes power away, so nothing else in a damaged row stops it. One of them that
    /// cannot be read is `corrupt_store`, unless another already says `not_found`.
    fn revoker_owns(
        &self,
        caller: &Caller,
        swarm: &SwarmId,
        session: &swarm_kernel_core::ids::SessionId,
        epoch: Option<u64>,
    ) -> Result<(), KernelError> {
        let owner = caller.driver_id().map(SessionOwner::Driver);
        self.owns_session(swarm, session, epoch, owner)
    }

    /// The columns of a session that say whose it is: `swarm`, `epoch` and `owner`, the
    /// last two when named.
    pub(super) fn owns_session(
        &self,
        swarm: &SwarmId,
        session: &swarm_kernel_core::ids::SessionId,
        epoch: Option<u64>,
        owner: Option<SessionOwner>,
    ) -> Result<(), KernelError> {
        let key = self.store.session_key(session)?.ok_or_else(not_found)?;
        let checks = [
            key.swarm.map(|s| s == *swarm),
            epoch.map_or(Some(true), |e| key.epoch.map(|k| k.get() == e)),
            owner.map_or(Some(true), |o| key.owner.map(|k| k == o)),
        ];
        if checks.contains(&Some(false)) {
            Err(not_found())
        } else if checks.contains(&None) {
            Err(key.swarm.map_or_else(
                || self.damaged_unnamed("session"),
                |s| self.damaged(&s, "session"),
            ))
        } else {
            Ok(())
        }
    }
}

/// What a session principal acts as: its own credential, read in this request.
pub(super) struct OwnCredential {
    pub credential_id: CredentialId,
    pub swarm: SwarmId,
    pub member: MemberId,
    pub session: SessionRef,
    /// `None` follows the member's grants (SPEC §15.7).
    pub ceiling: Option<Vec<Grant>>,
    ceiling_wire: Option<Vec<GrantWire>>,
    expires_at: WallMs,
}

/// `session.info` `effective` entries at most (`credential.json`).
const MAX_EFFECTIVE_ENTRIES: usize = 32;

impl<S: Store> Service<S> {
    /// The credential behind a session principal's request. [`Self::session_live`]
    /// ran before it; whatever cannot be read consistently now is `unauthenticated`,
    /// never a partial answer (SPEC §15.3). It is the first read of each method that a session
    /// calls, so nothing has begun when it fails.
    pub(super) fn own_credential(&self, caller: &Caller) -> Result<OwnCredential, KernelError> {
        let id = caller.credential_id().ok_or(KernelError::Forbidden)?;
        match self.read_own_credential(caller, &id) {
            Ok(Some(own)) => Ok(own),
            Err(e) if e.is_passing() => Err(KernelError::NOT_READ),
            Ok(None) | Err(_) => Err(KernelError::Unauthenticated),
        }
    }

    fn read_own_credential(
        &self,
        caller: &Caller,
        id: &CredentialId,
    ) -> Result<Option<OwnCredential>, KernelError> {
        let Some(c) = self.store.credential(id)? else {
            return Ok(None);
        };
        if c.state != CredentialState::Live || !caller.scopes.contains(&c.swarm) {
            return Ok(None);
        }
        let ceiling = self.decoded(
            &c.swarm,
            "credential",
            c.ceiling.as_deref().map(lineage_grants).transpose(),
        )?;
        let ceiling_wire = self.decoded(
            &c.swarm,
            "credential",
            c.ceiling.as_deref().map(serde_json::from_slice).transpose(),
        )?;
        Ok(Some(OwnCredential {
            credential_id: c.credential_id,
            swarm: c.swarm,
            member: c.member,
            session: SessionRef {
                session_id: Str(c.session),
                epoch: Positive::try_from(c.epoch.get()).map_err(|_| KernelError::Internal)?,
            },
            ceiling,
            ceiling_wire,
            expires_at: c.expires_at,
        }))
    }

    /// `session.info` (SPEC §15.3): who the credential acts as and what applies now.
    pub(crate) fn session_info(&mut self, caller: &Caller) -> Outcome {
        let own = self.own_credential(caller)?;
        let record = self.kernel_record(&own.swarm)?;
        let members = self.members(&own.swarm)?.ok_or_else(not_found)?;
        let live = self.live(&own.swarm)?;
        let grants = effective_grants(
            &members.effective(),
            &live,
            &own.member,
            own.ceiling.as_deref(),
        );
        let effective = match grants {
            Ok(None) => None,
            Ok(Some(grants)) => Some(
                grants
                    .iter()
                    .map(grant_from_core)
                    .collect::<Option<Vec<_>>>()
                    .ok_or(KernelError::Internal)?,
            ),
            // A link of the chain is not live: every action is refused now.
            Err(_) => Some(Vec::new()),
        };
        if effective
            .as_ref()
            .is_some_and(|e| e.len() > MAX_EFFECTIVE_ENTRIES)
        {
            // Never truncated silently.
            self.notes.push(format!(
                "session.info {}: more than {MAX_EFFECTIVE_ENTRIES} effective entries",
                own.credential_id
            ));
            return Err(KernelError::Internal);
        }
        let now = self.now();
        let policy_revision = self.store.policy(&own.swarm)?.map_or(0, |r| r.revision);
        let result = to_object(&SessionInfoResult {
            swarm_id: Str(own.swarm),
            member_id: Str(own.member),
            session: own.session,
            credential_id: Str(own.credential_id),
            expires_at_ms: Uint53::try_from(own.expires_at.0).map_err(|_| KernelError::Internal)?,
            ceiling: own.ceiling_wire,
            effective,
            as_of: self.as_of(caller, &record, policy_revision, now)?,
        })?;
        Ok((result, Vec::new()))
    }

    /// `session.members` (SPEC §15.3): the members that this session may message now, decided
    /// one by one as `message.send` does. It names no other member and stores nothing.
    pub(crate) fn session_members(&mut self, caller: &Caller, p: &SessionMembersParams) -> Outcome {
        let own = self.own_credential(caller)?;
        self.kernel_record(&own.swarm)?;
        let mono = self.mono();
        self.list_budget
            .take(
                self.config.capability_check,
                (own.swarm, own.member.clone()),
                mono,
            )
            .map_err(|wait| KernelError::Busy {
                retry_after_ms: wait.max(1),
            })?;
        let members = self.members(&own.swarm)?.ok_or_else(not_found)?;
        let live = self.live_among(&own.swarm, &members)?;
        let sending = Sending::new(&members, &live, &own.member, own.ceiling.as_deref());
        let allowed = |to: &&&MemberId| sending.decide(to).is_allowed();
        let names = sending.names();
        let after = p.cursor.as_ref().map(|c| &c.0);
        let limit = usize::from(p.limit.unwrap_or(SessionMembersParams::DEFAULT_LIMIT));
        let mut result = SessionMembersResult {
            members: Vec::new(),
            // As long as a cursor can be.
            next_cursor: names.iter().max_by_key(|n| n.as_str().len()).map(wire_name),
            none_because: None,
        };
        let mut budget = PageBudget::new(&result, self.config.max_frame)?;
        result.next_cursor = None;
        for name in names
            .iter()
            .filter(|n| after.is_none_or(|a| **n > a))
            .filter(allowed)
        {
            let name = wire_name(name);
            if result.members.len() >= limit || !budget.take(encoded_len(&name)?) {
                result.next_cursor = result.members.last().cloned();
                break;
            }
            result.members.push(name);
        }
        // Said on whichever page, and only when no name before the cursor is allowed either.
        if result.members.is_empty() && !names.iter().any(|n| allowed(&n)) {
            result.none_because = Some(sending.none_because());
        }
        Ok((to_object(&result)?, Vec::new()))
    }
}

fn wire_name(name: &&MemberId) -> Str<MemberId> {
    Str(MemberId::clone(name))
}

/// Credentials whose expiry one tick records at most (the rest wait for the next).
const EXPIRE_BATCH: usize = 256;
/// Revoked or expired records one prune pass deletes at most.
const PRUNE_BATCH: usize = 1_024;
/// How often the prune pass runs when the last one was not full.
const PRUNE_INTERVAL_MS: u64 = 60_000;

impl<S: Store> Service<S> {
    /// Whether session credential `id` still works (SPEC §15.3 "Revocation"):
    /// stored live, bound to `epoch` when given, not expired by the effective wall
    /// clock, its session current, its issuer able to act, its Swarm under `kernel`
    /// authority, and its member a policy member or the `active` lineage generation
    /// owning the session's epoch. Reads only; the caller records an expiry.
    pub(crate) fn session_live(
        &self,
        id: &CredentialId,
        epoch: Option<u64>,
    ) -> Result<bool, KernelError> {
        let Some(c) = self.store.credential(id)? else {
            return Ok(false);
        };
        if c.state != CredentialState::Live
            || epoch.is_some_and(|e| e != c.epoch.get())
            || c.expired_at(self.wall_now())
            || !self.store.credential_stands(&c)?
        {
            return Ok(false);
        }
        let kernel = self
            .store
            .authority(&c.swarm)?
            .is_some_and(|r| r.is_kernel());
        if !kernel {
            return Ok(false);
        }
        let Some(policy) = self.policy_now(&c.swarm)? else {
            return Ok(false);
        };
        if policy.member(&c.member).is_some() {
            return Ok(true);
        }
        Ok(self
            .store
            .latest_lineage(&c.swarm, &c.member)?
            .is_some_and(|m| m.owns_epoch(c.epoch.get())))
    }

    /// As [`Self::credential_works`], and `false` too when the ledger cannot be read.
    pub fn credential_usable(&self, swarm: &SwarmId, id: &CredentialId) -> bool {
        matches!(self.credential_works(swarm, id), Ok(true))
    }

    /// Whether a login with credential `id` of `swarm` and the first request after it would
    /// succeed now, as far as the ledger says (SPEC §12.3): it is live by the rule of every
    /// request, the log does not say that it ended, and the Swarm is served. What is damaged is
    /// not usable. Call [`Self::mark_damaged`] first.
    ///
    /// # Errors
    /// When the ledger cannot be read, which says nothing about the credential.
    pub(crate) fn credential_works(
        &self,
        swarm: &SwarmId,
        id: &CredentialId,
    ) -> Result<bool, KernelError> {
        if self.is_damaged(swarm) || self.store.ended_in_log(id) {
            return Ok(false);
        }
        match self.session_live(id, None) {
            Err(KernelError::CorruptStore(_)) => Ok(false),
            works => works,
        }
    }

    fn expired_event(&self, c: &Credential) -> AuditEvent {
        let member = self.store.named_member(c).ok().flatten();
        c.expired_event(member.as_ref())
    }

    /// Records the first observation of `id`'s expiry at `now` (SPEC §15.3): from
    /// then on it stays dead whatever the clock does. A failed write is left to the
    /// timer; the credential is refused either way.
    pub fn record_expiry(&mut self, id: &CredentialId, now: WallMs) {
        let Ok(Some(c)) = self.store.credential(id) else {
            return;
        };
        if c.state == CredentialState::Live && c.expired_at(now) {
            let event = self.expired_event(&c);
            let _ = self.store.expire_credential(id, now, event);
        }
    }

    /// The credentials whose expiry nobody has recorded yet, at most a batch.
    pub(crate) fn credentials_over(&mut self, now: WallMs) -> Vec<(SwarmId, CredentialId)> {
        let due = self.store.credentials_expiring(now, EXPIRE_BATCH);
        due.map_or_else(
            |_| Vec::new(),
            |d| d.iter().map(|c| (c.swarm, c.credential_id)).collect(),
        )
    }

    /// The bounded prune of dead records (SPEC §15.3, §8).
    pub(crate) fn credential_prune(&mut self, now: WallMs, mono: MonoMs) {
        self.contain_damage();
        let due = self
            .last_credential_prune
            .is_none_or(|last| mono.0 >= last.0.saturating_add(PRUNE_INTERVAL_MS));
        if !due {
            return;
        }
        let before = WallMs(now.0.saturating_sub(DEAD_RETENTION_MS));
        match self.store.prune_credentials(before, PRUNE_BATCH) {
            // A full batch leaves more: the next tick runs another pass.
            Ok(n) if n >= PRUNE_BATCH => self.last_credential_prune = None,
            Ok(_) => self.last_credential_prune = Some(mono),
            Err(_) => {}
        }
    }
}
