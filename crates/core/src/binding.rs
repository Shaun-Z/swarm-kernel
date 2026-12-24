//! Bindings, session owners and the two domains of protocol 0.4 (SPEC §15.4, §15.8,
//! §15.9), with the pure rules that decide what may be leased, settled and moved.
//!
//! - An **effect domain** `(driver principal, binding kind)` is where an intent may
//!   have acted. An intent that may have run is pinned to it and never leaves it
//!   (§15.8 "Unknown outcomes never cross domains").
//! - A **deduplication domain** `(driver principal, binding kind, handle)` is where a
//!   harness can recognise a repeated handoff by `delivery_id`. A delivery that may
//!   have been handed off is bound to it and is never leased into another one; outside
//!   it the delivery is stranded (§15.9 "Deduplication domain").
//!
//! The server applies these decisions inside its transactions; nothing here reads a
//! store or a clock.

use crate::delivery::{DeliveryState, DeliveryStatus};
use crate::ids::{BindingKind, DriverId, Handle, IdError, OperatorId, SessionId};
use crate::lineage::IntentState;
use crate::traits::WallMs;

/// A session's binding `{kind, handle}` (`driver_binding_v0_4`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Binding {
    pub kind: BindingKind,
    pub handle: Handle,
}

impl Binding {
    /// The binding of a pull-only session: kind `none`, the session ID as handle
    /// (SPEC §15.4 `session.open`).
    pub fn pull_only(session: &SessionId) -> Result<Self, IdError> {
        Ok(Self {
            kind: BindingKind::none(),
            handle: Handle::parse(&session.to_string())?,
        })
    }

    /// A 0.3 binding `{kind: "paseo", agent_id}` read as kind `paseo` with the agent ID
    /// as handle (Lead #119 Q1).
    pub fn paseo(agent_id: &str) -> Result<Self, IdError> {
        Ok(Self {
            kind: BindingKind::paseo(),
            handle: Handle::parse(agent_id)?,
        })
    }

    pub fn is_pull_only(&self) -> bool {
        self.kind.is_none()
    }
}

/// The stored bytes of a pull-only session's binding: the canonical JSON of
/// [`Binding::pull_only`] (`{"kind":"none","handle":<session_id>}`). The store
/// checks the owner invariant on these bytes without a JSON parser; the server
/// writes exactly this encoding (pinned by its test).
pub fn pull_only_binding_bytes(session: &SessionId) -> Vec<u8> {
    format!("{{\"kind\":\"none\",\"handle\":\"{session}\"}}").into_bytes()
}

/// The owner invariant on stored bytes (Lead #330 Q4): an operator owns exactly the
/// pull-only sessions, whose binding is [`pull_only_binding_bytes`].
pub fn owner_fits_bytes(owner: &SessionOwner, session: &SessionId, binding: &[u8]) -> bool {
    match owner {
        SessionOwner::Operator(_) => binding == pull_only_binding_bytes(session).as_slice(),
        SessionOwner::Driver(_) => !binding_bytes_pull_only(binding),
    }
}

/// Whether stored binding bytes name the kind `none`. Bindings are written as
/// canonical JSON with `kind` first.
pub fn binding_bytes_pull_only(bytes: &[u8]) -> bool {
    bytes.starts_with(br#"{"kind":"none","#)
}

/// The `binding_kind` of a `create` or `reset` built from 0.3 input that names no
/// kind: a 0.3 `member.spawn` or `member.approve`, a plan `create` entry without
/// `binding_kind`, the extension's intents, and a 0.3 `driver.attach`. 0.3 has only
/// Paseo bindings (`{kind: "paseo", agent_id}`, Lead #119 Q1), so this is a fact
/// about 0.3 input, not a default: no other place in the kernel names `paseo` as a
/// kind. H1-7 removes it with the rest of the 0.3 input; a 0.4 create entry and a
/// 0.4 `member.spawn` without a kind get `invalid_params` (SPEC §15.8, Lead #201).
pub fn kind_from_0_3_input() -> BindingKind {
    BindingKind::paseo()
}

/// Why a session ended without a new bind (SPEC §15.4 "A session ends").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionEndReason {
    /// `session.end` `archived`, or the `done` of the `archive` intent that names it.
    Archived,
    /// `session.end` `exited`.
    Exited,
    /// `session.end` `lost`.
    Lost,
    /// `driver.detach` with `end_sessions: true`.
    Detached,
    /// The revocation of the driver principal that owned it (SPEC §15.4).
    Revoked,
    /// The member's termination or its removal from the policy (Lead #224 B2): the
    /// session's member is gone, so no later member with its ID inherits it.
    Terminated,
    /// The Swarm changed its authority, and the change did not bind the session
    /// (SPEC §14.9, §15.4). It is stored and logged only, never on the wire.
    AuthorityChanged,
}

impl SessionEndReason {
    pub const ALL: [SessionEndReason; 7] = [
        SessionEndReason::Archived,
        SessionEndReason::Exited,
        SessionEndReason::Lost,
        SessionEndReason::Detached,
        SessionEndReason::Revoked,
        SessionEndReason::Terminated,
        SessionEndReason::AuthorityChanged,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            SessionEndReason::Archived => "archived",
            SessionEndReason::Exited => "exited",
            SessionEndReason::Lost => "lost",
            SessionEndReason::Detached => "detached",
            SessionEndReason::Revoked => "revoked",
            SessionEndReason::Terminated => "terminated",
            SessionEndReason::AuthorityChanged => "authority_changed",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == text)
    }
}

impl std::fmt::Display for SessionEndReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Who owns a session (SPEC §15.4 "Ownership"): the driver principal that bound it,
/// or the operator that opened a pull-only session. An operator owns exactly the
/// pull-only sessions (`binding_kind` `none`, Lead #330 Q4): [`Self::fits`] holds
/// for every stored session. Driver ownership checks match only
/// [`SessionOwner::Driver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionOwner {
    Driver(DriverId),
    Operator(OperatorId),
}

impl SessionOwner {
    pub fn driver(&self) -> Option<DriverId> {
        match self {
            SessionOwner::Driver(d) => Some(*d),
            SessionOwner::Operator(_) => None,
        }
    }

    /// Whether `driver` owns the session.
    pub fn is_driver(&self, driver: DriverId) -> bool {
        self.driver() == Some(driver)
    }

    pub fn principal(&self) -> crate::traits::PrincipalRef {
        match self {
            SessionOwner::Driver(d) => crate::traits::PrincipalRef::Driver(*d),
            SessionOwner::Operator(o) => crate::traits::PrincipalRef::Operator(*o),
        }
    }

    /// The invariant: an operator owner implies kind `none`, and kind `none`
    /// implies an operator owner.
    pub fn fits(&self, binding: &Binding) -> bool {
        matches!(self, SessionOwner::Operator(_)) == binding.is_pull_only()
    }

    /// Parses a stored owner (`drv_…` or `op_…`).
    pub fn parse(text: &str) -> Option<Self> {
        if let Ok(d) = text.parse::<DriverId>() {
            return Some(SessionOwner::Driver(d));
        }
        text.parse::<OperatorId>().ok().map(SessionOwner::Operator)
    }
}

impl std::fmt::Display for SessionOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionOwner::Driver(id) => id.fmt(f),
            SessionOwner::Operator(id) => id.fmt(f),
        }
    }
}

/// Where an intent may have acted (SPEC §15.8).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EffectDomain {
    pub principal: DriverId,
    pub kind: BindingKind,
}

/// Where a harness can recognise a repeated handoff (SPEC §15.9).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DedupDomain {
    pub principal: DriverId,
    pub kind: BindingKind,
    pub handle: Handle,
}

impl DedupDomain {
    /// The domain a lease to a session would record. A pull-only session, or one an
    /// operator owns, has none: nothing ever leases it.
    pub fn of_session(owner: &SessionOwner, binding: &Binding) -> Option<Self> {
        match owner {
            SessionOwner::Driver(principal) if !binding.is_pull_only() => Some(Self {
                principal: *principal,
                kind: binding.kind.clone(),
                handle: binding.handle.clone(),
            }),
            _ => None,
        }
    }
}

// ----------------------------------------------------------------- deliveries

/// The exact recipient session (and epoch) a delivery lease was issued for (SPEC
/// §15.4 "Who may give evidence", Lead #224 B1). Occupancy that the lease's late
/// evidence implies belongs to this session only, never to a replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LeaseSession {
    pub session_id: SessionId,
    pub epoch: u64,
}

/// What a delivery records about its deduplication domain (SPEC §15.9).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryDomain {
    /// The domain of the lease that may have handed it off; set by every lease.
    pub domain: Option<DedupDomain>,
    /// The recipient session that lease was issued for; set with `domain`. `None`
    /// for a lease recorded before the kernel kept it: no occupancy follows from it.
    pub session: Option<LeaseSession>,
    /// Permanent: the delivery was found outside its domain while bound.
    pub stranded: bool,
}

/// Whether a delivery in `status` may have been handed off, so it is bound to its
/// domain: `dispatching`, `uncertain`, or `queued` with `outcome_unknown`.
pub fn delivery_bound(status: DeliveryStatus) -> bool {
    match status.state {
        DeliveryState::Dispatching | DeliveryState::Uncertain => true,
        DeliveryState::Queued => status.outcome_unknown,
        _ => false,
    }
}

/// The result of the §15.9 domain check for one delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainCheck {
    /// Nothing to change.
    Keep,
    /// No longer bound: the recorded domain no longer matters, and the next lease
    /// records a new one.
    Release,
    /// Bound and outside its domain: strand it (`uncertain` / `owner_changed`, the
    /// permanent mark, `outcome_unknown` kept).
    Strand,
}

/// The check of SPEC §15.9 "Stranded", run for a delivery in `status` when the
/// recipient's current session changes and after every non-terminal exit from
/// `dispatching`. `current` is the domain of the recipient's current session (`None`
/// without one, or for a pull-only session).
///
/// A `dispatching` delivery is never stranded while its lease is open: the check runs
/// again when the lease ends. A bound delivery without a recorded domain cannot be
/// shown to be in any domain, so it is stranded (refuse when uncertain).
pub fn check_domain(
    status: DeliveryStatus,
    record: &DeliveryDomain,
    current: Option<&DedupDomain>,
) -> DomainCheck {
    if status.state.is_terminal() || record.stranded {
        return DomainCheck::Keep;
    }
    if status.state == DeliveryState::Dispatching {
        return DomainCheck::Keep;
    }
    if !delivery_bound(status) {
        return if record.domain.is_some() {
            DomainCheck::Release
        } else {
            DomainCheck::Keep
        };
    }
    match (&record.domain, current) {
        (Some(domain), Some(current)) if domain == current => DomainCheck::Keep,
        _ => DomainCheck::Strand,
    }
}

/// Whether a `queued` delivery may be leased to a session whose domain is `target`
/// (SPEC §15.9): never when stranded; when bound, only in its own domain.
pub fn may_lease_delivery(
    status: DeliveryStatus,
    record: &DeliveryDomain,
    target: &DedupDomain,
) -> bool {
    if status.state != DeliveryState::Queued || record.stranded {
        return false;
    }
    !delivery_bound(status) || record.domain.as_ref() == Some(target)
}

/// Whether `delivery.resolve` `requeue` is allowed (SPEC §15.9 "No cross-domain
/// requeue"): not stranded, and the recipient's current session is in the delivery's
/// recorded domain. Otherwise `conflict` / `owner_changed`.
pub fn may_requeue(record: &DeliveryDomain, current: Option<&DedupDomain>) -> bool {
    !record.stranded && record.domain.is_some() && record.domain.as_ref() == current
}

/// Whether a stranded delivery is past its deadline and must be settled as `expired`
/// (with `outcome_unknown` kept) before the request acts on it (SPEC §15.9 "Expiry
/// first").
pub fn stranded_expiry_due(
    status: DeliveryStatus,
    record: &DeliveryDomain,
    expires_at: WallMs,
    now: WallMs,
) -> bool {
    record.stranded && status.state == DeliveryState::Uncertain && now >= expires_at
}

/// Whether evidence or a late report from `principal` may settle a delivery (SPEC
/// §15.4 "Who may give evidence"): only from the principal of its recorded domain,
/// only for an open lease (`lease_open` as §7.1 keeps it), and only from an
/// attachment that declares the domain's kind (Lead #141 item 1). `declared` is the
/// caller's attachment's kinds on a `kernel` Swarm, `None` where no attachment
/// applies (a `native` Swarm's 0.2/0.3 leases).
pub fn may_give_delivery_evidence(
    record: &DeliveryDomain,
    lease_open: bool,
    principal: &DriverId,
    declared: Option<&[BindingKind]>,
) -> bool {
    lease_open
        && record.domain.as_ref().is_some_and(|d| {
            &d.principal == principal && declared.is_none_or(|kinds| kinds.contains(&d.kind))
        })
}

// -------------------------------------------------------------------- intents

/// Whether an intent may have run (SPEC §14.7): `dispatching`, `uncertain`, or
/// `pending` with `outcome_unknown`. Such an intent is pinned to its effect domain.
pub fn intent_may_have_run(state: IntentState, outcome_unknown: bool) -> bool {
    match state {
        IntentState::Dispatching | IntentState::Uncertain => true,
        IntentState::Pending => outcome_unknown,
        _ => false,
    }
}

/// Whether an attachment of `principal` that declares `declared` kinds may lease,
/// report on or give evidence for an intent of `kind` pinned to `pin` (SPEC §15.8).
/// The attachment must declare the intent's kind; a pinned intent stays with its
/// principal and kind.
///
/// An intent that may have run without a recorded pin (issued before the store kept
/// pins) is pinned to an unknown domain: no attachment may act on it, so it ends only
/// by `abandon` or expiry (refuse when uncertain).
pub fn may_act_on_intent(
    may_have_run: bool,
    pin: Option<&EffectDomain>,
    kind: &BindingKind,
    principal: &DriverId,
    declared: &[BindingKind],
) -> bool {
    if !declared.contains(kind) {
        return false;
    }
    match pin {
        Some(p) => &p.principal == principal && &p.kind == kind,
        None => !may_have_run,
    }
}

/// Whether `intent.resolve abandon` accepts an intent in `state` (SPEC §15.8): every
/// non-terminal one, pinned or not, leased or not.
pub fn may_abandon_intent(state: IntentState) -> bool {
    !state.is_terminal()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delivery::DeliveryState as S;

    fn driver(n: u8) -> DriverId {
        DriverId::from_u128(u128::from(n))
    }

    fn kind(k: &str) -> BindingKind {
        BindingKind::parse(k).unwrap()
    }

    fn dom(principal: u8, kind: &str, handle: &str) -> DedupDomain {
        DedupDomain {
            principal: driver(principal),
            kind: BindingKind::parse(kind).unwrap(),
            handle: Handle::parse(handle).unwrap(),
        }
    }

    fn st(state: DeliveryState, unknown: bool) -> DeliveryStatus {
        DeliveryStatus::new(state, unknown)
    }

    fn bound_to(d: &DedupDomain) -> DeliveryDomain {
        DeliveryDomain {
            domain: Some(d.clone()),
            session: None,
            stranded: false,
        }
    }

    #[test]
    fn a_pull_only_or_operator_session_has_no_dedup_domain() {
        let session = SessionId::from_u128(7);
        let pull = Binding::pull_only(&session).unwrap();
        assert!(pull.is_pull_only());
        assert_eq!(pull.handle.as_str(), session.to_string());
        let op = SessionOwner::Operator(OperatorId::from_u128(1));
        let drv = SessionOwner::Driver(driver(1));
        let real = Binding {
            kind: BindingKind::parse("codex-app-server").unwrap(),
            handle: Handle::parse("thread-1").unwrap(),
        };
        assert_eq!(DedupDomain::of_session(&op, &real), None);
        assert_eq!(DedupDomain::of_session(&drv, &pull), None);
        assert_eq!(
            DedupDomain::of_session(&drv, &real),
            Some(dom(1, "codex-app-server", "thread-1"))
        );
    }

    #[test]
    fn a_0_3_binding_reads_as_kind_paseo() {
        let b = Binding::paseo("agent-42").unwrap();
        assert_eq!(b.kind.as_str(), "paseo");
        assert_eq!(b.handle.as_str(), "agent-42");
    }

    #[test]
    fn bound_means_may_have_been_handed_off() {
        assert!(delivery_bound(st(S::Dispatching, false)));
        assert!(delivery_bound(st(S::Uncertain, true)));
        assert!(delivery_bound(st(S::Queued, true)));
        assert!(!delivery_bound(st(S::Queued, false)));
        for s in [S::Admitted, S::HandedOff, S::Failed, S::Expired] {
            assert!(!delivery_bound(st(s, true)), "{s}");
        }
    }

    #[test]
    fn the_same_principal_kind_and_handle_keep_the_domain() {
        let d = dom(1, "paseo", "a");
        assert_eq!(
            check_domain(
                st(S::Queued, true),
                &bound_to(&d),
                Some(&dom(1, "paseo", "a"))
            ),
            DomainCheck::Keep
        );
    }

    #[test]
    fn any_difference_or_no_session_strands_a_bound_delivery() {
        let d = dom(1, "paseo", "a");
        for current in [
            Some(dom(2, "paseo", "a")),
            Some(dom(1, "opencode", "a")),
            Some(dom(1, "paseo", "b")),
            None,
        ] {
            for status in [st(S::Queued, true), st(S::Uncertain, true)] {
                assert_eq!(
                    check_domain(status, &bound_to(&d), current.as_ref()),
                    DomainCheck::Strand,
                    "{status:?} {current:?}"
                );
            }
        }
    }

    #[test]
    fn an_open_lease_is_checked_when_it_ends_not_before() {
        let d = dom(1, "paseo", "a");
        assert_eq!(
            check_domain(st(S::Dispatching, false), &bound_to(&d), None),
            DomainCheck::Keep
        );
    }

    #[test]
    fn proven_no_effect_releases_the_domain() {
        let d = dom(1, "paseo", "a");
        assert_eq!(
            check_domain(st(S::Queued, false), &bound_to(&d), None),
            DomainCheck::Release
        );
        assert_eq!(
            check_domain(st(S::Queued, false), &DeliveryDomain::default(), None),
            DomainCheck::Keep
        );
    }

    #[test]
    fn stranding_is_permanent_and_terminal_rows_never_change() {
        let d = dom(1, "paseo", "a");
        let stranded = DeliveryDomain {
            domain: Some(d.clone()),
            session: None,
            stranded: true,
        };
        assert_eq!(
            check_domain(st(S::Uncertain, true), &stranded, Some(&d)),
            DomainCheck::Keep
        );
        for s in [S::HandedOff, S::Failed, S::Expired] {
            assert_eq!(
                check_domain(st(s, true), &bound_to(&d), None),
                DomainCheck::Keep
            );
        }
    }

    #[test]
    fn a_bound_delivery_without_a_recorded_domain_is_stranded() {
        assert_eq!(
            check_domain(
                st(S::Queued, true),
                &DeliveryDomain::default(),
                Some(&dom(1, "paseo", "a"))
            ),
            DomainCheck::Strand
        );
    }

    #[test]
    fn leasing_follows_the_domain() {
        let d = dom(1, "paseo", "a");
        let other = dom(2, "paseo", "a");
        // Unbound: any domain.
        assert!(may_lease_delivery(
            st(S::Queued, false),
            &DeliveryDomain::default(),
            &other
        ));
        assert!(may_lease_delivery(
            st(S::Queued, false),
            &bound_to(&d),
            &other
        ));
        // Bound: only its own.
        assert!(may_lease_delivery(st(S::Queued, true), &bound_to(&d), &d));
        assert!(!may_lease_delivery(
            st(S::Queued, true),
            &bound_to(&d),
            &other
        ));
        // Stranded or not queued: never.
        let stranded = DeliveryDomain {
            domain: Some(d.clone()),
            session: None,
            stranded: true,
        };
        assert!(!may_lease_delivery(st(S::Queued, false), &stranded, &d));
        assert!(!may_lease_delivery(
            st(S::Uncertain, true),
            &bound_to(&d),
            &d
        ));
    }

    #[test]
    fn requeue_only_in_domain_and_never_when_stranded() {
        let d = dom(1, "paseo", "a");
        assert!(may_requeue(&bound_to(&d), Some(&d)));
        assert!(!may_requeue(&bound_to(&d), Some(&dom(2, "paseo", "a"))));
        assert!(!may_requeue(&bound_to(&d), None));
        assert!(!may_requeue(&DeliveryDomain::default(), None));
        let stranded = DeliveryDomain {
            domain: Some(d.clone()),
            session: None,
            stranded: true,
        };
        assert!(!may_requeue(&stranded, Some(&d)));
    }

    #[test]
    fn only_stranded_uncertain_rows_expire_at_the_deadline() {
        let d = dom(1, "paseo", "a");
        let stranded = DeliveryDomain {
            domain: Some(d.clone()),
            session: None,
            stranded: true,
        };
        let at = WallMs(1_000);
        assert!(stranded_expiry_due(
            st(S::Uncertain, true),
            &stranded,
            at,
            WallMs(1_000)
        ));
        assert!(!stranded_expiry_due(
            st(S::Uncertain, true),
            &stranded,
            at,
            WallMs(999)
        ));
        assert!(!stranded_expiry_due(
            st(S::Uncertain, true),
            &bound_to(&d),
            at,
            WallMs(5_000)
        ));
        assert!(!stranded_expiry_due(
            st(S::Dispatching, false),
            &stranded,
            at,
            WallMs(5_000)
        ));
    }

    #[test]
    fn evidence_needs_the_domain_principal_and_an_open_lease() {
        let d = dom(1, "paseo", "a");
        assert!(may_give_delivery_evidence(
            &bound_to(&d),
            true,
            &driver(1),
            None
        ));
        assert!(!may_give_delivery_evidence(
            &bound_to(&d),
            false,
            &driver(1),
            None
        ));
        assert!(!may_give_delivery_evidence(
            &bound_to(&d),
            true,
            &driver(2),
            None
        ));
        let stranded = DeliveryDomain {
            domain: Some(d.clone()),
            session: None,
            stranded: true,
        };
        // Stranded from `queued`: the lease closed, so the domain's own principal
        // cannot settle it either.
        assert!(!may_give_delivery_evidence(
            &stranded,
            false,
            &driver(1),
            None
        ));
        assert!(may_give_delivery_evidence(
            &stranded,
            true,
            &driver(1),
            None
        ));
        // An attachment of the principal that does not declare the domain's kind
        // gives no evidence; one that declares it does.
        let paseo = [kind("paseo")];
        let other = [kind("acme.chat")];
        assert!(may_give_delivery_evidence(
            &bound_to(&d),
            true,
            &driver(1),
            Some(&paseo)
        ));
        assert!(!may_give_delivery_evidence(
            &bound_to(&d),
            true,
            &driver(1),
            Some(&other)
        ));
        assert!(!may_give_delivery_evidence(
            &bound_to(&d),
            true,
            &driver(1),
            Some(&[])
        ));
    }

    #[test]
    fn may_have_run_pins_intents() {
        use IntentState as I;
        assert!(intent_may_have_run(I::Dispatching, false));
        assert!(intent_may_have_run(I::Uncertain, false));
        assert!(intent_may_have_run(I::Pending, true));
        assert!(!intent_may_have_run(I::Pending, false));
        for s in [I::Done, I::Failed, I::Cancelled] {
            assert!(!intent_may_have_run(s, true));
        }
    }

    #[test]
    fn a_pinned_intent_stays_with_its_principal_and_kind() {
        let paseo = BindingKind::paseo();
        let codex = BindingKind::parse("codex-app-server").unwrap();
        let pin = EffectDomain {
            principal: driver(1),
            kind: paseo.clone(),
        };
        let both = [paseo.clone(), codex.clone()];
        assert!(may_act_on_intent(
            true,
            Some(&pin),
            &paseo,
            &driver(1),
            &both
        ));
        assert!(!may_act_on_intent(
            true,
            Some(&pin),
            &paseo,
            &driver(2),
            &both
        ));
        // The owner without the kind declared waits.
        assert!(!may_act_on_intent(
            true,
            Some(&pin),
            &paseo,
            &driver(1),
            std::slice::from_ref(&codex)
        ));
        // Unpinned: any attachment that declares the kind.
        assert!(may_act_on_intent(false, None, &paseo, &driver(2), &both));
        assert!(!may_act_on_intent(
            false,
            None,
            &paseo,
            &driver(2),
            std::slice::from_ref(&codex)
        ));
        // May have run without a recorded pin (a pre-V14 intent): nobody acts.
        assert!(!may_act_on_intent(true, None, &paseo, &driver(1), &both));
    }

    #[test]
    fn abandon_accepts_every_non_terminal_intent() {
        use IntentState as I;
        for s in [I::Pending, I::Dispatching, I::Uncertain] {
            assert!(may_abandon_intent(s));
        }
        for s in [I::Done, I::Failed, I::Cancelled] {
            assert!(!may_abandon_intent(s));
        }
    }
}
