//! Operator passphrases and grants (SPEC §12.4): the records the `swarm-kernel` CLI
//! writes and `serve` reads, the grant validity rules, the gated-method table and the
//! backoff schedule. Hashing and terminal input live in the binary; this
//! module holds no secret.

use std::fmt;

use crate::authority::{AuthMethod, AuthorityRecord};
use crate::ext_paseo;
use crate::ids::{
    Epoch, KernelInstanceId, MemberId, NodeId, OperationId, OperatorId, SessionId, SwarmId,
};
use crate::traits::{AuditEvent, RandomError, RandomSource, StoreError, WallMs};

/// The longest grant lifetime, whatever wrote the row (SPEC §12.4).
pub const MAX_GRANT_TTL_MS: u64 = 900_000;
/// `operator approve --ttl-seconds` default.
pub const DEFAULT_GRANT_TTL_MS: u64 = 300_000;
/// Consecutive failures without delay.
pub const FREE_ATTEMPTS: u32 = 3;
/// The backoff cap (Lead ruling 7).
pub const MAX_BACKOFF_MS: u64 = 60_000;
/// The record format of a stored passphrase.
pub const PASSPHRASE_FORMAT: u32 = 1;

/// `grt_` followed by 64 hex characters of 256 random bits. Not a bearer secret:
/// nothing presents it to the kernel, which matches grants by request digest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantId([u8; 32]);

impl GrantId {
    pub const PREFIX: &'static str = "grt_";

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn generate(random: &dyn RandomSource) -> Result<Self, RandomError> {
        let mut bytes = [0u8; 32];
        random.fill(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Lower-case hex only, exactly 64 characters.
    pub fn parse(text: &str) -> Option<Self> {
        let body = text.strip_prefix(Self::PREFIX)?.as_bytes();
        if body.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        let (pairs, _) = body.as_chunks::<2>();
        for (byte, &[hi, lo]) in out.iter_mut().zip(pairs) {
            *byte = hex_value(hi)?
                .checked_mul(16)?
                .checked_add(hex_value(lo)?)?;
        }
        Some(Self(out))
    }
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => c.checked_sub(b'0'),
        b'a'..=b'f' => c.checked_sub(b'a')?.checked_add(10),
        _ => None,
    }
}

impl fmt::Display for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(Self::PREFIX)?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// What a grant covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GrantKind {
    /// One request, by digest; consumed before it executes.
    Operation,
    /// The read set for one Swarm; multi-use until expiry.
    Read,
}

impl GrantKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            GrantKind::Operation => "operation",
            GrantKind::Read => "read",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [GrantKind::Operation, GrantKind::Read]
            .into_iter()
            .find(|k| k.as_str() == text)
    }
}

/// A stored grant (SPEC §12.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub grant_id: GrantId,
    pub principal: OperatorId,
    pub node: NodeId,
    pub instance: KernelInstanceId,
    pub kind: GrantKind,
    /// The gated method (`operation`) or the read method the human approved (`read`).
    pub method: String,
    /// `None` only for an operation that names no Swarm (`paseo.swarm.register`).
    pub swarm: Option<SwarmId>,
    pub operation_id: Option<OperationId>,
    pub request_digest: Option<[u8; 32]>,
    /// `operation` only, and always there: the digest of the ledger facts that the human
    /// was shown and that the request does not fix.
    pub facts_digest: Option<[u8; 32]>,
    pub issued_at: WallMs,
    pub expires_at: WallMs,
    pub consumed_at: Option<WallMs>,
}

impl Grant {
    /// Whether the grant may authorize a request now, on this node and instance.
    /// Future-issued, over-long, expired, consumed and foreign grants are not
    /// (SPEC §12.4); the caller answers all of them the same way.
    pub fn usable(&self, now: WallMs, node: NodeId, instance: KernelInstanceId) -> bool {
        let lifetime_ok = self
            .expires_at
            .0
            .checked_sub(self.issued_at.0)
            .is_some_and(|d| d <= MAX_GRANT_TTL_MS);
        self.consumed_at.is_none()
            && self.node == node
            && self.instance == instance
            && lifetime_ok
            && now.0 >= self.issued_at.0
            && now.0 < self.expires_at.0
    }
}

/// A stored passphrase: Argon2id PHC strings only (never the secret).
#[derive(Clone, PartialEq, Eq)]
pub struct PassphraseRecord {
    pub principal: OperatorId,
    pub phc: String,
    pub recovery_phc: String,
    pub format: u32,
    pub set_at: WallMs,
    pub changed_at: WallMs,
}

impl fmt::Debug for PassphraseRecord {
    /// Hashes stay out of debug output too.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassphraseRecord")
            .field("principal", &self.principal)
            .field("format", &self.format)
            .field("set_at", &self.set_at)
            .field("changed_at", &self.changed_at)
            .finish_non_exhaustive()
    }
}

/// The attempts at the passphrase and the recovery code of one operator (SPEC §12.4
/// "Backoff").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attempts {
    /// The attempts that were booked after the last one that was right.
    pub failures: u32,
    /// How many attempts were ever booked: the number of the last one. It never goes down.
    pub booked: u64,
    /// When the last one was booked.
    pub last: Option<WallMs>,
}

/// What [`OperatorStore::book_attempt`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Booking {
    /// The count with this attempt in it as a failure, and the hash that the operator had in
    /// that transaction. The secret may be compared with this hash and with no other: one that
    /// is read later can be of a new passphrase, for which nothing was booked. None if the
    /// hash cannot be read.
    Booked(Attempts, Option<StoredHash>),
    /// Nothing was booked: another attempt is possible in this many milliseconds.
    Wait(u64),
    /// The operator has no passphrase: there is nothing to count and nothing to compare with,
    /// also when it gets a passphrase right after.
    Nothing,
}

/// The two secrets of an operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Secret {
    Passphrase,
    Recovery,
}

/// A stored hash of a secret. It stays out of debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredHash(pub String);

impl fmt::Debug for StoredHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredHash")
    }
}

/// The operator's approval: the stored hash that a typed secret matched. Everything that a
/// secret allows asks for it, and is only done while the operator still has this hash: a new
/// passphrase ends the commands that wait with the old one.
///
/// It is of one act: every act takes it by value, and it is not `Clone`. So a second act needs
/// the secret once more.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub operator: OperatorId,
    pub secret: Secret,
    pub hash: StoredHash,
}

/// The delay after failure number `failures`: none for the first 3, then
/// min(2^(n−3) s, 60 s).
fn delay_after(failures: u32) -> Option<u64> {
    let over = failures
        .checked_sub(FREE_ATTEMPTS)
        .filter(|over| *over > 0)?;
    Some(
        1u64.checked_shl(over)
            .and_then(|s| s.checked_mul(1000))
            .map_or(MAX_BACKOFF_MS, |d| d.min(MAX_BACKOFF_MS)),
    )
}

impl Attempts {
    /// No failure without an attempt, and no attempt without a time.
    pub fn is_consistent(&self) -> bool {
        u64::from(self.failures) <= self.booked && (self.booked > 0) == self.last.is_some()
    }

    /// When another attempt is possible, if the last ones cause a delay.
    pub fn next_attempt_at(&self) -> Option<WallMs> {
        let delay = delay_after(self.failures)?;
        self.last.map(|at| WallMs(at.0.saturating_add(delay)))
    }

    /// The time left before another attempt, if any. None when the clock went back behind the
    /// last one: [`Self::book`] deals with that.
    pub fn wait(&self, now: WallMs) -> Option<u64> {
        if self.last.is_some_and(|at| now.0 < at.0) {
            return None;
        }
        self.next_attempt_at()
            .and_then(|at| at.0.checked_sub(now.0))
            .filter(|ms| *ms > 0)
    }

    /// Books an attempt at `now`, which counts as a failure until it is known to be right, or
    /// says how many milliseconds to wait. After the clock went back, the whole delay counts from `now`:
    /// no attempt is free, and nobody waits until the old time comes again.
    pub fn book(&mut self, now: WallMs) -> Result<Attempts, u64> {
        if let (Some(at), Some(delay)) = (self.last, delay_after(self.failures))
            && now.0 < at.0
        {
            self.last = Some(now);
            return Err(delay);
        }
        if let Some(ms) = self.wait(now) {
            return Err(ms);
        }
        self.failures = self.failures.saturating_add(1);
        self.booked = self.booked.saturating_add(1);
        self.last = Some(now);
        Ok(*self)
    }

    /// The count once the attempt with the number `right` was right: it and all before it no
    /// longer count, the ones after it do. Another one that was right can have taken more
    /// away already, so the count never rises here.
    pub fn after_success(&self, right: u64) -> Attempts {
        let later = u32::try_from(self.booked.saturating_sub(right)).unwrap_or(u32::MAX);
        Attempts {
            failures: self.failures.min(later),
            ..*self
        }
    }

    /// The audit event of the attempt that was just booked.
    pub fn booked_by(&self, operator: &OperatorId, command: &str) -> AuditEvent {
        AuditEvent {
            kind: "operator.passphrase.attempt",
            detail: format!(
                "principal_id {operator} command {command} attempt {} failures {}",
                self.booked, self.failures
            ),
        }
    }
}

/// The kind of grant a gated method needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateKind {
    Operation,
    Read,
}

/// The methods §12.4 gates, with their grant kind.
pub fn gate_kind(method: &str) -> Option<GateKind> {
    match method {
        "policy.commit"
        | "delivery.resolve"
        | "member.approve"
        | "intent.resolve"
        | "swarm.create"
        | "session.open"
        | "session.credential.issue" => Some(GateKind::Operation),
        other => ext_paseo::gate_kind(other),
    }
}

/// Whether a request of `method` by an operator needs a grant (the §12.4 table).
/// `authority` is the named Swarm's record (`None` when the method names none);
/// `has_passphrase` is whether the calling operator has one.
pub fn needs_grant(
    method: &str,
    authority: Option<&AuthorityRecord>,
    has_passphrase: bool,
) -> bool {
    if gate_kind(method).is_none() {
        return false;
    }
    // Every switch, in both directions, by every operator (ATK-036); and every
    // creation, gated as `policy.commit` on a `kernel` Swarm through a pre-creation
    // grant (SPEC §15.5).
    if method == "swarm.create" || ext_paseo::switches(method) {
        return true;
    }
    // A new impersonation power: every operator call, with or without a
    // passphrase, whatever the Swarm (SPEC §15.3 check 4, §15.4 `session.open`).
    if matches!(method, "session.credential.issue" | "session.open") {
        return true;
    }
    let switched = authority.is_some_and(|a| a.is_kernel() || a.is_managed_native());
    let always = matches!(
        method,
        "policy.commit" | "delivery.resolve" | "member.approve" | "intent.resolve"
    ) || ext_paseo::changes_placement(method);
    match authority {
        // Every operator, with or without a passphrase.
        Some(a) if a.is_kernel() => always,
        _ if switched && always => true,
        // Never-switched `native` (and the shadow methods of a managed one, and the
        // registration of one): only operators that have a passphrase.
        _ => has_passphrase,
    }
}

/// How a gated request was authorized, recorded on its committed operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Auth {
    pub method: AuthMethod,
    pub grant: Option<GrantId>,
}

impl Auth {
    /// What the audit event of a gated operation says of it, after its own text (SPEC
    /// §12.4 "Recording"). Nothing when no operator authorized the change.
    pub fn note(auth: Option<&Self>) -> String {
        auth.map_or_else(String::new, |a| {
            let grant = a.grant.map_or_else(|| "-".to_owned(), |g| g.to_string());
            format!(" auth_method {} grant {grant}", a.method.as_str())
        })
    }
}

/// What `OperatorStore::accept_sessions` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Acceptance {
    /// Nothing: the sessions of these members are not the ones that were seen any more.
    Changed(Vec<MemberId>),
    /// All of them. So many others of the Swarm are suspended now.
    Done { still_suspended: u64 },
}

/// A suspended session as a human saw it (`session accept`, SPEC §12.2). A later rotation, or
/// another session of the member, makes it a different one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenSession {
    pub member: MemberId,
    pub session: SessionId,
    pub epoch: Epoch,
    /// The number of the rotation that suspended it.
    pub suspended: u64,
}

impl SeenSession {
    /// The audit event of its acceptance.
    pub fn accepted_by(&self, operator: &OperatorId) -> AuditEvent {
        AuditEvent {
            kind: "session.accepted",
            detail: format!(
                "session {} member {} epoch {} suspension {} by {operator}",
                self.session,
                self.member,
                self.epoch.get(),
                self.suspended
            ),
        }
    }
}

/// The outcome of withdrawing an approval whose receipt could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantWithdrawal {
    Withdrawn,
    Used,
    Missing,
}

/// Operator passphrases, the attempt counter and grants. Each write is one
/// transaction with its audit event; nothing here is reachable from the wire except
/// the grant lookups and consumption of the kernel's gate.
pub trait OperatorStore {
    fn has_passphrase(&self, operator: &OperatorId) -> Result<bool, StoreError>;
    fn passphrase(&self, operator: &OperatorId) -> Result<Option<PassphraseRecord>, StoreError>;
    /// The attempts at the secrets of `operator`. None if it has no passphrase, also when its
    /// row is lost.
    fn attempts(&self, operator: &OperatorId) -> Result<Option<Attempts>, StoreError>;

    /// Stores the first passphrase. [`StoreError::Conflict`] if the operator has one,
    /// or is unknown, revoked or no longer at `expected_epoch`.
    fn set_passphrase(
        &mut self,
        record: PassphraseRecord,
        expected_epoch: u64,
        audit: AuditEvent,
    ) -> Result<(), StoreError>;
    /// Replaces the passphrase of the operator in `by` (and the recovery hash when given) and
    /// deletes its unconsumed grants: they were approved with the old one.
    fn replace_passphrase(
        &mut self,
        phc: String,
        recovery_phc: Option<String>,
        expected_epoch: u64,
        by: Verified,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError>;
    /// Counts an attempt as a failure before its secret is compared, or refuses it during
    /// the wait. Both are decided in one transaction, with the time read inside it, so that
    /// attempts at the same time count as if they came in a row (SPEC §12.4 "Backoff").
    /// Writes `operator.passphrase.attempt`. The answer has the hash of `secret` that this
    /// transaction read.
    fn book_attempt(
        &mut self,
        operator: &OperatorId,
        secret: Secret,
        command: &str,
        now: &dyn Fn() -> WallMs,
    ) -> Result<Booking, StoreError>;
    /// The attempt with the number `attempt` was right: [`Attempts::after_success`].
    /// [`StoreError::SecretChanged`] when the operator no longer has the hash in `by`.
    ///
    /// What an operator approves with a secret (a new passphrase, a grant, accepted sessions,
    /// an offline downgrade, an adoption) takes `by` too and compares it again in its own
    /// transaction, with the same error. A recovery code approves only a new passphrase: the
    /// other acts refuse it, also with this error.
    ///
    /// From then on it is this operator who acts, in place of [`Actor::LocalCli`]
    /// (SPEC §8 "Audit").
    ///
    /// [`Actor::LocalCli`]: crate::traits::Actor::LocalCli
    fn rely_on_secret(&mut self, attempt: u64, by: &Verified) -> Result<(), StoreError>;

    /// Inserts a grant and writes `operator.grant.issued`.
    /// [`StoreError::Conflict`] if the operator is revoked or no longer at
    /// `expected_epoch`.
    fn issue_grant(
        &mut self,
        grant: Grant,
        expected_epoch: u64,
        by: Verified,
        audit: AuditEvent,
    ) -> Result<(), StoreError>;
    /// Deletes an unused grant whose receipt could not be written.
    fn delete_grant(
        &mut self,
        grant: &GrantId,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<GrantWithdrawal, StoreError>;
    /// Deletes every grant not issued for `instance`; returns how many (`serve`
    /// start, with one `operator.grant.purged` event carrying the count, even 0).
    fn purge_grants(&mut self, instance: KernelInstanceId, at: WallMs) -> Result<u64, StoreError>;

    /// Unconsumed `operation` grants of `operator` for exactly `request_digest`.
    fn operation_grants(
        &self,
        operator: &OperatorId,
        request_digest: &[u8; 32],
    ) -> Result<Vec<Grant>, StoreError>;
    /// Unconsumed `read` grants of `operator` for `swarm`.
    fn read_grants(&self, operator: &OperatorId, swarm: &SwarmId)
    -> Result<Vec<Grant>, StoreError>;
    /// Marks the grant consumed in its own committed transaction, with
    /// `operator.grant.consumed`. [`StoreError::Conflict`] if it was consumed already.
    fn consume_grant(
        &mut self,
        grant: &GrantId,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError>;
    /// Ends the suspension of the sessions `seen` in `swarm`, all or none, and writes a
    /// `session.accepted` for each. [`StoreError::Conflict`] if the operator is
    /// revoked, no longer at `expected_epoch` or without the Swarm.
    fn accept_sessions(
        &mut self,
        operator: &OperatorId,
        expected_epoch: u64,
        by: Verified,
        swarm: &SwarmId,
        seen: &[SeenSession],
        at: WallMs,
    ) -> Result<Acceptance, StoreError>;
    /// Writes an audit event that changes no state (`operator.grant.outcome`).
    fn operator_audit(&mut self, audit: AuditEvent, at: WallMs) -> Result<(), StoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::Authority;
    use crate::ext_paseo::switch::NativeMode;

    #[test]
    fn grant_ids_round_trip_as_lower_hex() {
        let id = GrantId::from_bytes([0xab; 32]);
        let text = id.to_string();
        assert_eq!(text.len(), 4 + 64);
        assert_eq!(GrantId::parse(&text), Some(id));
        assert_eq!(GrantId::parse(&text.to_uppercase()), None);
        assert_eq!(GrantId::parse("grt_ab"), None);
        assert_eq!(GrantId::parse(&text.replace("grt_", "grx_")), None);
    }

    fn grant(issued: u64, expires: u64) -> Grant {
        Grant {
            grant_id: GrantId::from_bytes([1; 32]),
            principal: OperatorId::from_u128(1),
            node: NodeId::from_u128(2),
            instance: KernelInstanceId::from_u128(3),
            kind: GrantKind::Operation,
            method: "policy.commit".into(),
            swarm: Some(SwarmId::from_u128(4)),
            operation_id: None,
            request_digest: Some([0; 32]),
            facts_digest: Some([0; 32]),
            issued_at: WallMs(issued),
            expires_at: WallMs(expires),
            consumed_at: None,
        }
    }

    #[test]
    fn grants_are_usable_only_within_their_window_node_and_instance() {
        let (node, inst) = (NodeId::from_u128(2), KernelInstanceId::from_u128(3));
        let g = grant(1_000, 301_000);
        assert!(g.usable(WallMs(1_000), node, inst));
        assert!(g.usable(WallMs(300_999), node, inst));
        assert!(!g.usable(WallMs(301_000), node, inst), "expired");
        assert!(!g.usable(WallMs(999), node, inst), "issued in the future");
        assert!(!g.usable(WallMs(1_000), NodeId::from_u128(9), inst));
        assert!(!g.usable(WallMs(1_000), node, KernelInstanceId::from_u128(9)));
        assert!(!grant(0, MAX_GRANT_TTL_MS + 1).usable(WallMs(10), node, inst));
        assert!(grant(0, MAX_GRANT_TTL_MS).usable(WallMs(10), node, inst));
        assert!(!grant(10, 5).usable(WallMs(7), node, inst), "inverted");
        let mut c = grant(1_000, 301_000);
        c.consumed_at = Some(WallMs(1_500));
        assert!(!c.usable(WallMs(2_000), node, inst));
    }

    #[test]
    fn backoff_is_free_three_times_then_doubles_to_sixty_seconds() {
        let now = WallMs(1_000_000);
        // Each at the moment when the one before lets it.
        let (mut a, mut at) = (Attempts::default(), now);
        let mut delays = Vec::new();
        for n in 1..=12 {
            assert_eq!(a.book(at), Ok(a));
            assert_eq!((a.failures, a.last), (n, Some(at)));
            delays.push(a.wait(at));
            at = a.next_attempt_at().unwrap_or(at);
        }
        assert_eq!(
            delays,
            [
                None,
                None,
                None,
                Some(2_000),
                Some(4_000),
                Some(8_000),
                Some(16_000),
                Some(32_000),
                Some(60_000),
                Some(60_000),
                Some(60_000),
                Some(60_000)
            ]
        );
        let last = a.last.unwrap();
        for (later, wait) in [(0, Some(60_000)), (59_999, Some(1)), (60_000, None)] {
            let (at, mut b) = (WallMs(last.0 + later), a);
            assert_eq!(b.wait(at), wait);
            match wait {
                Some(ms) => assert_eq!((b.book(at), b), (Err(ms), a)),
                None => assert!(b.book(at).is_ok()),
            }
        }
        // Nothing overflows.
        let mut huge = Attempts {
            failures: u32::MAX,
            booked: u64::MAX,
            last: Some(WallMs(u64::MAX - 1)),
        };
        assert!(huge.is_consistent());
        assert_eq!(huge.wait(WallMs(u64::MAX)), None);
        assert_eq!(huge.book(WallMs(u64::MAX)), Ok(huge));
        assert_eq!(huge.after_success(u64::MAX).failures, 0);
    }

    /// The clock goes back behind the last attempt: the whole delay counts once from then on.
    #[test]
    fn a_clock_that_goes_back_gives_no_free_attempt_and_no_endless_wait() {
        let mut a = Attempts {
            failures: 4,
            booked: 4,
            last: Some(WallMs(1_000_000)),
        };
        assert_eq!(a.wait(WallMs(5_000)), None, "a prompt finds out");
        assert_eq!(a.book(WallMs(5_000)), Err(2_000));
        assert_eq!(a.wait(WallMs(6_999)), Some(1));
        assert_eq!(a.book(WallMs(6_999)), Err(1));
        assert!(matches!(a.book(WallMs(7_000)), Ok(b) if b.failures == 5));
    }

    /// Up to 7 attempts, each of them right or wrong, with the answers in any order: what
    /// counts at the end are the ones booked after the last right one, and no answer raises
    /// the count.
    #[test]
    fn what_was_booked_after_the_right_one_still_counts() {
        fn answer(a: Attempts, open: &[u64], end: u32) {
            if open.is_empty() {
                assert_eq!(a.failures, end);
                assert!(a.is_consistent());
            }
            for (i, right) in open.iter().enumerate() {
                let next = a.after_success(*right);
                assert!(next.failures <= a.failures);
                assert_eq!((next.booked, next.last), (a.booked, a.last));
                let rest: Vec<u64> = [&open[..i], &open[i + 1..]].concat();
                answer(next, &rest, end);
            }
        }
        for n in 1..=7u32 {
            let all = Attempts {
                failures: n,
                booked: u64::from(n),
                last: Some(WallMs(1)),
            };
            for right in 0..(1u32 << n) {
                let of: Vec<u64> = (1..=n)
                    .filter(|i| right & (1 << (i - 1)) != 0)
                    .map(u64::from)
                    .collect();
                let last = u32::try_from(of.last().copied().unwrap_or(0)).unwrap();
                answer(all, &of, n - last);
            }
        }
    }

    #[test]
    fn the_gating_table() {
        let swarm = SwarmId::from_u128(1);
        let native = AuthorityRecord::registered(swarm, WallMs(0), None);
        let mut managed = native.clone();
        managed.ext.native_mode = NativeMode::Shadow;
        managed.ext.mode_revision = 2;
        let mut kernel = native.clone();
        kernel.authority = Authority::Kernel;
        kernel.ext.mode_revision = 1;
        for (method, a, pass, want) in [
            ("policy.commit", Some(&kernel), false, true),
            ("delivery.resolve", Some(&managed), false, true),
            ("policy.commit", Some(&native), false, false),
            ("policy.commit", Some(&native), true, true),
            ("paseo.swarm.register", None, false, false),
            ("paseo.swarm.register", None, true, true),
            ("paseo.shadow.window.open", Some(&kernel), true, false),
            ("paseo.shadow.window.open", Some(&managed), false, false),
            ("paseo.shadow.window.open", Some(&managed), true, true),
            ("paseo.shadow.report", Some(&native), true, true),
            ("paseo.shadow.stages", Some(&native), false, false),
            ("message.list", Some(&kernel), true, false),
            ("driver.attach", Some(&kernel), true, false),
            // Remove and Stop All run with the token alone (§14.6).
            ("member.terminate", Some(&kernel), false, false),
            ("member.terminate", Some(&kernel), true, false),
            ("member.terminate", Some(&managed), true, false),
            ("member.approve", Some(&kernel), false, true),
        ] {
            assert_eq!(needs_grant(method, a, pass), want, "{method} {pass}");
        }
        assert_eq!(gate_kind("member.terminate"), None);
        assert_eq!(gate_kind("paseo.shadow.windows"), Some(GateKind::Read));
        assert_eq!(
            gate_kind("paseo.shadow.window.close"),
            Some(GateKind::Operation)
        );
    }
}
