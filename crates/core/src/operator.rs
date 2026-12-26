//! Operator passphrases and grants (SPEC §12.4): the records the `swarm-kernel` CLI
//! writes and `serve` reads, the grant validity rules, the gated-method table and the
//! kernel-wide backoff schedule. Hashing and terminal input live in the binary; this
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

/// The kernel-wide attempt counter (SPEC §12.4 backoff).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attempts {
    pub failures: u32,
    pub next_attempt_at: Option<WallMs>,
}

impl Attempts {
    /// Above the free failures there is always a time (SPEC §12.4).
    pub fn is_consistent(&self) -> bool {
        (self.failures > FREE_ATTEMPTS) == self.next_attempt_at.is_some()
    }

    /// The time left before another attempt, if any.
    pub fn wait(&self, now: WallMs) -> Option<u64> {
        self.next_attempt_at
            .and_then(|at| at.0.checked_sub(now.0))
            .filter(|ms| *ms > 0)
    }

    /// The counter after one more failure at `now`: free for the first 3, then
    /// min(2^(n−3) s, 60 s).
    pub fn after_failure(&self, now: WallMs) -> Attempts {
        let failures = self.failures.saturating_add(1);
        let next_attempt_at = failures.checked_sub(FREE_ATTEMPTS).and_then(|over| {
            (over > 0).then(|| {
                let delay = 1u64
                    .checked_shl(over)
                    .and_then(|s| s.checked_mul(1000))
                    .map_or(MAX_BACKOFF_MS, |d| d.min(MAX_BACKOFF_MS));
                WallMs(now.0.saturating_add(delay))
            })
        });
        Attempts {
            failures,
            next_attempt_at,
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

/// Operator passphrases, the attempt counter and grants. Each write is one
/// transaction with its audit event; nothing here is reachable from the wire except
/// the grant lookups and consumption of the kernel's gate.
pub trait OperatorStore {
    fn has_passphrase(&self, operator: &OperatorId) -> Result<bool, StoreError>;
    fn passphrase(&self, operator: &OperatorId) -> Result<Option<PassphraseRecord>, StoreError>;
    fn attempts(&self) -> Result<Attempts, StoreError>;

    /// Stores the first passphrase. [`StoreError::Conflict`] if the operator has one,
    /// or is unknown, revoked or no longer at `expected_epoch`.
    fn set_passphrase(
        &mut self,
        record: PassphraseRecord,
        expected_epoch: u64,
        audit: AuditEvent,
    ) -> Result<(), StoreError>;
    /// Replaces the passphrase (and the recovery hash when given), resets the
    /// counter and, when `drop_grants`, deletes the operator's unconsumed grants.
    #[allow(clippy::too_many_arguments)]
    fn replace_passphrase(
        &mut self,
        operator: &OperatorId,
        phc: String,
        recovery_phc: Option<String>,
        drop_grants: bool,
        expected_epoch: u64,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError>;
    /// Stores the counter after a failed verification, with its audit event.
    fn record_failure(
        &mut self,
        attempts: Attempts,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError>;

    /// Inserts a grant, resets the counter and writes `operator.grant.issued`.
    /// [`StoreError::Conflict`] if the operator is revoked or no longer at
    /// `expected_epoch`.
    fn issue_grant(
        &mut self,
        grant: Grant,
        expected_epoch: u64,
        audit: AuditEvent,
    ) -> Result<(), StoreError>;
    /// Deletes a grant whose receipt could not be written.
    fn delete_grant(
        &mut self,
        grant: &GrantId,
        audit: AuditEvent,
        at: WallMs,
    ) -> Result<(), StoreError>;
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
    /// Ends the suspension of the sessions `seen` in `swarm`, all or none, resets the counter
    /// and writes a `session.accepted` for each. [`StoreError::Conflict`] if the operator is
    /// revoked, no longer at `expected_epoch` or without the Swarm.
    fn accept_sessions(
        &mut self,
        operator: &OperatorId,
        expected_epoch: u64,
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
        let mut a = Attempts::default();
        let mut delays = Vec::new();
        for _ in 0..12 {
            a = a.after_failure(now);
            delays.push(a.next_attempt_at.map(|t| t.0 - now.0));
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
        assert_eq!(a.failures, 12);
        assert_eq!(a.wait(now), Some(60_000));
        assert_eq!(a.wait(WallMs(now.0 + 60_000)), None);
        let huge = Attempts {
            failures: u32::MAX,
            next_attempt_at: None,
        };
        assert_eq!(
            huge.after_failure(now).next_attempt_at,
            Some(WallMs(now.0 + 60_000))
        );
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
