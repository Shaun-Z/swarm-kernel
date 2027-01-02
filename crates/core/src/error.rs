//! The kernel error model (SPEC §6). Display strings are English, contain no secrets,
//! paths or message content, and are safe to put on the wire.

use std::fmt;

use crate::lineage::SpawnReason;
use crate::traits::WallMs;

/// Wire error codes, exactly the SPEC §6 table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ErrorCode {
    ProtocolError,
    UnsupportedVersion,
    Unauthenticated,
    UnsupportedCredential,
    Forbidden,
    NotFound,
    InvalidParams,
    Conflict,
    Busy,
    StaleLease,
    CorruptStore,
    Internal,
}

impl ErrorCode {
    pub const ALL: [ErrorCode; 12] = [
        ErrorCode::ProtocolError,
        ErrorCode::UnsupportedVersion,
        ErrorCode::Unauthenticated,
        ErrorCode::UnsupportedCredential,
        ErrorCode::Forbidden,
        ErrorCode::NotFound,
        ErrorCode::InvalidParams,
        ErrorCode::Conflict,
        ErrorCode::Busy,
        ErrorCode::StaleLease,
        ErrorCode::CorruptStore,
        ErrorCode::Internal,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::ProtocolError => "protocol_error",
            ErrorCode::UnsupportedVersion => "unsupported_version",
            ErrorCode::Unauthenticated => "unauthenticated",
            ErrorCode::UnsupportedCredential => "unsupported_credential",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::NotFound => "not_found",
            ErrorCode::InvalidParams => "invalid_params",
            ErrorCode::Conflict => "conflict",
            ErrorCode::Busy => "busy",
            ErrorCode::StaleLease => "stale_lease",
            ErrorCode::CorruptStore => "corrupt_store",
            ErrorCode::Internal => "internal",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|code| code.as_str() == text)
    }

    /// Codes after which the connection is closed.
    pub const fn closes_connection(self) -> bool {
        matches!(
            self,
            ErrorCode::ProtocolError | ErrorCode::Unauthenticated | ErrorCode::UnsupportedVersion
        )
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The closed `data.reason` values of the protocol (SPEC §14.13, `error.json`
/// `forbidden_data`, `conflict_data`, `invalid_params_data`). Each belongs to exactly
/// one code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    ApprovalRequired,
    NotLive,
    NotGranted,
    DelegationExceeds,
    InvalidChain,
    NotAncestor,
    ConfiguredTarget,
    /// Only with its reasons: [`KernelError::SpawnRefused`], never `Refused`.
    SpawnRefused,
    /// The Swarm is `native`, and this needs `kernel` (SPEC §14.2, §15.12).
    NotKernelAuthority,
    NotNative,
    TransitionInProgress,
    TransitionClosed,
    AlreadyInMode,
    RevisionMismatch,
    NotAttached,
    AttachmentRevoked,
    StaleWorker,
    EpochAdvanced,
    LaunchUnknown,
    AlreadyConsumed,
    MemberExists,
    MemberBusy,
    ProposalExists,
    ProposalClosed,
    DigestDiffers,
    ImportMismatch,
    ParentlessMember,
    SettlementIncomplete,
    DrainPending,
    IntentRequired,
    IntentStale,
    IntentClosed,
    BindRequired,
    ReplayKeyInUse,
    OperationConflict,
    DepthExceeded,
    AcceptDuplicateRequired,
    /// Only `swarm adopt` (SPEC §12.6): a live operator has the Swarm.
    OperatorLive,
    SelfTarget,
    GeneratedMemberInPolicy,
    PlanIncomplete,
    PlanInvalid,
    BindingUnknown,
    /// 0.4 (SPEC §15.4): `session.bind` with a kind the caller's attachment did not
    /// declare.
    BindingKindUndeclared,
    /// 0.4 (SPEC §15.4): the `(kind, handle)` is another current session's binding
    /// in the same (Swarm, owner).
    BindingInUse,
    /// 0.4 (SPEC §15.8 `member.reset`): a token-only reset whose approved launch kind
    /// differs from the kind of the expected session (pull-only `none` included).
    KindChangeGated,
    /// 0.4 (SPEC §15.9): `delivery.resolve` `requeue` of a stranded delivery, or of
    /// one whose recipient's current session is outside its domain.
    OwnerChanged,
    /// 0.4 (SPEC §15.5, §15.12): an extension method on a Swarm made by
    /// `swarm.create`.
    NotExtensionSwarm,
    /// 0.4 (SPEC §15.5): `swarm.create` with the natural key of a Swarm in the
    /// caller's scopes; the error carries that Swarm ([`KernelError::SwarmExists`]).
    SwarmExists,
    /// 0.4 (SPEC §14.9): a switch to `kernel` while messages from before the hand-back are
    /// open; the error says how many and until when ([`KernelError::OpenDeliveries`]).
    OpenDeliveries,
    /// 0.4 (SPEC §15.3 check 8): a credential ceiling entry is not delegable from
    /// the member's effective grants.
    CeilingExceeds,
    /// 0.4 (SPEC §15.3 check 10): the session or the Swarm holds its live credential
    /// limit. The one reason under `busy`, without `retry_after_ms`.
    CredentialLimit,
    /// The kernel has no method of that name (SPEC §6). The one reason under
    /// `protocol_error`, before and after the login.
    UnknownMethod,
}

impl Reason {
    pub const ALL: [Reason; 53] = [
        Reason::ApprovalRequired,
        Reason::NotLive,
        Reason::NotGranted,
        Reason::DelegationExceeds,
        Reason::InvalidChain,
        Reason::NotAncestor,
        Reason::ConfiguredTarget,
        Reason::SpawnRefused,
        Reason::NotKernelAuthority,
        Reason::NotNative,
        Reason::TransitionInProgress,
        Reason::TransitionClosed,
        Reason::AlreadyInMode,
        Reason::RevisionMismatch,
        Reason::NotAttached,
        Reason::AttachmentRevoked,
        Reason::StaleWorker,
        Reason::EpochAdvanced,
        Reason::LaunchUnknown,
        Reason::AlreadyConsumed,
        Reason::MemberExists,
        Reason::MemberBusy,
        Reason::ProposalExists,
        Reason::ProposalClosed,
        Reason::DigestDiffers,
        Reason::ImportMismatch,
        Reason::ParentlessMember,
        Reason::SettlementIncomplete,
        Reason::DrainPending,
        Reason::IntentRequired,
        Reason::IntentStale,
        Reason::IntentClosed,
        Reason::BindRequired,
        Reason::ReplayKeyInUse,
        Reason::OperationConflict,
        Reason::DepthExceeded,
        Reason::AcceptDuplicateRequired,
        Reason::OperatorLive,
        Reason::SelfTarget,
        Reason::GeneratedMemberInPolicy,
        Reason::PlanIncomplete,
        Reason::PlanInvalid,
        Reason::BindingUnknown,
        Reason::BindingKindUndeclared,
        Reason::BindingInUse,
        Reason::KindChangeGated,
        Reason::OwnerChanged,
        Reason::NotExtensionSwarm,
        Reason::SwarmExists,
        Reason::OpenDeliveries,
        Reason::CeilingExceeds,
        Reason::CredentialLimit,
        Reason::UnknownMethod,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Reason::ApprovalRequired => "approval_required",
            Reason::NotLive => "not_live",
            Reason::NotGranted => "not_granted",
            Reason::DelegationExceeds => "delegation_exceeds",
            Reason::InvalidChain => "invalid_chain",
            Reason::NotAncestor => "not_ancestor",
            Reason::ConfiguredTarget => "configured_target",
            Reason::SpawnRefused => "spawn_refused",
            Reason::NotKernelAuthority => "not_kernel_authority",
            Reason::NotNative => "not_native",
            Reason::TransitionInProgress => "transition_in_progress",
            Reason::TransitionClosed => "transition_closed",
            Reason::AlreadyInMode => "already_in_mode",
            Reason::RevisionMismatch => "revision_mismatch",
            Reason::NotAttached => "not_attached",
            Reason::AttachmentRevoked => "attachment_revoked",
            Reason::StaleWorker => "stale_worker",
            Reason::EpochAdvanced => "epoch_advanced",
            Reason::LaunchUnknown => "launch_unknown",
            Reason::AlreadyConsumed => "already_consumed",
            Reason::MemberExists => "member_exists",
            Reason::MemberBusy => "member_busy",
            Reason::ProposalExists => "proposal_exists",
            Reason::ProposalClosed => "proposal_closed",
            Reason::DigestDiffers => "digest_differs",
            Reason::ImportMismatch => "import_mismatch",
            Reason::ParentlessMember => "parentless_member",
            Reason::SettlementIncomplete => "settlement_incomplete",
            Reason::DrainPending => "drain_pending",
            Reason::IntentRequired => "intent_required",
            Reason::IntentStale => "intent_stale",
            Reason::IntentClosed => "intent_closed",
            Reason::BindRequired => "bind_required",
            Reason::ReplayKeyInUse => "replay_key_in_use",
            Reason::OperationConflict => "operation_conflict",
            Reason::DepthExceeded => "depth_exceeded",
            Reason::AcceptDuplicateRequired => "accept_duplicate_required",
            Reason::OperatorLive => "operator_live",
            Reason::SelfTarget => "self_target",
            Reason::GeneratedMemberInPolicy => "generated_member_in_policy",
            Reason::PlanIncomplete => "plan_incomplete",
            Reason::PlanInvalid => "plan_invalid",
            Reason::BindingUnknown => "binding_unknown",
            Reason::BindingKindUndeclared => "binding_kind_undeclared",
            Reason::BindingInUse => "binding_in_use",
            Reason::KindChangeGated => "kind_change_gated",
            Reason::OwnerChanged => "owner_changed",
            Reason::NotExtensionSwarm => "not_extension_swarm",
            Reason::SwarmExists => "swarm_exists",
            Reason::OpenDeliveries => "open_deliveries",
            Reason::CeilingExceeds => "ceiling_exceeds",
            Reason::CredentialLimit => "credential_limit",
            Reason::UnknownMethod => "unknown_method",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == text)
    }

    /// The error code the reason belongs to.
    pub const fn code(self) -> ErrorCode {
        match self {
            Reason::ApprovalRequired
            | Reason::NotLive
            | Reason::NotGranted
            | Reason::DelegationExceeds
            | Reason::InvalidChain
            | Reason::NotAncestor
            | Reason::ConfiguredTarget
            | Reason::SpawnRefused
            | Reason::BindingKindUndeclared
            | Reason::CeilingExceeds => ErrorCode::Forbidden,
            Reason::CredentialLimit => ErrorCode::Busy,
            Reason::UnknownMethod => ErrorCode::ProtocolError,
            Reason::SelfTarget
            | Reason::GeneratedMemberInPolicy
            | Reason::PlanIncomplete
            | Reason::PlanInvalid
            | Reason::BindingUnknown => ErrorCode::InvalidParams,
            _ => ErrorCode::Conflict,
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A refused operation. `Display` is the wire `message`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KernelError {
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    #[error("protocol {} required", supported.join(" or "))]
    UnsupportedVersion { supported: Vec<String> },
    #[error("authentication failed")]
    Unauthenticated,
    #[error("this credential form is not supported")]
    UnsupportedCredential,
    #[error("the operation is not permitted")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("invalid parameters: {0}")]
    InvalidParams(String),
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error("the kernel is busy; retry later")]
    Busy { retry_after_ms: u64 },
    #[error("the lease epoch is not current")]
    StaleLease,
    #[error("stored data failed an integrity check; the operation was refused")]
    CorruptStore(Recorded),
    #[error("internal error")]
    Internal,
    /// `internal` too: the ledger could not be read or written just now
    /// ([`StoreError::is_passing`](crate::traits::StoreError::is_passing)). Before a request has
    /// begun, the caller gets [`Self::NOT_READ`] instead.
    #[error("internal error")]
    Unread,
    /// A refusal under a rule of SPEC §14 or §15 with its closed reason (SPEC §14.13):
    /// `forbidden`, `conflict` or `invalid_params` by [`Reason::code`], and
    /// `protocol_error` for [`Reason::UnknownMethod`].
    #[error("{}", refusal_message(*.0))]
    Refused(Reason),
    /// `member.spawn` outside `spawn_policy` (SPEC §14.6): `forbidden` /
    /// `spawn_refused` with every reason, in the order of [`SpawnReason::ALL`].
    #[error("the operation is not permitted")]
    SpawnRefused {
        reasons: Vec<SpawnReason>,
        /// With `rate` and `max_spawns` above 0: when the window has room again.
        next_available_at: Option<WallMs>,
    },
    /// `swarm.create` whose natural key names a Swarm in the caller's scopes (SPEC
    /// §15.5): `conflict` / `swarm_exists` with `data.swarm_id`.
    #[error("{}", refusal_message(Reason::SwarmExists))]
    SwarmExists { swarm: crate::ids::SwarmId },
    /// A switch to `kernel` while messages from before the hand-back are open (SPEC §14.9):
    /// `conflict` / `open_deliveries` with `data.count` and `data.expires_at_ms`.
    #[error("{}", refusal_message(Reason::OpenDeliveries))]
    OpenDeliveries { count: u64, until: WallMs },
}

/// The message of [`crate::traits::StoreError::Conflict`]: another writer changed what the
/// refused write rests on. A `conflict` that a request finds by itself says something else.
const STATE_CHANGED: &str = "the stored state changed";

impl KernelError {
    /// Whether another writer came between the checks of a request and its write, so the same
    /// request can succeed now, or get the refusal for the new state.
    #[must_use]
    pub fn is_lost_race(&self) -> bool {
        matches!(self, KernelError::Conflict(STATE_CHANGED))
    }
}

fn refusal_message(reason: Reason) -> String {
    match reason.code() {
        ErrorCode::Forbidden => "the operation is not permitted".to_owned(),
        ErrorCode::InvalidParams => format!("invalid parameters: {reason}"),
        ErrorCode::ProtocolError => "unknown method".to_owned(),
        _ => format!("conflict: {reason}"),
    }
}

/// Shows that somebody decided whose the damage is. It can only be made by
/// [`KernelError::corrupt_store`], which production code of the other crates may not
/// call (`clippy.toml`): `server` makes it in its `damage` module alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recorded(());

impl KernelError {
    /// `corrupt_store`. Only for the module of `server` that records damage, and for
    /// tests.
    pub const fn corrupt_store() -> Self {
        KernelError::CorruptStore(Recorded(()))
    }

    /// The answer while nobody can read who is calling (SPEC §15.3): the same one for every
    /// token, and nothing of the request has begun.
    pub const NOT_READ: Self = KernelError::Busy {
        retry_after_ms: 1_000,
    };

    /// Whether the check of a caller failed only because the ledger could not be read just now.
    #[must_use]
    pub const fn is_passing(&self) -> bool {
        matches!(self, KernelError::Unread | KernelError::Busy { .. })
    }

    pub const fn code(&self) -> ErrorCode {
        match self {
            KernelError::Protocol(_) => ErrorCode::ProtocolError,
            KernelError::UnsupportedVersion { .. } => ErrorCode::UnsupportedVersion,
            KernelError::Unauthenticated => ErrorCode::Unauthenticated,
            KernelError::UnsupportedCredential => ErrorCode::UnsupportedCredential,
            KernelError::Forbidden => ErrorCode::Forbidden,
            KernelError::NotFound => ErrorCode::NotFound,
            KernelError::InvalidParams(_) => ErrorCode::InvalidParams,
            KernelError::Conflict(_) => ErrorCode::Conflict,
            KernelError::Busy { .. } => ErrorCode::Busy,
            KernelError::StaleLease => ErrorCode::StaleLease,
            KernelError::CorruptStore(_) => ErrorCode::CorruptStore,
            KernelError::Internal | KernelError::Unread => ErrorCode::Internal,
            KernelError::Refused(reason) => reason.code(),
            KernelError::SpawnRefused { .. } => Reason::SpawnRefused.code(),
            KernelError::SwarmExists { .. } => Reason::SwarmExists.code(),
            KernelError::OpenDeliveries { .. } => Reason::OpenDeliveries.code(),
        }
    }
}

impl From<crate::traits::StoreError> for KernelError {
    fn from(error: crate::traits::StoreError) -> Self {
        use crate::traits::StoreError;
        match error {
            // The store has recorded it ([`StoreError::corrupt`]).
            StoreError::Corrupt(_) => KernelError::CorruptStore(Recorded(())),
            StoreError::Conflict => KernelError::Conflict(STATE_CHANGED),
            StoreError::SecretChanged => {
                KernelError::Conflict("the passphrase was changed meanwhile; nothing was done")
            }
            StoreError::Revoked => KernelError::Unauthenticated,
            StoreError::NotLive => KernelError::Refused(Reason::NotLive),
            StoreError::CredentialLimit => KernelError::Refused(Reason::CredentialLimit),
            StoreError::CreatedSwarm => KernelError::Refused(Reason::NotExtensionSwarm),
            StoreError::OpenDeliveries { count, until } => {
                KernelError::OpenDeliveries { count, until }
            }
            // The write has waited already, so the caller need not.
            StoreError::Locked => KernelError::Busy {
                retry_after_ms: 1_000,
            },
            StoreError::Injected(_) | StoreError::Unavailable => KernelError::Unread,
            StoreError::Exhausted | StoreError::Unplaced => KernelError::Internal,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip() {
        for code in ErrorCode::ALL {
            assert_eq!(ErrorCode::parse(code.as_str()), Some(code));
        }
        assert_eq!(ErrorCode::parse("nope"), None);
    }

    #[test]
    fn reasons_round_trip_and_map_to_their_code() {
        for r in Reason::ALL {
            assert_eq!(Reason::parse(r.as_str()), Some(r));
            // `credential_limit` is the one reason under `busy` (SPEC §15.11), and
            // `unknown_method` the one under `protocol_error` (SPEC §6).
            let expected = match r {
                Reason::UnknownMethod => r.code() == ErrorCode::ProtocolError,
                Reason::CredentialLimit => r.code() == ErrorCode::Busy,
                _ => matches!(
                    r.code(),
                    ErrorCode::Forbidden | ErrorCode::Conflict | ErrorCode::InvalidParams
                ),
            };
            assert!(expected, "{r:?}");
            assert_eq!(KernelError::Refused(r).code(), r.code());
        }
        assert_eq!(Reason::NotAttached.code(), ErrorCode::Conflict);
        assert_eq!(Reason::KindChangeGated.code(), ErrorCode::Conflict);
        assert_eq!(Reason::ApprovalRequired.code(), ErrorCode::Forbidden);
        assert_eq!(Reason::PlanInvalid.code(), ErrorCode::InvalidParams);
        assert_eq!(
            KernelError::Refused(Reason::ApprovalRequired).to_string(),
            "the operation is not permitted"
        );
    }
}
