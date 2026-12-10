//! The per-Swarm authority record and the Driver attachment rules (SPEC §14.2).
//!
//! Pure: the store persists [`AuthorityRecord`]s, the server keeps the single
//! attached connection per Swarm, and [`decide_attach`] / [`admission`] decide.

use crate::error::Reason;
use crate::ids::{MAX_SAFE_INTEGER, OperationId, SwarmId, TransitionId};
use crate::traits::WallMs;

/// Who decides for a Swarm (SPEC §14.2 `authority`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Authority {
    /// Paseo decides (the plugin's `off` or `shadow`).
    Native,
    /// The kernel decides (`kernel_primary`).
    Kernel,
}

impl Authority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Authority::Native => "native",
            Authority::Kernel => "kernel",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Authority::Native, Authority::Kernel]
            .into_iter()
            .find(|a| a.as_str() == text)
    }
}

/// The native mode last recorded by a switch; informational (SPEC §14.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NativeMode {
    Off,
    Shadow,
}

impl NativeMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            NativeMode::Off => "off",
            NativeMode::Shadow => "shadow",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [NativeMode::Off, NativeMode::Shadow]
            .into_iter()
            .find(|m| m.as_str() == text)
    }
}

/// Phase of a switch (SPEC §14.9). `fencing_in` (to `kernel`) and `draining_out`
/// (to `native`) are open; `committed` and `aborted` are closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransitionPhase {
    FencingIn,
    DrainingOut,
    Committed,
    Aborted,
}

impl TransitionPhase {
    pub const ALL: [TransitionPhase; 4] = [
        TransitionPhase::FencingIn,
        TransitionPhase::DrainingOut,
        TransitionPhase::Committed,
        TransitionPhase::Aborted,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            TransitionPhase::FencingIn => "fencing_in",
            TransitionPhase::DrainingOut => "draining_out",
            TransitionPhase::Committed => "committed",
            TransitionPhase::Aborted => "aborted",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == text)
    }

    pub const fn is_open(self) -> bool {
        matches!(
            self,
            TransitionPhase::FencingIn | TransitionPhase::DrainingOut
        )
    }
}

/// How the operator authenticated a gated operation (SPEC §12.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthMethod {
    Token,
    TokenPassphrase,
}

impl AuthMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            AuthMethod::Token => "token",
            AuthMethod::TokenPassphrase => "token+passphrase",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [AuthMethod::Token, AuthMethod::TokenPassphrase]
            .into_iter()
            .find(|m| m.as_str() == text)
    }
}

/// A switch record (SPEC §14.9; written by P3-10, read here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionRecord {
    pub transition_id: TransitionId,
    pub operation_id: OperationId,
    pub from: Authority,
    pub to: Authority,
    pub phase: TransitionPhase,
    pub started_at: WallMs,
    pub drain_deadline: WallMs,
    pub committed_at: Option<WallMs>,
    pub auth_method: Option<AuthMethod>,
}

/// A Swarm's Project and Workspace placement (SPEC §14.8): opaque references.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub project_ref: String,
    pub workspace_ref: String,
}

/// Registration refs recorded with a Swarm and never interpreted (SPEC §14.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub project_ref: String,
    pub workspace_ref: String,
    pub team_title: String,
}

macro_rules! text_enum {
    ($($name:ident),*) => {$(
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl std::str::FromStr for $name {
            type Err = UnknownName;
            fn from_str(text: &str) -> Result<Self, UnknownName> {
                Self::parse(text).ok_or(UnknownName)
            }
        }
    )*};
}

/// A name outside a closed enumeration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown name")]
pub struct UnknownName;

text_enum!(Authority, NativeMode, TransitionPhase, AuthMethod);

/// The persisted authority record of one registered Swarm (SPEC §14.2), with the
/// registration refs and revisions `swarm.list` serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityRecord {
    pub swarm: SwarmId,
    pub authority: Authority,
    pub native_mode: NativeMode,
    /// 0 for a Swarm that was never switched; above 0 marks a managed Swarm.
    pub mode_revision: u64,
    /// Advanced by every accepted `driver.attach`, switch commit and downgrade.
    pub driver_epoch: u64,
    /// The highest `worker_generation` accepted by `driver.attach`.
    pub worker_generation: u64,
    pub placement_revision: u64,
    pub placement: Option<Placement>,
    /// The open switch, if any; a closed one is never stored here.
    pub transition: Option<TransitionRecord>,
    pub registration: Option<Registration>,
    pub registration_revision: u64,
    pub registered_at: WallMs,
    /// Raised by lineage changes (P3-9); 0 until then.
    pub lineage_revision: u64,
}

impl AuthorityRecord {
    /// The record of a newly registered Swarm, and of every Swarm registered before
    /// protocol 0.3: `native`, `off`, revision 0 (SPEC §14.2). Registration refs, when
    /// given, start at registration revision 1.
    pub fn registered(
        swarm: SwarmId,
        registered_at: WallMs,
        registration: Option<Registration>,
    ) -> Self {
        let registration_revision = u64::from(registration.is_some());
        Self {
            swarm,
            authority: Authority::Native,
            native_mode: NativeMode::Off,
            mode_revision: 0,
            driver_epoch: 0,
            worker_generation: 0,
            placement_revision: 0,
            placement: None,
            transition: None,
            registration,
            registration_revision,
            registered_at,
            lineage_revision: 0,
        }
    }

    pub fn is_kernel(&self) -> bool {
        self.authority == Authority::Kernel
    }

    /// `native` after a downgrade (SPEC §14.2 managed native Swarm).
    pub fn is_managed_native(&self) -> bool {
        self.authority == Authority::Native && self.mode_revision > 0
    }

    /// The phase of the open switch, if any.
    pub fn open_phase(&self) -> Option<TransitionPhase> {
        self.transition
            .as_ref()
            .map(|t| t.phase)
            .filter(|p| p.is_open())
    }

    /// Whether the stored values are within the protocol's ranges. A record that
    /// is not is treated as corrupt (refuse, never guess).
    pub fn is_consistent(&self) -> bool {
        let ranged = [
            self.mode_revision,
            self.driver_epoch,
            self.worker_generation,
            self.placement_revision,
            self.registration_revision,
            self.lineage_revision,
        ]
        .iter()
        .all(|v| *v <= MAX_SAFE_INTEGER);
        // A kernel Swarm got there through a committed switch.
        let kernel_switched = self.authority == Authority::Native || self.mode_revision > 0;
        let transition_open = self.transition.as_ref().is_none_or(|t| t.phase.is_open());
        ranged && kernel_switched && transition_open
    }
}

/// The admission gate of SPEC §14.2 for the §14.6–§14.8 admissions that a 0.3
/// session may call on a Swarm, given its record: `not_kernel_primary` while
/// `native`, `transition_in_progress` while a switch is open.
pub fn admission(record: &AuthorityRecord) -> Result<(), Reason> {
    if record.open_phase().is_some() {
        return Err(Reason::TransitionInProgress);
    }
    if !record.is_kernel() {
        return Err(Reason::NotKernelPrimary);
    }
    Ok(())
}

/// What an accepted `driver.attach` writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attach {
    /// The new `driver_epoch` (previous + 1).
    pub driver_epoch: u64,
    /// The Swarm's highest accepted `worker_generation` after this attach.
    pub worker_generation: u64,
    /// The same worker reattached (equal generation) rather than a new one.
    pub reattach: bool,
}

/// Why `driver.attach` was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachRefusal {
    /// `conflict` with this reason. `StaleWorker` also writes an audit event.
    Conflict(Reason),
    /// The epoch cannot advance within the protocol's integer range.
    Exhausted,
}

/// The `driver.attach` rules of SPEC §14.2, in check order: a `fencing_in` switch
/// (`transition_in_progress`), a `native` Swarm (`not_kernel_primary`), the mode
/// revision (`revision_mismatch`), then the worker generation (`stale_worker` when
/// lower; equal reattaches; higher supersedes). A `draining_out` switch does not
/// refuse: the frozen manifest stays with the transition.
pub fn decide_attach(
    record: &AuthorityRecord,
    worker_generation: u64,
    expected_mode_revision: u64,
) -> Result<Attach, AttachRefusal> {
    use AttachRefusal::Conflict;
    if record.open_phase() == Some(TransitionPhase::FencingIn) {
        return Err(Conflict(Reason::TransitionInProgress));
    }
    if !record.is_kernel() {
        return Err(Conflict(Reason::NotKernelPrimary));
    }
    if record.mode_revision != expected_mode_revision {
        return Err(Conflict(Reason::RevisionMismatch));
    }
    if worker_generation < record.worker_generation {
        return Err(Conflict(Reason::StaleWorker));
    }
    let driver_epoch = record
        .driver_epoch
        .checked_add(1)
        .filter(|e| *e <= MAX_SAFE_INTEGER)
        .ok_or(AttachRefusal::Exhausted)?;
    Ok(Attach {
        driver_epoch,
        worker_generation,
        reattach: worker_generation == record.worker_generation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kernel(revision: u64, epoch: u64, generation: u64) -> AuthorityRecord {
        let mut r = AuthorityRecord::registered(SwarmId::from_u128(1), WallMs(1), None);
        r.authority = Authority::Kernel;
        r.mode_revision = revision;
        r.driver_epoch = epoch;
        r.worker_generation = generation;
        r
    }

    fn transition(phase: TransitionPhase) -> TransitionRecord {
        TransitionRecord {
            transition_id: TransitionId::from_u128(1),
            operation_id: OperationId::parse("op-1").unwrap(),
            from: Authority::Kernel,
            to: Authority::Native,
            phase,
            started_at: WallMs(1),
            drain_deadline: WallMs(2),
            committed_at: None,
            auth_method: None,
        }
    }

    #[test]
    fn registered_swarms_start_native_off_revision_zero() {
        let r = AuthorityRecord::registered(SwarmId::from_u128(1), WallMs(5), None);
        assert_eq!(
            (
                r.authority,
                r.native_mode,
                r.mode_revision,
                r.registration_revision
            ),
            (Authority::Native, NativeMode::Off, 0, 0)
        );
        assert!(!r.is_managed_native() && r.is_consistent());
        assert_eq!(admission(&r), Err(Reason::NotKernelPrimary));
    }

    #[test]
    fn attach_generations() {
        let r = kernel(1, 4, 7);
        assert_eq!(
            decide_attach(&r, 6, 1),
            Err(AttachRefusal::Conflict(Reason::StaleWorker))
        );
        assert_eq!(
            decide_attach(&r, 7, 1),
            Ok(Attach {
                driver_epoch: 5,
                worker_generation: 7,
                reattach: true
            })
        );
        assert_eq!(
            decide_attach(&r, 9, 1),
            Ok(Attach {
                driver_epoch: 5,
                worker_generation: 9,
                reattach: false
            })
        );
        assert_eq!(
            decide_attach(&r, 9, 2),
            Err(AttachRefusal::Conflict(Reason::RevisionMismatch))
        );
        assert_eq!(
            decide_attach(&kernel(1, MAX_SAFE_INTEGER, 0), 0, 1),
            Err(AttachRefusal::Exhausted)
        );
    }

    #[test]
    fn attach_gates() {
        let mut native = kernel(2, 0, 0);
        native.authority = Authority::Native;
        assert!(native.is_managed_native());
        assert_eq!(
            decide_attach(&native, 0, 2),
            Err(AttachRefusal::Conflict(Reason::NotKernelPrimary))
        );
        native.transition = Some(transition(TransitionPhase::FencingIn));
        assert_eq!(
            decide_attach(&native, 0, 2),
            Err(AttachRefusal::Conflict(Reason::TransitionInProgress))
        );
        let mut draining = kernel(1, 0, 0);
        draining.transition = Some(transition(TransitionPhase::DrainingOut));
        assert!(decide_attach(&draining, 0, 1).is_ok());
        assert_eq!(admission(&draining), Err(Reason::TransitionInProgress));
        assert_eq!(admission(&kernel(1, 0, 0)), Ok(()));
    }

    #[test]
    fn inconsistent_records_are_detected() {
        let mut r = kernel(0, 0, 0);
        assert!(!r.is_consistent(), "kernel at revision 0");
        r.mode_revision = 1;
        r.transition = Some(transition(TransitionPhase::Committed));
        assert!(!r.is_consistent(), "closed transition stored as open");
        r.transition = None;
        r.driver_epoch = MAX_SAFE_INTEGER.saturating_add(1);
        assert!(!r.is_consistent());
    }
}
