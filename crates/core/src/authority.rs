//! The per-Swarm authority record and the Driver attachment rules (SPEC §14.2).
//!
//! Pure: the store persists [`AuthorityRecord`]s, the server keeps the single
//! attached connection per Swarm, and [`decide_attach`] / [`admission`] decide.

use crate::error::Reason;
use crate::ext_paseo::switch::{Placement, Registration, SwitchState, TransitionPhase};
use crate::ids::{BindingKind, DriverId, IntentId, MAX_SAFE_INTEGER, SwarmId};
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

pub(crate) use text_enum;

text_enum!(Authority, AuthMethod);

/// The persisted authority record of one Swarm (SPEC §14.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityRecord {
    pub swarm: SwarmId,
    /// How the Swarm came to exist (SPEC §15.5, §15.12).
    pub origin: SwarmOrigin,
    pub authority: Authority,
    /// Advanced by every accepted `driver.attach`, switch commit and downgrade.
    pub driver_epoch: u64,
    /// The highest `worker_generation` accepted by `driver.attach`.
    pub worker_generation: u64,
    pub placement_revision: u64,
    pub registered_at: WallMs,
    /// Raised by lineage changes (P3-9); 0 until then.
    pub lineage_revision: u64,
    /// What the migration extension keeps beside it (SPEC §15.12). No rule of the kernel
    /// reads a field of it: it asks the methods of this record.
    pub ext: SwitchState,
}

/// How a Swarm came to exist (SPEC §15.5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SwarmOrigin {
    /// By `paseo.swarm.register`: born `native`.
    #[default]
    Registered,
    /// By `swarm.create`: `kernel` from birth.
    Created(CreatedRegistration),
}

impl SwarmOrigin {
    /// The `swarm.list` `origin` value (SPEC §15.5).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Registered => "registered",
            Self::Created(_) => "created",
        }
    }
}

/// The data a `swarm.create` registration records besides its natural key: the
/// title and the Project location, both opaque to the kernel (SPEC §15.5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreatedRegistration {
    pub title: Option<String>,
    pub placement: Option<String>,
}

/// The Project location of a Swarm, or the one that was current when an intent was issued
/// (SPEC §15.8). For the kernel it is one opaque string; a registered Swarm holds the
/// extension's pair, and the string is its digest, computed where the value is shown
/// (SPEC §15.12) and never stored beside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlacementRecord {
    /// Only `swarm.create` gives it, so an operator did.
    Opaque(String),
    /// With who set it. `None`: nobody can say.
    Paseo(Placement, Option<PlacementOrigin>),
}

impl PlacementRecord {
    pub fn set_by(&self) -> Option<PlacementOrigin> {
        match self {
            Self::Opaque(_) => Some(PlacementOrigin::Operator),
            Self::Paseo(_, by) => *by,
        }
    }
}

/// Who set a placement (SPEC §12.2 "A leaked token"). Each intent keeps it with its copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacementOrigin {
    /// An operator changed it.
    Operator,
    /// The switch to `kernel` that an operator committed brought it.
    Import,
    /// This driver reported it as the result of this intent.
    Driver(DriverId, IntentId),
}

impl std::fmt::Display for PlacementOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Operator => f.write_str("operator"),
            Self::Import => f.write_str("import"),
            Self::Driver(d, i) => write!(f, "{d} {i}"),
        }
    }
}

impl PlacementOrigin {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "operator" => Some(Self::Operator),
            "import" => Some(Self::Import),
            _ => {
                let (d, i) = text.split_once(' ')?;
                Some(Self::Driver(d.parse().ok()?, i.parse().ok()?))
            }
        }
    }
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
        Self {
            swarm,
            origin: SwarmOrigin::Registered,
            authority: Authority::Native,
            driver_epoch: 0,
            worker_generation: 0,
            placement_revision: 0,
            registered_at,
            lineage_revision: 0,
            ext: SwitchState::registered(registration),
        }
    }

    /// The record of a Swarm made by `swarm.create` (SPEC §15.5): `kernel` from
    /// birth with `mode_revision` 0, never switched; `placement_revision` 1 when a
    /// placement is recorded, else 0.
    pub fn created(swarm: SwarmId, created_at: WallMs, created: CreatedRegistration) -> Self {
        let placement_revision = u64::from(created.placement.is_some());
        Self {
            swarm,
            origin: SwarmOrigin::Created(created),
            authority: Authority::Kernel,
            driver_epoch: 0,
            worker_generation: 0,
            placement_revision,
            registered_at: created_at,
            lineage_revision: 0,
            ext: SwitchState::default(),
        }
    }

    /// The current placement, if any.
    pub fn placement(&self) -> Option<PlacementRecord> {
        match &self.origin {
            SwarmOrigin::Created(c) => c.placement.clone().map(PlacementRecord::Opaque),
            SwarmOrigin::Registered => {
                let place = self.ext.placement.clone()?;
                Some(PlacementRecord::Paseo(place, self.ext.placed_by))
            }
        }
    }

    pub fn is_kernel(&self) -> bool {
        self.authority == Authority::Kernel
    }

    /// Made by `swarm.create`: the extension's methods refuse it (SPEC §15.12).
    pub fn is_created(&self) -> bool {
        matches!(self.origin, SwarmOrigin::Created(_))
    }

    /// `native` after a downgrade (SPEC §14.2 managed native Swarm).
    pub fn is_managed_native(&self) -> bool {
        self.authority == Authority::Native && self.ext.was_switched()
    }

    /// The phase of the open switch, if any.
    pub fn open_phase(&self) -> Option<TransitionPhase> {
        self.ext.open_phase()
    }

    /// Whether the stored values are within the protocol's ranges. A record that
    /// is not is treated as corrupt (refuse, never guess).
    pub fn is_consistent(&self) -> bool {
        let ranged = [
            self.driver_epoch,
            self.worker_generation,
            self.placement_revision,
            self.lineage_revision,
        ]
        .iter()
        .all(|v| *v <= MAX_SAFE_INTEGER);
        let origin = match &self.origin {
            // A registered kernel Swarm got there through a committed switch.
            SwarmOrigin::Registered => !self.is_kernel() || self.ext.was_switched(),
            // Kernel from birth, so the extension has nothing about it.
            SwarmOrigin::Created(c) => {
                self.is_kernel()
                    && self.ext == SwitchState::default()
                    && (self.placement_revision == 0) == c.placement.is_none()
            }
        };
        ranged && origin && self.ext.is_sound()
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
    if record.ext.mode_revision != expected_mode_revision {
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

/// At most this many attachment records per Swarm, one per driver principal, attached
/// or not (SPEC §15.4, Lead #160).
pub const MAX_ATTACHMENTS: usize = 16;
/// At most this many binding kinds per attachment (SPEC §15.4).
pub const MAX_BINDING_KINDS: usize = 8;

/// What the store keeps about one driver principal's attachment to a Swarm (SPEC
/// §15.4). It survives restarts so that `attach_epoch` only ever rises; the
/// connection that holds it lives in memory only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentRecord {
    /// Rises with each accepted attach of this principal; never reused.
    pub attach_epoch: u64,
    /// The principal's highest accepted `worker_generation` in this Swarm.
    pub worker_generation: u64,
    /// The kinds the current (or last) attachment declared.
    pub kinds: Vec<BindingKind>,
}

/// What an accepted 0.4 `driver.attach` writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverAttach {
    /// The Swarm-level fields: `driver_epoch` rises with every accepted attach of any
    /// driver (§15.4); `worker_generation` keeps the Swarm's highest.
    pub swarm: Attach,
    /// The principal's new record.
    pub attachment: AttachmentRecord,
    /// The same worker of the same principal reattached (equal generation).
    pub reattach: bool,
}

/// Why the declared kinds are not acceptable (`invalid_params`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KindsError {
    /// Not 1–8 kinds.
    Count,
    /// A kind appears twice.
    Duplicate,
    /// `none` is reserved for pull-only sessions.
    ReservedNone,
}

/// The `binding_kinds` shape of SPEC §15.4: 1–8 distinct kinds, none of them `none`.
pub fn validate_binding_kinds(kinds: &[BindingKind]) -> Result<(), KindsError> {
    if kinds.is_empty() || kinds.len() > MAX_BINDING_KINDS {
        return Err(KindsError::Count);
    }
    if kinds.iter().any(BindingKind::is_none) {
        return Err(KindsError::ReservedNone);
    }
    let mut seen = std::collections::BTreeSet::new();
    if !kinds.iter().all(|kind| seen.insert(kind)) {
        return Err(KindsError::Duplicate);
    }
    Ok(())
}

/// Why a 0.4 `driver.attach` was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverAttachRefusal {
    /// `conflict` with this reason.
    Conflict(Reason),
    /// `busy`: the Swarm already has [`MAX_ATTACHMENTS`] attachment records and the
    /// principal has none.
    Full,
    /// An epoch cannot advance within the protocol's integer range.
    Exhausted,
}

/// The `driver.attach` rules of SPEC §15.4 for one driver principal, in check order:
/// the Swarm-level checks of §14.2 (`fencing_in`, `native`, mode revision), the
/// principal's own worker generation (`stale_worker` when lower; equal reattaches;
/// higher supersedes), then the attachment limit. `own` is the principal's stored
/// record, if it ever attached; `records` counts the Swarm's stored attachment
/// records, attached or not (Lead #160). A principal with a record always fits; a
/// new one beyond [`MAX_ATTACHMENTS`] records is `busy`. An attach supersedes only
/// the same principal's attachment.
/// The kinds' shape is checked before ([`validate_binding_kinds`]).
/// `expected_mode_revision` is the 0.3 parameter; the 0.4 attach has none (`None`).
pub fn decide_driver_attach(
    record: &AuthorityRecord,
    own: Option<&AttachmentRecord>,
    records: usize,
    worker_generation: u64,
    kinds: &[BindingKind],
    expected_mode_revision: Option<u64>,
) -> Result<DriverAttach, DriverAttachRefusal> {
    use DriverAttachRefusal::Conflict;
    if record.open_phase() == Some(TransitionPhase::FencingIn) {
        return Err(Conflict(Reason::TransitionInProgress));
    }
    if !record.is_kernel() {
        return Err(Conflict(Reason::NotKernelPrimary));
    }
    if expected_mode_revision.is_some_and(|r| r != record.ext.mode_revision) {
        return Err(Conflict(Reason::RevisionMismatch));
    }
    if own.is_some_and(|a| worker_generation < a.worker_generation) {
        return Err(Conflict(Reason::StaleWorker));
    }
    if own.is_none() && records >= MAX_ATTACHMENTS {
        return Err(DriverAttachRefusal::Full);
    }
    // Also the `attach_epoch` of this attachment. It is above every number that an attachment
    // to this Swarm ever had, so no lease of an earlier one comes back, whatever the ledger
    // still knows about that one.
    let driver_epoch = record
        .driver_epoch
        .checked_add(1)
        .filter(|e| *e <= MAX_SAFE_INTEGER && own.is_none_or(|a| a.attach_epoch < *e))
        .ok_or(DriverAttachRefusal::Exhausted)?;
    Ok(DriverAttach {
        swarm: Attach {
            driver_epoch,
            worker_generation: record.worker_generation.max(worker_generation),
            reattach: own.is_some_and(|a| a.worker_generation == worker_generation),
        },
        attachment: AttachmentRecord {
            attach_epoch: driver_epoch,
            worker_generation,
            kinds: kinds.to_vec(),
        },
        reattach: own.is_some_and(|a| a.worker_generation == worker_generation),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext_paseo::switch::{NativeMode, TransitionRecord};
    use crate::ids::{OperationId, TransitionId};

    fn kernel(revision: u64, epoch: u64, generation: u64) -> AuthorityRecord {
        let mut r = AuthorityRecord::registered(SwarmId::from_u128(1), WallMs(1), None);
        r.authority = Authority::Kernel;
        r.ext.mode_revision = revision;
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
    fn who_set_a_placement_reads_back_from_its_own_text_only() {
        let (d, i) = (
            "drv_0123456789ABCDEFGHJKMNPQRS",
            "int_7123456789ABCDEFGHJKMNPQRS",
        );
        let by = PlacementOrigin::Driver(d.parse().unwrap(), i.parse().unwrap());
        for origin in [PlacementOrigin::Operator, PlacementOrigin::Import, by] {
            assert_eq!(PlacementOrigin::parse(&origin.to_string()), Some(origin));
        }
        let wrong = [
            d.to_owned(),
            format!("{i} {d}"),
            format!("{d}  {i}"),
            format!("{d} {i} "),
        ];
        for text in wrong
            .iter()
            .map(String::as_str)
            .chain(["", "Operator", "import "])
        {
            assert_eq!(PlacementOrigin::parse(text), None, "{text}");
        }
    }

    #[test]
    fn registered_swarms_start_native_off_revision_zero() {
        let r = AuthorityRecord::registered(SwarmId::from_u128(1), WallMs(5), None);
        assert_eq!(
            (
                r.authority,
                r.ext.native_mode,
                r.ext.mode_revision,
                r.ext.registration_revision
            ),
            (Authority::Native, NativeMode::Off, 0, 0)
        );
        assert!(!r.is_managed_native() && r.is_consistent());
        assert_eq!(admission(&r), Err(Reason::NotKernelPrimary));
    }

    fn kinds(names: &[&str]) -> Vec<BindingKind> {
        names
            .iter()
            .map(|n| BindingKind::parse(n).unwrap())
            .collect()
    }

    fn own(epoch: u64, generation: u64) -> AttachmentRecord {
        AttachmentRecord {
            attach_epoch: epoch,
            worker_generation: generation,
            kinds: kinds(&["paseo"]),
        }
    }

    #[test]
    fn binding_kinds_are_one_to_eight_distinct_and_never_none() {
        assert_eq!(validate_binding_kinds(&kinds(&["paseo"])), Ok(()));
        assert_eq!(
            validate_binding_kinds(&kinds(&["a", "b", "c", "d", "e", "f", "g", "h"])),
            Ok(())
        );
        assert_eq!(validate_binding_kinds(&[]), Err(KindsError::Count));
        assert_eq!(
            validate_binding_kinds(&kinds(&["a", "b", "c", "d", "e", "f", "g", "h", "i"])),
            Err(KindsError::Count)
        );
        assert_eq!(
            validate_binding_kinds(&kinds(&["paseo", "paseo"])),
            Err(KindsError::Duplicate)
        );
        assert_eq!(
            validate_binding_kinds(&kinds(&["paseo", "none"])),
            Err(KindsError::ReservedNone)
        );
    }

    #[test]
    fn an_attach_has_the_new_number_of_the_swarm() {
        let r = kernel(1, 4, 7);
        let a = decide_driver_attach(&r, None, 3, 0, &kinds(&["opencode"]), Some(1)).unwrap();
        assert_eq!(a.attachment.attach_epoch, 5);
        assert_eq!(a.attachment.worker_generation, 0);
        assert_eq!(a.attachment.kinds, kinds(&["opencode"]));
        // The Swarm-level epoch rises with every attach; the Swarm keeps its highest
        // generation.
        assert_eq!(a.swarm.driver_epoch, 5);
        assert_eq!(a.swarm.worker_generation, 7);
        assert!(!a.reattach);
    }

    #[test]
    fn generations_are_per_principal() {
        let r = kernel(1, 4, 9);
        // Another principal's higher generation does not make this one stale.
        let a =
            decide_driver_attach(&r, Some(&own(3, 2)), 0, 2, &kinds(&["paseo"]), Some(1)).unwrap();
        assert!(a.reattach);
        assert_eq!(a.attachment.attach_epoch, 5);
        let a =
            decide_driver_attach(&r, Some(&own(3, 2)), 0, 5, &kinds(&["paseo"]), Some(1)).unwrap();
        assert!(!a.reattach);
        assert_eq!(a.attachment.worker_generation, 5);
        assert_eq!(
            decide_driver_attach(&r, Some(&own(3, 2)), 0, 1, &kinds(&["paseo"]), Some(1)),
            Err(DriverAttachRefusal::Conflict(Reason::StaleWorker))
        );
    }

    #[test]
    fn a_seventeenth_record_is_refused_but_a_reattach_is_not() {
        let r = kernel(1, 4, 0);
        assert_eq!(
            decide_driver_attach(&r, None, MAX_ATTACHMENTS, 0, &kinds(&["paseo"]), Some(1)),
            Err(DriverAttachRefusal::Full)
        );
        // A principal that already has one of the 16 records always fits.
        assert!(
            decide_driver_attach(
                &r,
                Some(&own(1, 0)),
                MAX_ATTACHMENTS,
                0,
                &kinds(&["paseo"]),
                Some(1)
            )
            .is_ok()
        );
    }

    #[test]
    fn driver_attach_keeps_the_swarm_level_checks_and_never_wraps() {
        let mut r = kernel(1, 4, 0);
        assert_eq!(
            decide_driver_attach(&r, None, 0, 0, &kinds(&["paseo"]), Some(2)),
            Err(DriverAttachRefusal::Conflict(Reason::RevisionMismatch))
        );
        r.authority = Authority::Native;
        assert_eq!(
            decide_driver_attach(&r, None, 0, 0, &kinds(&["paseo"]), Some(1)),
            Err(DriverAttachRefusal::Conflict(Reason::NotKernelPrimary))
        );
        // The 0.4 attach has no mode revision to compare.
        assert!(
            decide_driver_attach(&kernel(1, 4, 0), None, 0, 0, &kinds(&["paseo"]), None).is_ok()
        );
        let r = kernel(1, 4, 0);
        assert_eq!(
            decide_driver_attach(
                &r,
                Some(&own(MAX_SAFE_INTEGER, 0)),
                0,
                0,
                &kinds(&["paseo"]),
                Some(1)
            ),
            Err(DriverAttachRefusal::Exhausted)
        );
        let r = kernel(1, MAX_SAFE_INTEGER, 0);
        assert_eq!(
            decide_driver_attach(&r, None, 0, 0, &kinds(&["paseo"]), Some(1)),
            Err(DriverAttachRefusal::Exhausted)
        );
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
        native.ext.transition = Some(transition(TransitionPhase::FencingIn));
        assert_eq!(
            decide_attach(&native, 0, 2),
            Err(AttachRefusal::Conflict(Reason::TransitionInProgress))
        );
        let mut draining = kernel(1, 0, 0);
        draining.ext.transition = Some(transition(TransitionPhase::DrainingOut));
        assert!(decide_attach(&draining, 0, 1).is_ok());
        assert_eq!(admission(&draining), Err(Reason::TransitionInProgress));
        assert_eq!(admission(&kernel(1, 0, 0)), Ok(()));
    }

    #[test]
    fn inconsistent_records_are_detected() {
        let mut r = kernel(0, 0, 0);
        assert!(!r.is_consistent(), "kernel at revision 0");
        r.ext.mode_revision = 1;
        r.ext.transition = Some(transition(TransitionPhase::Committed));
        assert!(!r.is_consistent(), "closed transition stored as open");
        r.ext.transition = None;
        r.driver_epoch = MAX_SAFE_INTEGER.saturating_add(1);
        assert!(!r.is_consistent());
    }
}
