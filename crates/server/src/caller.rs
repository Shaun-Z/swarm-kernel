//! The authenticated principal behind a request.

use std::collections::BTreeSet;

use swarm_kernel_core::ids::{CredentialId, DriverId, MemberId, ObserverId, OperatorId, SwarmId};
use swarm_kernel_core::traits::PrincipalRef;
use swarm_kernel_proto::ext_paseo::serves_extension;
use swarm_kernel_proto::handshake::{AVAILABILITY, ClientRole, PrincipalKind, Version};
use swarm_kernel_proto::preauth::Authenticated;

/// Who is calling, as established by `auth` (SPEC §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub principal: PrincipalRef,
    /// Swarms from the `auth` result. Swarms the principal registered are added from
    /// the store at each check.
    pub scopes: BTreeSet<SwarmId>,
    /// The driver declared `idempotent_deliver` and the kernel accepted it.
    pub idempotent_deliver: bool,
    /// The driver declared the accepted `lifecycle` capability (SPEC §5, §14.7).
    pub lifecycle: bool,
    /// The driver declared `idempotent_lifecycle`, accepted from 0.3 (SPEC §14.7).
    pub idempotent_lifecycle: bool,
    /// The caller declared `availability`, accepted from 0.3 for drivers and operators
    /// (SPEC §14.15).
    pub availability: bool,
    /// The connection asked for the migration extension and the kernel serves it (SPEC
    /// §15.12): its methods, its fields and the `native` side of the policy methods.
    pub extension: bool,
    /// The principal's credential epoch at authentication; re-validated on every
    /// request when set (SPEC §12.2). `None` only for in-process callers in tests.
    pub credential_epoch: Option<u64>,
    /// The session's negotiated protocol version (0.2 for in-process callers unless
    /// set): 0.3 rules apply only from 0.3 (SPEC §14.1).
    pub version: Version,
    /// The transport connection the request arrived on. A Driver attachment belongs
    /// to one connection (SPEC §14.2); `None` (in-process callers) is never attached.
    pub connection: Option<ConnectionId>,
    /// The member of a session credential, which never changes. `None` for every other
    /// principal and when it is not known: such a caller gets no `inbox.available`.
    pub member: Option<MemberId>,
}

/// Identifies one transport connection for the lifetime of the process; never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(pub u64);

impl Caller {
    pub fn operator(id: OperatorId, scopes: impl IntoIterator<Item = SwarmId>) -> Self {
        Self {
            principal: PrincipalRef::Operator(id),
            scopes: scopes.into_iter().collect(),
            idempotent_deliver: false,
            lifecycle: false,
            idempotent_lifecycle: false,
            availability: false,
            extension: false,
            credential_epoch: None,
            version: Version::V0_2,
            connection: None,
            member: None,
        }
    }

    pub fn driver(
        id: DriverId,
        scopes: impl IntoIterator<Item = SwarmId>,
        idempotent_deliver: bool,
    ) -> Self {
        Self {
            principal: PrincipalRef::Driver(id),
            scopes: scopes.into_iter().collect(),
            idempotent_deliver,
            lifecycle: false,
            idempotent_lifecycle: false,
            availability: false,
            extension: false,
            credential_epoch: None,
            version: Version::V0_2,
            connection: None,
            member: None,
        }
    }

    pub fn observer(id: ObserverId, scopes: impl IntoIterator<Item = SwarmId>) -> Self {
        Self {
            principal: PrincipalRef::Observer(id),
            scopes: scopes.into_iter().collect(),
            idempotent_deliver: false,
            lifecycle: false,
            idempotent_lifecycle: false,
            availability: false,
            extension: false,
            credential_epoch: None,
            version: Version::V0_2,
            connection: None,
            member: None,
        }
    }

    /// A session credential acting in its one Swarm (SPEC §15.3).
    pub fn session(id: CredentialId, swarm: SwarmId) -> Self {
        Self {
            principal: PrincipalRef::Session(id),
            scopes: [swarm].into_iter().collect(),
            idempotent_deliver: false,
            lifecycle: false,
            idempotent_lifecycle: false,
            availability: false,
            extension: false,
            credential_epoch: None,
            version: Version::V0_2,
            connection: None,
            member: None,
        }
    }

    /// The caller of an authenticated connection; `None` unless the principal's kind
    /// matches the role (refuse when uncertain).
    pub fn from_authenticated(auth: &Authenticated) -> Option<Self> {
        let scopes = auth.auth.scopes.iter().map(|s| s.0);
        let principal = &auth.auth.principal;
        let has = |name: &str| auth.capabilities.iter().any(|c| c.0.as_str() == name);
        match (auth.role, principal.kind) {
            (ClientRole::Operator, PrincipalKind::Operator) => Some(Self::operator(
                OperatorId::parse(&principal.id).ok()?,
                scopes,
            )),
            (ClientRole::Driver, PrincipalKind::Driver) => Some(
                Self::driver(
                    DriverId::parse(&principal.id).ok()?,
                    scopes,
                    has("idempotent_deliver"),
                )
                .with_lifecycle(has("lifecycle"), has("idempotent_lifecycle")),
            ),
            (ClientRole::Observer, PrincipalKind::Observer) => Some(Self::observer(
                ObserverId::parse(&principal.id).ok()?,
                scopes,
            )),
            // Its one Swarm is its scope; the auth result names it twice and both
            // must agree (refuse when uncertain).
            (ClientRole::Session, PrincipalKind::Session) => {
                let swarm = principal.swarm_id.as_ref()?.0;
                let only = auth.auth.scopes.len() == 1
                    && auth.auth.scopes.first().is_some_and(|s| s.0 == swarm);
                let id = CredentialId::parse(&principal.id).ok()?;
                let member = principal.member_id.as_ref()?.0.clone();
                only.then(|| Self {
                    member: Some(member),
                    ..Self::session(id, swarm)
                })
            }
            _ => None,
        }
        .map(|caller| {
            caller
                .at(auth.version)
                .with_availability(has(AVAILABILITY))
                .with_extension(serves_extension(&auth.capabilities))
        })
    }

    /// The same caller in a session negotiated at `version`.
    pub fn at(mut self, version: Version) -> Self {
        self.version = version;
        self
    }

    /// The same driver with the lifecycle capabilities it declared and the kernel
    /// accepted.
    pub fn with_lifecycle(mut self, lifecycle: bool, idempotent_lifecycle: bool) -> Self {
        self.lifecycle = lifecycle;
        self.idempotent_lifecycle = idempotent_lifecycle;
        self
    }

    /// The same caller with or without the `availability` capability.
    pub fn with_availability(mut self, availability: bool) -> Self {
        self.availability = availability;
        self
    }

    /// The same caller with or without the migration extension.
    pub fn with_extension(mut self, extension: bool) -> Self {
        self.extension = extension;
        self
    }

    /// The same caller on connection `connection`.
    pub fn on(mut self, connection: ConnectionId) -> Self {
        self.connection = Some(connection);
        self
    }

    pub fn role(&self) -> ClientRole {
        match self.principal {
            PrincipalRef::Operator(_) => ClientRole::Operator,
            PrincipalRef::Driver(_) => ClientRole::Driver,
            PrincipalRef::Observer(_) => ClientRole::Observer,
            PrincipalRef::Session(_) => ClientRole::Session,
        }
    }

    /// The credential of a session principal (SPEC §15.3).
    pub fn credential_id(&self) -> Option<swarm_kernel_core::ids::CredentialId> {
        match self.principal {
            PrincipalRef::Session(id) => Some(id),
            _ => None,
        }
    }

    pub fn driver_id(&self) -> Option<DriverId> {
        match self.principal {
            PrincipalRef::Driver(id) => Some(id),
            _ => None,
        }
    }

    pub fn operator_id(&self) -> Option<OperatorId> {
        match self.principal {
            PrincipalRef::Operator(id) => Some(id),
            _ => None,
        }
    }

    pub fn observer_id(&self) -> Option<ObserverId> {
        match self.principal {
            PrincipalRef::Observer(id) => Some(id),
            _ => None,
        }
    }
}
