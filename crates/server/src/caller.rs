//! The authenticated principal behind a request.

use std::collections::BTreeSet;

use swarm_kernel_core::ids::{DriverId, OperatorId, SwarmId};
use swarm_kernel_core::traits::PrincipalRef;
use swarm_kernel_proto::handshake::{ClientRole, PrincipalKind};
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
    /// The principal's credential epoch at authentication; re-validated on every
    /// request when set (SPEC §12.2). `None` only for in-process callers in tests.
    pub credential_epoch: Option<u64>,
}

impl Caller {
    pub fn operator(id: OperatorId, scopes: impl IntoIterator<Item = SwarmId>) -> Self {
        Self {
            principal: PrincipalRef::Operator(id),
            scopes: scopes.into_iter().collect(),
            idempotent_deliver: false,
            credential_epoch: None,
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
            credential_epoch: None,
        }
    }

    /// The caller of an authenticated connection; `None` unless the principal is an
    /// operator or driver whose kind matches the role (refuse when uncertain).
    pub fn from_authenticated(auth: &Authenticated) -> Option<Self> {
        let scopes = auth.auth.scopes.iter().map(|s| s.0);
        let principal = &auth.auth.principal;
        match (auth.role, principal.kind) {
            (ClientRole::Operator, PrincipalKind::Operator) => Some(Self::operator(
                OperatorId::parse(&principal.id).ok()?,
                scopes,
            )),
            (ClientRole::Driver, PrincipalKind::Driver) => {
                let idempotent = auth
                    .capabilities
                    .iter()
                    .any(|c| c.0.to_string() == "idempotent_deliver");
                Some(Self::driver(
                    DriverId::parse(&principal.id).ok()?,
                    scopes,
                    idempotent,
                ))
            }
            _ => None,
        }
    }

    pub fn role(&self) -> ClientRole {
        match self.principal {
            PrincipalRef::Operator(_) => ClientRole::Operator,
            PrincipalRef::Driver(_) => ClientRole::Driver,
        }
    }

    pub fn driver_id(&self) -> Option<DriverId> {
        match self.principal {
            PrincipalRef::Driver(id) => Some(id),
            PrincipalRef::Operator(_) => None,
        }
    }
}
