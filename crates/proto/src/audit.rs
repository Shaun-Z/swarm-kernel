//! The audit trail of one Swarm for its operator (`audit.list`, `schema/audit.json`).

use serde::{Deserialize, Serialize};
use swarm_kernel_core::ids::{DeliveryId, SwarmId};

use crate::text::{Cursor, Str, Uint53, present};
use crate::wire::Limits;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditListParams {
    pub swarm_id: Str<SwarmId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub limit: Option<u16>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cursor: Option<Cursor>,
}

impl AuditListParams {
    pub const DEFAULT_LIMIT: u16 = 50;
    pub const MAX_LIMIT: u16 = 200;
    /// The longest `detail` of an entry, in bytes.
    pub const DETAIL: usize = 2_048;
}

impl Limits for AuditListParams {
    fn within_limits(&self) -> bool {
        self.limit
            .is_none_or(|n| (1..=Self::MAX_LIMIT).contains(&n))
    }
}

/// The result schema is open to later fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditListResult {
    pub as_of_ms: Uint53,
    /// The newest first.
    pub entries: Vec<AuditEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<Cursor>,
}

/// One event. A field that cannot be read is left out and named in `damaged`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at_ms: Option<Uint53>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub detail_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_id: Option<Str<DeliveryId>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub damaged: Vec<&'static str>,
}
