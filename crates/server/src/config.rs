//! Service settings (SPEC §8 defaults). Every value is configurable per kernel home.

use swarm_kernel_core::ids::NodeId;
use swarm_kernel_core::traits::QueueLimits;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// This node: the `origin_node` of every admitted message.
    pub node_id: NodeId,
    /// Monotonic lease lifetime (SPEC §7.1 `driver.lease`).
    pub lease_ttl_ms: u64,
    /// Restart grace period from service start (SPEC §8).
    pub restart_grace_ms: u64,
    /// Queue caps for admission (SPEC §7.1 `message.send` rule 6).
    pub queue: QueueLimits,
    /// `retry_after_ms` sent with `busy`.
    pub busy_retry_after_ms: u64,
    /// Minimum spacing of `delivery.available` per driver (SPEC §7.1 events).
    pub available_interval_ms: u64,
    /// How long an idempotency key is remembered, from admission (SPEC §8: 7 days,
    /// at least the longest `expiry_minutes`).
    pub idempotency_window_ms: u64,
    /// Ledger retention (SPEC §8): `None` keeps every message (the default).
    pub retention_ms: Option<u64>,
    /// Minimum spacing of retention passes.
    pub retention_interval_ms: u64,
    /// Most messages one retention pass prunes (SPEC §8: bounded passes).
    pub retention_batch: u64,
    /// The negotiated frame limit; no response may exceed it (SPEC §7.1).
    pub max_frame: usize,
}

impl Config {
    pub const DEFAULT_LEASE_TTL_MS: u64 = 120_000;
    pub const DEFAULT_RESTART_GRACE_MS: u64 = 60_000;

    /// SPEC defaults where SPEC defines them; queue caps are kernel defaults.
    pub const fn new(node_id: NodeId) -> Self {
        Self {
            node_id,
            lease_ttl_ms: Self::DEFAULT_LEASE_TTL_MS,
            restart_grace_ms: Self::DEFAULT_RESTART_GRACE_MS,
            queue: QueueLimits {
                per_sender: 256,
                per_recipient: 256,
                per_swarm: 4_096,
                per_kernel: 16_384,
            },
            busy_retry_after_ms: 1_000,
            available_interval_ms: 100,
            idempotency_window_ms: 7 * 24 * 60 * 60 * 1_000,
            retention_ms: None,
            retention_interval_ms: 60 * 60 * 1_000,
            retention_batch: 1_000,
            max_frame: 1_048_576,
        }
    }
}
