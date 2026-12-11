//! Service settings (SPEC §8 defaults). Every value is configurable per kernel home.

use swarm_kernel_core::ids::{KernelInstanceId, NodeId};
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
    /// Shadow comparison limits (SPEC §13.7).
    pub shadow: ShadowLimits,
    /// This start's `kernel_instance_id`: grants of other instances never authorize
    /// (SPEC §12.4). `None` refuses every request that needs a grant.
    pub kernel_instance: Option<KernelInstanceId>,
    /// `capability.check` budget per (principal, Swarm) (SPEC §14.11).
    pub capability_check: crate::rate::CheckRate,
}

/// Shadow comparison defaults (SPEC §13.7), configurable per kernel home.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowLimits {
    pub per_window: u64,
    pub per_kernel: u64,
    /// Observations accepted per observer principal per second.
    pub rate_per_second: u64,
    pub clock_skew_ms: u64,
    pub late_threshold_ms: u64,
    pub stage_horizon_ms: u64,
    pub retention_ms: u64,
    /// The farthest `observed_from` may lie before the open.
    pub observed_from_max_ms: u64,
}

impl ShadowLimits {
    pub const DEFAULT: Self = Self {
        per_window: 1_000_000,
        per_kernel: 5_000_000,
        rate_per_second: 2_000,
        clock_skew_ms: 60_000,
        late_threshold_ms: 60_000,
        stage_horizon_ms: 300_000,
        retention_ms: 30 * 24 * 60 * 60 * 1_000,
        observed_from_max_ms: 600_000,
    };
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
            shadow: ShadowLimits::DEFAULT,
            kernel_instance: None,
            capability_check: crate::rate::CheckRate::DEFAULT,
        }
    }
}
