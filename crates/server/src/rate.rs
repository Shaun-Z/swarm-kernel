//! The `capability.check` budget (SPEC §14.11; Lead rulings #1693 D2, #1699, #1709):
//! one token bucket per (principal, Swarm), in memory only.
//!
//! Every allowed call writes one audit row, and audit rows are never pruned (§8), so
//! the bucket bounds the ledger growth one principal can cause in one Swarm: at most
//! `burst + per_minute × 1,440` rows per day. A bucket keyed by Swarm alone would let
//! one Driver spend another's budget.
//!
//! A bucket is never dropped when a connection closes: a reconnect would otherwise
//! refill the burst. Only a bucket that has refilled to full is evicted, because a
//! full bucket carries no debt and evicting it equals keeping it. The map is
//! therefore bounded by the (principal, Swarm) pairs that called within the last
//! refill period, at most the principals that exist × the Swarms in their scopes;
//! a revoked principal's buckets refill and are evicted like any other. A
//! kernel restart refills every bucket (a recorded residual: restarts are operator
//! actions, not client actions).

use std::collections::BTreeMap;

use swarm_kernel_core::ids::SwarmId;
use swarm_kernel_core::traits::{MonoMs, PrincipalRef};

/// Units per call: a refill of `per_minute` units per millisecond adds `per_minute`
/// calls per 60,000 ms, so the arithmetic stays in integers.
const UNITS_PER_CALL: u64 = 60_000;

/// The configured bound (validated at serve start: `burst` 1–10,000, `per_minute`
/// 1–6,000).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckRate {
    pub burst: u32,
    pub per_minute: u32,
}

impl CheckRate {
    /// Lead ruling #1699: 60 + 14,400 rows per day per (principal, Swarm).
    pub const DEFAULT: Self = Self {
        burst: 60,
        per_minute: 10,
    };
    pub const MAX_BURST: u32 = 10_000;
    pub const MAX_PER_MINUTE: u32 = 6_000;

    pub fn is_valid(&self) -> bool {
        (1..=Self::MAX_BURST).contains(&self.burst)
            && (1..=Self::MAX_PER_MINUTE).contains(&self.per_minute)
    }

    fn capacity(&self) -> u64 {
        u64::from(self.burst).saturating_mul(UNITS_PER_CALL)
    }
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    units: u64,
    at: MonoMs,
}

#[derive(Debug, Default)]
pub(crate) struct CheckBudget {
    buckets: BTreeMap<(PrincipalRef, SwarmId), Bucket>,
}

impl CheckBudget {
    fn refilled(rate: CheckRate, b: Bucket, now: MonoMs) -> u64 {
        let elapsed = now.0.saturating_sub(b.at.0);
        b.units
            .saturating_add(elapsed.saturating_mul(u64::from(rate.per_minute)))
            .min(rate.capacity())
    }

    /// Takes one call from the pair's budget, or returns the milliseconds until one
    /// call is available.
    pub fn take(
        &mut self,
        rate: CheckRate,
        principal: PrincipalRef,
        swarm: SwarmId,
        now: MonoMs,
    ) -> Result<(), u64> {
        let key = (principal, swarm);
        let units = match self.buckets.get(&key) {
            Some(b) => Self::refilled(rate, *b, now),
            None => rate.capacity(),
        };
        if units >= UNITS_PER_CALL {
            self.buckets.insert(
                key,
                Bucket {
                    units: units.saturating_sub(UNITS_PER_CALL),
                    at: now,
                },
            );
            Ok(())
        } else {
            self.buckets.insert(key, Bucket { units, at: now });
            let missing = UNITS_PER_CALL.saturating_sub(units);
            let per_ms = u64::from(rate.per_minute).max(1);
            Err(missing.div_ceil(per_ms))
        }
    }

    /// Evicts every bucket that has refilled to full (it carries no debt).
    pub fn evict_full(&mut self, rate: CheckRate, now: MonoMs) {
        let capacity = rate.capacity();
        self.buckets
            .retain(|_, b| Self::refilled(rate, *b, now) < capacity);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use swarm_kernel_core::ids::DriverId;

    fn key(n: u128) -> (PrincipalRef, SwarmId) {
        (
            PrincipalRef::Driver(DriverId::from_u128(n)),
            SwarmId::from_u128(7),
        )
    }

    #[test]
    fn burst_then_refill_per_minute() {
        let rate = CheckRate {
            burst: 3,
            per_minute: 10,
        };
        let mut b = CheckBudget::default();
        let (p, s) = key(1);
        for _ in 0..3 {
            assert_eq!(b.take(rate, p, s, MonoMs(0)), Ok(()));
        }
        // One call per 6,000 ms at 10/min.
        assert_eq!(b.take(rate, p, s, MonoMs(0)), Err(6_000));
        assert_eq!(b.take(rate, p, s, MonoMs(5_999)), Err(1));
        assert_eq!(b.take(rate, p, s, MonoMs(6_000)), Ok(()));
        assert_eq!(b.take(rate, p, s, MonoMs(6_000)), Err(6_000));
    }

    #[test]
    fn pairs_are_independent() {
        let rate = CheckRate {
            burst: 1,
            per_minute: 1,
        };
        let mut b = CheckBudget::default();
        let (p1, s) = key(1);
        let (p2, _) = key(2);
        assert_eq!(b.take(rate, p1, s, MonoMs(0)), Ok(()));
        assert!(b.take(rate, p1, s, MonoMs(0)).is_err());
        assert_eq!(b.take(rate, p2, s, MonoMs(0)), Ok(()));
        let other = SwarmId::from_u128(8);
        assert_eq!(b.take(rate, p1, other, MonoMs(0)), Ok(()));
    }

    #[test]
    fn only_full_buckets_are_evicted() {
        let rate = CheckRate {
            burst: 2,
            per_minute: 60,
        };
        let mut b = CheckBudget::default();
        let (p, s) = key(1);
        assert_eq!(b.take(rate, p, s, MonoMs(0)), Ok(()));
        assert_eq!(b.take(rate, p, s, MonoMs(0)), Ok(()));
        // In debt: kept, and a refused call does not reset the debt.
        b.evict_full(rate, MonoMs(500));
        assert_eq!(b.len(), 1);
        assert!(b.take(rate, p, s, MonoMs(500)).is_err());
        // 2 calls at 60/min refill in 2,000 ms: full, evicted.
        b.evict_full(rate, MonoMs(1_999));
        assert_eq!(b.len(), 1);
        b.evict_full(rate, MonoMs(2_000));
        assert_eq!(b.len(), 0);
    }

    #[test]
    fn bounds_and_defaults() {
        assert!(CheckRate::DEFAULT.is_valid());
        assert_eq!(
            CheckRate::DEFAULT,
            CheckRate {
                burst: 60,
                per_minute: 10
            }
        );
        for (burst, per_minute, ok) in [
            (0, 10, false),
            (1, 1, true),
            (10_000, 6_000, true),
            (10_001, 10, false),
            (60, 0, false),
            (60, 6_001, false),
        ] {
            assert_eq!(CheckRate { burst, per_minute }.is_valid(), ok);
        }
    }
}
