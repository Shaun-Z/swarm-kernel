//! Manual clock, deterministic randomness and named failpoints.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use swarm_kernel_core::traits::{
    Clock, FaultInjector, InjectedFault, MonoMs, RandomError, RandomSource, WallMs,
};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A clock the test moves by hand. Wall and monotonic time move independently.
#[derive(Debug)]
pub struct ManualClock {
    inner: Mutex<(WallMs, MonoMs)>,
}

impl ManualClock {
    pub fn new(wall: WallMs) -> Self {
        Self {
            inner: Mutex::new((wall, MonoMs(0))),
        }
    }

    /// Another clock that shows the same time.
    pub fn copy(&self) -> Self {
        Self {
            inner: Mutex::new(*lock(&self.inner)),
        }
    }

    /// Advances both clocks.
    pub fn advance(&self, ms: u64) {
        let mut g = lock(&self.inner);
        g.0 = WallMs(g.0.0.saturating_add(ms));
        g.1 = MonoMs(g.1.0.saturating_add(ms));
    }

    /// Steps the wall clock only (a clock jump).
    pub fn set_wall(&self, wall: WallMs) {
        lock(&self.inner).0 = wall;
    }

    /// Advances the monotonic clock only.
    pub fn advance_monotonic(&self, ms: u64) {
        let mut g = lock(&self.inner);
        g.1 = MonoMs(g.1.0.saturating_add(ms));
    }
}

impl Clock for ManualClock {
    fn wall(&self) -> WallMs {
        lock(&self.inner).0
    }

    fn monotonic(&self) -> MonoMs {
        lock(&self.inner).1
    }
}

/// Fills every buffer with one byte value.
#[derive(Clone, Copy, Debug)]
pub struct FixedRandom(pub u8);

impl RandomSource for FixedRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
        buf.fill(self.0);
        Ok(())
    }
}

/// A deterministic, non-cryptographic stream (splitmix64) for reproducible IDs.
#[derive(Debug)]
pub struct SeededRandom {
    state: Mutex<u64>,
}

impl SeededRandom {
    pub fn new(seed: u64) -> Self {
        Self {
            state: Mutex::new(seed),
        }
    }
}

impl RandomSource for SeededRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
        let mut state = lock(&self.state);
        for chunk in buf.chunks_mut(8) {
            *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = *state;
            z = (z ^ z.wrapping_shr(30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ z.wrapping_shr(27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z.wrapping_shr(31);
            let bytes = z.to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(bytes) {
                *dst = src;
            }
        }
        Ok(())
    }
}

/// What `rotate_leaked` reads stored contents with, as the program does. The IDs of the work
/// that it issues never repeat within a test.
pub fn forms() -> swarm_kernel_server::Forms<'static> {
    static IDS: SeededRandom = SeededRandom {
        state: Mutex::new(0x1EAF),
    };
    swarm_kernel_server::Forms(&IDS)
}

/// A randomness source that always fails.
#[derive(Clone, Copy, Debug)]
pub struct BrokenRandom;

impl RandomSource for BrokenRandom {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError)
    }
}

/// Named failpoints. An armed point fails its next `times` checks; every check is
/// counted so tests can assert that a point was reached.
#[derive(Debug, Default)]
pub struct Failpoints {
    inner: Mutex<FailState>,
    hooks: Mutex<Hooks>,
}

/// One-shot actions run at a point's next check, before its fault decision: a test
/// runs another connection's write there to interleave two writers at an exact step
/// (Lead #224 B3), with no sleeps.
#[derive(Default)]
struct Hooks(BTreeMap<&'static str, Box<dyn FnOnce() + Send>>);

impl std::fmt::Debug for Hooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.keys()).finish()
    }
}

#[derive(Debug, Default)]
struct FailState {
    armed: BTreeMap<&'static str, u32>,
    hits: BTreeMap<&'static str, u64>,
    /// How many checks from now the one is that fails.
    at: BTreeMap<&'static str, u64>,
    /// Trigger → the point that fails from then on.
    after: BTreeMap<&'static str, &'static str>,
}

impl Failpoints {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn arm(&self, point: &'static str, times: u32) {
        lock(&self.inner).armed.insert(point, times);
    }

    /// Only the `nth` check of `point` from now on fails, counted from 1.
    pub fn arm_at(&self, point: &'static str, nth: u64) {
        lock(&self.inner).at.insert(point, nth);
    }

    /// Every check of `point` fails once `trigger` was checked without a fault.
    pub fn arm_after(&self, trigger: &'static str, point: &'static str) {
        lock(&self.inner).after.insert(trigger, point);
    }

    pub fn disarm(&self, point: &'static str) {
        let mut g = lock(&self.inner);
        g.armed.remove(point);
        g.at.remove(point);
        g.after.retain(|_, p| *p != point);
    }

    /// Runs `action` once, at the next check of `point` (before that check counts or
    /// fails). The action runs on the checking thread, with no lock of this injector
    /// held.
    pub fn hook(&self, point: &'static str, action: impl FnOnce() + Send + 'static) {
        lock(&self.hooks).0.insert(point, Box::new(action));
    }

    /// Whether another connection may write during the next call ([`Self::hook`]).
    pub fn hooked(&self) -> bool {
        !lock(&self.hooks).0.is_empty()
    }

    /// How often `point` was checked.
    pub fn hits(&self, point: &'static str) -> u64 {
        lock(&self.inner).hits.get(point).copied().unwrap_or(0)
    }
}

impl FaultInjector for Failpoints {
    fn check(&self, point: &'static str) -> Result<(), InjectedFault> {
        let hook = lock(&self.hooks).0.remove(point);
        if let Some(action) = hook {
            action();
        }
        let mut g = lock(&self.inner);
        let hits = g.hits.entry(point).or_insert(0);
        *hits = hits.saturating_add(1);
        if let Some(left) = g.at.get_mut(point) {
            *left = left.saturating_sub(1);
            if *left == 0 {
                g.at.remove(point);
                return Err(InjectedFault { point });
            }
        }
        match g.armed.get_mut(point) {
            Some(left) if *left > 0 => {
                *left = left.saturating_sub(1);
                Err(InjectedFault { point })
            }
            _ => {
                if let Some(next) = g.after.get(point).copied() {
                    g.armed.insert(next, u32::MAX);
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clocks_move_independently() {
        let c = ManualClock::new(WallMs(1_000));
        c.advance(5);
        c.set_wall(WallMs(10));
        c.advance_monotonic(7);
        assert_eq!((c.wall(), c.monotonic()), (WallMs(10), MonoMs(12)));
    }

    #[test]
    fn seeded_random_is_reproducible() {
        let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
        SeededRandom::new(1).fill(&mut a).unwrap();
        SeededRandom::new(1).fill(&mut b).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 20]);
    }

    #[test]
    fn a_failpoint_can_fail_one_check_only() {
        let f = Failpoints::new();
        f.arm_at("p", 3);
        let failed: Vec<bool> = (0..5).map(|_| f.check("p").is_err()).collect();
        assert_eq!(failed, [false, false, true, false, false]);
    }

    #[test]
    fn failpoints_fail_the_armed_number_of_times() {
        let f = Failpoints::new();
        f.arm("p", 2);
        assert!(f.check("p").is_err());
        assert!(f.check("p").is_err());
        assert!(f.check("p").is_ok());
        assert_eq!(f.hits("p"), 3);
        assert!(f.check("q").is_ok());
    }
}
