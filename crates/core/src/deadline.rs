//! Wall-clock deadlines that a backward clock jump cannot extend (ADR 034151 §4).
//!
//! `expires_at` is persisted in UTC wall-clock time. Within one process the kernel
//! keeps an effective "now" that advances by at least the monotonic time elapsed, so a
//! wall clock stepped backwards does not postpone a recorded deadline. A forward jump
//! is taken as is: it may expire messages early, which the caller logs.

use crate::traits::{MonoMs, WallMs};

/// The effective wall time of one process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveWall {
    now: WallMs,
    mono: MonoMs,
}

/// How an observation related to the wall clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockJump {
    None,
    /// The wall clock was behind the monotonic estimate by this many ms; ignored.
    Backward(u64),
    /// The wall clock was ahead of the monotonic estimate by this many ms; adopted.
    Forward(u64),
}

/// Jumps smaller than this are ordinary drift and not reported.
pub const JUMP_REPORT_MS: u64 = 1_000;

impl EffectiveWall {
    pub const fn start(wall: WallMs, mono: MonoMs) -> Self {
        Self { now: wall, mono }
    }

    pub const fn now(&self) -> WallMs {
        self.now
    }

    /// Advances to a new reading of both clocks and returns the effective wall time.
    /// A monotonic reading that goes backwards counts as no elapsed time.
    pub fn observe(&mut self, wall: WallMs, mono: MonoMs) -> (WallMs, ClockJump) {
        let elapsed = mono.0.saturating_sub(self.mono.0);
        let estimate = self.now.0.saturating_add(elapsed);
        let jump = if wall.0 >= estimate {
            let ahead = wall.0.saturating_sub(estimate);
            if ahead >= JUMP_REPORT_MS {
                ClockJump::Forward(ahead)
            } else {
                ClockJump::None
            }
        } else {
            let behind = estimate.saturating_sub(wall.0);
            if behind >= JUMP_REPORT_MS {
                ClockJump::Backward(behind)
            } else {
                ClockJump::None
            }
        };
        self.now = WallMs(estimate.max(wall.0));
        self.mono = MonoMs(self.mono.0.max(mono.0));
        (self.now, jump)
    }
}

/// A deadline has passed when the effective time reaches it.
pub const fn passed(now: WallMs, expires_at: WallMs) -> bool {
    now.0 >= expires_at.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backward_jump_does_not_extend_a_deadline() {
        let expires = WallMs(1_700_001_800_000);
        let mut clock = EffectiveWall::start(WallMs(1_700_000_000_000), MonoMs(0));
        let (now, _) = clock.observe(WallMs(1_700_000_100_000), MonoMs(100_000));
        assert!(!passed(now, expires));
        let (now, jump) = clock.observe(WallMs(1_699_999_500_000), MonoMs(110_000));
        assert_eq!(now, WallMs(1_700_000_110_000));
        assert_eq!(jump, ClockJump::Backward(610_000));
        // Wall still says 10 s early, but 1,800 s have elapsed monotonically.
        let (now, _) = clock.observe(WallMs(1_700_001_790_000), MonoMs(1_800_000));
        assert!(passed(now, expires));
    }

    #[test]
    fn forward_jump_is_adopted_and_reported() {
        let mut clock = EffectiveWall::start(WallMs(1_000), MonoMs(0));
        assert_eq!(
            clock.observe(WallMs(10_000), MonoMs(10)),
            (WallMs(10_000), ClockJump::Forward(8_990))
        );
        assert_eq!(
            clock.observe(WallMs(10_000), MonoMs(5)),
            (WallMs(10_000), ClockJump::None),
            "monotonic going back adds nothing"
        );
    }
}
