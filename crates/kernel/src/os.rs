//! Operating-system implementations of the core seams: randomness and clocks.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use swarm_kernel_core::traits::{Clock, MonoMs, RandomError, RandomSource, WallMs};

/// Randomness from the operating system. On Unix this reads `/dev/urandom`; other
/// platforms have no source until the platform crate exists, and every draw fails
/// (callers refuse the operation).
#[derive(Debug, Default)]
pub struct OsRandom;

impl RandomSource for OsRandom {
    #[cfg(unix)]
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom").map_err(|_| RandomError)?;
        f.read_exact(buf).map_err(|_| RandomError)
    }

    #[cfg(not(unix))]
    fn fill(&self, _buf: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError)
    }
}

/// The system wall clock and a process-local monotonic clock.
#[derive(Debug)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn wall(&self) -> WallMs {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        WallMs(u64::try_from(ms).unwrap_or(u64::MAX))
    }

    fn monotonic(&self) -> MonoMs {
        MonoMs(u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX))
    }
}

/// Wall time now, for commands that write without a service.
pub fn now() -> WallMs {
    SystemClock::new().wall()
}
