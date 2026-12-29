//! Local IPC transport of the swarm communication kernel (SPEC §3, §5, §8, §12.1).
//!
//! Threading model: the synchronous request [`Service`] and its store run on one
//! dedicated thread, together with every connection's protocol state machine
//! ([`Connection`]), so token verification and the per-request credential check read
//! the store directly. The tokio side does only I/O and the transport-level limits:
//!
//! - peer user ID equal to the kernel home's owner;
//! - the handshake deadline and the cap on unauthenticated connections;
//! - a bounded read loop (chunked reads; never more than `max_frame + 4` buffered);
//! - the kernel request queue, the per-connection in-flight cap and unique request
//!   ids (it is the only side that knows what is queued);
//! - a bounded outbound queue per connection: events are dropped first, and a
//!   connection whose responses do not fit is closed (the client is not reading);
//! - a time limit for a client that takes nothing, and for what a closed connection may
//!   still take.
//!
//! The authenticated-connection cap and event routing live on the service thread.
//!
//! [`Service`]: swarm_kernel_server::Service
//! [`Connection`]: swarm_kernel_server::conn::Connection

#[cfg(unix)]
mod places;
#[cfg(unix)]
mod seats;
#[cfg(unix)]
mod turns;
#[cfg(unix)]
mod unix;

#[cfg(unix)]
pub use unix::{Report, serve};

use std::time::Duration;

/// Connection and queue limits (SPEC §5, §8). Every value is configurable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub handshake_deadline: Duration,
    pub unauthenticated: usize,
    pub authenticated: usize,
    /// Requests accepted from all connections and not yet executed.
    pub queue: usize,
    pub in_flight: usize,
    /// Encoded frames waiting to be written to one connection.
    pub outbound_bytes: usize,
    /// How long a client may take none of the bytes that wait for it before its
    /// connection is closed.
    pub write_stall: Duration,
    /// How long a closed connection may still take what was queued for it before.
    pub close_deadline: Duration,
    pub retry_after_ms: u64,
    /// How often the service's timers run.
    pub tick_interval: Duration,
    /// How long requests already accepted may run at shutdown.
    pub drain_deadline: Duration,
    /// The shadow share of `queue` (SPEC §13.7): observer requests waiting, served
    /// only when no operator or driver request is waiting.
    pub shadow_queue: usize,
    /// Authenticated connections per observer principal (SPEC §13.2).
    pub observer_connections: usize,
}

impl Limits {
    /// The fewest [`Self::authenticated`] with which an operator and a driver can be connected
    /// together: one place is kept for operators (SPEC §8).
    pub const FEWEST_CONNECTIONS: usize = 3;
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake_deadline: Duration::from_millis(5_000),
            unauthenticated: 16,
            authenticated: 64,
            queue: 1_024,
            in_flight: 64,
            outbound_bytes: 4 * 1_024 * 1_024,
            write_stall: Duration::from_millis(30_000),
            close_deadline: Duration::from_millis(5_000),
            retry_after_ms: 1_000,
            tick_interval: Duration::from_millis(100),
            drain_deadline: Duration::from_millis(5_000),
            shadow_queue: 256,
            observer_connections: 4,
        }
    }
}

/// Where the transport writes its diagnostics: identifiers, method names, error
/// codes, lengths and timings only (SPEC §12.1 logs).
pub trait Log: Send + Sync {
    fn info(&self, message: &str);
    fn warn(&self, message: &str);
}

/// A log that discards everything.
#[derive(Debug, Default)]
pub struct NoLog;

impl Log for NoLog {
    fn info(&self, _message: &str) {}
    fn warn(&self, _message: &str) {}
}
