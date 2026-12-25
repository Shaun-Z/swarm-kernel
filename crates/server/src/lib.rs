//! Request service of the swarm communication kernel (protocol 0.1). It executes every
//! method over the core traits — stores, clock, randomness, failpoints — and returns a
//! response plus the events to route. No I/O, no async, no sleeping: timers advance
//! only through [`service::Service::tick`].
//!
//! [`conn::Connection`] is the per-connection state machine in front of the service:
//! handshake, envelope rules, role checks and request ids in flight.

pub mod approval;
pub mod auth;
pub mod caller;
pub mod config;
pub mod conn;
mod content;
mod cursor;
mod damage;
pub mod event;
pub(crate) mod ext_paseo;
mod members;
mod methods;
pub mod rate;
pub mod service;
mod stored;

pub use caller::Caller;
pub use config::Config;
pub use event::{Event, Reply};
pub use ext_paseo::adopt::{AdoptCheck, AdoptView};
pub use ext_paseo::comparison;
pub use ext_paseo::offline::{
    LOCAL_CLI_CONSUMER, OfflineCheck, OfflineRequest, OfflineState, OfflineView,
};
pub use ext_paseo::switch::{Imported, OpenNow};
pub use methods::open::Openable;
pub use methods::status::{DriverStatus, OwnerStatus, Ownership};
pub use service::{Service, Store};
pub use stored::Forms;
