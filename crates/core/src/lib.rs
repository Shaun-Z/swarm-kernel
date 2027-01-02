//! Pure domain logic of the swarm communication kernel.
//!
//! No I/O, no async, no clocks or randomness of its own: everything that touches the
//! outside world is a trait in [`traits`], implemented elsewhere.

pub mod asked;
pub mod authority;
pub mod authz;
pub mod availability;
pub mod base32;
pub mod binding;
pub mod credential;
pub mod deadline;
pub mod delivery;
pub mod error;
pub mod ext_paseo;
pub mod fifo;
pub mod fingerprint;
pub mod ids;
pub mod leaked;
pub mod lineage;
pub mod operator;
pub mod policy;
pub mod shown;
pub mod traits;

pub use error::{ErrorCode, KernelError};
