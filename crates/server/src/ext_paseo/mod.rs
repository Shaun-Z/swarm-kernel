//! The Paseo migration extension in the service (SPEC §15.12): the switch, the way back
//! (online and offline), the adoption of a `native` Swarm and shadow comparison.

pub(crate) mod adopt;
pub mod comparison;
pub(crate) mod downgrade;
pub(crate) mod manifest;
pub(crate) mod offline;
pub(crate) mod shadow;
pub(crate) mod switch;
