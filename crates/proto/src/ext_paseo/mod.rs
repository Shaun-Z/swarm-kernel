//! Wire types of the Paseo migration extension (SPEC §15.12): registration, the switch,
//! the hand-back record, the Apply plan and shadow comparison. The kernel's own wire types
//! are elsewhere; `crates/testkit/tests/extension_boundary.rs` names each place that still
//! uses one of these.

pub mod handback;
pub mod method;
pub mod plan;
pub mod register;
pub mod shadow;
pub mod switch;
pub mod visible;

pub use method::{CAPABILITY, ExtMethod, ExtParams, serves_extension};
