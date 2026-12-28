//! Test-only support for the kernel crates: deterministic fakes for every I/O seam in
//! `swarm_kernel_core::traits`, a pure single-delivery simulator, and the conformance
//! vector runner over `protocol/vectors`.
//!
//! Never a dependency of the kernel binary.

pub mod audit_kinds;
pub mod backend;
pub mod compared_events;
pub mod fakes;
pub mod growth;
pub mod harness;
pub mod known_ends;
pub mod parts;
pub mod schema;
pub mod session_rows;
pub mod sim;
pub mod spec_text;
pub mod store;
pub mod vectors;
mod vectors_authority;
mod vectors_availability;
mod vectors_lifecycle;
mod vectors_policy;
mod vectors_service;
mod vectors_shadow;
