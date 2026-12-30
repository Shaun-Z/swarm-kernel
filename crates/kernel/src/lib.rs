//! The `swarm-kernel` binary's modules (SPEC §12), as a library so the command
//! logic can be tested without a process or a real terminal. Only `main.rs` and
//! the crate's own tests use it.

pub mod adopt;
pub mod agent;
pub mod approvals_list;
pub mod cli;
pub mod config;
pub mod downgrade;
pub mod gated_operator;
pub mod home;
pub mod leaked;
pub mod log;
pub mod online_operator;
pub mod operator;
mod operator_change;
pub mod operator_read;
pub mod os;
pub mod passphrase;
pub mod prepare;
pub mod reading;
pub mod sessions;
pub mod summary;
pub mod terminal;
