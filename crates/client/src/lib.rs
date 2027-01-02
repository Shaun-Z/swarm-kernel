//! A client of the swarm communication kernel. It finds the kernel of a kernel home (SPEC §11),
//! verifies it (§5) and makes calls. [`agent`] acts for one session with its credential
//! (§15.3), [`tools`] has what an agent may ask for, and [`mcp`] offers that to a harness as an MCP
//! server over stdio. A command asks [`tools`] itself.
//!
//! It opens no ledger, needs no harness, and reads answers as §15.15 asks: what a later 0.4
//! kernel adds is ignored.

pub mod agent;
pub mod connection;
pub mod discovery;
pub mod end;
pub mod escape;
mod file;
pub mod input;
pub mod key;
pub mod mcp;
mod memory;
pub mod plain;
pub mod texts;
pub mod time;
pub mod token;
pub mod tools;
