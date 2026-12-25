//! Method handlers, one file per family. Each returns the `result` object and the
//! events committed with it.

pub(crate) mod adopt;
pub(crate) mod authority;
mod availability;
mod control;
mod credential;
pub(crate) mod domain;
mod downgrade;
pub(crate) mod driver;
mod inbox;
mod intents;
mod left_over;
pub(crate) mod lifecycle;
mod manifest;
mod messages;
pub(crate) mod offline;
pub(crate) mod open;
pub(crate) mod operator;
pub(crate) mod page;
mod sessions;
pub(crate) mod shadow;
pub(crate) mod status;
mod switch;

use serde_json::{Map, Value};
use swarm_kernel_core::error::KernelError;

use crate::event::Event;

pub(crate) type Outcome = Result<(Map<String, Value>, Vec<Event>), KernelError>;
