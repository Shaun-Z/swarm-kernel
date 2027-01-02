//! Method handlers, one file per family. Each returns the `result` object and the
//! events committed with it.

mod approval_list;
pub(crate) mod authority;
mod availability;
pub(crate) mod control;
mod credential;
mod diagnostic;
pub(crate) mod domain;
pub(crate) mod driver;
mod inbox;
pub(crate) mod intents;
mod left_over;
pub(crate) mod lifecycle;
mod messages;
pub(crate) mod open;
pub(crate) mod operator;
pub(crate) mod page;
mod sending;
mod sessions;
pub(crate) mod status;

#[cfg(feature = "test-fixtures")]
pub use driver::SelectionTest;
use serde_json::{Map, Value};
use swarm_kernel_core::error::KernelError;

use crate::event::Event;

pub(crate) type Outcome = Result<(Map<String, Value>, Vec<Event>), KernelError>;
