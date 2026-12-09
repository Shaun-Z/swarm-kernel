//! Method handlers, one file per family. Each returns the `result` object and the
//! events committed with it.

mod control;
mod driver;
mod messages;
pub(crate) mod shadow;

use serde_json::{Map, Value};
use swarm_kernel_core::error::KernelError;

use crate::event::Event;

pub(crate) type Outcome = Result<(Map<String, Value>, Vec<Event>), KernelError>;
