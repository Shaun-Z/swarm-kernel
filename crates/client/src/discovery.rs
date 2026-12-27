//! Where the kernel of a kernel home listens, and the secret that proves it (SPEC §11).

use std::path::Path;

use serde::Deserialize;
use swarm_kernel_core::ids::KernelInstanceId;
use swarm_kernel_proto::strict;
use swarm_kernel_proto::text::{Bytes32, Str};

use crate::file;

const FILE: &str = "discovery.json";
const MAX_FILE: usize = 4_096;
const FORMAT: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case", deny_unknown_fields)]
pub enum Endpoint {
    Unix { path: String },
    NamedPipe { name: String },
}

impl Endpoint {
    fn is_valid(&self) -> bool {
        let (text, prefix) = match self {
            Self::Unix { path } => (path, "/"),
            Self::NamedPipe { name } => (name, r"\\.\pipe\"),
        };
        text.len() > prefix.len() && text.starts_with(prefix) && !text.chars().any(char::is_control)
    }
}

/// The file. It has no debug form that shows the secret.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discovery {
    format: u64,
    #[allow(dead_code, reason = "the handshake finds the version")]
    versions: Vec<String>,
    pub endpoint: Endpoint,
    pub kernel_instance_id: Str<KernelInstanceId>,
    #[allow(dead_code, reason = "only a hint for a human")]
    pid: u32,
    pub discovery_secret: Bytes32,
}

/// "Kernel unavailable": no file, one that is not private, or one that this client does not know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unavailable;

impl Discovery {
    pub fn read(home: &Path) -> Result<Self, Unavailable> {
        file::check_dir(home).map_err(|_| Unavailable)?;
        let bytes = file::read(&home.join(FILE), MAX_FILE, false).map_err(|_| Unavailable)?;
        Self::parse(&bytes)
    }

    fn parse(bytes: &[u8]) -> Result<Self, Unavailable> {
        strict::check(bytes).map_err(|_| Unavailable)?;
        let found: Self = serde_json::from_slice(bytes).map_err(|_| Unavailable)?;
        if found.format == FORMAT && found.endpoint.is_valid() {
            Ok(found)
        } else {
            Err(Unavailable)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn file() -> Value {
        json!({"format": 1, "versions": ["0.4"], "pid": 7,
            "endpoint": {"transport": "unix", "path": "/run/k.sock"},
            "kernel_instance_id": "inst_0123456789ABCDEFGHJKMNPQRS",
            "discovery_secret": swarm_kernel_proto::b64::encode(&[7; 32])})
    }

    #[test]
    fn a_file_that_this_client_does_not_know_is_no_kernel() {
        let read = |v: &Value| Discovery::parse(v.to_string().as_bytes());
        assert!(read(&file()).is_ok());
        let changes = [
            ("/format", json!(2)),
            ("/endpoint/path", json!("run/k.sock")),
            ("/endpoint/path", json!("/run/k\n.sock")),
            ("/endpoint/transport", json!("tcp")),
            ("/discovery_secret", json!("short")),
        ];
        for (at, value) in changes {
            let mut v = file();
            *v.pointer_mut(at).unwrap() = value;
            assert!(read(&v).is_err(), "{v}");
        }
        for at in ["", "/endpoint"] {
            let mut v = file();
            v.pointer_mut(at).unwrap()["later"] = json!(1);
            assert!(read(&v).is_err(), "{v}");
        }
        let twice = file().to_string().replacen('{', r#"{"format":1,"#, 1);
        assert!(Discovery::parse(twice.as_bytes()).is_err());
    }
}
