//! Sans-io wire protocol of the swarm communication kernel (protocol 0.1,
//! `protocol/SPEC.md`). No sockets: transports feed bytes into [`frame`] and
//! act on what [`envelope`] decodes.

pub mod adopt;
pub mod authority;
pub mod availability;
pub mod b64;
pub mod canonical;
pub mod credential;
pub mod envelope;
pub mod ext_paseo;
pub mod frame;
pub mod handshake;
pub mod inbox;
pub mod lifecycle;
pub mod preauth;
pub mod strict;
pub mod text;
pub mod wire;

pub use ext_paseo::{handback, shadow};

/// Protocol versions this implementation supports.
pub const SUPPORTED_VERSIONS: [handshake::Version; 3] = [
    handshake::Version::V0_1,
    handshake::Version::V0_2,
    handshake::Version::V0_3,
];
