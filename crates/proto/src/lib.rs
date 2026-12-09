//! Sans-io wire protocol of the swarm communication kernel (protocol 0.1,
//! `kernel/protocol/SPEC.md`). No sockets: transports feed bytes into [`frame`] and
//! act on what [`envelope`] decodes.

pub mod b64;
pub mod envelope;
pub mod frame;
pub mod handshake;
pub mod preauth;
pub mod shadow;
pub mod strict;
pub mod text;
pub mod wire;

/// Protocol versions this implementation supports.
pub const SUPPORTED_VERSIONS: [handshake::Version; 2] =
    [handshake::Version::V0_1, handshake::Version::V0_2];
