//! `message.list` cursors: opaque to clients, valid only for the same params.
//!
//! Layout (base64url): 8-byte tag of the params ‖ 16-byte origin node ‖ 8-byte seq of
//! the last message returned. A forged position only moves the page start; visibility
//! is re-checked for every message, so a cursor never grants access.

use sha2::{Digest, Sha256};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{MessageId, NodeId, Seq, SwarmId};
use swarm_kernel_proto::b64;
use swarm_kernel_proto::text::Cursor;
use swarm_kernel_proto::wire::MessageListParams;

const LEN: usize = 32;

/// The tag binding a cursor to the params it was issued for (all but `cursor`).
pub fn tag(params: &MessageListParams) -> Result<[u8; 8], KernelError> {
    let mut unbound = params.clone();
    unbound.cursor = None;
    let bytes = serde_json::to_vec(&unbound).map_err(|_| KernelError::Internal)?;
    let mut hash = Sha256::new();
    hash.update(b"swarm-kernel/list-cursor/1");
    hash.update(&bytes);
    let digest: [u8; 32] = hash.finalize().into();
    let mut out = [0u8; 8];
    out.copy_from_slice(digest.get(..8).ok_or(KernelError::Internal)?);
    Ok(out)
}

pub fn encode(tag: [u8; 8], last: &MessageId) -> Result<Cursor, KernelError> {
    let mut bytes = Vec::with_capacity(LEN);
    bytes.extend_from_slice(&tag);
    bytes.extend_from_slice(&last.origin_node.as_u128().to_be_bytes());
    bytes.extend_from_slice(&last.origin_seq.get().to_be_bytes());
    Cursor::try_from(b64::encode(&bytes)).map_err(|_| KernelError::Internal)
}

fn invalid() -> KernelError {
    KernelError::InvalidParams("cursor is not valid for these params".into())
}

/// The position after which the next page starts; `invalid_params` if the cursor is
/// malformed or was issued for other params.
pub fn decode(cursor: &Cursor, swarm: SwarmId, tag: [u8; 8]) -> Result<MessageId, KernelError> {
    let text: String = cursor.clone().into();
    let bytes = b64::decode(&text).map_err(|_| invalid())?;
    if bytes.len() != LEN || bytes.get(..8) != Some(&tag[..]) {
        return Err(invalid());
    }
    let node = bytes
        .get(8..24)
        .and_then(|b| <[u8; 16]>::try_from(b).ok())
        .ok_or_else(invalid)?;
    let seq = bytes
        .get(24..32)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .ok_or_else(invalid)?;
    Ok(MessageId {
        swarm,
        origin_node: NodeId::from_u128(u128::from_be_bytes(node)),
        origin_seq: Seq::new(u64::from_be_bytes(seq)).map_err(|_| invalid())?,
    })
}
