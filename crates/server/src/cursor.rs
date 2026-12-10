//! `message.list` cursors: opaque to clients, valid only for the same params.
//!
//! Layout (base64url): 8-byte tag of the params ‖ 16-byte origin node ‖ 8-byte seq of
//! the last message returned. A forged position only moves the page start; visibility
//! is re-checked for every message, so a cursor never grants access.

use sha2::{Digest, Sha256};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{MessageId, NodeId, Seq, SwarmId};
use swarm_kernel_proto::authority::SwarmListParams;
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

// ---------------------------------------------------------------- swarm.list

/// Layout (base64url): 8-byte tag of the params ‖ 8-byte registration time ‖ 16-byte
/// `swarm_id` of the last Swarm returned. A forged position only moves the page
/// start; scopes are applied to every row.
const SWARM_LEN: usize = 32;

/// The tag binding a `swarm.list` cursor to its params (all but `cursor`).
pub fn list_tag(params: &SwarmListParams) -> Result<[u8; 8], KernelError> {
    let mut unbound = params.clone();
    unbound.cursor = None;
    let bytes = serde_json::to_vec(&unbound).map_err(|_| KernelError::Internal)?;
    let mut hash = Sha256::new();
    hash.update(b"swarm-kernel/swarm-list-cursor/1");
    hash.update(&bytes);
    let digest: [u8; 32] = hash.finalize().into();
    let mut out = [0u8; 8];
    out.copy_from_slice(digest.get(..8).ok_or(KernelError::Internal)?);
    Ok(out)
}

pub fn encode_swarm_position(
    tag: [u8; 8],
    registered_at: u64,
    swarm: SwarmId,
) -> Result<Cursor, KernelError> {
    let mut bytes = Vec::with_capacity(SWARM_LEN);
    bytes.extend_from_slice(&tag);
    bytes.extend_from_slice(&registered_at.to_be_bytes());
    bytes.extend_from_slice(&swarm.as_u128().to_be_bytes());
    Cursor::try_from(b64::encode(&bytes)).map_err(|_| KernelError::Internal)
}

/// The (registration time, `swarm_id`) after which the next page starts.
pub fn decode_swarm_position(cursor: &Cursor, tag: [u8; 8]) -> Result<(u64, SwarmId), KernelError> {
    let text: String = cursor.clone().into();
    let bytes = b64::decode(&text).map_err(|_| invalid())?;
    if bytes.len() != SWARM_LEN || bytes.get(..8) != Some(&tag[..]) {
        return Err(invalid());
    }
    let at = bytes
        .get(8..16)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .ok_or_else(invalid)?;
    let swarm = bytes
        .get(16..32)
        .and_then(|b| <[u8; 16]>::try_from(b).ok())
        .ok_or_else(invalid)?;
    Ok((
        u64::from_be_bytes(at),
        SwarmId::from_u128(u128::from_be_bytes(swarm)),
    ))
}

// ---------------------------------------------------------------- generic positions

/// The tag binding a cursor to `params` (serialized without their cursor) under a
/// per-method `label`.
pub fn params_tag<T: serde::Serialize>(label: &[u8], params: &T) -> Result<[u8; 8], KernelError> {
    let bytes = serde_json::to_vec(params).map_err(|_| KernelError::Internal)?;
    let mut hash = Sha256::new();
    hash.update(label);
    hash.update(&bytes);
    let digest: [u8; 32] = hash.finalize().into();
    let mut out = [0u8; 8];
    out.copy_from_slice(digest.get(..8).ok_or(KernelError::Internal)?);
    Ok(out)
}

/// Layout (base64url): 8-byte tag ‖ an opaque position of at most 64 bytes. A forged
/// position only moves the page start; every row is still filtered by scope.
pub fn encode_position(tag: [u8; 8], position: &[u8]) -> Result<Cursor, KernelError> {
    if position.len() > 64 {
        return Err(KernelError::Internal);
    }
    let mut bytes = Vec::with_capacity(tag.len().saturating_add(position.len()));
    bytes.extend_from_slice(&tag);
    bytes.extend_from_slice(position);
    Cursor::try_from(b64::encode(&bytes)).map_err(|_| KernelError::Internal)
}

/// The position of a cursor issued by [`encode_position`] for the same tag;
/// `invalid_params` otherwise.
pub fn decode_position(cursor: &Cursor, tag: [u8; 8]) -> Result<Vec<u8>, KernelError> {
    let text: String = cursor.clone().into();
    let bytes = b64::decode(&text).map_err(|_| invalid())?;
    if bytes.len() < 8 || bytes.len() > 72 || bytes.get(..8) != Some(&tag[..]) {
        return Err(invalid());
    }
    Ok(bytes.get(8..).ok_or_else(invalid)?.to_vec())
}
