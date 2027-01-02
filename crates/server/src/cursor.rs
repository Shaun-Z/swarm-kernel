//! Paging cursors: opaque to clients, valid only for the principal they were issued
//! to and the same params (SPEC §7.1, §14.11; Lead ruling #1693 D1, every version).
//!
//! Every tag is SHA-256(label ‖ principal ID ‖ 0x00 ‖ params without the cursor),
//! truncated to 8 bytes. A cursor presented by another principal or with other
//! params gets `invalid_params`, the same as a malformed one, so it reveals nothing.
//!
//! `message.list` layout (base64url): 8-byte tag ‖ 16-byte origin node ‖ 8-byte seq
//! of the last message returned. A forged position only moves the page start;
//! visibility is re-checked for every message, so a cursor never grants access.
//!
//! `audit.list` and `credential.list` have sealed cursors instead ([`seal`]).

use sha2::{Digest, Sha256};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{MessageId, NodeId, Seq, SwarmId};
use swarm_kernel_core::traits::PrincipalRef;
use swarm_kernel_proto::authority::SwarmListParams;
use swarm_kernel_proto::b64;
use swarm_kernel_proto::inbox::MessageInboxParams;
use swarm_kernel_proto::sealed::Key;
use swarm_kernel_proto::text::Cursor;
use swarm_kernel_proto::wire::MessageListParams;

const LEN: usize = 32;

/// SHA-256(label ‖ principal ‖ 0x00 ‖ params), first 8 bytes. Principal IDs carry
/// their kind prefix (`op_`, `drv_`, `obs_`), so the encoding is unambiguous.
fn bound_tag<T: serde::Serialize>(
    label: &[u8],
    principal: &PrincipalRef,
    params: &T,
) -> Result<[u8; 8], KernelError> {
    let digest = full_tag(label, principal, params)?;
    let mut out = [0u8; 8];
    out.copy_from_slice(digest.get(..8).ok_or(KernelError::Internal)?);
    Ok(out)
}

/// The same hash, not cut.
pub(crate) fn full_tag<T: serde::Serialize>(
    label: &[u8],
    principal: &PrincipalRef,
    params: &T,
) -> Result<[u8; 32], KernelError> {
    let bytes = serde_json::to_vec(params).map_err(|_| KernelError::Internal)?;
    let mut hash = Sha256::new();
    hash.update(label);
    hash.update(principal.to_string().as_bytes());
    hash.update([0u8]);
    hash.update(&bytes);
    Ok(hash.finalize().into())
}

/// The tag binding a `message.list` cursor to its principal and params (all but
/// `cursor`).
pub fn tag(principal: &PrincipalRef, params: &MessageListParams) -> Result<[u8; 8], KernelError> {
    let mut unbound = params.clone();
    unbound.cursor = None;
    bound_tag(b"swarm-kernel/list-cursor/2", principal, &unbound)
}

/// The tag binding a `message.inbox` cursor, of the same layout, to its credential and
/// params. `max_bytes` and `limit` only say how long a page is, so they can change from page
/// to page.
pub fn inbox_tag(
    principal: &PrincipalRef,
    params: &MessageInboxParams,
) -> Result<[u8; 8], KernelError> {
    let mut unbound = params.clone();
    unbound.cursor = None;
    unbound.max_bytes = None;
    unbound.limit = None;
    bound_tag(b"swarm-kernel/inbox-cursor/1", principal, &unbound)
}

pub fn encode(tag: [u8; 8], last: &MessageId) -> Result<Cursor, KernelError> {
    let mut bytes = Vec::with_capacity(LEN);
    bytes.extend_from_slice(&tag);
    bytes.extend_from_slice(&last.origin_node.as_u128().to_be_bytes());
    bytes.extend_from_slice(&last.origin_seq.get().to_be_bytes());
    Cursor::try_from(b64::encode(&bytes)).map_err(|_| KernelError::Internal)
}

pub(crate) fn invalid() -> KernelError {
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

/// The tag binding a `swarm.list` cursor to its principal and params (all but
/// `cursor`).
pub fn list_tag(
    principal: &PrincipalRef,
    params: &SwarmListParams,
) -> Result<[u8; 8], KernelError> {
    let mut unbound = params.clone();
    unbound.cursor = None;
    bound_tag(b"swarm-kernel/swarm-list-cursor/2", principal, &unbound)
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

/// The tag binding a cursor to `principal` and `params` (serialized without their
/// cursor) under a per-method `label`.
pub fn params_tag<T: serde::Serialize>(
    label: &[u8],
    principal: &PrincipalRef,
    params: &T,
) -> Result<[u8; 8], KernelError> {
    bound_tag(label, principal, params)
}

/// The longest opaque position: `paseo.swarm.mode.manifest` stores a 4-byte count and an
/// `item_ref` of up to 128 bytes (P3-17). 8 + 132 bytes encode to 187 base64url
/// characters, within the 256 of the wire `cursor`.
pub const MAX_POSITION: usize = 132;

/// Layout (base64url): 8-byte tag ‖ an opaque position of at most
/// [`MAX_POSITION`] bytes. A forged position only moves the page start; every row
/// is still filtered by scope.
pub fn encode_position(tag: [u8; 8], position: &[u8]) -> Result<Cursor, KernelError> {
    if position.len() > MAX_POSITION {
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
    if bytes.len() < 8
        || bytes.len() > MAX_POSITION.saturating_add(8)
        || bytes.get(..8) != Some(&tag[..])
    {
        return Err(invalid());
    }
    Ok(bytes.get(8..).ok_or_else(invalid)?.to_vec())
}

// ---------------------------------------------------------------- sealed numbers

/// A cursor that hides `number`, the place of a row among those of every Swarm
/// ([`swarm_kernel_proto::sealed`]). It ends with the process, because `key` does.
pub(crate) fn seal(key: &Key, tag: &[u8; 32], number: i64) -> Result<Cursor, KernelError> {
    let sealed = key.seal(tag, number).ok_or(KernelError::Internal)?;
    Cursor::try_from(b64::encode(&sealed)).map_err(|_| KernelError::Internal)
}

/// The number in a cursor that [`seal`] made for this `tag`; `invalid_params` otherwise.
pub(crate) fn unseal(key: &Key, tag: &[u8; 32], cursor: &Cursor) -> Result<i64, KernelError> {
    let text: String = cursor.clone().into();
    let sealed = b64::decode(&text).map_err(|_| invalid())?;
    key.open(tag, &sealed).ok_or_else(invalid)
}
