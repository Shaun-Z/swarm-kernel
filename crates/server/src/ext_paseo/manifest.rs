//! `paseo.swarm.mode.manifest` (SPEC §14.9, P3-17; design note
//! `docs/phase3-manifest-read.md`): one bounded, principal-bound page of an open
//! transition's frozen manifest (`to: native`) or of the settlements a `to: kernel`
//! host recorded. Read-only; reads only existing rows.

use swarm_kernel_core::authority::Authority;
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ext_paseo::switch::{SettlementKind, TransitionPhase};
use swarm_kernel_core::ids::{DeliveryId, IntentId};
use swarm_kernel_core::lineage::IntentState;
use swarm_kernel_core::traits::{OperationKey, PrincipalRef};
use swarm_kernel_proto::ext_paseo::ExtMethod;
use swarm_kernel_proto::ext_paseo::switch::{
    ItemStateWire, ManifestEntryWire, ManifestItemsWire, RecordedSettlementWire,
    SwarmModeBeginResult, SwarmModeManifestParams, SwarmModeManifestResult,
};
use swarm_kernel_proto::text::OpaqueRef;
use swarm_kernel_proto::text::{Str, Uint53};
use swarm_kernel_proto::wire::StateWire;

use crate::caller::Caller;
use crate::cursor;
use crate::damage::{Unreadable, unreadable};
use crate::methods::Outcome;
use crate::service::{Service, Store, invalid, not_found, to_object};
use swarm_kernel_core::ids::SwarmId;

/// Room for the cursor that may follow: base64url of 8 + 4 + 128 bytes.
const CURSOR_RESERVE: usize = 200;

fn uint(v: u64) -> Result<Uint53, KernelError> {
    Uint53::try_from(v).map_err(|_| KernelError::Internal)
}

fn opaque(text: &str) -> Result<OpaqueRef, Unreadable> {
    OpaqueRef::try_from(text.to_owned()).map_err(unreadable)
}

/// A frozen state as stored at begin: a delivery state for `message`, an intent
/// state for `intent`.
fn begin_state(kind: SettlementKind, text: &str) -> Result<ItemStateWire, Unreadable> {
    match kind {
        SettlementKind::Message => DeliveryState::parse(text)
            .map(|s| ItemStateWire::Delivery(StateWire::from(s)))
            .ok_or(Unreadable),
        SettlementKind::Intent => IntentState::parse(text)
            .map(|s| ItemStateWire::Intent(Str(s)))
            .ok_or(Unreadable),
        _ => Err(Unreadable),
    }
}

impl<S: Store> Service<S> {
    /// SPEC §14.9 `paseo.swarm.mode.manifest` (operator; not gated). Reads, per page: the
    /// transition and its begin result (two point reads), at most `limit` rows of
    /// the manifest or settlement range on its primary key, and for `to: native`
    /// one delivery or intent point read per item; `to: kernel` also counts its
    /// settlement rows (at most 16,384, §14.9).
    pub(crate) fn swarm_mode_manifest(
        &mut self,
        caller: &Caller,
        p: SwarmModeManifestParams,
    ) -> Outcome {
        caller.operator_id().ok_or(KernelError::Forbidden)?;
        let limit = p
            .page_size()
            .ok_or_else(|| invalid("limit must be 1-256"))?;
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let id = p.transition_id.0;
        let detail = self
            .store
            .transition_detail(&id)?
            .filter(|d| d.swarm == swarm)
            .ok_or_else(not_found)?;
        match detail.record.phase {
            TransitionPhase::FencingIn | TransitionPhase::DrainingOut => {}
            TransitionPhase::Committed | TransitionPhase::Aborted => {
                return Err(KernelError::Refused(Reason::TransitionClosed));
            }
        }
        // Begin's digest and count, from its stored result: never recomputed.
        let key = OperationKey {
            principal: PrincipalRef::Operator(detail.principal),
            method: ExtMethod::SwarmModeBegin.as_str(),
            operation_id: detail.record.operation_id.clone(),
        };
        let begin_op = self
            .store
            .operation(&key)?
            .ok_or_else(|| self.missing("operation"))?;
        let begin: SwarmModeBeginResult = self.decoded(
            &swarm,
            "operation",
            serde_json::from_slice(&begin_op.result),
        )?;

        // The cursor is bound to (Swarm, transition, principal), not to `limit`.
        let mut unbound = p.clone();
        unbound.cursor = None;
        unbound.limit = None;
        let tag = cursor::params_tag(
            b"swarm-kernel/manifest-cursor/1",
            &caller.principal,
            &unbound,
        )?;
        // Position: items returned so far (4 bytes, big-endian) ‖ the last item_ref.
        let (returned_before, after) = match &p.cursor {
            None => (0u64, None),
            Some(c) => {
                let position = cursor::decode_position(c, tag)?;
                let (count, last) = position
                    .split_first_chunk::<4>()
                    .ok_or_else(|| invalid("cursor is not valid for these params"))?;
                let last = std::str::from_utf8(last)
                    .ok()
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| invalid("cursor is not valid for these params"))?;
                (u64::from(u32::from_be_bytes(*count)), Some(last.to_owned()))
            }
        };

        let to_native = detail.record.to == Authority::Native;
        let (total, recorded) = if to_native {
            (begin.manifest_count.get(), None)
        } else {
            let n = self.store.settlement_count(&id)?;
            (n, Some(uint(n)?))
        };
        let now = self.now();
        let as_of = self
            .as_of_for(caller, &swarm, now)?
            .ok_or(KernelError::Internal)?;
        let mut result = SwarmModeManifestResult {
            transition_id: Str(id),
            to: Str(detail.record.to),
            phase: Str(detail.record.phase),
            manifest_digest: begin.manifest_digest,
            manifest_count: begin.manifest_count,
            recorded,
            items: if to_native {
                ManifestItemsWire::Native(Vec::new())
            } else {
                ManifestItemsWire::Kernel(Vec::new())
            },
            next_cursor: None,
            as_of,
        };
        let mut used = serde_json::to_vec(&result)
            .map_err(|_| KernelError::Internal)?
            .len()
            .saturating_add(crate::methods::driver::RESPONSE_OVERHEAD)
            .saturating_add(CURSOR_RESERVE);
        let max_frame = self.config.max_frame;
        let fits =
            |used: usize, size: usize, empty: bool| empty || used.saturating_add(size) <= max_frame;

        let mut last: Option<String> = None;
        let mut returned = 0u64;
        let mut cut = false;
        let fetched;
        match &mut result.items {
            ManifestItemsWire::Native(items) => {
                let rows = self.store.manifest_page(&id, after.as_deref(), limit)?;
                fetched = rows.len();
                for m in rows {
                    let entry = self.manifest_entry(&swarm, &m)?;
                    let size = serde_json::to_vec(&entry)
                        .map_err(|_| KernelError::Internal)?
                        .len()
                        .saturating_add(1);
                    if !fits(used, size, items.is_empty()) {
                        cut = true;
                        break;
                    }
                    used = used.saturating_add(size);
                    last = Some(m.item_ref);
                    items.push(entry);
                    returned = returned.saturating_add(1);
                }
            }
            ManifestItemsWire::Kernel(items) => {
                let rows = self.store.settlements_page(&id, after.as_deref(), limit)?;
                fetched = rows.len();
                for r in rows {
                    let entry = RecordedSettlementWire {
                        item_ref: self.decoded(&swarm, "settlement", opaque(&r.item_ref))?,
                        kind: Str(r.kind),
                        disposition: Str(r.disposition),
                        recorded_at_ms: uint(r.recorded_at.0)?,
                    };
                    let size = serde_json::to_vec(&entry)
                        .map_err(|_| KernelError::Internal)?
                        .len()
                        .saturating_add(1);
                    if !fits(used, size, items.is_empty()) {
                        cut = true;
                        break;
                    }
                    used = used.saturating_add(size);
                    last = Some(r.item_ref);
                    items.push(entry);
                    returned = returned.saturating_add(1);
                }
            }
        }
        // More remains when the page was cut by the frame, or filled to `limit`
        // while fewer than the total have been returned.
        let so_far = returned_before.saturating_add(returned);
        let more = (cut || fetched == limit) && so_far < total;
        if let (true, Some(last)) = (more, last) {
            let count = u32::try_from(so_far).map_err(|_| KernelError::Internal)?;
            let mut position = count.to_be_bytes().to_vec();
            position.extend_from_slice(last.as_bytes());
            result.next_cursor = Some(cursor::encode_position(tag, &position)?);
        }
        // Unreachable at the smallest configurable frame: refuse rather than exceed.
        if used > max_frame {
            self.notes.push(format!(
                "paseo.swarm.mode.manifest {swarm}: {used} bytes exceed max_frame {max_frame}"
            ));
            return Err(KernelError::Internal);
        }
        Ok((to_object(&result)?, Vec::new()))
    }

    /// One `to: native` manifest entry: the frozen state and the item's current
    /// state (one point read).
    fn manifest_entry(
        &self,
        swarm: &SwarmId,
        m: &swarm_kernel_core::ext_paseo::switch::ManifestItem,
    ) -> Result<ManifestEntryWire, KernelError> {
        let state_at_begin = self.decoded(swarm, "manifest item", begin_state(m.kind, &m.state))?;
        let (state, outcome_unknown, reason) = match m.kind {
            SettlementKind::Message => {
                let id: DeliveryId = self.decoded(swarm, "manifest item", m.item_ref.parse())?;
                let d = self
                    .store
                    .delivery(&id)?
                    .ok_or_else(|| self.missing("delivery"))?;
                (
                    ItemStateWire::Delivery(StateWire::from(d.status.state)),
                    d.status.outcome_unknown,
                    None,
                )
            }
            SettlementKind::Intent => {
                let id: IntentId = self.decoded(swarm, "manifest item", m.item_ref.parse())?;
                let i = self
                    .store
                    .intent(&id)?
                    .ok_or_else(|| self.missing("intent"))?;
                (
                    ItemStateWire::Intent(Str(i.state)),
                    i.outcome_unknown,
                    i.reason.map(Str),
                )
            }
            _ => return Err(self.damaged(swarm, "manifest item")),
        };
        Ok(ManifestEntryWire {
            item_ref: self.decoded(swarm, "manifest item", opaque(&m.item_ref))?,
            kind: Str(m.kind),
            state_at_begin,
            outcome_unknown_at_begin: m.outcome_unknown,
            state,
            outcome_unknown,
            reason,
        })
    }
}
