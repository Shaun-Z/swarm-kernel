//! In-memory `LedgerStore` + `OutboxStore` with failpoints, for tests that need the
//! store contract without SQLite. It follows the same rules the SQLite store must:
//! admission is atomic, idempotent per (swarm, sender, key), and transitions are
//! compare-and-set with an audit event in the same step.

use std::collections::BTreeMap;
use std::sync::Arc;

use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus, lease_open_after};
use swarm_kernel_core::fingerprint::Fingerprint;
use swarm_kernel_core::ids::{
    DeliveryId, IdempotencyKey, LeaseEpoch, MemberId, MessageId, NodeId, Seq, SwarmId,
};
use swarm_kernel_core::traits::{
    Admission, AdmitOutcome, AuditEvent, DeliveryRecord, FaultInjector, LedgerStore, NoFaults,
    OutboxStore, StoreError,
};

/// Failpoint names checked by [`MemoryStore`].
pub mod points {
    pub const ADMIT: &str = "store.admit";
    pub const TRANSITION: &str = "store.transition";
    pub const AUDIT: &str = "store.audit";
}

#[derive(Debug)]
struct Message {
    fingerprint: Fingerprint,
    message_id: MessageId,
    delivery_id: DeliveryId,
}

/// The in-memory store.
pub struct MemoryStore {
    faults: Arc<dyn FaultInjector>,
    seqs: BTreeMap<(SwarmId, NodeId), Seq>,
    idempotency: BTreeMap<(SwarmId, MemberId, IdempotencyKey), Message>,
    deliveries: BTreeMap<DeliveryId, DeliveryRecord>,
    /// Delivery ids in admission order (`deliveries_in` returns this order).
    admitted: Vec<DeliveryId>,
    contents: BTreeMap<DeliveryId, Vec<u8>>,
    audit: Vec<(DeliveryId, AuditEvent)>,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStore")
            .field("deliveries", &self.deliveries.len())
            .finish_non_exhaustive()
    }
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new(Arc::new(NoFaults))
    }
}

impl MemoryStore {
    pub fn new(faults: Arc<dyn FaultInjector>) -> Self {
        Self {
            faults,
            seqs: BTreeMap::new(),
            idempotency: BTreeMap::new(),
            deliveries: BTreeMap::new(),
            admitted: Vec::new(),
            contents: BTreeMap::new(),
            audit: Vec::new(),
        }
    }

    /// Audit events in commit order.
    pub fn audit(&self) -> &[(DeliveryId, AuditEvent)] {
        &self.audit
    }

    pub fn content(&self, id: &DeliveryId) -> Option<&[u8]> {
        self.contents.get(id).map(Vec::as_slice)
    }
}

impl LedgerStore for MemoryStore {
    fn admit(&mut self, a: Admission) -> Result<AdmitOutcome, StoreError> {
        // Check the failpoint before any mutation: an injected fault leaves no trace.
        self.faults.check(points::ADMIT)?;
        let key = (a.swarm, a.sender.clone(), a.idempotency_key.clone());
        if let Some(existing) = self.idempotency.get(&key) {
            return Ok(if existing.fingerprint == a.fingerprint {
                AdmitOutcome::Duplicate {
                    message_id: existing.message_id,
                    delivery_id: existing.delivery_id,
                }
            } else {
                AdmitOutcome::FingerprintConflict
            });
        }
        if self.deliveries.contains_key(&a.delivery_id) {
            return Err(StoreError::Conflict);
        }
        let seq = match self.seqs.get(&(a.swarm, a.origin_node)) {
            None => Seq::FIRST,
            Some(last) => last.next().ok_or(StoreError::Exhausted)?,
        };
        let message_id = MessageId {
            swarm: a.swarm,
            origin_node: a.origin_node,
            origin_seq: seq,
        };
        self.seqs.insert((a.swarm, a.origin_node), seq);
        self.idempotency.insert(
            key,
            Message {
                fingerprint: a.fingerprint,
                message_id,
                delivery_id: a.delivery_id,
            },
        );
        // `admitted` → `queued` in the same step (SPEC §7.1 admission).
        self.deliveries.insert(
            a.delivery_id,
            DeliveryRecord {
                delivery_id: a.delivery_id,
                message_id,
                sender: a.sender,
                recipient: a.recipient,
                status: DeliveryStatus::new(DeliveryState::Queued, false),
                lease_epoch: 0,
                lease_open: false,
                expires_at: a.expires_at,
            },
        );
        self.admitted.push(a.delivery_id);
        self.contents.insert(a.delivery_id, a.content);
        Ok(AdmitOutcome::Admitted {
            message_id,
            delivery_id: a.delivery_id,
        })
    }

    fn last_seq(&self, swarm: &SwarmId, node: &NodeId) -> Result<Option<Seq>, StoreError> {
        Ok(self.seqs.get(&(*swarm, *node)).copied())
    }
}

impl OutboxStore for MemoryStore {
    fn delivery(&self, id: &DeliveryId) -> Result<Option<DeliveryRecord>, StoreError> {
        Ok(self.deliveries.get(id).cloned())
    }

    fn deliveries_in(
        &self,
        swarm: &SwarmId,
        states: &[DeliveryState],
    ) -> Result<Vec<DeliveryRecord>, StoreError> {
        Ok(self
            .admitted
            .iter()
            .filter_map(|id| self.deliveries.get(id))
            .filter(|d| d.message_id.swarm == *swarm && states.contains(&d.status.state))
            .cloned()
            .collect())
    }

    fn transition(
        &mut self,
        id: &DeliveryId,
        expected: DeliveryStatus,
        expected_lease: u64,
        next: DeliveryStatus,
        next_lease: Option<LeaseEpoch>,
        audit: AuditEvent,
    ) -> Result<(), StoreError> {
        self.faults.check(points::TRANSITION)?;
        let record = self.deliveries.get_mut(id).ok_or(StoreError::Conflict)?;
        if record.status != expected || record.lease_epoch != expected_lease {
            return Err(StoreError::Conflict);
        }
        record.lease_open = lease_open_after(record.lease_open, expected.state, next.state);
        record.status = next;
        if let Some(lease) = next_lease {
            record.lease_epoch = lease.get();
        }
        self.audit.push((*id, audit));
        Ok(())
    }

    fn write_audit(&mut self, id: &DeliveryId, audit: AuditEvent) -> Result<(), StoreError> {
        self.faults.check(points::AUDIT)?;
        if !self.deliveries.contains_key(id) {
            return Err(StoreError::Conflict);
        }
        self.audit.push((*id, audit));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fakes::Failpoints;
    use swarm_kernel_core::fingerprint::{SendFields, send_fingerprint};
    use swarm_kernel_core::traits::WallMs;

    fn admission(key: &str, body: &str, dlv: u128) -> Admission {
        let to: MemberId = "bob".parse().unwrap();
        let thread = "t".parse().unwrap();
        let fields = SendFields {
            to: &to,
            thread_id: &thread,
            thread_title: None,
            reply_to: None,
            summary: "s",
            tag: None,
            body,
        };
        Admission {
            swarm: SwarmId::from_u128(1),
            origin_node: NodeId::from_u128(2),
            sender: "alice".parse().unwrap(),
            recipient: "bob".parse().unwrap(),
            idempotency_key: key.parse().unwrap(),
            fingerprint: send_fingerprint(&fields),
            delivery_id: DeliveryId::from_u128(dlv),
            admitted_at: WallMs(0),
            expires_at: WallMs(1_800_000),
            content: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn admission_is_idempotent_and_sequenced() {
        let mut s = MemoryStore::default();
        let AdmitOutcome::Admitted { message_id, .. } = s.admit(admission("k1", "hi", 1)).unwrap()
        else {
            panic!()
        };
        assert_eq!(message_id.origin_seq, Seq::FIRST);
        assert!(
            matches!(s.admit(admission("k1", "hi", 9)).unwrap(), AdmitOutcome::Duplicate { message_id: m, .. } if m == message_id)
        );
        assert_eq!(
            s.admit(admission("k1", "other", 9)).unwrap(),
            AdmitOutcome::FingerprintConflict
        );
        let AdmitOutcome::Admitted {
            message_id: second, ..
        } = s.admit(admission("k2", "hi", 2)).unwrap()
        else {
            panic!()
        };
        assert_eq!(second.origin_seq.get(), 2);
        assert_eq!(
            s.last_seq(&SwarmId::from_u128(1), &NodeId::from_u128(2))
                .unwrap(),
            Some(second.origin_seq)
        );
    }

    #[test]
    fn transitions_compare_and_set_with_audit() {
        let mut s = MemoryStore::default();
        s.admit(admission("k", "hi", 1)).unwrap();
        let id = DeliveryId::from_u128(1);
        let queued = DeliveryStatus::new(DeliveryState::Queued, false);
        let dispatching = DeliveryStatus::new(DeliveryState::Dispatching, false);
        let audit = AuditEvent {
            kind: "lease",
            detail: String::new(),
        };
        s.transition(
            &id,
            queued,
            0,
            dispatching,
            Some(LeaseEpoch::FIRST),
            audit.clone(),
        )
        .unwrap();
        assert_eq!(
            s.transition(
                &id,
                queued,
                0,
                dispatching,
                Some(LeaseEpoch::FIRST),
                audit.clone()
            ),
            Err(StoreError::Conflict)
        );
        assert_eq!(s.delivery(&id).unwrap().unwrap().lease_epoch, 1);
        assert_eq!(s.audit().len(), 1);
    }

    #[test]
    fn deliveries_in_returns_admission_order() {
        let mut s = MemoryStore::default();
        // Delivery ids deliberately sort opposite to admission order.
        for (key, dlv) in [("a", 30), ("b", 20), ("c", 10)] {
            s.admit(admission(key, "hi", dlv)).unwrap();
        }
        let ids: Vec<u128> = s
            .deliveries_in(&SwarmId::from_u128(1), &[DeliveryState::Queued])
            .unwrap()
            .iter()
            .map(|d| d.delivery_id.as_u128())
            .collect();
        assert_eq!(ids, [30, 20, 10]);
    }

    #[test]
    fn lease_open_is_stored_and_audit_only_events_change_no_state() {
        let mut s = MemoryStore::default();
        s.admit(admission("k", "hi", 1)).unwrap();
        let id = DeliveryId::from_u128(1);
        let st = |state| DeliveryStatus::new(state, true);
        let audit = AuditEvent {
            kind: "t",
            detail: String::new(),
        };
        assert!(!s.delivery(&id).unwrap().unwrap().lease_open);
        let queued = DeliveryStatus::new(DeliveryState::Queued, false);
        s.transition(
            &id,
            queued,
            0,
            st(DeliveryState::Dispatching),
            Some(LeaseEpoch::FIRST),
            audit.clone(),
        )
        .unwrap();
        assert!(s.delivery(&id).unwrap().unwrap().lease_open);
        let steps = [
            (DeliveryState::Dispatching, DeliveryState::Uncertain, true),
            (DeliveryState::Uncertain, DeliveryState::Queued, false),
            (DeliveryState::Queued, DeliveryState::Uncertain, false),
        ];
        for (from, to, open) in steps {
            s.transition(&id, st(from), 1, st(to), None, audit.clone())
                .unwrap();
            assert_eq!(s.delivery(&id).unwrap().unwrap().lease_open, open);
        }
        let before = s.delivery(&id).unwrap();
        s.write_audit(&id, audit.clone()).unwrap();
        assert_eq!(s.delivery(&id).unwrap(), before);
        assert_eq!(s.audit().len(), 5);
        assert_eq!(
            s.write_audit(&DeliveryId::from_u128(9), audit),
            Err(StoreError::Conflict)
        );
    }

    #[test]
    fn injected_faults_leave_no_trace() {
        let faults = Arc::new(Failpoints::new());
        let mut s = MemoryStore::new(faults.clone());
        faults.arm(points::ADMIT, 1);
        assert!(matches!(
            s.admit(admission("k", "hi", 1)),
            Err(StoreError::Injected(_))
        ));
        assert_eq!(
            s.last_seq(&SwarmId::from_u128(1), &NodeId::from_u128(2))
                .unwrap(),
            None
        );
        assert!(matches!(
            s.admit(admission("k", "hi", 1)).unwrap(),
            AdmitOutcome::Admitted { .. }
        ));
    }
}
