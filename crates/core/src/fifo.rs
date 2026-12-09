//! FIFO dispatch eligibility per (sender member, recipient member) (ADR 034151 §2).
//!
//! A delivery may be leased only if no earlier delivery of the same pair is still
//! `queued` or `dispatching`. Once the earlier one is terminal or `uncertain`, the next
//! one proceeds, so one stuck message never blocks its pair forever.

use std::collections::BTreeMap;

use crate::delivery::DeliveryState;
use crate::ids::{MemberId, Seq};

/// One pending delivery as the scheduler sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FifoEntry<K> {
    pub key: K,
    pub sender: MemberId,
    pub recipient: MemberId,
    /// Admission order within the swarm (single origin node in 0.1).
    pub seq: Seq,
    pub state: DeliveryState,
}

const fn blocks_pair(state: DeliveryState) -> bool {
    matches!(state, DeliveryState::Queued | DeliveryState::Dispatching)
}

/// Keys of the entries that are `queued` and at the head of their pair, in seq order.
pub fn eligible<K: Clone>(entries: &[FifoEntry<K>]) -> Vec<K> {
    // For each pair, the blocking entry with the lowest seq.
    let mut heads: BTreeMap<(&MemberId, &MemberId), &FifoEntry<K>> = BTreeMap::new();
    for entry in entries.iter().filter(|e| blocks_pair(e.state)) {
        heads
            .entry((&entry.sender, &entry.recipient))
            .and_modify(|head| {
                if entry.seq < head.seq {
                    *head = entry;
                }
            })
            .or_insert(entry);
    }
    let mut ready: Vec<&FifoEntry<K>> = heads
        .into_values()
        .filter(|e| e.state == DeliveryState::Queued)
        .collect();
    ready.sort_by_key(|e| e.seq);
    ready.into_iter().map(|e| e.key.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use DeliveryState as S;

    fn entry(key: u32, sender: &str, recipient: &str, seq: u64, state: S) -> FifoEntry<u32> {
        FifoEntry {
            key,
            sender: MemberId::parse(sender).unwrap(),
            recipient: MemberId::parse(recipient).unwrap(),
            seq: Seq::new(seq).unwrap(),
            state,
        }
    }

    #[test]
    fn only_the_head_of_each_pair_is_eligible() {
        let entries = [
            entry(1, "a", "b", 1, S::Queued),
            entry(2, "a", "b", 2, S::Queued),
            entry(3, "a", "c", 3, S::Queued),
            entry(4, "c", "b", 4, S::Queued),
        ];
        assert_eq!(eligible(&entries), vec![1, 3, 4]);
    }

    #[test]
    fn dispatching_blocks_its_pair() {
        let entries = [
            entry(1, "a", "b", 1, S::Dispatching),
            entry(2, "a", "b", 2, S::Queued),
        ];
        assert!(eligible(&entries).is_empty());
    }

    #[test]
    fn terminal_or_uncertain_predecessors_do_not_block() {
        for done in [S::HandedOff, S::Failed, S::Expired, S::Uncertain] {
            let entries = [
                entry(1, "a", "b", 1, done),
                entry(2, "a", "b", 2, S::Queued),
            ];
            assert_eq!(eligible(&entries), vec![2], "{done}");
        }
    }

    #[test]
    fn order_is_by_seq_not_by_input_order() {
        let entries = [
            entry(9, "a", "b", 5, S::Queued),
            entry(8, "a", "b", 3, S::Queued),
        ];
        assert_eq!(eligible(&entries), vec![8]);
    }

    #[test]
    fn direction_matters() {
        let entries = [
            entry(1, "a", "b", 1, S::Dispatching),
            entry(2, "b", "a", 2, S::Queued),
        ];
        assert_eq!(eligible(&entries), vec![2]);
    }
}
