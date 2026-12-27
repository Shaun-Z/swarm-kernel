//! SPEC §8: each row of the table of transitions, with its event and its `outcome_unknown`, is
//! what the state machine does, and the state machine does nothing that no row names.
//! `spec_tables.rs` compares the pairs of states only.

#[cfg(test)]
mod tests {
    use swarm_kernel_core::delivery::{
        DeliveryEvent as E, DeliveryState, DeliveryStatus, DriverTraits, LossReason, transition,
    };
    use swarm_kernel_testkit::spec_text::{codes, table};

    /// One case of the state machine.
    #[derive(Clone, Copy, Debug)]
    struct Case {
        from: DeliveryState,
        unknown: bool,
        idempotent: bool,
        event: E,
    }

    fn cases() -> Vec<Case> {
        let mut all = Vec::new();
        for from in DeliveryState::ALL {
            for unknown in [false, true] {
                for idempotent in [false, true] {
                    all.extend(E::ALL.into_iter().map(|event| Case {
                        from,
                        unknown,
                        idempotent,
                        event,
                    }));
                }
            }
        }
        all
    }

    const LOSS: [E; 3] = [
        E::AuthorizationLoss {
            reason: LossReason::MemberTerminated,
        },
        E::AuthorizationLoss {
            reason: LossReason::Downgraded,
        },
        E::AuthorizationLoss {
            reason: LossReason::SwitchAbandoned,
        },
    ];

    /// Whether the cell "What happens" speaks of `c`. The state is not asked here. Nothing for
    /// what is no event of one delivery.
    fn happens(cell: &str, c: Case) -> Option<bool> {
        let refused = |retryable| c.event == E::ReportRefused { retryable };
        let ended = c.event == E::Deadline || c.event == E::AuthorizationLost;
        let lost = LOSS.contains(&c.event);
        let nobody_knows = matches!(c.event, E::ReportUncertain | E::LeaseLapsed);
        let handed_off = matches!(c.event, E::ReportHandedOff | E::ReconcileHandedOff);
        Some(match cell {
            "`driver.lease` (§7.1)" => c.event == E::Lease,
            "The deadline, or lost authorization (below); the flag is not set" => {
                (ended || lost) && !c.unknown
            }
            "The deadline, or lost authorization (below); the flag is set" => {
                (ended || lost) && c.unknown
            }
            "It is found outside its deduplication domain (§15.9 \"Stranded\"); only with the flag \
             set" => c.event == E::Strand && c.unknown,
            "An operator cancels it (§7.1)" => c.event == E::OperatorCancel,
            "Report or evidence `handed_off`"
            | "A late report for the lapsed lease, or evidence: `handed_off`" => handed_off,
            "Report `refused` with `retryable: true`" => refused(true),
            "Report `refused` with `retryable: false`, or evidence `refused`"
            | "A late report `refused` with `retryable: false`, or evidence `refused`" => {
                refused(false) || c.event == E::ReconcileRefused
            }
            "Report `uncertain`, or the lease lapses; the leasing driver declared \
             `idempotent_deliver`" => nobody_knows && c.idempotent,
            "Report `uncertain`, or the lease lapses; it did not" => nobody_knows && !c.idempotent,
            "Evidence `not_attempted`" => c.event == E::ReconcileNotAttempted,
            "The deadline, or the authorization-loss rule (below)" => {
                c.event == E::Deadline || lost
            }
            "An operator abandons it" => c.event == E::OperatorAbandon,
            // That it is not stranded, and the audit event, are checked where the kernel asks
            // for them: `delivery_domain.rs` and `verifier_cancel.rs`.
            "An operator requeues it. Not when it is stranded (§15.9). When the last leasing \
             driver did not declare `idempotent_deliver`, the request MUST carry \
             `accept_duplicate: true`, and the kernel MUST write an audit event" => {
                let accepted = E::OperatorRequeue {
                    accept_duplicate: true,
                };
                let not = E::OperatorRequeue {
                    accept_duplicate: false,
                };
                c.event == accepted || (c.event == not && c.idempotent)
            }
            "Its deadline (§15.9)" => c.event == E::StrandedDeadline,
            "The recipient's `message.ack` (§15.9)" => c.event == E::Acknowledge,
            // `principal … --leaked` settles many deliveries at once, beside the state machine.
            // `leaked.rs` and `verifier_spec_text.rs` check it.
            cell if cell.starts_with("`principal rotate --leaked` or") => return None,
            other => panic!("no event for {other:?}"),
        })
    }

    /// `outcome_unknown` after the transition.
    fn flag(cell: &str, c: Case) -> bool {
        match cell {
            "kept" => c.unknown,
            "set" => true,
            "not set" => false,
            "cleared if the leasing driver declared `idempotent_deliver`, else kept" => {
                c.unknown && !c.idempotent
            }
            other => panic!("no flag for {other:?}"),
        }
    }

    #[test]
    fn each_transition_is_a_row_with_its_event_and_its_flag() {
        let rows = table("| From | What happens | To | `outcome_unknown` |", 20);
        let mut met = vec![0_u32; rows.len()];
        for c in cases() {
            let mut named = Vec::new();
            for (row, times) in rows.iter().zip(&mut met) {
                if codes(row[0]).contains(&c.from.as_str()) && happens(row[1], c) == Some(true) {
                    *times = times.saturating_add(1);
                    named.push((codes(row[2])[0], flag(row[3], c)));
                }
            }
            let now = DeliveryStatus::new(c.from, c.unknown);
            let driver = DriverTraits {
                idempotent_deliver: c.idempotent,
            };
            let next = transition(now, c.event, driver).ok().map(|t| t.next);
            match named[..] {
                // No row: the kernel refuses it, or nothing changes.
                [] => assert!(next.is_none_or(|n| n == now), "{c:?}: {next:?}"),
                [said] => {
                    let next = next.map(|n| (n.state.as_str(), n.outcome_unknown));
                    assert_eq!(next, Some(said), "{c:?}");
                }
                _ => panic!("{c:?} is in more than one row: {named:?}"),
            }
        }
        let mut beside = Vec::new();
        for (row, times) in rows.iter().zip(met) {
            if row[1].starts_with("`principal rotate --leaked`") {
                beside.push(row.join(" | "));
            } else {
                assert!(times > 0, "{row:?} was never met");
            }
            // The mark is no part of the state machine, so only the words are compared.
            let marks = [row[0], row[2]].map(|cell| cell.ends_with(", stranded"));
            let has = row[1].starts_with("It is found outside its deduplication domain");
            assert_eq!(marks, [row[1] == "Its deadline (§15.9)", has], "{row:?}");
        }
        let by = "`principal rotate --leaked` or `principal revoke --leaked` ends what the holder \
            of a stolen token left (§12.2)";
        assert_eq!(
            beside,
            [
                format!("`queued` | {by} | `expired` | kept"),
                format!(
                    "`dispatching`, `uncertain` | {by}. A driver may have handed the message over \
                     | `expired` | set"
                ),
            ]
        );
    }

    #[test]
    fn a_state_is_over_where_the_table_says_so() {
        for row in table("| State | Meaning | Over |", 7) {
            let state = codes(row[0])[0];
            let mut all = DeliveryState::ALL.into_iter();
            let state = all.find(|s| s.as_str() == state).expect("a state");
            let over = match row[2] {
                "yes" => true,
                "no" => false,
                "yes, except that the recipient can still acknowledge it" => {
                    assert_eq!(state, DeliveryState::HandedOff);
                    true
                }
                other => panic!("{other:?}"),
            };
            assert_eq!(state.is_terminal(), over, "{state}");
        }
    }
}
