//! SPEC-ONE-TEXT (kernel-dev): two tables of the specification say what the kernel does: the
//! methods and their callers (§7), and the transitions of a delivery (§8).

const SPEC: &str = include_str!("../../../protocol/SPEC.md");

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use swarm_kernel_core::delivery::{
        DeliveryEvent, DeliveryState, DeliveryStatus, DriverTraits, transition,
    };
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_proto::handshake::ClientRole;

    use super::SPEC;

    /// The cells of the table below the line `header`.
    fn table(header: &str) -> Vec<Vec<&'static str>> {
        let rows = SPEC.split_once(header).expect("the table is there").1;
        rows.lines()
            .skip(2)
            .take_while(|l| l.starts_with('|'))
            .map(|l| l.trim_matches('|').split('|').map(str::trim).collect())
            .collect()
    }

    /// The code words of a cell.
    fn codes(cell: &str) -> Vec<&str> {
        cell.split('`').skip(1).step_by(2).collect()
    }

    /// `text` without what stands in brackets.
    fn outside(text: &str) -> String {
        let mut depth = 0_u32;
        let mut out = String::new();
        for c in text.chars() {
            match c {
                '(' => depth = depth.saturating_add(1),
                ')' => depth = depth.saturating_sub(1),
                _ if depth == 0 => out.push(c),
                _ => {}
            }
        }
        out
    }

    #[test]
    fn the_table_of_methods_is_what_the_kernel_allows() {
        const ROLES: [(&str, ClientRole); 4] = [
            ("operator", ClientRole::Operator),
            ("driver", ClientRole::Driver),
            ("session", ClientRole::Session),
            ("observer", ClientRole::Observer),
        ];
        let mut said = BTreeMap::new();
        for row in table("| Method | Caller | Purpose | Schema family | Rules |") {
            let callers = outside(row[1]);
            let callers: BTreeSet<&str> = (ROLES.iter().map(|r| r.0))
                .filter(|r| callers.split([' ', ',', ';']).any(|w| w == *r))
                .collect();
            for method in codes(row[0]) {
                assert!(said.insert(method, callers.clone()).is_none(), "{method}");
            }
        }
        let is: BTreeMap<&str, BTreeSet<&str>> = Method::ALL
            .into_iter()
            .filter(|m| !m.is_extension())
            .map(|m| {
                let roles = ROLES.into_iter().filter(|r| m.allowed(r.1));
                (m.as_str(), roles.map(|r| r.0).collect())
            })
            .collect();
        assert_eq!(said, is);
    }

    #[test]
    fn the_table_of_states_is_what_a_delivery_does() {
        let mut said = BTreeSet::new();
        for row in table("| From | What happens | To | `outcome_unknown` |") {
            let to = codes(row[2])[0];
            let from = match row[0] {
                // What `--leaked` ends is no event of one delivery (SPEC §12.2).
                "every state that is not over" => continue,
                from => codes(from),
            };
            said.extend(from.into_iter().map(|from| (from, to)));
        }
        let states: BTreeSet<&str> = table("| State | Meaning | Over |")
            .iter()
            .map(|row| codes(row[0])[0])
            .collect();
        let all: BTreeSet<&str> = DeliveryState::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(states, all);

        let mut is = BTreeSet::new();
        for from in DeliveryState::ALL {
            for unknown in [false, true] {
                for idempotent_deliver in [false, true] {
                    for event in DeliveryEvent::ALL {
                        let now = DeliveryStatus::new(from, unknown);
                        let driver = DriverTraits { idempotent_deliver };
                        if let Ok(t) = transition(now, event, driver)
                            && t.next.state != from
                        {
                            is.insert((from.as_str(), t.next.state.as_str()));
                        }
                    }
                }
            }
        }
        assert_eq!(said, is);
    }
}
