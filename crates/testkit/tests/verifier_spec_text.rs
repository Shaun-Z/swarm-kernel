//! SPEC-ONE-TEXT (verifier): the tables of the specification say what the kernel does, also
//! where `spec_tables.rs` does not look: what each transition does to `outcome_unknown` (§8),
//! the capabilities (§5), the error reasons (§14.13), what needs an approval (§12.4) and the
//! schema family of each method (§7). And the core stands without its extension.

const SPEC: &str = include_str!("../../../protocol/SPEC.md");
const EXT: &str = include_str!("../../../protocol/EXT-PASEO.md");

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use swarm_kernel_core::authority::{
        Authority, AuthorityRecord, CreatedRegistration, SwarmOrigin,
    };
    use swarm_kernel_core::delivery::{
        DeliveryEvent as E, DeliveryState as S, DeliveryStatus, DriverTraits, transition,
    };
    use swarm_kernel_core::error::Reason;
    use swarm_kernel_core::ids::SwarmId;
    use swarm_kernel_core::operator::{gate_kind, needs_grant};
    use swarm_kernel_core::traits::WallMs;
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_proto::handshake::{ClientRole, negotiate_capabilities};

    use super::{EXT, SPEC};

    /// The cells of the table of `file` below the line that holds `header`.
    fn table(file: &'static str, header: &str) -> Vec<Vec<&'static str>> {
        let mut parts = file.split(header);
        let rows = parts.nth(1).expect("the table is there");
        assert!(parts.next().is_none(), "one table has the head {header}");
        rows.lines()
            .skip(2)
            .map(str::trim)
            .take_while(|l| l.starts_with('|'))
            .map(|l| l.trim_matches('|').split('|').map(str::trim).collect())
            .collect()
    }

    /// The code words of a text.
    fn codes(text: &str) -> Vec<&str> {
        text.split('`').skip(1).step_by(2).collect()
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

    /// How §8 calls `event` in the state `from`; nothing when no row may speak of it.
    fn row_of(from: S, event: E, unknown: bool, idempotent: bool) -> Option<&'static str> {
        Some(match (from, event) {
            (S::Queued, E::Lease) => "`driver.lease` (§7.1)",
            (S::Queued, E::Deadline | E::AuthorizationLost | E::AuthorizationLoss { .. }) => {
                if unknown {
                    "The deadline, or lost authorization (below); the flag is set"
                } else {
                    "The deadline, or lost authorization (below); the flag is not set"
                }
            }
            (S::Queued, E::Strand) if unknown => {
                "It is found outside its deduplication domain (§15.9 \"Stranded\"); only with the \
                 flag set"
            }
            (S::Queued, E::OperatorCancel) => "An operator cancels it (§7.1)",
            (S::Dispatching, E::ReportHandedOff | E::ReconcileHandedOff) => {
                "Report or evidence `handed_off`"
            }
            (S::Dispatching, E::ReportRefused { retryable: true }) => {
                "Report `refused` with `retryable: true`"
            }
            (S::Dispatching, E::ReportRefused { retryable: false } | E::ReconcileRefused) => {
                "Report `refused` with `retryable: false`, or evidence `refused`"
            }
            (S::Dispatching, E::ReportUncertain | E::LeaseLapsed) => {
                if idempotent {
                    "Report `uncertain`, or the lease lapses; the leasing driver declared \
                     `idempotent_deliver`"
                } else {
                    "Report `uncertain`, or the lease lapses; it did not"
                }
            }
            (S::Dispatching, E::ReconcileNotAttempted) => "Evidence `not_attempted`",
            (S::Dispatching, E::Deadline | E::AuthorizationLoss { .. }) => {
                "The deadline, or the authorization-loss rule (below)"
            }
            (S::Uncertain, E::ReportHandedOff | E::ReconcileHandedOff) => {
                "A late report for the lapsed lease, or evidence: `handed_off`"
            }
            (S::Uncertain, E::ReportRefused { retryable: false } | E::ReconcileRefused) => {
                "A late report `refused` with `retryable: false`, or evidence `refused`"
            }
            (S::Uncertain, E::OperatorAbandon) => "An operator abandons it",
            (S::Uncertain, E::OperatorRequeue { .. }) => "An operator requeues it.",
            (S::Uncertain, E::StrandedDeadline) => "Its deadline (§15.9)",
            (S::Queued | S::Dispatching | S::HandedOff | S::Uncertain, E::Acknowledge) => {
                "The recipient's `message.ack` (§15.9)"
            }
            _ => return None,
        })
    }

    /// Each transition has its one row, which says the right state and the right flag, and
    /// each row but that of `--leaked`, which is no event of one delivery, is of a transition.
    #[test]
    fn the_table_of_states_says_what_becomes_of_the_flag() {
        let rows = table(SPEC, "| From | What happens | To | `outcome_unknown` |");
        let mut used = BTreeSet::new();
        for from in S::ALL {
            for (unknown, idempotent) in
                [(false, false), (false, true), (true, false), (true, true)]
            {
                for event in E::ALL {
                    let now = DeliveryStatus::new(from, unknown);
                    let driver = DriverTraits {
                        idempotent_deliver: idempotent,
                    };
                    let next = transition(now, event, driver).ok().map(|t| t.next);
                    let Some(next) = next.filter(|n| n.state != from) else {
                        continue;
                    };
                    let what = format!("{from} {event:?} {unknown} {idempotent}");
                    let text = row_of(from, event, unknown, idempotent);
                    let text = text.unwrap_or_else(|| panic!("no text for {what}"));
                    let found: Vec<usize> = (0..rows.len())
                        .filter(|r| codes(rows[*r][0]).contains(&from.as_str()))
                        .filter(|r| {
                            let rest = rows[*r][1].strip_prefix(text);
                            rest.is_some_and(|rest| rest.is_empty() || text.ends_with('.'))
                        })
                        .collect();
                    assert_eq!(found.len(), 1, "{what}: rows of {text}");
                    let row = &rows[found[0]];
                    used.insert(found[0]);
                    assert_eq!(codes(row[2]), [next.state.as_str()], "{what}");
                    let flag = match row[3] {
                        "kept" => unknown,
                        "set" => true,
                        "not set" => false,
                        "cleared if the leasing driver declared `idempotent_deliver`, else kept" => {
                            unknown && !idempotent
                        }
                        other => panic!("{what}: {other}"),
                    };
                    assert_eq!(flag, next.outcome_unknown, "{what}");
                }
            }
        }
        let unused: Vec<&str> = (0..rows.len())
            .filter(|r| !used.contains(r))
            .map(|r| rows[r][0])
            .collect();
        assert_eq!(unused, ["every state that is not over"]);
    }

    #[test]
    fn the_table_of_capabilities_is_what_the_kernel_echoes() {
        const ROLES: [(&str, ClientRole); 4] = [
            ("operator", ClientRole::Operator),
            ("driver", ClientRole::Driver),
            ("session", ClientRole::Session),
            ("observer", ClientRole::Observer),
        ];
        let mut said: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for row in table(SPEC, "| Capability | Roles | What it is for |") {
            for name in codes(row[0]) {
                let roles = row[1].split(',').map(str::trim).collect();
                assert!(said.insert(name, roles).is_none(), "{name} twice");
            }
        }
        let reserved = ["consumed", "withdraw"];
        assert!(SPEC.contains("`consumed` and `withdraw` are reserved names"));
        // Every name that the kernel knows, not only those that the table has.
        let source = include_str!("../../proto/src/handshake.rs");
        let list = source
            .split_once("ACCEPTED_DRIVER_CAPABILITIES: [&str;")
            .unwrap()
            .1;
        let list = list.split_once("];").unwrap().0;
        let known = list.split('"').skip(1).step_by(2);
        let names: BTreeSet<&str> = known.chain(said.keys().copied()).chain(reserved).collect();
        let offered: Vec<_> = names.iter().map(|n| n.parse().map(wrap).unwrap()).collect();
        let mut is: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (role, kind) in ROLES {
            for echoed in negotiate_capabilities(kind, &offered) {
                let name = names.get(echoed.0.as_str()).unwrap();
                is.entry(name).or_default().insert(role);
            }
        }
        assert_eq!(said, is);
    }

    /// The wire form of a parsed name.
    fn wrap<T>(value: T) -> swarm_kernel_proto::text::Str<T> {
        swarm_kernel_proto::text::Str(value)
    }

    /// `code` / `reason` of each row, without what stands in brackets.
    fn reasons(file: &'static str, header: &str) -> BTreeSet<(&'static str, String)> {
        let mut out = BTreeSet::new();
        for row in table(file, header) {
            let text = outside(row[1]);
            for reason in codes(&text) {
                let new = out.insert((codes(row[0])[0], reason.to_owned()));
                assert!(new, "{reason} twice");
            }
        }
        out
    }

    #[test]
    fn the_tables_of_reasons_are_the_reasons_of_the_kernel() {
        let core = reasons(SPEC, "| Code | Reasons |");
        let extension = reasons(EXT, "| Code | Reasons that only the extension gives |");
        assert_eq!(core.intersection(&extension).count(), 0);
        let mut said = core;
        said.extend(extension);
        let mut is: BTreeSet<(&str, String)> = Reason::ALL
            .into_iter()
            .map(|r| (r.code().as_str(), r.as_str().to_owned()))
            .collect();
        // Reserved for later kernels of 0.4: none of this one gives them (SPEC §15.15).
        for reserved in ["capability_required", "already_committed"] {
            assert!(is.insert(("conflict", reserved.to_owned())));
        }
        assert_eq!(said, is);
    }

    fn records() -> [(&'static str, AuthorityRecord); 4] {
        let swarm: SwarmId = "swarm_0123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        let created = AuthorityRecord::created(swarm, WallMs(1), CreatedRegistration::default());
        let mut native = AuthorityRecord::registered(swarm, WallMs(1), None);
        native.origin = SwarmOrigin::Registered;
        let mut kernel = native.clone();
        kernel.authority = Authority::Kernel;
        kernel.ext.mode_revision = 1;
        let mut managed = native.clone();
        managed.ext.mode_revision = 2;
        [
            ("`kernel`", created),
            ("`kernel`", kernel),
            ("Managed `native`", managed),
            ("Never-switched `native`", native),
        ]
    }

    /// The methods of a cell, with the names that they have on the wire.
    fn wired(cell: &str) -> BTreeSet<&'static str> {
        let text = outside(cell);
        codes(&text)
            .into_iter()
            .filter(|w| w.contains('.'))
            .map(|w| {
                let of = |m: &Method| m.as_str() == w || m.as_str() == format!("paseo.{w}");
                let method = Method::ALL.into_iter().find(of);
                method.unwrap_or_else(|| panic!("no method {w}")).as_str()
            })
            .collect()
    }

    /// The two tables of §12.4 name what an operator needs an approval for, by the authority
    /// of the Swarm and with or without a passphrase.
    #[test]
    fn the_tables_of_approvals_are_what_the_kernel_gates() {
        let head = "| Swarm authority (§14.2) | Gated methods | Applies to |";
        // (authority, method) → every operator, or only one with a passphrase.
        let mut said: BTreeMap<(&str, &str), bool> = BTreeMap::new();
        for row in table(SPEC, head).into_iter().chain(table(EXT, head)) {
            let every = !row[2].starts_with("Only operators that have a passphrase");
            assert!(!every || row[2].starts_with("Every operator") || row[2] == "As for `kernel`");
            let authorities: &[&str] = match outside(row[0]).trim() {
                "None yet" => &["none"],
                "Any" => &["`kernel`", "Managed `native`", "Never-switched `native`"],
                "`kernel`" => &["`kernel`"],
                "Managed `native`" => &["Managed `native`"],
                "Never-switched `native`" => &["Never-switched `native`"],
                other => panic!("{other}"),
            };
            for a in authorities {
                for method in wired(row[1]) {
                    assert!(said.insert((a, method), every).is_none(), "{a} {method}");
                }
            }
        }
        assert_eq!(said.remove(&("none", "swarm.create")), Some(true));
        assert!(needs_grant("swarm.create", None, false));
        // A new Swarm of the extension stands in the row of the Swarms that it makes.
        let register = said.remove(&("Never-switched `native`", "paseo.swarm.register"));
        assert_eq!(register, Some(false));
        assert!(needs_grant("paseo.swarm.register", None, true));
        assert!(!needs_grant("paseo.swarm.register", None, false));
        // "The shadow methods as for never-switched `native`."
        let shadow: Vec<&str> = said
            .keys()
            .filter(|(a, m)| *a == "Never-switched `native`" && m.starts_with("paseo.shadow."))
            .map(|(_, m)| *m)
            .collect();
        assert_eq!(shadow.len(), 6);
        for m in shadow {
            assert!(said.insert(("Managed `native`", m), false).is_none());
        }

        for (name, record) in records() {
            for method in Method::ALL.map(Method::as_str) {
                if ["swarm.create", "paseo.swarm.register"].contains(&method) {
                    continue;
                }
                let every = needs_grant(method, Some(&record), false);
                let some = needs_grant(method, Some(&record), true);
                assert!(
                    some || !every,
                    "{method}: a passphrase takes no approval away"
                );
                let is = some.then_some(every);
                let row = said.get(&(name, method)).copied();
                // The kernel refuses these before it looks for an approval (§14.2), or they
                // name a comparison window, which a `kernel` Swarm can keep.
                let refused = !record.is_kernel()
                    && [
                        "member.approve",
                        "session.open",
                        "session.credential.issue",
                        "paseo.placement.change",
                    ]
                    .contains(&method);
                // A Swarm that was never under the kernel has no intent.
                let refused =
                    refused || (name, method) == ("Never-switched `native`", "intent.resolve");
                if row.is_none() && (refused || method.starts_with("paseo.shadow.")) {
                    continue;
                }
                assert_eq!(row, is, "{method} on {name}");
            }
        }
        let named: BTreeSet<&str> = said.keys().map(|(_, m)| *m).collect();
        let gated: BTreeSet<&str> = Method::ALL
            .map(Method::as_str)
            .into_iter()
            .filter(|m| gate_kind(m).is_some())
            .filter(|m| !["swarm.create", "paseo.swarm.register"].contains(m))
            .collect();
        assert_eq!(named, gated);
    }

    /// The file of §7 defines the params and the result of the method, and names the method
    /// with its callers.
    #[test]
    fn the_schema_family_of_each_method_has_the_method() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../protocol/schema/");
        for row in table(
            SPEC,
            "| Method | Caller | Purpose | Schema family | Rules |",
        ) {
            let files: Vec<serde_json::Value> = codes(row[3])
                .into_iter()
                .map(|f| std::fs::read_to_string(format!("{dir}{f}")).unwrap())
                .map(|text| serde_json::from_str(&text).unwrap())
                .collect();
            assert!(!files.is_empty(), "{}", row[0]);
            for method in codes(row[0]) {
                for part in ["params", "result"] {
                    let name = format!("{method}.{part}");
                    let holds = files.iter().any(|f| f["$defs"].get(&name).is_some());
                    assert!(holds, "{name} in {}", row[3]);
                }
            }
        }
    }

    /// The core names Paseo and the plugin only where it says that the extension exists.
    #[test]
    fn the_core_does_not_need_the_extension() {
        let mut left = Vec::new();
        for line in SPEC.lines() {
            let mut text = line
                .replace("EXT-PASEO.md", "")
                .replace("ext-paseo.json", "");
            for said in ["`ext.paseo`", "The Paseo migration extension", "`paseo.`"] {
                text = text.replace(said, "");
            }
            let text = text.to_lowercase();
            let names = text.matches("paseo").count() + text.matches("plugin").count();
            if names > 0 {
                left.push(line.chars().take(60).collect::<String>());
            }
        }
        // The layout, the scope, and the reserved binding kinds.
        assert_eq!(left.len(), 3, "{left:#?}");
        for method in Method::ALL.into_iter().filter(|m| m.is_extension()) {
            let short = method.as_str().strip_prefix("paseo.").unwrap();
            assert!(!SPEC.contains(&format!("`{short}")), "{short}");
        }
    }
}
