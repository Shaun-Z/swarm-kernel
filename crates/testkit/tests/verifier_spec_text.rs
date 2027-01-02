//! SPEC-ONE-TEXT (verifier): the tables of the specification say what the kernel does, also
//! where `spec_tables.rs` does not look: what each transition does to `outcome_unknown` (§8),
//! the capabilities (§5), the error codes and reasons (§6, §14.13) and the schema family of each
//! method (§7). And the core stands without its extension.

const SPEC: &str = include_str!("../../../protocol/SPEC.md");
const EXT: &str = include_str!("../../../protocol/EXT-PASEO.md");

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use swarm_kernel_core::credential::Leaked;
    use swarm_kernel_core::delivery::{
        DeliveryEvent as E, DeliveryState as S, DeliveryStatus, DriverTraits, transition,
    };
    use swarm_kernel_core::error::{ErrorCode, Reason};
    use swarm_kernel_core::ids::{DriverId, IntentId, MemberId};
    use swarm_kernel_core::leaked::{Change, DeliveryRow, Found, StoredForms, Vouched, plan};
    use swarm_kernel_core::traits::{StoreError, WallMs};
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

    const LEAKED: &str = "`principal rotate --leaked` or `principal revoke --leaked` ends what the \
        holder of a stolen token left (§12.2)";

    /// How §8 calls `event` in the state `from`, word for word; nothing when it says of the event
    /// that it changes no state.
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
            // What the kernel does with a stranded one: `verifier_spec_lists.rs`.
            (S::Uncertain, E::OperatorRequeue { accept_duplicate })
                if idempotent || accept_duplicate =>
            {
                "An operator requeues it. Not when it is stranded (§15.9). When the last leasing \
                 driver did not declare `idempotent_deliver`, the request MUST carry \
                 `accept_duplicate: true`, and the kernel MUST write an audit event"
            }
            (S::Uncertain, E::StrandedDeadline) => "Its deadline (§15.9)",
            (S::Queued | S::Dispatching | S::HandedOff | S::Uncertain, E::Acknowledge) => {
                "The recipient's `message.ack` (§15.9)"
            }
            _ => return None,
        })
    }

    /// The mail of a driver, as `--leaked` finds it: nobody else vouched for the sender.
    struct NoForms;

    impl StoredForms for NoForms {
        fn sender(&self, _: &[u8]) -> Option<Vouched> {
            None
        }
        fn policy_members(&self, _: &[u8]) -> Option<BTreeSet<MemberId>> {
            None
        }
        fn new_intent_id(&self) -> Result<IntentId, StoreError> {
            Ok(IntentId::from_u128(1))
        }
    }

    /// What `--leaked` makes of a delivery; nothing when it stays in its state.
    fn leaked(from: S, unknown: bool) -> Option<DeliveryStatus> {
        let found = Found {
            deliveries: vec![DeliveryRow {
                key: (),
                id: None,
                swarm: None,
                from: None,
                recipient: None,
                state: Some(from),
                outcome_unknown: Some(unknown),
                stranded: Some(false),
                sender: None,
                admission_order: None,
            }],
            ..Found::default()
        };
        let mut told = Leaked::default();
        let (plan, _) = plan(
            DriverId::from_u128(1),
            WallMs(1),
            &found,
            &NoForms,
            &mut told,
        )
        .expect("a plan");
        let mut ends = plan.steps.into_iter().filter_map(|s| match s.change {
            Change::Expire((), status) => Some(status),
            Change::Withdraw(()) => None,
            other => panic!("{other:?}"),
        });
        let end = ends.next();
        assert_eq!(ends.next(), None);
        end
    }

    /// The flag that the last cell of a row gives.
    fn flag(cell: &str, unknown: bool, idempotent: bool) -> bool {
        match cell {
            "kept" => unknown,
            "set" => true,
            "not set" => false,
            "cleared if the leasing driver declared `idempotent_deliver`, else kept" => {
                unknown && !idempotent
            }
            other => panic!("{other}"),
        }
    }

    /// The one row for `text` in the state `from`.
    fn row(rows: &[Vec<&str>], from: S, text: &str, what: &str) -> usize {
        let of = |row: &Vec<&str>| row[1] == text && codes(row[0]).contains(&from.as_str());
        let found: Vec<usize> = (0..rows.len()).filter(|n| of(&rows[*n])).collect();
        assert_eq!(found.len(), 1, "{what}: rows of {text}");
        found[0]
    }

    /// Each transition has its one row, which says the right state and the right flag. Each
    /// state in the first cell of a row, and each event that the row names, is of a transition
    /// or of `--leaked`, which is no event of one delivery.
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
                    let next = next.filter(|n| n.state != from);
                    let what = format!("{from} {event:?} {unknown} {idempotent}");
                    let text = row_of(from, event, unknown, idempotent);
                    let (text, next) = match (text, next) {
                        (Some(text), Some(next)) => (text, next),
                        (None, None) => continue,
                        (text, next) => panic!("{what}: the row {text:?}, the kernel {next:?}"),
                    };
                    let row = row(&rows, from, text, &what);
                    used.insert((row, from.as_str()));
                    let row = &rows[row];
                    assert_eq!(codes(row[2]), [next.state.as_str()], "{what}");
                    let flag = flag(row[3], unknown, idempotent);
                    assert_eq!(flag, next.outcome_unknown, "{what}");
                    // The mark is not part of the state (§15.9).
                    let of = row[0].ends_with(", stranded");
                    assert_eq!(of, event.needs_stranded_mark(), "{what}");
                    assert_eq!(row[2].ends_with(", stranded"), event == E::Strand, "{what}");
                }
            }
        }
        for from in S::ALL.into_iter().filter(|s| !s.is_terminal()) {
            for unknown in [false, true] {
                let next = leaked(from, unknown).expect("it ends");
                let what = format!("--leaked from {from} {unknown}");
                let text = match from {
                    S::Queued => LEAKED.to_owned(),
                    _ => format!("{LEAKED}. A driver may have handed the message over"),
                };
                let row = row(&rows, from, &text, &what);
                used.insert((row, from.as_str()));
                let row = &rows[row];
                assert_eq!(codes(row[2]), [next.state.as_str()], "{what}");
                let said = flag(row[3], unknown, false);
                assert_eq!(said, next.outcome_unknown, "{what}");
            }
        }
        for over in S::ALL.into_iter().filter(|s| s.is_terminal()) {
            assert_eq!(
                leaked(over, false).is_some(),
                over != S::HandedOff,
                "{over}"
            );
        }
        let said = rows.iter().enumerate();
        let said = said.flat_map(|(n, row)| codes(row[0]).into_iter().map(move |from| (n, from)));
        assert_eq!(said.collect::<BTreeSet<_>>(), used, "what the kernel does");
    }

    /// The last column of the states says which are over.
    #[test]
    fn the_table_of_states_says_what_is_over() {
        let rows = table(SPEC, "| State | Meaning | Over |");
        let said: BTreeMap<&str, bool> = rows
            .iter()
            .map(|r| (codes(r[0])[0], r[2].starts_with("yes")))
            .collect();
        for r in &rows {
            assert!(["yes", "no"].iter().any(|w| r[2].starts_with(w)), "{r:?}");
        }
        let is = S::ALL.map(|s| (s.as_str(), s.is_terminal())).into();
        assert_eq!(said, is);
    }

    #[test]
    fn the_table_of_codes_is_every_code_of_the_kernel() {
        let rows = table(SPEC, "| Code | Meaning |");
        let said: Vec<&str> = rows.iter().map(|r| codes(r[0])[0]).collect();
        assert_eq!(said, ErrorCode::ALL.map(ErrorCode::as_str));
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
