//! The migration extension stays in its modules (SPEC §15.12). This reads the sources:
//! outside the `ext_paseo` modules, no code of the kernel may use a name that an `ext_paseo`
//! module exports, a field, table, column or store method that only the extension has, or the
//! word `paseo`. What still does is listed in [`EXCEPTIONS`] with the task that ends it, or
//! with why it stays. The numbers there only go down: a new use fails, and so does an
//! exception that is larger than what is left.
//!
//! Every table of a fresh ledger, every column of a kernel table, every method of
//! `AuthorityStore` and every method of the protocol is on the list of the kernel or on that
//! of the extension. A new one fails until somebody says whose it is.
//!
//! What this does not see: a method for the extension in another store trait than
//! `AuthorityStore` (`LifecycleStore`, `ControlStore`), unless its name is one of the names
//! above; and an exported function whose name is one word.
//!
//! Comments and `#[cfg(test)]` modules do not count. Neither do files under `tests/`.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use rusqlite::Connection;
    use swarm_kernel_core::traits::NoFaults;
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::temp_store_dir;

    /// The crates whose sources are split.
    const CRATES: [&str; 5] = ["core", "kernel", "proto", "server", "store"];

    /// Fields that hold extension state: who owns a Swarm beside the kernel, its switch, and
    /// the refs of the other orchestrator. And the types of the extension in `core::ids`.
    const NAMES: [&str; 13] = [
        "native_mode",
        "mode_revision",
        "placement",
        "placement_revision",
        "registration",
        "registration_revision",
        "project_ref",
        "workspace_ref",
        "publication_digest",
        "transition",
        "HandbackId",
        "TransitionId",
        "WindowId",
    ];

    /// The tables of the extension, beside all `shadow_*`.
    const TABLES: &str =
        "handback_items handbacks swarm_transitions switch_manifest switch_settlements";

    /// The tables of the kernel: the columns that are its own, and those of the extension.
    /// `policies.digest` is a value of the client that the kernel only stores.
    const KERNEL_TABLES: [(&str, &str, &str); 27] = [
        ("audit", "id at swarm delivery_id kind detail", ""),
        (
            "availability",
            "swarm_id member_id epoch state reason report_id report_digest \
             since reported_at retry_after wait_end probe",
            "",
        ),
        ("counters", "name value", ""),
        (
            "credentials",
            "credential_id swarm_id member session_id epoch ceiling issued_by \
             issued_at expires_at token_hash state state_at end_cause",
            "",
        ),
        (
            "deliveries",
            "delivery_id swarm node seq sender recipient state \
             outcome_unknown lease_epoch lease_open holder holder_idempotent \
             expires_at admission_order withdrawn terminal_at holder_driver_epoch \
             held_remaining hard_end holder_attach_epoch domain_driver \
             domain_kind domain_handle stranded lease_session_id \
             lease_session_epoch exposed",
            "",
        ),
        (
            "driver_attachments",
            "swarm_id driver attach_epoch worker_generation kinds",
            "",
        ),
        ("grants", "principal swarm_id", ""),
        (
            "idempotency",
            "swarm sender key fingerprint node seq delivery_id admitted_at",
            "",
        ),
        (
            "intents",
            "intent_id swarm_id seq kind member_id generation origin \
             expected_session expected_epoch binding launch_digest \
             prompt_digest depends_on replay_key state lease_epoch \
             outcome_unknown lease_driver_epoch lease_idempotent issued_at \
             expires_at settled_at reason exempt binding_kind lease_driver \
             lease_attach_epoch pin_driver pin_kind placement placed_by",
            "placement_project placement_workspace project_ref \
             publication_digest",
        ),
        ("lanes", "swarm recipient sender position", ""),
        (
            "lineage",
            "swarm_id member_id generation parent_member_id provider grants \
             depth state origin_node admitted_at activated_at activated_epoch \
             terminated_at terminated_reason terminated_by",
            "",
        ),
        (
            "member_launch",
            "swarm_id member_id generation launch_digest prompt_digest \
             binding_kind",
            "",
        ),
        (
            "messages",
            "swarm node seq delivery_id admitted_at content",
            "",
        ),
        ("meta", "key value", ""),
        (
            "operations",
            "principal method operation_id params_digest result at \
             request_digest auth_method grant_id",
            "",
        ),
        ("operator_attempts", "id failures next_attempt_at", ""),
        (
            "operator_grants",
            "grant_id principal_id node_id instance_id kind method swarm_id \
             operation_id request_digest issued_at expires_at consumed_at \
             facts_digest",
            "",
        ),
        (
            "operator_passphrase",
            "principal_id phc recovery_phc format set_at changed_at",
            "",
        ),
        (
            "policies",
            "swarm_id revision digest policy_digest policy committed_at \
             committed_by",
            "",
        ),
        (
            "principals",
            "principal_id kind operator epoch token_hash revoked",
            "",
        ),
        (
            "proposals",
            "proposal_id swarm_id parent_member_id member_id provider grants \
             depth request_digest launch_digest prompt_digest replay_key \
             reasons proposal_digest state created_at expires_at decided_at \
             decided_by decision_auth decision_grant",
            "",
        ),
        ("seqs", "swarm node last", ""),
        (
            "sessions",
            "session_id swarm_id member epoch driver binding ended_at \
             end_reason replaced_at suspended",
            "",
        ),
        ("spawn_history", "swarm_id member_id at", ""),
        (
            "swarm_authority",
            "swarm_id authority driver_epoch worker_generation registered_at \
             lineage_revision origin created_title created_placement placed_by",
            "native_mode mode_revision placement_revision placement_project \
             placement_workspace registration_project registration_workspace \
             registration_title registration_revision",
        ),
        ("swarms", "swarm_id project_id locator team_id", ""),
        ("used_members", "swarm_id member_id", ""),
    ];

    /// The methods of `AuthorityStore`. Those of the extension are in `SwitchStore`.
    const STORE_METHODS: &str = "authority attach attachment attachments authority_audit";

    /// The methods of the protocol that are no `ExtMethod`.
    const WIRE_METHODS: &str = "hello auth policy.commit policy.get swarm.create session.bind message.send \
        message.get message.list driver.lease driver.report driver.reconcile \
        driver.occupancy driver.availability delivery.resolve swarm.list \
        operation.lookup driver.attach member.spawn member.approve member.reject \
        member.terminate lineage.get member.proposals driver.intents \
        driver.intent_report intent.resolve intent.list member.reset member.release \
        driver.detach session.end session.open session.credential.issue \
        session.credential.revoke session.info message.ack message.inbox \
        capability.check swarm.status";

    /// Modules of the extension that are also reached by a path without its name.
    const MODULES: [&str; 2] = ["handback", "shadow"];

    /// Names of the extension that the kernel also has with a meaning of its own. Who takes
    /// one from the extension has to import it, and that counts.
    const SHARED: [&str; 22] = [
        "ALL",
        "Apply",
        "DEFAULT_LIMIT",
        "Decision",
        "Entry",
        "Facts",
        "LIMIT",
        "LineageRow",
        "MAX_LIMIT",
        "Native",
        "Operation",
        "Pending",
        "READ",
        "Recorded",
        "Spawn",
        "Terminate",
        "TerminateScope",
        "as_str",
        "from_core",
        "is_open",
        "to_core",
        "within_limits",
    ];

    /// File, the task that ends it or why it stays, and the words with how often each is there. `re-export` is
    /// one `pub use` of extension names at their old path.
    type Exception = (&'static str, &'static str, &'static [(&'static str, usize)]);
    const EXCEPTIONS: &[Exception] = &[
        (
            "core/src/authority.rs",
            "H1-7: the 0.3 form of `driver.attach` names it",
            &[("mode_revision", 2)],
        ),
        (
            "core/src/authority.rs",
            "stays: `placement` of `swarm.create` is one opaque text",
            &[("placement", 6)],
        ),
        (
            "core/src/authority.rs",
            "stays: the record carries the part of the extension as one value, and the kernel asks it whether a switch is open or was made",
            &[
                ("Placement", 2),
                ("Registration", 2),
                ("SwitchState", 5),
                ("TransitionPhase", 4),
                ("is_sound", 1),
                ("open_phase", 5),
                ("paseo", 4),
                ("registration", 2),
                ("switch", 1),
                ("was_switched", 2),
            ],
        ),
        (
            "core/src/authority.rs",
            "stays: the revision of the core `placement`",
            &[("placement_revision", 6)],
        ),
        ("core/src/binding.rs", "H1-7", &[("paseo", 3)]),
        (
            "core/src/delivery.rs",
            "stays: the state machine of a delivery has a function of this name",
            &[("transition", 1)],
        ),
        ("core/src/ids.rs", "H1-7", &[("paseo", 4)]),
        (
            "core/src/ids.rs",
            "stays: the types of all IDs are made in one place",
            &[("HandbackId", 1), ("TransitionId", 1), ("WindowId", 1)],
        ),
        (
            "core/src/lib.rs",
            "stays: the module of the extension is declared here",
            &[("paseo", 1)],
        ),
        (
            "core/src/lineage.rs",
            "stays: the extension gives an intent, a plan or a Swarm one value of its own; the kernel stores it, passes it on and decides nothing by it",
            &[
                ("IntentPart", 1),
                ("Placement", 5),
                ("paseo", 2),
                ("placement", 7),
                ("switch", 1),
            ],
        ),
        (
            "core/src/lineage.rs",
            "stays: the kernel asks the extension which of its rules hold for a method",
            &[("kernel_only", 1)],
        ),
        (
            "core/src/leaked.rs",
            "stays: the extension gives an intent, a plan or a Swarm one value of its own; the kernel stores it, passes it on and decides nothing by it",
            &[("placement", 1)],
        ),
        (
            "core/src/operator.rs",
            "stays: the kernel asks the extension which of its rules hold for a method",
            &[("changes_placement", 1), ("gate_kind", 3), ("paseo", 4)],
        ),
        (
            "core/src/traits.rs",
            "stays: the record carries the part of the extension as one value, and the kernel asks it whether a switch is open or was made",
            &[
                ("Registration", 2),
                ("paseo", 1),
                ("registration", 1),
                ("switch", 1),
            ],
        ),
        (
            "kernel/src/adopt.rs",
            "stays: the offline commands of the extension are part of the CLI (SPEC §12.5, §12.6)",
            &[
                ("AdoptCheck", 3),
                ("AdoptView", 2),
                ("adopt_check", 1),
                ("mode_revision", 1),
                ("placement", 1),
                ("placement_revision", 1),
                ("previous_operator", 1),
                ("transition", 4),
            ],
        ),
        (
            "kernel/src/cli.rs",
            "stays: the offline commands of the extension are part of the CLI (SPEC §12.5, §12.6)",
            &[("native_mode", 2)],
        ),
        (
            "kernel/src/downgrade.rs",
            "stays: the offline commands of the extension are part of the CLI (SPEC §12.5, §12.6)",
            &[
                ("DOWNGRADE_METHOD", 5),
                ("DowngradeReceipt", 2),
                ("DowngradeRequest", 2),
                ("HandbackRecordOutput", 3),
                ("OfflineCheck", 3),
                ("OfflineRequest", 3),
                ("handback", 3),
                ("handback_digest", 2),
                ("native_mode", 2),
                ("offline_check", 1),
                ("offline_downgrade", 1),
                ("paseo", 1),
            ],
        ),
        (
            "kernel/src/leaked.rs",
            "stays: the output of the rotation names the Swarms whose placement a human has to check, and the method that changes it (SPEC §12.2)",
            &[("paseo", 1), ("placement", 3)],
        ),
        (
            "kernel/src/main.rs",
            "stays: the offline commands of the extension are part of the CLI (SPEC §12.5, §12.6)",
            &[
                ("NativeMode", 1),
                ("handback_consume_local", 1),
                ("native_mode", 5),
                ("paseo", 2),
                ("shadow", 1),
                ("swarm_show", 1),
                ("switch", 1),
            ],
        ),
        (
            "kernel/src/operator.rs",
            "stays: a human approves the requests of the extension too, and reads every field of them (SPEC §12.4)",
            &[
                ("DOWNGRADE_METHOD", 1),
                ("gate_kind", 2),
                ("handback", 1),
                ("paseo", 1),
            ],
        ),
        (
            "kernel/src/prepare.rs",
            "stays: the offline commands of the extension are part of the CLI (SPEC §12.5, §12.6)",
            &[
                ("DOWNGRADE_METHOD", 2),
                ("DowngradeRequest", 3),
                ("NativeMode", 2),
                ("OfflineCheck", 3),
                ("OfflineState", 3),
                ("OfflineView", 4),
                ("handback", 1),
                ("mode_revision", 2),
                ("native_mode", 8),
                ("offline_check", 1),
                ("offline_view", 1),
                ("open_transition", 1),
                ("paseo", 2),
                ("placement", 3),
                ("placement_revision", 2),
                ("switch", 1),
                ("transition", 5),
            ],
        ),
        (
            "kernel/src/reading.rs",
            "stays: the offline commands of the extension are part of the CLI (SPEC §12.5, §12.6)",
            &[
                ("HandbackId", 2),
                ("MAX_RECEIPT_SHOW_BYTES", 2),
                ("MAX_SWARM_SHOW_BYTES", 2),
                ("handback", 1),
                ("handback_record", 1),
                ("paseo", 2),
                ("swarm_show", 2),
            ],
        ),
        (
            "kernel/src/sessions.rs",
            "stays: a human reads whether a switch brought the member (SPEC §12.3)",
            &[("switch", 1)],
        ),
        (
            "kernel/src/summary.rs",
            "stays: a human approves the requests of the extension too, and reads every field of them (SPEC §12.4)",
            &[
                ("BarrierWire", 2),
                ("ExtParams", 7),
                ("HostWire", 2),
                ("Imported", 3),
                ("OpenNow", 4),
                ("PlacementChange", 1),
                ("PlacementChangeParams", 3),
                ("PlacementWire", 3),
                ("PublicationWire", 2),
                ("READ_METHODS", 2),
                ("RebindEntryWire", 2),
                ("RegistrationWire", 2),
                ("ShadowWindowCloseParams", 3),
                ("ShadowWindowDiscardParams", 3),
                ("ShadowWindowOpenParams", 3),
                ("SwarmModeBeginParams", 3),
                ("SwarmRegisterParams", 3),
                ("Trust", 2),
                ("WindowId", 2),
                ("WindowRecord", 2),
                ("WindowScope", 2),
                ("WindowState", 4),
                ("WorkspaceWire", 2),
                ("after_switch", 1),
                ("check_begin", 1),
                ("manifest", 1),
                ("manifest_digest", 2),
                ("mode_revision", 3),
                ("native_mode", 3),
                ("open_now", 1),
                ("open_window_of", 2),
                ("paseo", 9),
                ("placement", 15),
                ("placement_revision", 2),
                ("project_ref", 14),
                ("publication_digest", 3),
                ("registration", 7),
                ("shadow", 4),
                ("shadow_window", 1),
                ("switch", 3),
                ("workspace_ref", 9),
            ],
        ),
        (
            "proto/src/adopt.rs",
            "stays: `swarm adopt` shows the operator the whole record",
            &[
                ("TransitionId", 2),
                ("TransitionPhase", 2),
                ("mode_revision", 1),
                ("paseo", 1),
                ("previous_operator", 1),
                ("switch", 1),
            ],
        ),
        (
            "proto/src/adopt.rs",
            "stays: the revision of the core `placement`",
            &[("placement_revision", 1)],
        ),
        (
            "proto/src/authority.rs",
            "H1-7",
            &[("format1_capability", 1), ("paseo", 12)],
        ),
        (
            "proto/src/authority.rs",
            "stays: one Rust type for an answer with and without the echo; `ext_paseo/visible.rs` takes the fields of the extension out",
            &[
                ("NativeMode", 3),
                ("PlacementWire", 2),
                ("RegistrationWire", 2),
                ("TransitionView", 3),
                ("mode_revision", 5),
                ("native_mode", 4),
                ("placement", 4),
                ("registration", 1),
                ("registration_revision", 1),
                ("switch", 2),
                ("transition", 3),
            ],
        ),
        (
            "proto/src/authority.rs",
            "stays: the kernel asks the extension what a connection may see (SPEC §15.12)",
            &[("placement_shown", 2)],
        ),
        (
            "proto/src/authority.rs",
            "stays: the revision of the core `placement`",
            &[("placement_revision", 3)],
        ),
        ("proto/src/credential.rs", "H1-7", &[("paseo", 1)]),
        (
            "proto/src/envelope.rs",
            "stays: a request of the extension can name its Swarm by a window",
            &[("WindowId", 1)],
        ),
        (
            "proto/src/envelope.rs",
            "stays: the kernel asks the extension which of its rules hold for a method",
            &[
                ("ExtMethod", 4),
                ("ExtParams", 3),
                ("is_submission", 2),
                ("paseo", 1),
            ],
        ),
        (
            "proto/src/handshake.rs",
            "stays: the kernel asks the extension which of its rules hold for a method",
            &[("CAPABILITY", 1), ("paseo", 2)],
        ),
        (
            "proto/src/lib.rs",
            "stays: the module of the extension is declared here",
            &[("paseo", 1)],
        ),
        (
            "proto/src/lifecycle.rs",
            "stays: one Rust type for an answer with and without the echo; `ext_paseo/visible.rs` takes the fields of the extension out",
            &[("mode_revision", 1), ("switch", 1)],
        ),
        (
            "proto/src/lifecycle.rs",
            "stays: the extension gives an intent, a plan or a Swarm one value of its own; the kernel stores it, passes it on and decides nothing by it",
            &[
                ("PlacementWire", 3),
                ("paseo", 2),
                ("placement", 2),
                ("project_ref", 1),
                ("publication_digest", 1),
            ],
        ),
        (
            "proto/src/lifecycle.rs",
            "stays: the revision of the core `placement`",
            &[("placement_revision", 1)],
        ),
        (
            "proto/src/preauth.rs",
            "stays: the kernel asks the extension which of its rules hold for a method",
            &[("paseo", 1), ("serves_extension", 2)],
        ),
        (
            "proto/src/wire.rs",
            "H1-7",
            &[("PROPOSE", 1), ("paseo", 21)],
        ),
        (
            "proto/src/wire.rs",
            "stays: `placement` of `swarm.create` is one opaque text",
            &[("placement", 1)],
        ),
        (
            "proto/src/wire.rs",
            "stays: `registration` of `swarm.create`",
            &[("registration", 1)],
        ),
        (
            "proto/src/wire.rs",
            "stays: the extension gives an intent, a plan or a Swarm one value of its own; the kernel stores it, passes it on and decides nothing by it",
            &[("PublicationWire", 1), ("WorkspaceWire", 1)],
        ),
        (
            "server/src/caller.rs",
            "stays: the kernel asks the extension which of its rules hold for a method",
            &[("paseo", 1), ("serves_extension", 2)],
        ),
        (
            "server/src/config.rs",
            "stays: the limits of shadow comparison are configuration",
            &[("shadow", 2)],
        ),
        (
            "server/src/lib.rs",
            "stays: adoption and the offline downgrade are commands of the CLI",
            &[("re-export", 4)],
        ),
        (
            "server/src/lib.rs",
            "stays: the module of the extension is declared here",
            &[("paseo", 1)],
        ),
        (
            "server/src/methods/authority.rs",
            "stays: one Rust type for an answer with and without the echo; `ext_paseo/visible.rs` takes the fields of the extension out",
            &[
                ("RegistrationWire", 2),
                ("mode_revision", 5),
                ("native_mode", 2),
                ("registration", 2),
                ("registration_revision", 2),
            ],
        ),
        (
            "server/src/methods/authority.rs",
            "stays: the kernel asks the extension what a connection may see (SPEC §15.12)",
            &[("carries_extension", 2)],
        ),
        (
            "server/src/methods/authority.rs",
            "stays: the kernel asks the extension which of its rules hold for a method",
            &[
                ("kernel_only", 1),
                ("native_only", 1),
                ("paseo", 6),
                ("switch", 1),
                ("unnamed_gate", 1),
            ],
        ),
        (
            "server/src/methods/authority.rs",
            "stays: the kernel asks the extension, which answers with a value of the kernel",
            &[("swarm_of_window", 1)],
        ),
        (
            "server/src/methods/authority.rs",
            "stays: the record carries the part of the extension as one value, and the kernel asks it whether a switch is open or was made",
            &[("open_phase", 1), ("was_switched", 1)],
        ),
        (
            "server/src/methods/availability.rs",
            "stays: the kernel asks the extension, which answers with a value of the kernel",
            &[("check_ext_ledger", 1)],
        ),
        (
            "server/src/methods/control.rs",
            "stays: `swarm.create` has fields of these names",
            &[("paseo", 1), ("placement", 3), ("registration", 4)],
        ),
        (
            "server/src/methods/control.rs",
            "stays: the extension gives an intent, a plan or a Swarm one value of its own; the kernel stores it, passes it on and decides nothing by it",
            &[("PlanPart", 2)],
        ),
        (
            "server/src/methods/control.rs",
            "stays: the kernel asks the extension what a connection may see (SPEC §15.12)",
            &[("store_result", 2)],
        ),
        (
            "server/src/methods/domain.rs",
            "stays: the state machine of a delivery has a function of this name",
            &[("transition", 2)],
        ),
        (
            "server/src/methods/driver.rs",
            "stays: a drain limits which work is leased",
            &[("drain_manifest", 1)],
        ),
        (
            "server/src/methods/driver.rs",
            "stays: the state machine of a delivery has a function of this name",
            &[("transition", 3)],
        ),
        (
            "server/src/methods/intents.rs",
            "stays: the extension gives an intent, a plan or a Swarm one value of its own; the kernel stores it, passes it on and decides nothing by it",
            &[
                ("IntentPart", 3),
                ("PlanPart", 3),
                ("paseo", 4),
                ("placement", 16),
            ],
        ),
        (
            "server/src/methods/intents.rs",
            "stays: the kernel asks the extension what a connection may see (SPEC §15.12)",
            &[
                ("KnownSeen", 2),
                ("carries_extension", 1),
                ("intent_for", 3),
                ("intent_shown", 1),
                ("mark_extension", 2),
                ("store_result", 1),
            ],
        ),
        (
            "server/src/methods/intents.rs",
            "stays: the kernel asks the extension which of its rules hold for a method",
            &[("kernel_only", 1)],
        ),
        (
            "server/src/methods/intents.rs",
            "stays: the kernel hands the extension its part of a plan, a report or a row",
            &[
                ("issue_plan_part", 1),
                ("replay_keys", 2),
                ("workspace_done", 1),
            ],
        ),
        (
            "server/src/methods/lifecycle.rs",
            "stays: a drain limits which work is leased",
            &[("drain_manifest", 2)],
        ),
        (
            "server/src/methods/lifecycle.rs",
            "stays: one Rust type for an answer with and without the echo; `ext_paseo/visible.rs` takes the fields of the extension out",
            &[("mode_revision", 2)],
        ),
        (
            "server/src/methods/lifecycle.rs",
            "stays: the extension gives an intent, a plan or a Swarm one value of its own; the kernel stores it, passes it on and decides nothing by it",
            &[
                ("IntentPart", 2),
                ("paseo", 5),
                ("placement", 7),
                ("project_ref", 2),
                ("publication_digest", 2),
                ("switch", 1),
            ],
        ),
        (
            "server/src/methods/lifecycle.rs",
            "stays: the kernel asks the extension what a connection may see (SPEC §15.12)",
            &[
                ("KnownSeen", 2),
                ("intent_for", 1),
                ("intent_shown", 1),
                ("placement_shown", 2),
                ("store_result", 4),
            ],
        ),
        (
            "server/src/methods/lifecycle.rs",
            "stays: the revision of the core `placement`",
            &[("placement_revision", 2)],
        ),
        (
            "server/src/methods/open.rs",
            "stays: `session.open` is an admission like those in authority.rs, and is refused after the replay and the gate",
            &[("open_phase", 1)],
        ),
        (
            "server/src/methods/operator.rs",
            "stays: one Rust type for an answer with and without the echo; `ext_paseo/visible.rs` takes the fields of the extension out",
            &[("mode_revision", 2)],
        ),
        (
            "server/src/methods/operator.rs",
            "stays: the kernel asks the extension what a connection may see (SPEC §15.12)",
            &[("intent_for", 1)],
        ),
        (
            "server/src/methods/operator.rs",
            "stays: the kernel asks the extension which of its rules hold for a method",
            &[("gate_kind", 2)],
        ),
        (
            "server/src/methods/operator.rs",
            "stays: the kernel asks the extension, which answers with a value of the kernel",
            &[("swarm_of_window", 1)],
        ),
        (
            "server/src/methods/operator.rs",
            "stays: the record carries the part of the extension as one value, and the kernel asks it whether a switch is open or was made",
            &[("was_switched", 1)],
        ),
        (
            "server/src/methods/status.rs",
            "H1-7",
            &[("GuideAction", 3), ("authorize_guide", 3), ("paseo", 2)],
        ),
        (
            "server/src/service.rs",
            "stays: the kernel asks the extension what a connection may see (SPEC §15.12)",
            &[("carries_extension", 2), ("shown_of_stored", 2)],
        ),
        (
            "server/src/service.rs",
            "stays: the kernel asks the extension which of its rules hold for a method",
            &[
                ("ends_sessions", 1),
                ("kernel_only", 2),
                ("paseo", 4),
                ("takes_operation_id", 1),
            ],
        ),
        (
            "server/src/service.rs",
            "stays: the kernel asks the extension, which answers with a value of the kernel",
            &[("ExtState", 3), ("ExtStore", 3), ("ext_tick", 1)],
        ),
        (
            "server/src/service.rs",
            "stays: the state machine of a delivery has a function of this name",
            &[("transition", 3)],
        ),
        (
            "server/src/stored.rs",
            "stays: the kernel asks the extension whom a switch brought into the Swarm",
            &[("paseo", 1), ("switch", 1)],
        ),
        (
            "store/src/authority.rs",
            "H1-7",
            &[
                ("NativeMode", 2),
                ("Placement", 2),
                ("Registration", 2),
                ("SwitchState", 2),
                ("TransitionRecord", 2),
                ("insert_transition", 2),
                ("mode_revision", 5),
                ("native_mode", 4),
                ("open_transition", 2),
                ("paseo", 3),
                ("placement", 5),
                ("placement_project", 2),
                ("placement_revision", 6),
                ("placement_workspace", 2),
                ("project_ref", 6),
                ("registration", 3),
                ("registration_project", 2),
                ("registration_revision", 4),
                ("registration_title", 2),
                ("registration_workspace", 2),
                ("swarm_transitions", 1),
                ("switch", 3),
                ("transition", 3),
                ("workspace_ref", 6),
            ],
        ),
        (
            "store/src/leaked.rs",
            "stays: the kernel asks the extension whom a switch brought into the Swarm, and who set its placement",
            &[
                ("PLACED_COLUMNS", 2),
                ("last_imports", 1),
                ("paseo", 3),
                ("switch", 2),
            ],
        ),
        (
            "store/src/lib.rs",
            "H1-7",
            &[("paseo", 5), ("placement", 1)],
        ),
        (
            "store/src/lib.rs",
            "stays: names of failpoints of the tests",
            &[("switch", 5)],
        ),
        (
            "store/src/lib.rs",
            "stays: test fixtures that write or print these tables",
            &[
                ("CaptureRow", 1),
                ("GapRow", 1),
                ("WindowId", 2),
                ("mode_revision", 1),
                ("native_mode", 1),
                ("registration_revision", 1),
                ("shadow", 2),
                ("shadow_aggregates", 1),
                ("shadow_aliases", 1),
                ("shadow_attempts", 1),
                ("shadow_captures", 2),
                ("shadow_gaps", 2),
                ("shadow_lineage", 1),
                ("shadow_observations", 1),
                ("shadow_proposals", 1),
                ("shadow_scope_changes", 1),
                ("shadow_window", 2),
                ("shadow_windows", 1),
                ("swarm_transitions", 1),
            ],
        ),
        (
            "store/src/lib.rs",
            "stays: the record carries the part of the extension as one value, and the kernel asks it whether a switch is open or was made",
            &[("Registration", 2), ("registration", 2)],
        ),
        (
            "store/src/lib.rs",
            "stays: the revision of the core `placement`",
            &[("placement_revision", 1)],
        ),
        (
            "store/src/lifecycle.rs",
            "H1-7",
            &[
                ("Placement", 1),
                ("placement", 7),
                ("placement_project", 4),
                ("placement_workspace", 4),
                ("project_ref", 3),
                ("publication_digest", 2),
                ("workspace_ref", 1),
            ],
        ),
        (
            "store/src/lifecycle.rs",
            "stays: the extension gives an intent, a plan or a Swarm one value of its own; the kernel stores it, passes it on and decides nothing by it",
            &[("paseo", 2), ("switch", 1)],
        ),
        (
            "store/src/lifecycle.rs",
            "stays: the kernel asks the extension which of its rules hold for a method",
            &[("kernel_only", 1)],
        ),
        (
            "store/src/lifecycle.rs",
            "stays: the kernel asks the extension, which answers with a value of the kernel",
            &[("last_authority_change", 2)],
        ),
        (
            "store/src/lifecycle.rs",
            "stays: the kernel hands the extension its part of a plan, a report or a row",
            &[
                ("part_from", 2),
                ("placement_columns", 2),
                ("placement_from", 2),
            ],
        ),
        (
            "store/src/lifecycle.rs",
            "stays: the revision of the core `placement`",
            &[("placement_revision", 2)],
        ),
        (
            "store/src/schema.rs",
            "H1-7",
            &[
                ("handback_items", 1),
                ("handbacks", 3),
                ("mode_revision", 4),
                ("native_mode", 2),
                ("paseo", 4),
                ("placement", 3),
                ("placement_project", 5),
                ("placement_workspace", 5),
                ("project_ref", 1),
                ("publication_digest", 1),
                ("registration_project", 1),
                ("registration_revision", 2),
                ("registration_title", 1),
                ("registration_workspace", 1),
                ("shadow", 3),
                ("shadow_aggregates", 1),
                ("shadow_aliases", 2),
                ("shadow_attempts", 3),
                ("shadow_captures", 1),
                ("shadow_gaps", 1),
                ("shadow_lineage", 1),
                ("shadow_observations", 6),
                ("shadow_proposals", 4),
                ("shadow_scope_changes", 2),
                ("shadow_windows", 14),
                ("swarm_transitions", 16),
                ("switch", 1),
                ("switch_manifest", 1),
                ("switch_settlements", 1),
            ],
        ),
        (
            "store/src/schema.rs",
            "stays: the revision of the core `placement`",
            &[("placement_revision", 5)],
        ),
        (
            "store/src/start.rs",
            "stays: the methods that a stored operation or approval can name",
            &[("paseo", 1)],
        ),
        (
            "store/src/start.rs",
            "stays: the start asks the extension for its tables, words and checks",
            &[
                ("EXT_DECODED", 2),
                ("EXT_METHODS", 2),
                ("EXT_PARENTS", 2),
                ("EXT_TABLES", 2),
                ("EXT_WORDS", 2),
                ("ext_contradictions", 2),
                ("extension_as_switched", 1),
            ],
        ),
    ];

    fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
        let entries = fs::read_dir(dir).unwrap();
        // Each file system has its own order.
        let mut entries: Vec<PathBuf> = entries.map(|e| e.unwrap().path()).collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// The code of a file: without comments and without test modules. Texts stay, because a
    /// column or a wire name is one.
    fn code(text: &str) -> String {
        let mut out = String::new();
        let mut lines = text.lines().peekable();
        while let Some(line) = lines.next() {
            // Only a module at the top level, up to its closing brace; a test item elsewhere
            // is read as code.
            if line == "#[cfg(test)]" {
                while lines.next_if(|l| l.starts_with("#[")).is_some() {}
                if lines
                    .next_if(|l| {
                        l.trim_start_matches("pub(crate) ").starts_with("mod ") && l.ends_with('{')
                    })
                    .is_some()
                {
                    lines.by_ref().find(|l| *l == "}").unwrap();
                }
                continue;
            }
            let bytes = line.as_bytes();
            let (mut quoted, mut end, mut i) = (false, line.len(), 0);
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' if quoted => i = i.saturating_add(1),
                    // Not the character '"'.
                    b'"' if !line[..i].ends_with('\'') => quoted = !quoted,
                    b'/' if !quoted && line[i..].starts_with("//") => {
                        end = i;
                        break;
                    }
                    _ => {}
                }
                i = i.saturating_add(1);
            }
            out.push_str(&line[..end]);
            out.push('\n');
        }
        out
    }

    fn words(code: &str) -> impl Iterator<Item = &str> {
        code.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|w| !w.is_empty())
    }

    /// Takes out each `pub use` of extension names, and says how many there were.
    fn without_reexports(code: &str) -> (String, usize) {
        let (mut out, mut n) = (String::new(), 0_usize);
        let mut lines = code.lines();
        while let Some(line) = lines.next() {
            if line.starts_with("pub use ") && line.contains("ext_paseo") {
                n = n.saturating_add(1);
                if !line.ends_with(';') {
                    lines.by_ref().find(|l| l.ends_with(';')).unwrap();
                }
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        (out, n)
    }

    /// What the modules under `ext_paseo` export: types and constants, and functions and
    /// methods whose name has more than one word (one word alone is too common to tell).
    fn exported(code: &str, out: &mut BTreeSet<String>) {
        let mut in_trait = false;
        for line in code.lines() {
            // The methods of a public trait are as public as the trait.
            in_trait = line.starts_with("pub trait ") || in_trait && line != "}";
            if let (true, Some(rest)) = (in_trait, line.strip_prefix("    fn ")) {
                out.extend(
                    words(rest)
                        .next()
                        .filter(|n| n.contains('_'))
                        .map(str::to_owned),
                );
            }
            let line = line.trim_start();
            let Some(rest) = ["pub ", "pub(crate) "]
                .iter()
                .find_map(|p| line.strip_prefix(p))
            else {
                continue;
            };
            if rest.contains('$') {
                // The name in a macro, given where the macro is used.
                continue;
            }
            let mut w = words(rest);
            let mut kind = w.next();
            let mut name = w.next();
            if kind == Some("const") && name == Some("fn") {
                kind = name;
                name = w.next();
            }
            let counts = match (kind, name) {
                (Some("struct" | "enum" | "const" | "trait" | "type"), Some(_)) => true,
                (Some("fn"), Some(name)) => name.contains('_'),
                _ => false,
            };
            if let (true, Some(name)) = (counts, name) {
                out.insert(name.to_owned());
            }
        }
    }

    fn set(list: &str) -> BTreeSet<String> {
        list.split_whitespace().map(str::to_owned).collect()
    }

    /// Fails unless `all` is exactly what the two lists name, each once.
    fn whose(what: &str, all: &BTreeSet<String>, kernel: &str, extension: &str) {
        let (kernel, extension) = (set(kernel), set(extension));
        let both: Vec<_> = kernel.intersection(&extension).collect();
        assert!(both.is_empty(), "{what} on both lists: {both:?}");
        let listed: BTreeSet<String> = kernel.union(&extension).cloned().collect();
        let left: Vec<_> = all.symmetric_difference(&listed).collect();
        assert!(
            left.is_empty(),
            "{what}: on no list, or not there: {left:?}"
        );
    }

    /// The tables of a fresh ledger, with their columns.
    fn tables() -> BTreeMap<String, BTreeSet<String>> {
        let dir = temp_store_dir().unwrap();
        drop(SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap());
        let db = Connection::open(dir.join("ledger.sqlite3")).unwrap();
        let mut stmt = db
            .prepare(
                "SELECT t.name, c.name FROM sqlite_schema AS t, pragma_table_xinfo(t.name) AS c
                 WHERE t.type IN ('table', 'view') AND t.name NOT LIKE 'sqlite~_%' ESCAPE '~'",
            )
            .unwrap();
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for row in rows {
            let (table, column): (String, String) = row.unwrap();
            out.entry(table).or_default().insert(column);
        }
        drop(stmt);
        drop(db);
        fs::remove_dir_all(dir).unwrap();
        out
    }

    /// The names of the tables, columns and store methods that belong to the extension, after
    /// a check that every one of them is on a list.
    fn stored(files: &[(String, String)]) -> BTreeSet<String> {
        let read = |name: &str| &files.iter().find(|(f, _)| f == name).unwrap().1;
        let tables = tables();
        let shadow: Vec<&str> = tables
            .keys()
            .map(String::as_str)
            .filter(|t| t.starts_with("shadow_"))
            .collect();
        let ours = format!("{TABLES} {}", shadow.join(" "));
        let all = tables.keys().cloned().collect();
        let kernel = KERNEL_TABLES.map(|(t, _, _)| t).join(" ");
        whose("table", &all, &kernel, &ours);
        let mut out = set(&ours);
        for (table, kernel, extension) in KERNEL_TABLES {
            whose(table, &tables[table], kernel, extension);
            out.extend(set(extension));
        }
        let methods = |file: &str, name: &str| -> BTreeSet<String> {
            let body = read(file)
                .split(&format!("pub trait {name} {{"))
                .nth(1)
                .unwrap();
            let body = body.split("\n}\n").next().unwrap();
            let names = body
                .lines()
                .filter_map(|l| words(l.strip_prefix("    fn ")?).next());
            names.map(str::to_owned).collect()
        };
        let own = methods("core/src/traits.rs", "AuthorityStore");
        whose("AuthorityStore", &own, STORE_METHODS, "");
        // Also those of one word, which `exported` leaves out.
        out.extend(methods("core/src/ext_paseo/switch.rs", "SwitchStore"));
        out
    }

    fn in_extension(file: &str) -> bool {
        file.split('/')
            .any(|p| p == "ext_paseo" || p == "ext_paseo.rs")
    }

    /// All sources, without comments and tests.
    fn files() -> Vec<(String, String)> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        for c in CRATES {
            sources(&root.join(c).join("src"), &mut files);
        }
        let name = |p: &Path| {
            let parts = p.strip_prefix(root).unwrap().iter();
            parts
                .map(|c| c.to_str().unwrap())
                .collect::<Vec<_>>()
                .join("/")
        };
        files
            .iter()
            .map(|p| (name(p), code(&fs::read_to_string(p).unwrap())))
            .collect()
    }

    /// Every name that belongs to the extension.
    fn names(files: &[(String, String)]) -> BTreeSet<String> {
        let mut names: BTreeSet<String> = NAMES.iter().map(|f| (*f).to_owned()).collect();
        for (_, code) in files.iter().filter(|(f, _)| in_extension(f)) {
            exported(code, &mut names);
        }
        names.extend(MODULES.map(str::to_owned));
        for shared in SHARED {
            assert!(names.remove(shared), "{shared} is no name of the extension");
        }
        names.extend(stored(files));
        names
    }

    /// What `code` uses of the extension, and how often.
    fn uses(code: &str, names: &BTreeSet<String>) -> BTreeMap<String, usize> {
        let (code, reexports) = without_reexports(code);
        let mut out = BTreeMap::new();
        if reexports > 0 {
            out.insert("re-export".to_owned(), reexports);
        }
        for word in words(&code) {
            let word = if word.to_lowercase().contains("paseo") {
                "paseo"
            } else if names.contains(word) {
                word
            } else {
                continue;
            };
            let n = out.entry(word.to_owned()).or_default();
            *n = n.saturating_add(1);
        }
        out
    }

    #[test]
    fn the_kernel_uses_nothing_of_the_extension_beside_the_named_exceptions() {
        let files = files();
        let names = names(&files);
        let mut found = BTreeMap::new();
        for (file, code) in files.iter().filter(|(f, _)| !in_extension(f)) {
            for (word, times) in uses(code, &names) {
                found.insert((file.clone(), word), times);
            }
        }
        let mut wrong = Vec::new();
        for (file, until, words) in EXCEPTIONS {
            assert!(
                until.starts_with("H1-") || until.starts_with("stays: "),
                "{file}: which task ends it?"
            );
            for (word, times) in *words {
                let key = ((*file).to_owned(), (*word).to_owned());
                let is = found.remove(&key).unwrap_or(0);
                if is != *times {
                    wrong.push(format!(
                        "{file}: `{word}` {is} times, the exception says {times}"
                    ));
                }
            }
        }
        for ((file, word), times) in found {
            wrong.push(format!("{file}: `{word}` {times} times, no exception"));
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The kernel knows a method of the extension only as [`Method::Extension`]: a method of
    /// the protocol that is a variant of its own is on the list of the kernel, and every other
    /// one has the name of the extension.
    #[test]
    fn a_method_of_the_extension_is_no_method_of_the_kernel() {
        let mut own = BTreeSet::new();
        for m in Method::ALL {
            let name = m.as_str().to_owned();
            let extension = matches!(m, Method::Extension(_));
            assert_eq!(extension, name.starts_with("paseo."), "{name}");
            if !extension {
                own.insert(name);
            }
        }
        whose("method", &own, WIRE_METHODS, "");
    }

    /// Whether an intent belongs to the extension is decided in one place, from its kind and
    /// its origin. A place that looks at the kind alone would show the `cleanup` of a hidden
    /// `rebind`, and a second place that writes the origin could hide core work.
    #[test]
    fn one_place_decides_whose_an_intent_is() {
        let places = |what: &str| -> Vec<(String, String)> {
            let mut found = Vec::new();
            for (file, code) in files() {
                let lines = code.lines().filter(|l| l.contains(what));
                found.extend(lines.map(|l| (file.clone(), l.trim().to_owned())));
            }
            found
        };
        let at = |list: &[(&str, &str)]| -> Vec<(String, String)> {
            list.iter()
                .map(|(f, l)| ((*f).to_owned(), (*l).to_owned()))
                .collect()
        };
        let decides = (
            "core/src/lineage.rs",
            "kind.is_extension() || origin == IntentOrigin::Placement",
        );
        assert_eq!(places("kind.is_extension()"), at(&[decides]));
        assert_eq!(
            places("IntentOrigin::Placement"),
            at(&[
                decides,
                // The `cleanup` of an intent of the extension.
                ("core/src/lineage.rs", "IntentOrigin::Placement"),
                (
                    "server/src/ext_paseo/placement.rs",
                    "let mut spec = Spec::new(IntentKind::Rebind, IntentOrigin::Placement, replay_key);"
                ),
                // The same rule as a filter of the list.
                ("store/src/lifecycle.rs", "IntentOrigin::Placement,"),
            ])
        );
        let filter = "IntentKind::ALL.iter().filter(|k| k.is_extension())";
        assert_eq!(places(filter).len(), 1, "{:?}", places(filter));
    }

    /// One of each kind has to be found, so that no list can be empty or wrong unseen.
    #[test]
    fn every_kind_of_name_is_found() {
        let names = names(&files());
        for (kind, code, want) in [
            ("a type", "let t: TransitionRecord;", "TransitionRecord"),
            (
                "a wire type",
                "SwarmModeBeginParams {}",
                "SwarmModeBeginParams",
            ),
            ("a type of the shadow", "WindowRecord", "WindowRecord"),
            ("an ID", "id: &TransitionId", "TransitionId"),
            ("a constant", "PROPOSE", "PROPOSE"),
            ("a handler", "self.swarm_mode_begin(p)", "swarm_mode_begin"),
            ("a field", "record.mode_revision", "mode_revision"),
            (
                "a table",
                "\"SELECT 1 FROM swarm_transitions\"",
                "swarm_transitions",
            ),
            (
                "a hand-back table",
                "\"FROM handback_items AS h\"",
                "handback_items",
            ),
            (
                "a shadow table",
                "\"DELETE FROM shadow_attempts\"",
                "shadow_attempts",
            ),
            (
                "a column",
                "\"SELECT placement_project\"",
                "placement_project",
            ),
            (
                "a column",
                "\"registration_title = ?1\"",
                "registration_title",
            ),
            (
                "a store method",
                "self.store.was_switched(s)",
                "was_switched",
            ),
            (
                "a short store method",
                "self.store.manifest(id)",
                "manifest",
            ),
            (
                "a shadow method",
                "self.store.shadow_window(w)",
                "shadow_window",
            ),
            ("the module", "crate::ext_paseo::x", "paseo"),
            ("the word", "\"Paseo\"", "paseo"),
            (
                "an old path",
                "pub use crate::ext_paseo::{\n    a,\n};",
                "re-export",
            ),
        ] {
            let found = uses(code, &names);
            assert_eq!(found, [(want.to_owned(), 1)].into(), "{kind}: {code}");
        }
        let own = "store.attach(w); \"SELECT created_placement FROM swarm_authority, sessions\"";
        assert_eq!(uses(own, &names), BTreeMap::new());
    }

    /// The reader itself: what it counts and what it leaves out.
    #[test]
    fn the_reader_sees_code_and_texts_only() {
        let text = "use a::B; // paseo\nlet u = \"http://x\"; let p = '\"'; // c\n/// doc\n\
                    #[cfg(test)]\nmod tests {\n    paseo\n}\nlet q = \"SELECT placement\";\n";
        assert_eq!(
            code(text),
            "use a::B; \nlet u = \"http://x\"; let p = '\"'; \n\nlet q = \"SELECT placement\";\n"
        );
        let mut names = BTreeSet::new();
        exported(
            "pub const fn a_b() {\n    pub(crate) fn a_c()\npub fn next()\npub struct B;\npub const C: u8\nfn d_e()\npub use x::E;",
            &mut names,
        );
        assert_eq!(names, ["a_b", "a_c", "B", "C"].map(str::to_owned).into());
    }
}
