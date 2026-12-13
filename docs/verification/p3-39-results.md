# P3-39 verification results — 2026-12-13

Status: **Passed** on the remote build host (`x86_64-unknown-linux-gnu`) and on the agent host (`aarch64-unknown-linux-gnu`).

- **Base:** `bdf0e1d06a92171fcde44490d9ac4b91e13c9fd1` (`com-kernel`)
- **Kernel patch:** `/tmp/p339.patch` (SHA-256 `5f16cbc28b96e7ce13815734a57d5ed6fcef06364df99e52c9094004fe7a8dab`, `kernel` tree `6216986cd9c892e01c465fa6e80409982d6d94da`)
- **Plan:** `kernel/docs/verification/P3-39-plan.md`
- **Verifier patch:** `/tmp/opencode/verifier-p339.patch` (plan, `kernel/crates/kernel/tests/verifier_p339.rs`, and this results document)

## Platforms & Commands

- **Remote build host (`x86_64-unknown-linux-gnu`):** `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
  - `cargo fmt --check`: **PASS**
  - `cargo clippy --workspace --all-targets --locked -- -D warnings`: **PASS**
  - `cargo test --workspace --locked`: **PASS** (0 failed, including `verifier_p339`, `offline_show_cli`, `read_only`, `e2e`, `vectors`)
  - `cargo test --locked -p swarm-kernel --test verifier_p339`: **3 passed / 0 failed** (`interleaved_attacker_across_four_step_order`, `wal_recovery_keeps_exact_bytes_and_subsequent_open_retains_rows`, `refusal_format_closed_codes_canary_absence_and_broken_stdout`)
- **Agent host (`aarch64-unknown-linux-gnu`):** same `rustc` and `cargo` versions
  - Run by `kernel-dev` on `75bc2f2` with both patches (`kernel` tree `21a6de10`): `cargo fmt` and `cargo clippy` **PASS**; `cargo test --workspace --locked` **726 passed / 0 failed / 2 ignored**; on disk: `e2e` 17/0, `offline_show_cli` 16/0, `verifier_p339` 3/0, `downgrade_prepare_cli` 14/0, `read_only` 9/0, `durability` 31/0 (2 ignored)
  - Release binary: SHA-256 `448e5028551450527d19cda92f17c3a97d9c631c11d653544e2c26fef06394d3`; run by `lead`: the plugin's real-kernel suites pass with it (47 passed in two runs: 46 passed and 1 failed beside another test run, that file 11 of 11 on the idle host)

Note: real `serve` restart after two reads with a live WAL is proved by `crates/kernel/tests/e2e.rs::the_reading_commands_beside_a_kernel_and_after_a_kill`; policy commit between steps 1 and 4 is proved by `crates/kernel/tests/offline_show_cli.rs::the_second_look_finds_a_change_in_between`.

## Planned Faults (14/14 covered)

| Mutation | Result | Caught By |
|---|---|---|
| `39_rw_open_show` | **CAUGHT** | `offline_show_cli`: `refusals_come_in_the_documented_order`, `the_output_is_what_a_running_kernel_answers`, `the_output_holds_one_state_of_the_ledger` |
| `39_rw_open_receipt` | **CAUGHT (shared code)** | Same `reading::open` code as `39_rw_open_show`, not run separately |
| `39_no_read_snapshot` | **CAUGHT** | `offline_show_cli`: `the_output_holds_one_state_of_the_ledger` |
| `39_skip_lock_show` | **CAUGHT** | `offline_show_cli`: `refusals_come_in_the_documented_order`, `the_lock_is_held_until_the_output_is_written` |
| `39_lock_leak_receipt` | **CAUGHT** | `offline_show_cli`: `refusals_come_in_the_documented_order` |
| `39_refusal_order_swapped` | **CAUGHT** | `offline_show_cli`: `refusals_come_in_the_documented_order` |
| `39_refusal_code_missing` | **CAUGHT** | `verifier_p339`: `refusal_format_closed_codes_canary_absence_and_broken_stdout` |
| `39_refusal_status_2` | **CAUGHT** | `verifier_p339`: `refusal_format_closed_codes_canary_absence_and_broken_stdout` |
| `39_refusal_on_stdout` | **CAUGHT** | `verifier_p339`: `refusal_format_closed_codes_canary_absence_and_broken_stdout` |
| `39_leak_canary` | **CAUGHT** | `verifier_p339`: `wal_recovery_keeps_exact_bytes_and_subsequent_open_retains_rows`, `refusal_format_closed_codes_canary_absence_and_broken_stdout`, `interleaved_attacker_across_four_step_order` |
| `39_ignore_broken_stdout` | **CAUGHT** | `offline_show_cli`: `refusals_come_in_the_documented_order` |
| `39_omit_null_policy` | **CAUGHT** | `offline_show_cli`: `the_output_is_what_a_running_kernel_answers` |
| `39_omit_last_handback` | **CAUGHT** | `offline_show_cli`: `contradicting_rows_are_refused`, `the_second_look_finds_a_change_in_between`, `the_configuration_is_not_read` |
| `39_policy_digest_field` | **CAUGHT** | `vectors`: `conformance_vectors_memory_store`, `conformance_vectors_sqlite_store` |
