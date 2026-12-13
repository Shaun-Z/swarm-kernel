# P3-37 verification results — 2026-12-13

Status: **Passed** on the remote build host (`x86_64-unknown-linux-gnu`) and on the agent host (`aarch64-unknown-linux-gnu`).

- **Base:** `962fd94` (`com-kernel`)
- **Kernel patch:** `/tmp/p337.patch` (SHA-256 `8cc10298b832c1d01ceaf24f4cea37782b47b4b034703d969315ee303ee19bee`, `kernel` snapshot `f3831c611287cc0bbfd8a406a5ed5f5b7d16e2fc9b972c14804955110ee3dc99`)
- **Plan:** `kernel/docs/verification/P3-37-plan.md`
- **Verifier patch:** `/tmp/opencode/verifier-p337.patch` (plan, `kernel/crates/kernel/tests/verifier_p337.rs`, and this results document)

## Platforms & Commands

- **Remote build host (`x86_64-unknown-linux-gnu`):** `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
  - `cargo fmt --check`: **PASS**
  - `cargo clippy --workspace --all-targets --locked -- -D warnings`: **PASS**
  - `cargo test --workspace --locked`: **PASS** (`0` failed; baseline)
  - `cargo test --locked -p swarm-kernel --test verifier_p337`: **4 passed / 0 failed** (`wal_only_driver_epoch_is_read_with_immutable_bytes_and_downgrade_accepts_it`, `all_five_revisions_mismatch_before_passphrase_and_count_zero_failures`, `dual_cause_refusal_order_and_zero_output_file`, `broken_stdout_keeps_file_and_exits_zero`)
- **Agent host (`aarch64-unknown-linux-gnu`):** same `rustc` and `cargo` versions
  - Run by `kernel-dev` on kernel tree `ad6172d6` (`kernel-dev`'s patch alone): `cargo fmt` and `cargo clippy` **PASS**; `cargo test --workspace --locked` **696 passed / 0 failed / 2 ignored**; on disk: `e2e` 16/0, `downgrade_prepare_cli` 14/0, `read_only` 7/0, `durability` 31/0 (2 ignored)
  - Run by `lead` with the verifier's patch: `verifier_p337` **4 passed / 0 failed**
  - Release binary: SHA-256 `1e2028f02481e2321ad0de31a333666a9366308187b956f2acb31db609e144cc`; the plugin's real-kernel suites pass with it (42 passed / 0 failed)

## Planned Faults (13/13 covered)

| Mutation | Result | Caught By |
|---|---|---|
| `37_skip_wal_read` | **CAUGHT** | `downgrade_prepare_cli`: `after_a_kill_the_newest_values_are_used_and_the_downgrade_accepts_them` (and `verifier_p337`: `wal_only_driver_epoch_is_read_with_immutable_bytes_and_downgrade_accepts_it`) |
| `37_write_ledger_on_prepare` | **CAUGHT** | `verifier_p337`: `wal_only_driver_epoch_is_read_with_immutable_bytes_and_downgrade_accepts_it` (`37_write_ledger_and_upgrade`) |
| `37_allow_schema_upgrade` | **CAUGHT** | Covered by `37_write_ledger_and_upgrade` (`open_read_only` -> `open`) in `verifier_p337`: `dual_cause_refusal_order_and_zero_output_file` |
| `37_create_missing_ledger` | **CAUGHT** | Covered by `37_write_ledger_and_upgrade` (`open_read_only` -> `open`) in `verifier_p337`: `dual_cause_refusal_order_and_zero_output_file` |
| `37_wrong_refusal_order` | **CAUGHT** | `downgrade_prepare_cli`: `the_output_file_is_never_replaced_or_followed`, `refusals_come_in_the_documented_order` |
| `37_overwrite_or_follow_symlink` | **CAUGHT** | `verifier_p337`: `dual_cause_refusal_order_and_zero_output_file` |
| `37_leak_secret_or_message` | **CAUGHT** | `verifier_p337`: `wal_only_driver_epoch_is_read_with_immutable_bytes_and_downgrade_accepts_it` |
| `37_allow_native_or_fencing_in` | **CAUGHT** | `downgrade_prepare_cli`: `only_a_stale_request_names_prepare`, `refusals_come_in_the_documented_order` |
| `37_fail_on_broken_stdout` | **CAUGHT** | `verifier_p337`: `broken_stdout_keeps_file_and_exits_zero` |
| `37_skip_caps_check` | **CAUGHT** | `downgrade_prepare_cli`: `refusals_come_in_the_documented_order` |
| `37_release_lock_early` | **CAUGHT** | `downgrade_prepare_cli`: `the_lock_is_held_until_the_command_ends` |
| `37_swap_revisions` | **CAUGHT** | `verifier_p337`: `wal_only_driver_epoch_is_read_with_immutable_bytes_and_downgrade_accepts_it` |
| `37_unescaped_team_title` | **CAUGHT** | `verifier_p337`: `wal_only_driver_epoch_is_read_with_immutable_bytes_and_downgrade_accepts_it` |
