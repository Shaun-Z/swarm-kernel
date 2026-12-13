# D2-6f Verification Plan: Kernel Panel & RPCs

Sources: Lead task `#3346`, `#3348`, `kernel/docs/phase3-activation.md` § D2-6.

## 1. Requirements & Test Cases

1. **Activation-off guard (`primaryActivationEnabled = false`):**
   - Every new RPC (`kernel.state`, `kernel.check-settings`, `kernel.start`, `kernel.run`, `kernel.reload`, `kernel.decide`, `kernel.confirm`) answers `"unavailable"`, mutates nothing, and reads no settings or fence.
   - `KernelPanel` and `ShadowPanel` call only `kernel.state`, once, with no polling timer.
2. **Switch confirmation & digest parity (`kernel.start`):**
   - `kernel.start` to the kernel runs only when all behaviour differences are confirmed and a fresh check matches the submitted digest.
   - Any change in waiting messages, sessions, refusal reasons, or confirmation returns `changed` and starts nothing. Any refusal reason returns `refused`.
3. **Concurrency & failed runs:**
   - Two concurrent `kernel.start` calls, or a `kernel.start` during an open run, produce one run.
   - A failed run leaves the Swarm in its saved state and the panel names the reason.
4. **Cancel boundary:**
   - Cancel succeeds until the last step (`commit`) may have been sent, including while draining.
   - After that, Cancel is neither offered in panel state nor carried out by `kernel.run`.
5. **Unexpected fault vs unreachable kernel:**
   - An unexpected fault reads as `failed`, never as `kernel_unavailable`. Only a kernel that does not answer leads to the offline path.
6. **Settings check & `home_in_use` (`kernel.check-settings`):**
   - Returns no token and no token content in the RPC answer or in logs (canary check).
   - With a protected Swarm or an open run, changing to another kernel home is refused with `home_in_use`. Values are checked before being saved.
7. **Gone Workspace handling:**
   - A protected Swarm whose Workspace is gone appears only in panels of the same Project, and offers hand-back and decisions, never a switch.
   - A Workspace that cannot be read does not count as gone.
8. **Hand-back message listing:**
   - Undelivered and uncertain messages of a hand-back are listed with number, sender, and recipient, and are never sent again by the panel (explicit test).
9. **Session reload two-step consent & unclear guard:**
   - A reload ending background commands or accepting unclear messages requires a second click; the server enforces the same rule itself.
   - An unclear message for the session itself cannot be accepted away.
10. **Decision lost-answer continuation:**
    - After a lost answer to a decision, the next click repeats the same request (same `continuation`), never opening a new one.
11. **i18n completeness & no raw codes:**
    - All four languages (`en`, `ko`, `ja`, `zh`) have every key and identical placeholders. No raw code reaches the user without translated text.

## 2. Planned Faults (One Guard per Fault)

| Mutation | Fault Injected | Expected Detector |
|---|---|---|
| `6f_active_rpc_when_disabled` | Allow a new panel RPC or read settings/fence when `primaryActivationEnabled` is false | Activation-off RPC test |
| `6f_panel_polls_when_disabled` | Poll `kernel.state` in `KernelPanel`/`ShadowPanel` when disabled | Activation-off panel test |
| `6f_start_ignores_digest` | Allow `kernel.start` when the fresh check digest differs | `kernel.start` digest test |
| `6f_start_ignores_unconfirmed_diff` | Allow `kernel.start` when behaviour differences are unconfirmed | `kernel.start` confirmation test |
| `6f_start_ignores_refusal_reason` | Allow `kernel.start` when a refusal reason is present | `kernel.start` refusal test |
| `6f_concurrent_start_two_runs` | Allow two concurrent `kernel.start` calls to start two runs | Concurrent `kernel.start` test |
| `6f_cancel_offered_after_commit` | Offer Cancel in panel state after `commit` may have been sent | Post-commit Cancel state test |
| `6f_cancel_carried_out_after_commit` | Execute Cancel in `kernel.run` after `commit` may have been sent | Post-commit Cancel RPC test |
| `6f_unexpected_error_as_unavailable` | Map an unexpected fault to `kernel_unavailable` instead of `failed` | Unexpected-fault classification test |
| `6f_settings_leak_token` | Return or log token canary in `kernel.check-settings` | Settings canary test |
| `6f_settings_home_while_protected` | Allow another kernel home while a Swarm is protected | `home_in_use` protected-Swarm test |
| `6f_settings_home_during_open_run` | Allow another kernel home during an open run | `home_in_use` open-run test |
| `6f_gone_workspace_other_project` | Show a gone Workspace in another Project's panel | Gone-Workspace Project-scoping test |
| `6f_gone_workspace_offers_switch` | Offer a switch for a gone Workspace | Gone-Workspace action test |
| `6f_unreadable_workspace_as_gone` | Treat an unreadable Workspace as gone | Unreadable-Workspace test |
| `6f_handback_message_fields_missing` | Omit number, sender, or recipient in hand-back message list | Hand-back message list test |
| `6f_panel_reload_skips_second_click` | Trigger reload with background/unclear items without second click in panel | Panel reload two-step consent test |
| `6f_server_reload_skips_consent` | Allow server `kernel.reload` with background/unclear items without consent | Server reload consent test |
| `6f_reload_accepts_own_unclear` | Allow accepting away an unclear message for the session itself | Own-unclear guard test |
| `6f_decision_new_continuation_on_retry` | Open a new continuation/request after a lost decision answer | Decision lost-answer continuation test |
