# D2-7 Activation Evidence

## Part 1: Opt-in Stress, Memory, and Client E2E (`1049e6f`, `aarch64-unknown-linux-gnu`, Node `v26.15.0`)

Tree tested: `f3625d55c8c9057ce1d41828fb8d0516d25487a3` (`1049e6f`, clean worktree).
Kernel binary: `kernel/target/release/swarm-kernel` (SHA-256 `448e5028551450527d19cda92f17c3a97d9c631c11d653544e2c26fef06394d3`).
Runner options: `--maxWorkers=1 --fileParallelism=false`, `sync` before each file. No Paseo daemon, no `PASEO_E2E`, no `PASEO_RESEARCH_E2E`, no tokens.

1. **`PASEO_STRESS=1 tests/task-046-stress.test.ts`**:
   - Result: `14` passed, `0` failed.
   - Duration: `141.22s` (tests `139.69s`).
2. **`SWARM_P316D1_MEMORY=1 tests/primary/downgrade.test.ts`**:
   - Result: `68` passed, `0` failed (`28.21s`).
   - Reported peak RSS (`--disableConsoleIntercept`): `recordBytes = 16,903,828` B (~16.1 MiB), `beforeKiB = 217,776`, `peakKiB = 335,472` (~327.6 MiB), `increaseKiB = 117,696` (~114.9 MiB).
   - Comparison with earlier measurements:
     - `P3-16-d1d4b-plan.md` offline baseline: peak `273,264` KiB, increase `72,416` KiB -> current peak is `+62,208` KiB higher (`+45,280` KiB larger increase).
     - `P3-16-d1d4d-plan.md` (20,971,520 B): before `248,352` -> peak `288,384` KiB, increase `40,032` KiB -> current peak is `+47,088` KiB higher (`+77,664` KiB larger increase).
3. **`SWARM_KERNEL_TEST_ROOT=/dev/shm tests/kernel-client/e2e.test.ts`**:
   - Result: `6` passed, `0` failed (`1.28s`).

### Lead's assessment of the memory growth

Accepted. The two figures do not measure the same work. The earlier offline case read one file that was padded with blanks to 20 MiB. Since D2-6d-2 the case has no file: it takes the Swarm over from two answers of the kernel command, and the test makes both answers inside the measured process. The earlier online case, which also had its fake kernel in the process, grew by 99,072 KiB.

The peak is bounded, because one answer may have at most 25,165,824 bytes (`receiptBytes`), and it happens once, when a hand-back is finished without a kernel. The plugin's own share was not measured separately.
