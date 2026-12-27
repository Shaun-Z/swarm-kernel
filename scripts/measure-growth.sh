#!/usr/bin/env bash
# How long requests and a start take in a ledger with many ended sessions, used IDs or current
# sessions (H1-GROWTH-2). Prints one block for each size and decides nothing: the test suite
# compares the work in `crates/store/tests/growth.rs`, without a clock.
set -euo pipefail
cd "$(dirname "$0")/.."
exec cargo test --release --locked -p swarm-kernel-store --test growth -- \
    --ignored --nocapture --exact tests::measure
