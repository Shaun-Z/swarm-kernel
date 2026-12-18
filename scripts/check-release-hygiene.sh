#!/bin/sh
# Builds the release `swarm-kernel` binary on its own and checks that it carries no
# test fixtures (P1-8 AC10). The fixture code in swarm-kernel-store is compiled only
# under its `test-fixtures` feature, so the check is that this feature is absent from
# the binary's own build graph (normal and build dependencies; dev-dependencies such
# as swarm-kernel-testkit are not part of `cargo build -p swarm-kernel`).
# A symbol search would prove nothing: the linker drops uncalled fixtures anyway.
# Run from the repository root.
set -eu
if cargo tree --locked -p swarm-kernel -e normal,build,features | grep -q 'test-fixtures'; then
    echo "FAIL: test-fixtures is enabled in the release dependency graph" >&2
    exit 1
fi
cargo build --release --locked -p swarm-kernel
echo "OK: target/release/swarm-kernel is built without test-fixtures"
