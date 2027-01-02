#!/usr/bin/env bash
# Runs one part of the tests of `cargo test --workspace --locked`, so that several machines
# can share them.
#
#   scripts/test-part.sh run <part> <parts>     run part 1..<parts>; needs Bash 3.2 and a SHA-256 utility
#   scripts/test-part.sh check <parts> <target>...
#                                               read what the parts wrote to $GITHUB_OUTPUT, as
#                                               JSON, on stdin: together they must be the whole
#
# Cargo builds the test binaries as always and starts them through the shard runner,
# so each has the directory and the environment that it always has. The runner asks the binary
# for its tests and gives them to the parts. All tests of a binary go to the part that has the
# least to do so far, so that they run beside each other there: one test alone leaves the other
# processors idle. Only a binary that takes longer than a part is shared by all, test by test.
# How long a binary takes is a guess from its number of tests, except for the measured weights in test-part-runner.rs.
# That list says only where a test runs. A binary that is not in it, or that is gone, changes
# nothing about the rule that each test is in exactly one part. The doc tests go to the last part.
#
# A part fails when a binary does not list its tests, when the part has no test at all, or
# when the number of results is not the number of tests that it chose. It says how many tests
# there are in all, the SHA-256 of their list, and the exact ordinals of the tests it ran.
# `check` requires the same list from every part and each ordinal exactly once.
#
# The tests are built without debug information, and with optimization level 1 except in three
# crates. Most of the time of a part goes into two programs of the crate `store`, which are faster
# so. The programs of the three crates are many and quick: at level 1 their build takes longer than
# it saves. CARGO_PROFILE_TEST_OPT_LEVEL in the environment sets one level for all crates instead,
# and CARGO_PROFILE_TEST_DEBUG another amount of debug information. `[profile.test]` in Cargo.toml
# keeps the overflow checks and the debug assertions on at every level, and
# `crates/core/tests/build_profile.rs` fails without them. A backtrace has no line numbers in this
# build; a panic still names its file and line.
#
# `check` does not see every fault of this script itself: that it drops the exit code of the
# tests, starts another test than the chosen one, or skips the same binary in every part. So
# whoever changes this script runs all parts and a full `cargo test --workspace --locked`, and
# compares them by test binary and test name: each test once, with the same result.
# The Bash entry point runs once per part. Cargo starts the native runner directly
# for each binary, including on Windows ARM64, without an intervening Bash process.
# An incomplete binary makes the part red. Later binaries still run. If the interrupted
# binary never committed its assignment, later placement proceeds without that binary.
# With nounset, Bash 3.2 treats empty arrays as unbound.
set -eo pipefail

die() {
    echo "test-part: $*" >&2
    exit 1
}

number() {
    [[ $1 =~ ^[1-9][0-9]{0,3}$ ]] || die "not a number from 1 to 9999: $1"
}

# The names in the output of --list on stdin. Its last line has their number.
names() {
    awk '
        { sub(/\r$/, "") }
        /: test$/ { sub(/: test$/, ""); print; n++; next }
        /^[0-9]+ tests?, [0-9]+ benchmarks?$/ { said += $1; other += $3; ends++; next }
        /: benchmark$/ { other++ }
        END { if (!ends || said != n + 0 || other) exit 1 }'
}

# The number of results in the output of a test binary on stdin; ignored ones have one too.
results() {
    awk '
        { gsub(/\033\[[0-9;]*m/, "") }
        /^test result: / {
            for (i = 2; i <= NF; i++) if ($i ~ /^(passed|failed|ignored|measured);$/) n += $(i - 1)
            ends++
        }
        END { if (!ends) exit 1; print n + 0 }'
}

# Write the SHA-256 digest with GNU coreutils or the BSD runner's shasum.
list_digest() {
    if command -v sha256sum >/dev/null; then
        sha256sum <"$1"
    else
        shasum -a 256 <"$1"
    fi
}

# add <file> <n>: adds to a count of this part.
add() {
    echo $(($(cat "$1") + $2)) >"$1"
}

run() {
    local part=$1 parts=$2
    number "$part"
    number "$parts"
    ((part <= parts)) || die "there is no part $part of $parts"
    local tool
    for tool in awk cargo cat cut dirname mkdir mktemp paste rm rustc sed tee tr wc; do
        command -v "$tool" >/dev/null || die "required tool is missing: $tool"
    done
    command -v sha256sum >/dev/null || command -v shasum >/dev/null ||
        die "required tool is missing: sha256sum or shasum"
    local state host native source status=0 runner_root
    runner_root="${CARGO_TARGET_DIR:-target}/test-part"
    mkdir -p "$runner_root"
    # Not local: the trap runs after this function.
    part_state=$(mktemp -d "$runner_root/run.XXXXXXXX")
    trap 'rm -rf "$part_state"' EXIT
    state=$(cd "$part_state" && pwd)
    source=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/test-part-runner.rs
    # For every call of cargo below, so that nothing is built twice.
    local crate profile=()
    if [[ -z ${CARGO_PROFILE_TEST_OPT_LEVEL:-} ]]; then
        export CARGO_PROFILE_TEST_OPT_LEVEL=1
        for crate in swarm-kernel swarm-kernel-testkit swarm-kernel-transport; do
            profile+=(--config "profile.test.package.$crate.opt-level=0")
        done
    fi
    export CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}
    host=$(rustc -vV | sed -n 's/^host: //p' | tr -d '\r')
    [[ -n $host ]] || die "rustc names no host"
    native="$state/test-part-runner"
    if [[ $host == *-windows-* ]]; then
        native="$native.exe"
    fi
    if command -v cygpath >/dev/null; then
        source=$(cygpath -m "$source")
        native=$(cygpath -m "$native")
        state=$(cygpath -m "$state")
    fi
    [[ "$native$state" != *[\'$'\n']* ]] || die "a path has a quote or a line break"
    rustc --edition=2024 --target "$host" -D warnings "$source" -o "$native"
    # Use the native binary directly both to run tests and to materialize the inventory
    # after Cargo. In a file, because Git's bash rewrites arguments that look like paths.
    cat >"$state/runner.toml" <<TOML
[target.$host]
runner = ['$native', 'run', '$state', '$parts', '$part']
TOML
    cargo "${profile[@]}" --config "$state/runner.toml" test --workspace --locked --no-fail-fast --tests || status=$?
    "$native" summarize "$state" "$parts" || die "not every test binary gave its results"
    if [[ $status == 0 && $(cat "$state/failed") == 1 ]]; then status=1; fi

    cargo "${profile[@]}" test --workspace --locked --doc -- --list >"$state/raw" || die "no list of doc tests"
    names <"$state/raw" >"$state/names" || die "the list of doc tests is not complete"
    local docs total chosen ran digest ordinals
    docs=$(wc -l <"$state/names" | tr -d ' ')
    awk -v n="$(cat "$state/total")" '{ print n++ " doc " $0 }' "$state/names" >"$state/docs"
    cat "$state/docs" >>"$state/list"
    add "$state/total" "$docs"
    if ((part == parts)); then
        add "$state/chosen" "$docs"
        cat "$state/docs" >>"$state/mine"
        cargo "${profile[@]}" test --workspace --locked --no-fail-fast --doc | tee "$state/out" || status=$?
        ran=$(results <"$state/out") || die "the doc tests ended without a result"
        ((ran == docs)) || die "$ran results for $docs doc tests"
        add "$state/ran" "$ran"
    fi

    total=$(cat "$state/total") chosen=$(cat "$state/chosen") ran=$(cat "$state/ran")
    digest=$(list_digest "$state/list" | cut -d' ' -f1)
    echo "test-part: part $part of $parts: chose $chosen of $total tests, $ran results, list $digest"
    ((chosen > 0)) || die "this part has no tests"
    ((ran == chosen)) || die "$ran results for $chosen tests"
    # Also when a test failed: the part is complete, and it is red by itself.
    if [[ -n ${GITHUB_OUTPUT:-} ]]; then
        ordinals=$(cut -d' ' -f1 "$state/mine" | paste -s -d ',' -)
        echo "$host-$part=$part/$parts $chosen $total $digest $ordinals" >>"$GITHUB_OUTPUT"
    fi
    return "$status"
}

check() {
    local parts=$1 given target part value first whole list bad=0
    local chosen total digest ordinals n combined
    shift
    number "$parts"
    (($# > 0)) || die "no target to check"
    given=$(cat)
    for target; do
        first='' n=0 combined=''
        for ((part = 1; part <= parts; part++)); do
            value=$(sed -n "s|^.*\"$target-$part\": *\"$part/$parts \([0-9][0-9]* [0-9][0-9]* [0-9a-f]\{64\} [0-9,][0-9,]*\)\".*\$|\1|p" <<<"$given")
            if [[ -z $value ]]; then
                echo "test-part: $target: part $part of $parts is missing or not complete" >&2
                bad=1
                continue
            fi
            read -r chosen total digest ordinals <<<"$value"
            whole="$total $digest"
            if [[ ${first:=$whole} != "$whole" ]]; then
                echo "test-part: $target: part $part has another list of tests" >&2
                bad=1
            fi
            n=$((n + chosen))
            combined+=${combined:+$'\n'}"$ordinals"
        done
        echo "test-part: $target: $n tests in $parts parts, of ${first%% *}"
        total=${first%% *}
        [[ "$n" == "$total" ]] || bad=1
        awk -F, -v total="$total" '
            {
                for (i = 1; i <= NF; i++) {
                    if ($i !~ /^(0|[1-9][0-9]*)$/ || $i + 0 >= total || seen[$i]++) exit 1
                    count++
                }
            }
            END { if (count != total) exit 1 }
        ' <<<"$combined" || bad=1
    done
    ((bad == 0)) || die "the parts are not the whole"
}

case "${1:-} $#" in
    'run 3') run "$2" "$3" ;;
    'check '*) shift && (($# > 0)) && check "$@" ;;
    *) die "usage: test-part.sh run <part> <parts> | check <parts> <target>..." ;;
esac
