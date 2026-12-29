#!/usr/bin/env bash
# Runs one part of the tests of `cargo test --workspace --locked`, so that several machines
# can share them.
#
#   scripts/test-part.sh run <part> <parts>     run part 1..<parts>; needs Bash 3.2 and a SHA-256 utility
#   scripts/test-part.sh check <parts> <target>...
#                                               read what the parts wrote to $GITHUB_OUTPUT, as
#                                               JSON, on stdin: together they must be the whole
#
# Cargo builds and starts the test binaries as always, but through this script as its runner,
# so each has the directory and the environment that it always has. The runner asks the binary
# for its tests and gives them to the parts. All tests of a binary go to the part that has the
# least to do so far, so that they run beside each other there: one test alone leaves the other
# processors idle. Only a binary that takes longer than a part is shared by all, test by test.
# How long a binary takes is a guess from its number of tests, except for those in `seconds`.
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

# seconds <binary> <tests>: the larger elapsed time from the two Windows targets in
# run 52514851317. Binaries with a small timing difference from the default use the
# estimate. "shared" permits splitting a binary across the parts.
seconds() {
    case $1 in
        damaged_swarm) echo 7104 shared ;;
        authority_change) echo 2689 ;;
        verifier_leaked_two_damage) echo 1933 ;;
        verifier_switch) echo 1119 ;;
        one_commit) echo 999 ;;
        handed_back) echo 969 ;;
        left_over) echo 953 ;;
        verifier_nobodys) echo 794 ;;
        settle_reads) echo 652 ;;
        verifier_damage) echo 534 ;;
        verifier_reconcile_reads) echo 512 ;;
        held_writes) echo 450 ;;
        downgrade) echo 415 ;;
        lost_race) echo 360 ;;
        session_move) echo 329 ;;
        verifier_leaked_walk) echo 301 ;;
        stale_index) echo 297 ;;
        one_way_in) echo 287 ;;
        timer_shares) echo 261 ;;
        verifier_gate) echo 259 ;;
        verifier_one_commit) echo 246 ;;
        verifier_used_members) echo 239 ;;
        verifier_second_run) echo 232 ;;
        older_rows) echo 215 ;;
        verifier_timer_wakes) echo 211 ;;
        timer_instants) echo 200 ;;
        verifier_timer_full) echo 188 ;;
        mode_drivers) echo 176 ;;
        verifier_session_members) echo 157 ;;
        verifier_credential_member) echo 148 ;;
        verifier_interleaved) echo 144 ;;
        verifier_approval) echo 140 ;;
        closed_connection) echo 138 ;;
        removing_power) echo 134 ;;
        verifier_open_deliveries) echo 124 ;;
        timer_slices) echo 115 ;;
        verifier_handback_exposed) echo 107 ;;
        verifier_leaked_two) echo 96 ;;
        verifier_switch_rows) echo 95 ;;
        damaged_identity) echo 85 ;;
        frame_limits) echo 81 ;;
        verifier_timer_bound) echo 81 ;;
        visibility) echo 80 ;;
        vectors) echo 73 ;;
        verifier_past_sessions) echo 71 ;;
        verifier_settle_passes) echo 71 ;;
        manifest) echo 70 ;;
        session_members) echo 67 ;;
        verifier_turns) echo 66 ;;
        verifier_settle_stranger) echo 64 ;;
        lease_selection) echo 63 ;;
        shown) echo 61 ;;
        timer_turns) echo 53 ;;
        verifier_damaged_driver) echo 52 ;;
        vector_runner) echo 50 ;;
        revocation_damage) echo 48 ;;
        verifier_inbox_bytes) echo 45 ;;
        intent_evidence) echo 42 ;;
        verifier_timer_turns) echo 42 ;;
        switch_approval) echo 38 ;;
        verifier_consumed) echo 37 ;;
        verifier_inbox) echo 36 ;;
        verifier_marks_told) echo 36 ;;
        leaked_token) echo 35 ;;
        verifier_hint) echo 32 ;;
        settlement_evidence) echo 30 ;;
        suspended) echo 30 ;;
        verifier_no_native) echo 30 ;;
        credential_events) echo 28 ;;
        credential_attack) echo 26 ;;
        verifier_leaked) echo 25 ;;
        verifier_removal) echo 25 ;;
        *) echo $((1 + $2 / 2)) ;;
    esac
}

# add <file> <n>: adds to a count of this part.
add() {
    echo $(($(cat "$1") + $2)) >"$1"
}

# What cargo starts for each test binary.
one() {
    local state=$1 part=$2 parts=$3 exe=$4
    shift 4
    # Until this ends well, the part is not complete.
    local name label before line i
    name=${exe##*[/\\]}
    echo "$name" >>"$state/open"
    label=${name%.exe}
    label=${label%-*}
    if command -v cygpath >/dev/null; then exe=$(cygpath -u "$exe"); fi

    "$exe" --list >"$state/raw" || die "$name cannot list its tests"
    names <"$state/raw" >"$state/names" || die "$name: the list of tests is not complete"
    local all=()
    while IFS= read -r line; do all+=("$line"); done <"$state/names"
    before=$(cat "$state/total")
    add "$state/total" "${#all[@]}"
    # The parts, first the one with the least to do; of equal ones the first.
    local load=() order=() mine=() weight shared p
    while IFS= read -r line; do load+=("$line"); done <"$state/load"
    read -r weight shared <<<"$(seconds "$label" "${#all[@]}")"
    while IFS= read -r line; do order+=("$line"); done < <(
        for p in "${!load[@]}"; do echo "${load[p]} $p"; done | sort -n -k1,1 -k2,2 | cut -d' ' -f2
    )
    ((${#order[@]} == parts)) || die "$name: ${#order[@]} parts instead of $parts"
    if ((${#all[@]} == 0)); then
        order=()
    elif [[ -n $shared ]]; then
        weight=$((weight / parts))
    else
        order=("${order[0]}")
    fi
    for p in "${order[@]}"; do load[p]=$((load[p] + weight)); done
    printf '%s\n' "${load[@]}" >"$state/load"
    for i in "${!all[@]}"; do
        [[ ${all[i]} =~ ^[A-Za-z0-9_:]+$ ]] || die "$name: unexpected name of a test: ${all[i]}"
        line="$((before + i)) $label ${all[i]}"
        echo "$line" >>"$state/list"
        if ((order[i % ${#order[@]}] == part - 1)); then
            mine+=("${all[i]}")
            echo "$line" >>"$state/mine"
        fi
    done
    echo "test-part: $label: ${#mine[@]} of ${#all[@]} tests"
    add "$state/chosen" "${#mine[@]}"

    # A command line on Windows has at most 32,767 characters.
    local status=0 code size chosen got
    while ((${#mine[@]} > 0)); do
        chosen=() size=0
        while ((${#mine[@]} > ${#chosen[@]})) && ((size < 24000)); do
            line=${mine[${#chosen[@]}]}
            chosen+=("$line")
            size=$((size + ${#line} + 1))
        done
        mine=("${mine[@]:${#chosen[@]}}")
        code=0
        "$exe" --exact "${chosen[@]}" "$@" | tee "$state/out" || code=$?
        got=$(results <"$state/out") || die "$name ended without a result"
        ((got == ${#chosen[@]})) || die "$name: $got results for ${#chosen[@]} tests"
        add "$state/ran" "$got"
        if ((code != 0)); then status=$code; fi
    done
    echo "$name" >>"$state/ended"
    return "$status"
}

run() {
    local part=$1 parts=$2
    number "$part"
    number "$parts"
    ((part <= parts)) || die "there is no part $part of $parts"
    local tool
    for tool in awk cargo cat cmp cut dirname basename mktemp paste rm rustc sed sort tee tr wc; do
        command -v "$tool" >/dev/null || die "required tool is missing: $tool"
    done
    command -v sha256sum >/dev/null || command -v shasum >/dev/null ||
        die "required tool is missing: sha256sum or shasum"
    local state host bash=$BASH self status=0 broken=0
    # Not local: the trap runs after this function.
    part_state=$(mktemp -d "${TMPDIR:-/tmp}/swarm-test.XXXXXXXX")
    trap 'rm -rf "$part_state"' EXIT
    state=$part_state
    self=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
    # For every call of cargo below, so that nothing is built twice.
    local crate profile=()
    if [[ -z ${CARGO_PROFILE_TEST_OPT_LEVEL:-} ]]; then
        export CARGO_PROFILE_TEST_OPT_LEVEL=1
        for crate in swarm-kernel swarm-kernel-testkit swarm-kernel-transport; do
            profile+=(--config "profile.test.package.$crate.opt-level=0")
        done
    fi
    export CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-0}
    : >"$state/list" >"$state/mine" >"$state/open" >"$state/ended"
    for i in total chosen ran; do echo 0 >"$state/$i"; done
    for ((i = 0; i < parts; i++)); do echo 0; done >"$state/load"
    host=$(rustc -vV | sed -n 's/^host: //p' | tr -d '\r')
    [[ -n $host ]] || die "rustc names no host"
    # Windows would find its own bash first, and that one is for WSL.
    if command -v cygpath >/dev/null; then
        bash=$(cygpath -m /usr/bin/bash.exe)
        self=$(cygpath -m "$self")
        state=$(cygpath -m "$state")
    fi
    [[ "$bash$self$state" != *[\'$'\n']* ]] || die "a path has a quote or a line break"
    # In a file, because Git's bash rewrites arguments that look like paths.
    cat >"$state/runner.toml" <<TOML
[target.$host]
runner = ['$bash', '$self', 'one', '$state', '$part', '$parts']
TOML
    # Without --no-fail-fast one failing binary would hide the results of the others.
    cargo "${profile[@]}" --config "$state/runner.toml" test --workspace --locked --no-fail-fast --tests || status=$?
    cmp -s "$state/open" "$state/ended" || broken=1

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
    ((broken == 0)) || die "not every test binary gave its results: see above"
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
    'one '*) shift && one "$@" ;;
    'run 3') run "$2" "$3" ;;
    'check '*) shift && (($# > 0)) && check "$@" ;;
    *) die "usage: test-part.sh run <part> <parts> | check <parts> <target>..." ;;
esac
