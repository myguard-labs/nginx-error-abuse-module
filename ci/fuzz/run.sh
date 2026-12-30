#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/fuzz/run.sh -- replay what is known, then look for something new.
#
#   ci/fuzz/run.sh [SECONDS]    0 (default) replays only; more also fuzzes every
#                               target that long, all of them at the same time
#
# Replay runs every regressions/*.bin and the committed corpus once, so a crash
# that comes back fails in seconds. A target is a fuzz_NAME.c with a binary beside
# it (build.sh) and seeds in corpus_NAME/; its dictionary is fuzz_NAME.dict. A new
# crash is left here as crash-NAME-*: commit it to regressions/ with the fix. New
# corpus units go to minimized/NAME/.
#
# Exit: 0 clean, 1 a target crashed, 2 nothing to run or bad usage.
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
secs="${1:-0}"
[[ "$secs" =~ ^[0-9]{1,5}$ ]] || { echo "usage: run.sh [SECONDS, at most 99999]" >&2; exit 2; }

shopt -s nullglob
targets=()
for src in fuzz_*.c; do
    k="${src#fuzz_}" k="${k%.c}"
    [ -x "fuzz_$k" ] || { echo "fuzz_$k is not built, run ci/fuzz/build.sh" >&2; exit 2; }
    seeds=("corpus_$k"/*)
    [ "${#seeds[@]}" -gt 0 ] || { echo "corpus_$k has no seeds" >&2; exit 2; }
    targets+=("$k")
done
[ "${#targets[@]}" -gt 0 ] || { echo "no fuzz targets in $PWD" >&2; exit 2; }

# A reproducer with another name would look replayed and never be.
repros=()
for f in regressions/*; do
    case "$f" in
        regressions/README.md) ;;
        *.bin) repros+=("$f") ;;
        *) echo "$f: a reproducer is a .bin file" >&2; exit 2 ;;
    esac
done

logs="$(mktemp -d)" || exit 2
trap 'rm -rf "${logs:?}"' EXIT
dict=()
dict_of() {
    dict=()
    [ ! -f "fuzz_$1.dict" ] || dict=(-dict="fuzz_$1.dict")
}

replay() {
    dict_of "$1"
    "./fuzz_$1" -runs=0 "${dict[@]}" -artifact_prefix="crash-$1-" "corpus_$1" || return 1
    # Every reproducer goes to every target: one parser's crash is a good input
    # for its neighbour.
    [ "${#repros[@]}" -eq 0 ] || "./fuzz_$1" "${repros[@]}"
}

discover() {
    local t="./fuzz_$1" min="minimized/$1" merged="$logs/$1.merged" kept
    dict_of "$1"
    # New units go to the first directory, so the committed corpus stays as it is.
    mkdir -p "work/$1" "$min" "$merged"
    "$t" -max_total_time="$secs" "${dict[@]}" -print_final_stats=1 \
        -artifact_prefix="crash-$1-" "work/$1" "corpus_$1" || return 1
    # A merge skips an input that crashes and still exits 0, so look for a new file.
    touch -d '1 second ago' "$logs/$1.start"
    "$t" -merge=1 -artifact_prefix="crash-$1-merge-" "$merged" "$min" "corpus_$1" "work/$1" || return 1
    ! find . -maxdepth 1 -name "crash-$1-merge-*" -newer "$logs/$1.start" | grep . || return 1
    kept=("$merged"/*)
    [ "${#kept[@]}" -gt 0 ] || { echo "the merge kept nothing"; return 1; }
    rm -rf "${min:?}" && mv "$merged" "$min"
}

# all <replay|discover> <text>: every target at the same time; 1 if one failed.
all() {
    local i k pids=() rc=0
    for k in "${targets[@]}"; do
        "$1" "$k" >"$logs/$k" 2>&1 &
        pids+=("$!")
    done
    for i in "${!targets[@]}"; do
        k="${targets[$i]}"
        if wait "${pids[$i]}"; then
            echo "ok   $k: $2"
            grep -E '^stat::|^Done|^INFO: seed corpus' "$logs/$k" | sed 's/^/     /'
        else
            echo "FAIL $k: $2"
            tail -n 200 "$logs/$k" | sed 's/^/     | /'
            rc=1
        fi
    done
    return "$rc"
}

# All replays first: a known crash is reported now, not after an hour of fuzzing.
all replay "corpus and ${#repros[@]} reproducers" || exit 1
[ "$secs" -eq 0 ] || all discover "${secs}s of fuzzing" || exit 1
