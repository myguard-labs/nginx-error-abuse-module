#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/fuzz/run.sh with stub targets: a crash in one corpus or reproducer must be
# red, a target that was not built or has no seeds must not be passed over, and 0
# seconds must not start a fuzzing run. And build.sh must not overwrite a source.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
cp "$root/ci/fuzz/run.sh" "$work/"
cd "$work"
fail() { echo "FAIL: $1" >&2; cat calls >&2; exit 1; }

# The stub logs its arguments and crashes on an argument that matches $CRASH_ON.
# A merge writes one unit, unless $MERGE says otherwise.
stub() {
    touch "$1.c"
    cat >"$1" <<'STUB'
#!/usr/bin/env bash
echo "$(basename "$0") $*" >>calls
if [ "$1" = -merge=1 ]; then
    case "${MERGE:-}" in
        crash) touch "${2#-artifact_prefix=}1"; touch "$3/unit" ;;
        empty) ;;
        *) touch "$3/unit" ;;
    esac
fi
[ -z "${CRASH_ON:-}" ] || ! grep -q -- "$CRASH_ON" <<<"$(basename "$0") $*"
STUB
    chmod +x "$1"
}
want() {
    local rc=0
    : >calls
    rm -rf minimized work crash-*
    [ -z "${OLD_UNIT:-}" ] || { mkdir -p minimized/a && touch minimized/a/old; }
    [ -z "${OLD:-}" ] || cp -p "$OLD" crash-a-merge-old
    ./run.sh "${@:3}" >out 2>&1 || rc=$?
    [ "$rc" -eq "$2" ] || { echo "FAIL $1: exit $rc, want $2" >&2; cat out >&2; exit 1; }
}

want "no targets" 2
mkdir corpus_a corpus_b regressions
touch corpus_a/01 fuzz_a.dict regressions/README.md fuzz_b.c
stub fuzz_a
want "a missing binary" 2
stub fuzz_b
want "a target without seeds" 2
touch corpus_b/01
want "clean replay" 0
[ "$(grep -c -- '-runs=0 .*corpus_' calls)" -eq 2 ] || fail "replay every target"
grep -q '^fuzz_a .*-dict=fuzz_a.dict ' calls || fail "the dictionary of the target is used"
! grep -q '^fuzz_b .*-dict' calls || fail "fuzz_b has no dictionary"
! grep -q max_total_time calls || fail "0 seconds must not fuzz"
! grep -q README calls || fail "README is not a reproducer"

touch regressions/a-one.bin
want "clean reproducer" 0
[ "$(grep -c regressions/a-one.bin calls)" -eq 2 ] || fail "a reproducer goes to every target"
CRASH_ON=regressions/a-one.bin want "crashing reproducer" 1 5
! grep -q max_total_time calls || fail "a known crash must stop the run before the fuzzing"
CRASH_ON='fuzz_b -runs=0' want "crash in one corpus" 1 5
touch regressions/a-two
want "a reproducer with another name" 2
rm regressions/a-two; mkdir regressions/dir
want "a directory among the reproducers" 2
rmdir regressions/dir

want "fuzzing" 0 5
[ "$(grep -c -- '-max_total_time=5 ' calls)" -eq 2 ] || fail "every target must fuzz"
[ "$(grep -c -- '-merge=1 .* minimized/. corpus_. ' calls)" -eq 2 ] || fail "every corpus is merged"
CRASH_ON='fuzz_a -max_total_time' want "crash while fuzzing" 1 5
CRASH_ON='fuzz_a -merge' want "a failed merge" 1 5
MERGE=crash want "a crash that the merge skipped" 1 5
MERGE=empty want "a merge that kept nothing" 1 5
MERGE=empty OLD_UNIT=1 want "a merge that kept nothing, beside an earlier corpus" 1 5
[ -e minimized/a/old ] || fail "a failed merge leaves the earlier corpus alone"
OLD_UNIT=1 want "a merge replaces the earlier corpus" 0 5
{ [ -e minimized/a/unit ] && [ ! -e minimized/a/old ]; } || fail "the earlier corpus is replaced"
touch -d '1 minute ago' old-crash
OLD=old-crash want "a crash file of an earlier run" 0 5
want "bad duration" 2 '5;id'

# build.sh: `true` as compiler, and a tree that only looks configured.
mkdir -p b/ci/fuzz b/src tree/objs
touch tree/objs/ngx_auto_config.h
cp "$root/ci/fuzz/build.sh" b/ci/fuzz/
build() { NGX_SRC="$work/tree" bash b/ci/fuzz/build.sh >out 2>&1; }
! CC=true build || fail "no sources must not build"
echo source >b/ci/fuzz/fuzz_a.c
CC=true build || fail "a normal source must build"
! CC=no-such-compiler build || fail "a missing compiler must be red"
touch 'b/ci/fuzz/fuzz_a b.c'
! CC=true build || fail "a name that libFuzzer cannot pass on must be refused"
rm 'b/ci/fuzz/fuzz_a b.c'
touch b/ci/fuzz/fuzz_x.dict.c
! CC=true build || fail "an output named like a dictionary must be refused"
rm b/ci/fuzz/fuzz_x.dict.c
ln b/ci/fuzz/fuzz_a.c b/ci/fuzz/fuzz_a
! CC=true build || fail "an output that is a source must be refused"
echo "fuzz run: ok"
