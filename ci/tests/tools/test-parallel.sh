#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# parallel.sh carries the verdict of dozens of controls: one failure among many
# must be red whatever its place, and nothing to run must not be green.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
want() {
    local rc=0
    bash ci/tools/parallel.sh "${@:3}" >"$out" 2>&1 || rc=$?
    [ "$rc" -eq "$2" ] || { echo "FAIL $1: exit $rc, want $2" >&2; cat "$out" >&2; exit 1; }
}

want "all pass" 0 2 <<<$'true\necho hidden-output\n# a comment\n\nsleep 0.1'
grep -q '3 commands, 0 failed' "$out"
if grep -q '| hidden-output' "$out"; then echo 'FAIL: output of a command that passed' >&2; exit 1; fi
want "the first fails, long before the last ends" 1 2 <<<$'echo why; exit 7\nsleep 0.3\ntrue\ntrue\ntrue'
grep -q '| why' "$out"
want "the last fails" 1 4 <<<$'true\ntrue\nfalse'
want "a command fails before its last pipe" 1 <<<'false | cat'
want "a failure in the middle of a line" 1 <<<'false; true'
want "nothing to run" 2 </dev/null
want "bad number of jobs" 2 0 <<<true
echo "parallel: ok"
