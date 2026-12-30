#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/parallel.sh [JOBS] -- run the commands on stdin, one per line, at most
# JOBS (default 4) at the same time.
#
# Each command is a line of bash. The output of one that failed is printed whole,
# after the others have finished; of one that passed, only its duration. Empty
# lines and lines that start with # are skipped.
#
# Exit: 0 all passed, 1 one or more failed, 2 no commands or bad usage.
set -uo pipefail

jobs="${1:-4}"
[[ "$jobs" =~ ^[1-9][0-9]?$ ]] || { echo "usage: parallel.sh [JOBS] < commands" >&2; exit 2; }
mapfile -t cmds < <(grep -vE '^[[:space:]]*(#|$)')
[ "${#cmds[@]}" -gt 0 ] || { echo "parallel: no commands" >&2; exit 2; }
out="$(mktemp -d)" || exit 2
trap 'rm -rf "${out:?}"' EXIT

one() {
    local start="$SECONDS" rc=0
    bash -euo pipefail -c "$2" >"$out/$1" 2>&1 </dev/null || rc=$?
    [ "$rc" -eq 0 ] && echo "ok   $((SECONDS - start))s  $2" || echo "FAIL $((SECONDS - start))s  $2"
    return "$rc"
}

pids=()
for i in "${!cmds[@]}"; do
    while [ "$(jobs -rp | wc -l)" -ge "$jobs" ]; do wait -n || true; done
    one "$i" "${cmds[$i]}" &
    pids+=("$!")
done
failed=0
for i in "${!cmds[@]}"; do
    wait "${pids[$i]}" && continue
    failed=$((failed + 1))
    printf -- '---- failed: %s\n' "${cmds[$i]}"
    sed 's/^/     | /' "$out/$i"
done
echo "parallel: ${#cmds[@]} commands, $failed failed"
[ "$failed" -eq 0 ]
