#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/runtime-controls.sh VERSION BASE_PORT -- what the runtime suite cannot
# reach with the shipped module: injected allocation, I/O and Redis faults, reload
# with a Redis reply in flight, and the prober with its slab fault injector.
#
#   ci/tools/runtime-controls.sh 1.31.3 18880
#
# Needs the debug tree of ci-build.sh for VERSION, redis-server, the ci/t/harness
# submodule, and sudo for the HUP controls: they read /proc/PID/fd of workers that
# run as another user. Those controls accept only the nginx version and the module
# source that they were written for.
#
# Binds BASE_PORT up to +63. The controls run at the same time, so each has ports
# that no other uses: the HUP controls +33 to +40 (one for each case), the Redis
# backoff control +25 to +27 and +45, the prober +48 and up.
# Exit: 0 all passed, 1 one or more failed, 2 usage.
set -euo pipefail

VERSION="${1:?usage: runtime-controls.sh VERSION BASE_PORT}"
P="${2:?usage: runtime-controls.sh VERSION BASE_PORT}"
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
B="$PWD/.build/nginx-$VERSION"
[ -x "$B-debug/objs/nginx" ] || { echo "no $B-debug, run ci/tools/ci-build.sh" >&2; exit 2; }
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO=sudo
WORK="$(mktemp -d "${RUNNER_TEMP:-/tmp}/runtime-controls.XXXXXXXX")"
trap '$SUDO rm -rf -- "${WORK:?}"' EXIT
chmod 755 "$WORK" # the workers of the HUP controls are another user
export VERSION P B SUDO WORK

echo "== builds with a fault or a trace compiled in"
bash ci/tools/parallel.sh 4 <<'EOC'
TEST_GET_TRACE=1 bash ci/tools/ci-build.sh nginx "$VERSION" debug
TEST_HARNESS=1 bash ci/tools/ci-build.sh nginx "$VERSION" debug
bash ci/tools/ci-build.sh nginx "$VERSION" fault-list-push
bash ci/tools/ci-build.sh nginx "$VERSION" fault-retry-buffer
bash ci/tools/ci-build.sh nginx "$VERSION" fault-persist-short-read
bash ci/tools/ci-build.sh nginx "$VERSION" fault-persist-short-write
bash ci/tools/ci-build.sh nginx "$VERSION" fault-persist-fsync
bash ci/tools/ci-build.sh nginx "$VERSION" fault-redis-backoff
bash ci/tools/ci-build.sh nginx "$VERSION" fault-redis-state
bash ci/tools/ci-build.sh nginx "$VERSION" fault-evict-scan-budget
bash ci/t/harness/ci/prober/build.sh
EOC

# trace SCRIPT PORT ROOT ARGS: SCRIPT against the build that logs Redis GET states.
trace() {
    python3 "ci/tools/$1.py" --port "$((P + $2))" --root "$WORK/$3" \
        --nginx-binary "$B-debug-get-trace/objs/nginx" \
        --module "$B-debug-get-trace/objs/ngx_http_error_abuse_module.so" "${@:4}"
}
# suite PORT ARGS: one control of the runtime suite, on the plain server.
suite() {
    python3 ci/tools/test_runtime.py --port "$((P + $1))" \
        --nginx-binary "$B-debug/objs/nginx" "${@:2}"
}
so() { echo "$B-$1/objs/ngx_http_error_abuse_module.so"; }
prober() {
    PROBER_SCENARIO="$1" PROBER_PORT="$((P + 48))" PROBER_BUILD="$B-debug-harness" \
        bash ci/t/prober/run.sh nginx "$VERSION"
}
export -f trace suite so prober

echo "== controls"
bash ci/tools/parallel.sh 6 <<'EOC'
$SUDO env -C "$PWD" python3 ci/tools/test_runtime_hup.py --port "$((P + 33))" --root "$WORK/hup" --nginx-binary "$B-debug-get-trace/objs/nginx" --module "$(so debug-get-trace)"
trace test_runtime_protocol 0 coalesced-whole --family coalesced --case whole
trace test_runtime_protocol 1 coalesced-drain --family coalesced --case drain
trace test_runtime_protocol 2 coalesced-splits --family coalesced --case splits
trace test_runtime_protocol 3 coalesced-errors --family coalesced --case errors
trace test_runtime_protocol 4 deadline-drip-script --family deadline --case drip-script
trace test_runtime_protocol 5 deadline-drip-get --family deadline --case drip-get
trace test_runtime_protocol 6 deadline-drip-record --family deadline --case drip-record
trace test_runtime_protocol 7 deadline-mixed --family deadline --case mixed
trace test_runtime_protocol 8 deadline-mixed-boundary --family deadline --case mixed-boundary
trace test_runtime_protocol 9 deadline-mixed-error --family deadline --case mixed-error
trace test_runtime_get 14 get
trace test_persist_reload 15 persist-2m --size 2m
trace test_persist_reload 16 persist-1m --size 1m
trace test_persist_reload 17 persist-invalid --size invalid
trace test_persist_reload 18 persist-toggle --size toggle
suite 19 --module "$(so debug)" --secret-lifetime-only
suite 20 --module "$(so fault-list-push)" --reject-header-fault cache-control
suite 21 --module "$(so fault-retry-buffer)" --reject-header-fault retry-after
suite 22 --module "$(so debug)" --fault-module "$(so fault-persist-short-read)" --persistence-io-fault short-read
suite 23 --module "$(so debug)" --fault-module "$(so fault-persist-short-write)" --persistence-io-fault short-write
suite 24 --module "$(so debug)" --fault-module "$(so fault-persist-fsync)" --persistence-io-fault fsync
suite 25 --fault-module "$(so fault-redis-backoff)" --redis-backoff-cap
suite 28 --module "$(so fault-redis-state)" --redis-server "$(command -v redis-server)" --redis-state-controls
suite 31 --module "$(so fault-evict-scan-budget)" --evict-scan-budget-only
prober allow; prober reject
EOC
