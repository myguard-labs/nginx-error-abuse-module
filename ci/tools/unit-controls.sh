#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/unit-controls.sh BUILD_TREE -- the tests that compile one function out
# of src/ with stubs around it, and the tests of the runtime fixtures themselves.
# Most also run with the defect put back, and must then fail.
#
#   ci/tools/unit-controls.sh .build/nginx-1.31.3-debug
#
# Needs clang with its sanitizer runtime, gcc, python3, openssl and hiredis with
# headers. Starts no server. Exit: 0 all passed, 1 one or more failed, 2 usage.
set -euo pipefail

BUILD="$(cd "${1:?usage: unit-controls.sh BUILD_TREE}" && pwd)" || exit 2
export BUILD PYTHONPATH=ci/tools
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

bash ci/tools/parallel.sh 6 <<'EOC'
CC=clang python3 ci/tools/test_redis_initial.py --negative-controls
CC=clang python3 ci/tools/test_snapshot_open.py --negative-controls
CC=clang python3 ci/tools/test_snapshot_temp.py --negative-controls
CC=clang python3 ci/tools/test_persist_epoch.py
CC=clang python3 ci/tools/test_snapshot_no_flock.py
CC=gcc python3 ci/tools/test_secret_cleanup.py --core "$BUILD" --negative-controls
CC=gcc python3 ci/tools/test_snapshot_retained.py --core "$BUILD" --negative-controls
python3 ci/tools/test_redis_tls_controls.py
python3 ci/tools/test_redis_tls.py
python3 ci/tools/test_runtime_lifecycle.py
python3 ci/tools/test_redis_protocol_controls.py
python3 -m unittest -v test_redis_get_controls
python3 -m unittest -v test_redis_hup_controls
python3 -m unittest -v test_redis_hup_shutdown_controls
EOC
