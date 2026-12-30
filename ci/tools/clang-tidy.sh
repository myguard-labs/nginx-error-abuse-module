#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/clang-tidy.sh BUILD_TREE -- clang-tidy over src/*.c, any finding blocks.
#
#   ci/tools/clang-tidy.sh .build/nginx-1.31.3-module
#
# Not a linter in ci/linter/: it needs a configured nginx tree for its headers.
# Exit: 0 clean, not 0 for a finding or an unusable tree.
set -euo pipefail

tree="$(cd "${1:?usage: clang-tidy.sh BUILD_TREE}" && pwd)"
[ -f "$tree/objs/ngx_auto_config.h" ] || { echo "$tree is not configured" >&2; exit 2; }
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
incs=(-I"$tree/objs")
for dir in core event event/modules event/quic os/unix http http/modules http/v2; do
    incs+=(-I"$tree/src/$dir")
done
clang-tidy src/*.c --warnings-as-errors='*' \
    --checks='-*,cert-*,clang-analyzer-security.*,-clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling' \
    -- "${incs[@]}"
echo "clang-tidy: clean"
