#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/fetch-promtool.sh DIR -- unpack promtool into DIR and print its path.
# Unpacked, not installed: the package would start a Prometheus server. Run
# `apt-get update` first. ci/tests/tools/test_dashboard.py wants it in $PROMTOOL.
set -euo pipefail

dir="${1:?usage: fetch-promtool.sh DIR}"
mkdir -p "$dir"
cd "$dir"
# Newer releases have promtool in a package of its own.
package=prometheus
if apt-cache show promtool >/dev/null 2>&1; then package=promtool; fi
apt-get download "$package" >&2
dpkg-deb -x ./*.deb extracted
[ -x extracted/usr/bin/promtool ] || { echo "no promtool in $package" >&2; exit 1; }
echo "$PWD/extracted/usr/bin/promtool"
