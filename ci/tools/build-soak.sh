#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/build-soak.sh VERSION -- the nginx for soak.sh: the module linked in, a
# separate malloc for every pool allocation (NGX_DEBUG_PALLOC) so that Valgrind
# sees each one, and the threads, SSL and HTTP/2 of a normal package.
#
# VERSION is a nginx version with a digest in .github/versions.env. The server is
# .build/nginx-VERSION-soak/objs/nginx.
set -euo pipefail

version="${1:?usage: build-soak.sh VERSION}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
. "$root/.github/versions.env"
case "$version" in
    "$NGINX_VERSION") sha="$NGINX_VERSION_SHA256" ;;
    "$NGINX_STABLE") sha="$NGINX_STABLE_SHA256" ;;
    *) echo "no digest for nginx $version in versions.env" >&2; exit 2 ;;
esac
mkdir -p "$root/.build"
cd "$root/.build"
bash "$root/.github/scripts/fetch-verify.sh" \
    "https://nginx.org/download/nginx-$version.tar.gz" "$sha" "nginx-$version.tar.gz"
rm -rf "nginx-$version-soak"
tar -xzf "nginx-$version.tar.gz" --transform "s/^nginx-$version/nginx-$version-soak/"
cd "nginx-$version-soak"
# nginx hands a finished thread task back under a spinlock of its own. Helgrind does
# not know that as a lock and reports every later use of the task, so tell it. The
# module's snapshot writer runs in such a task: do not suppress its frames instead.
pool=src/core/ngx_thread_pool.c
sed -i \
    -e 's|^#include <ngx_thread_pool.h>|&\n#include <valgrind/helgrind.h>|' \
    -e 's|^ *ngx_spinlock(&ngx_thread_pool_done_lock.*|    VALGRIND_HG_DISABLE_CHECKING(\&ngx_thread_pool_done_lock, sizeof(ngx_thread_pool_done_lock));\n&\n    ANNOTATE_HAPPENS_AFTER(\&ngx_thread_pool_done_lock);|' \
    -e 's|^ *ngx_unlock(&ngx_thread_pool_done_lock);|    ANNOTATE_HAPPENS_BEFORE(\&ngx_thread_pool_done_lock);\n&|' \
    "$pool"
# Both the thread that posts and the event loop that takes: three lines each.
[ "$(grep -cE 'HG_DISABLE_CHECKING|ANNOTATE_HAPPENS_(AFTER|BEFORE)' "$pool")" -eq 6 ] \
    || { echo "nginx $version has another done queue in $pool" >&2; exit 1; }
./configure \
    --with-compat --with-debug --with-threads --with-file-aio \
    --with-http_ssl_module --with-http_v2_module \
    --with-http_realip_module --without-http_rewrite_module \
    --with-cc-opt="-DNGX_DEBUG_PALLOC=1 -g3 -O0 -fno-omit-frame-pointer -funwind-tables" \
    --add-module="$root"
make -j"$(nproc)"
