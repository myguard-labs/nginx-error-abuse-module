#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/check-module.sh BUILD_TREE -- what a compile alone does not prove:
# the .so loads, its directives survive a merged config, a bad value is refused,
# and the module's own sources are clean under strict warnings.
#
#   ci/tools/check-module.sh .build/nginx-1.31.3-debug
#
# Starts no server (`nginx -t` and `-T` only). Exit: 0 all passed, 1 one failed,
# 2 no usable build tree.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build="$(cd "${1:?usage: check-module.sh BUILD_TREE}" && pwd)" || exit 2
so="$build/objs/ngx_http_error_abuse_module.so"
# angie names its binary objs/angie.
server="$build/objs/nginx"
[ -x "$server" ] || server="$build/objs/angie"
[ -x "$server" ] && [ -f "$so" ] || { echo "no server and module in $build/objs" >&2; exit 2; }

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp:?}"' EXIT
mkdir "$tmp/logs"

# conf BODY: a config that loads the module, with BODY inside http {}.
conf() {
    printf 'load_module %s;\npid %s/nginx.pid;\nevents {}\nhttp {\n%s\n}\n' \
        "$so" "$tmp" "$1" >"$tmp/nginx.conf"
}
run() { "$server" "$1" -p "$tmp" -c "$tmp/nginx.conf"; }

zone='error_abuse_zone zone=abuse:1m interval=10s threshold=2 block=60s;'

# An undefined symbol (a source missing from `config`) only fails at dlopen.
echo "== the module loads"
conf "$zone server { listen 18099; location /t { error_abuse zone=abuse; } }"
run -t

echo "== directives survive a merged multi-context config"
conf "$zone server {
        listen 18097;
        error_abuse zone=abuse;
        location /a { error_abuse zone=abuse dry_run=on; }
        location /b { location /b/inner { error_abuse zone=abuse status=403; } }
    }
    server { listen 18096; location /c { error_abuse off; } }"
dump="$(run -T)"
for want in "location /a" "location /b/inner" "location /c"; do
    grep -qF "$want" <<<"$dump" || { echo "FAIL: -T lost '$want'" >&2; exit 1; }
done

# A typo must not quietly mean "no protection". The message has to be the module's
# own: nginx refuses an unknown directive as well.
refuse() {
    conf "$2"
    if run -t 2>"$tmp/out"; then
        echo "FAIL: accepted: $2" >&2
        exit 1
    fi
    grep -qF "$1" "$tmp/out" \
        || { echo "FAIL: refused for another reason than '$1':" >&2; cat "$tmp/out" >&2; exit 1; }
}
echo "== invalid values are refused"
refuse 'invalid error_abuse_zone parameter "threshold=many"' "${zone/threshold=2/threshold=many}"
refuse 'invalid error_abuse status list' "${zone/;/ statuses=404-;}"
refuse 'invalid error_abuse parameter "dry_run=maybe"' \
    "$zone server { listen 18098; location /t { error_abuse zone=abuse dry_run=maybe; } }"

# Separate from the module build, which uses nginx's own laxer flags.
echo "== strict compile"
makevar() {
    awk -v var="$1" '
        $0 ~ "^" var "[ \t]*=" { on = 1; sub(/^[^=]*=[ \t]*/, "") }
        on { more = sub(/\\$/, ""); printf "%s ", $0; if (!more) exit }' "$build/objs/Makefile"
}
read -ra cflags <<<"$(makevar CFLAGS)"
read -ra incs <<<"$(makevar ALL_INCS)"
[ "${#incs[@]}" -gt 0 ] || { echo "FAIL: no ALL_INCS in $build/objs/Makefile" >&2; exit 1; }
# CC may have arguments, as ci-build.sh allows.
read -ra cc <<<"${CC:-cc}"
cd "$build"
for src in "$root"/src/*.c; do
    echo "   $(basename "$src")"
    "${cc[@]}" -c -fPIC "${cflags[@]}" -Wall -Wextra -Wshadow -Wstrict-prototypes \
        -Wstrict-aliasing -Wunreachable-code -Werror -Wno-unused-parameter \
        -I "$root/src" "${incs[@]}" "$src" -o "$tmp/$(basename "$src" .c).o"
done
echo "check-module: ok"
