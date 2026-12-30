#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Two scripts whose failure nobody would notice, run with stubs:
#   soak.sh            an error in a worker's Valgrind report must be red, although
#                      the master exits 0
#   notify-discord.sh  the token must not be in the arguments of curl
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
mkdir "$work/bin"
cd "$work"
# Any free port: nothing here may collide with a job on the same host.
port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"

# The server answers 200 to the warm-up request, $ANSWER to the rest, and leaves with $LEAVE on SIGQUIT.
cat >nginx <<'STUB'
#!/usr/bin/env python3
import http.server, os, signal
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if "id=warm" in self.path else int(os.environ.get("ANSWER", 429))); self.end_headers()
    def log_message(self, *a): pass
signal.signal(signal.SIGQUIT, lambda *a: os._exit(int(os.environ.get("LEAVE", 0))))
http.server.ThreadingHTTPServer(("127.0.0.1", int(os.environ["SOAK_PORT"])), H).serve_forever()
STUB
# Three reports; the last worker's has the summary in $SUMMARY.
cat >bin/valgrind <<'STUB'
#!/usr/bin/env bash
while [[ "$1" == --* ]]; do
    case "$1" in --log-file=*) log="${1#--log-file=}" ;; esac
    shift
done
echo '==1== ERROR SUMMARY: 0 errors from 0 contexts' | tee "${log/\%p/1}" >"${log/\%p/2}"
[ "$SUMMARY" = missing ] || echo "==3== $SUMMARY" >"${log/\%p/3}"
exec "$@"
STUB
chmod +x nginx bin/valgrind
soak() { # soak NAME EXIT TEXT
    local rc=0
    PATH="$work/bin:$PATH" SOAK_PORT="$port" bash "$root/ci/tools/soak.sh" "$work/nginx" 0 1 >out 2>&1 || rc=$?
    [ "$rc" -eq "$2" ] && grep -qF "$3" out \
        || { echo "FAIL $1: exit $rc, want $2 and '$3'" >&2; cat out >&2; exit 1; }
}
clean='ERROR SUMMARY: 0 errors from 0 contexts'
for tool in USE_VALGRIND USE_HELGRIND; do
    export "$tool=1"
    SUMMARY="$clean" soak "$tool: clean" 0 "soak clean"
    SUMMARY='ERROR SUMMARY: 2 errors from 1 contexts' soak "$tool: an error in a worker" 1 "2 errors"
    SUMMARY='killed before the end' soak "$tool: a report without a summary" 1 "killed before"
    SUMMARY=missing soak "$tool: a worker without a report" 1 "want the master"
    SUMMARY="$clean" LEAVE=99 soak "$tool: the exit status" 1 "nginx exited 99"
    SUMMARY="$clean" ANSWER=404 soak "$tool: the module did nothing" 1 "never saw a 429"
    unset "$tool"
done

cat >bin/curl <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" >args
cat >stdin
STUB
chmod +x bin/curl
export GITHUB_SERVER_URL=https://github.invalid GITHUB_REPOSITORY=o/r GITHUB_RUN_ID=7
notify() { PATH="$work/bin:$PATH" bash "$root/ci/tools/notify-discord.sh" 'a "quoted" text' >out; }
DISCORD_BOT_TOKEN='' notify
[ ! -e args ] || { echo "FAIL: sent without a token" >&2; exit 1; }
DISCORD_BOT_TOKEN=sekret DISCORD_CHANNEL_BUILDS=42 notify
grep -q 'Bot sekret' stdin || { echo "FAIL: no token sent" >&2; exit 1; }
if grep -q sekret args; then echo "FAIL: the token is in the arguments" >&2; exit 1; fi
grep -qF 'a \"quoted\" text. https://github.invalid/o/r/actions/runs/7' args \
    || { echo "FAIL: wrong message" >&2; cat args >&2; exit 1; }
echo "verdicts: ok"
