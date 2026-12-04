#!/usr/bin/env python3
"""EA-02h: retained GET prefix through old-worker HUP shutdown."""

import argparse
import hashlib
import json
import os
import pathlib
import re
import select
import signal
import socket
import sys
from unittest import mock

from test_runtime import Nginx, fetch
from test_runtime_get import (
    Reply,
    assert_cancellation,
    assert_completion,
    events,
    prefix_consumed,
    scripts,
)
from test_runtime_hup import (
    SOURCE_SHA,
    HupPeer,
    assert_ready_session,
    assert_settled_get,
    bind_build,
    child_pids,
    cleanup_case,
    http_request,
    response,
    session_settled,
    sha,
    snapshot,
    wait_worker_ready,
    worker_log,
)
from test_runtime_protocol import script_states

CASES = {
    "expiry": (b"$-1\r\n", "10s", "18s", "0"),
    "error": (b"-ERR old-generation\r\n", "45s", "8s", "6"),
    "malformed": (b"$oops\r\n", "45s", "8s", "0"),
    "forced-drain": (b"$-1\r\n", "45s", "8s", "0"),
}


def assert_old_reference_settled(log, *, forced):
    """The old request's cleanup must precede its one NULL settlement."""
    kinds = [kind for kind, _ in events(log)]
    if forced:
        if "shutdown timeout" not in log:
            raise AssertionError("HUP old-generation bounded forced drain missing")
        if kinds != ["park", "cleanup"]:
            raise AssertionError(f"HUP old-generation reference cleanup: {kinds}")
        assert_cancellation(log)
        if re.findall(r"EA_SCRIPT get_kind=(\d+)", log) != ["0"]:
            raise AssertionError("HUP old-generation NULL callback count")
        if log.count("error_abuse: Redis check request invalidated") != 1:
            raise AssertionError("HUP old-generation request invalidation count")
        if log.count("error_abuse: Redis check completed after cleanup (null=1)") != 1:
            raise AssertionError("HUP old-generation reference NULL settlement")
        order = (
            "EA_GET cleanup id=",
            "error_abuse: Redis check request invalidated",
            "EA_SCRIPT get_kind=0",
            "EA_GET cancelled tokens=0 parked=0",
            "error_abuse: Redis check completed after cleanup (null=1)",
        )
        if [log.index(marker) for marker in order] != sorted(
            log.index(marker) for marker in order
        ):
            raise AssertionError("HUP old-generation cleanup/NULL settlement order")
        last = script_states(log)
        if not last or any(
            last[-1][key] != expected
            for key, expected in (
                ("where", "cleanup"),
                ("outstanding", 0),
                ("connected", 0),
                ("timer", 0),
                ("reconnect", 0),
                ("cleanup", 1),
            )
        ):
            raise AssertionError("HUP old-generation socket/command/timer cleanup")
    else:
        assert_completion(log)
        if "EA_GET cleanup id=" in log or "EA_GET cancelled" in log:
            raise AssertionError("HUP old-generation live request was cancelled")
    return kinds


def assert_new_get(log, identity):
    starts = list(re.finditer(r"EA_GET park id=(\d+)", log))
    if len(starts) != 2:
        raise AssertionError("HUP replacement GET count after old exit")
    if starts[0][1] == starts[1][1]:
        raise AssertionError("HUP distinct replacement GET IDs")
    for part in (log[starts[0].start() : starts[1].start()], log[starts[1].start() :]):
        assert_completion(part)
    if (
        len(
            re.findall(
                rf'http finalize request: 0, "/get\.gif\?client={re.escape(identity)}"',
                log,
            )
        )
        != 1
    ):
        raise AssertionError("HUP replacement post-exit finalize count")


def run_case(binary, module, root, port, name, binding):
    wire, redis_timeout, shutdown_timeout, old_kind = CASES[name]
    forced = name == "forced-drain"
    source = (
        pathlib.Path(__file__).resolve().parents[2]
        / "src/ngx_http_error_abuse_module.c"
    )
    after_reply = Reply(f"new-after-{name}", b"$-1\r\n")
    peer = HupPeer(
        scripts(source), drain_old=forced or name == "expiry", followups=(after_reply,)
    )
    peer.start()
    nginx = old_client = new_client = after_client = hold_client = upstream = (
        slow_listener
    ) = None
    evidence_path = root / "hup-shutdown-evidence.json"
    evidence_path.unlink(missing_ok=True)
    try:
        nginx = Nginx(binary, module, root, port, "", False, peer.port)
        slow_listener = socket.socket()
        slow_listener.bind(("127.0.0.1", 0))
        slow_listener.listen()
        slow_listener.settimeout(3)
        slow_port = slow_listener.getsockname()[1]
        (root / "conf").mkdir(parents=True, exist_ok=True)
        (root / "logs").mkdir(exist_ok=True)
        config = f"""load_module {module};
worker_processes 1;
worker_shutdown_timeout {shutdown_timeout};
pid {root}/nginx.pid;
error_log {root}/logs/error.log debug;
events {{ worker_connections 64; }}
http {{
    log_format hup '$pid $arg_client $status';
    access_log {root}/access.log hup;
    error_abuse_redis host=127.0.0.1 port={peer.port} prefix=ea02-get: timeout={redis_timeout};
    error_abuse_zone zone=get:1m key=$arg_client statuses=404 interval=60s threshold=10 block=60s redis=on;
    server {{
        listen 127.0.0.1:{port};
        location = /get.gif {{ error_abuse zone=get; empty_gif; }}
        location = /health.gif {{ empty_gif; }}
        location = /hold {{ proxy_pass http://127.0.0.1:{slow_port}; }}
    }}
}}
"""
        (root / "conf/nginx.conf").write_text(config)
        config_sha = hashlib.sha256(config.encode()).hexdigest()

        def log():
            return (root / "logs/error.log").read_text(errors="replace")

        def access():
            path = root / "access.log"
            return path.read_text().splitlines() if path.exists() else []

        with mock.patch.object(nginx, "write_config"):
            nginx.start()
        master = nginx.process.pid
        old = peer.wait(
            lambda: child_pids(master) if len(child_pids(master)) == 1 else None,
            "HUP initial worker missing",
        )[0]
        peer.wait(lambda: len(peer.history) == 2, "HUP initial SCRIPT vectors")
        fetch(port, "/health.gif")
        wait_worker_ready(peer, log, old, "initial")
        old_reply = Reply(f"old-{name}", wire, 1)
        peer.replies[1] = old_reply
        offset = len(log())
        old_client = http_request(port, old_reply.identity)
        peer.wait(old_reply.received.is_set, "HUP old GET command")

        def old_log():
            return worker_log(log()[offset:], old)

        peer.wait(
            lambda: prefix_consumed(old_log(), old_reply),
            "HUP old GET prefix not consumed by live hiredis",
        )
        before = snapshot(old, peer.port, port, log())
        assert_ready_session(before)
        if (
            before["get"]["pending"],
            before["get"]["tokens"],
            before["get"]["parked"],
        ) != (1, 1, 1):
            raise AssertionError("HUP old-generation reference not parked")
        if (
            len(before["http_sockets"]) != 1
            or select.select([old_client], [], [], 0)[0]
        ):
            raise AssertionError("HUP old request not held before reload")
        hold_client = socket.create_connection(("127.0.0.1", port), timeout=2)
        hold_client.sendall(b"GET /hold HTTP/1.0\r\nHost: localhost\r\n\r\n")
        upstream, _ = slow_listener.accept()
        new_reply = Reply(f"new-{name}", b"$-1\r\n")
        peer.replies[2] = new_reply
        if sha(root / "conf/nginx.conf") != config_sha:
            raise AssertionError("HUP zone/config changed before reload")
        os.kill(master, signal.SIGHUP)
        peer.wait(lambda: len(child_pids(master)) >= 2, "HUP replacement missing")
        new = next(pid for pid in child_pids(master) if pid != old)
        peer.wait(
            lambda: peer.sessions == 2 and len(peer.history) == 5,
            "HUP replacement SCRIPT vectors missing",
        )
        peer.wait(
            lambda: (
                "gracefully shutting down" in worker_log(log(), old)
                and f"close listening 127.0.0.1:{port}" in worker_log(log(), old)
            ),
            "HUP old worker did not retire listening socket",
        )
        wait_worker_ready(peer, log, new, "replacement")
        simultaneous_old = snapshot(old, peer.port, port, log())
        simultaneous_new = snapshot(new, peer.port, port, log())
        assert_ready_session(simultaneous_old)
        assert_ready_session(simultaneous_new)
        if simultaneous_old["redis_sockets"] != before["redis_sockets"] or any(
            simultaneous_old["get"][key] != 1
            for key in ("pending", "tokens", "parked", "timer")
        ):
            raise AssertionError("HUP old-generation held socket/command/timer changed")
        if simultaneous_old["redis_sockets"] == simultaneous_new["redis_sockets"]:
            raise AssertionError("HUP generations share Redis socket")
        if [kind for kind, _ in events(old_log())] != ["park"]:
            raise AssertionError("HUP old request completed before drain")
        new_client = http_request(port, new_reply.identity)
        peer.wait(new_reply.received.is_set, "HUP replacement GET command")
        new_reply.release.set()
        peer.wait(new_reply.finished.is_set, "HUP replacement GET reply")
        new_response = response(new_client)
        new_client.close()
        new_client = None
        peer.wait(
            lambda: f"{new} {new_reply.identity} 200" in access(),
            "HUP replacement GET completion",
        )
        if name in ("error", "malformed"):
            old_reply.release.set()
            peer.wait(old_reply.finished.is_set, "HUP old error suffix")
        if not forced:
            peer.wait(
                lambda: "EA_GET resume id=" in old_log(),
                "HUP old live GET did not resume",
                14,
            )
            old_client.settimeout(14)
            old_response = response(old_client)
            old_client.close()
            old_client = None
            peer.wait(
                lambda: f"{old} {old_reply.identity} 200" in access(),
                "HUP old HTTP completion",
            )
            if old_response.split(b" ", 2)[1:2] != [b"200"]:
                raise AssertionError("HUP old live GET response")
            hold_client.close()
            hold_client = None
            upstream.close()
            upstream = None
        peer.wait(
            lambda: old not in child_pids(master), "HUP old worker did not exit", 12
        )
        peer.wait(lambda: 1 in peer.eof_sessions, "HUP old Redis socket not closed", 4)
        assert_old_reference_settled(old_log(), forced=forced)
        if forced:
            old_client.settimeout(2)
            if old_client.recv(1) != b"":
                raise AssertionError("HUP drained old HTTP socket remained usable")
            old_client.close()
            old_client = None
        if re.findall(r"EA_SCRIPT get_kind=(\d+)", old_log()) != [old_kind]:
            raise AssertionError("HUP old-generation GET callback kind/count")
        if sha(root / "conf/nginx.conf") != config_sha:
            raise AssertionError("HUP zone/config changed across reload")
        after_client = http_request(port, after_reply.identity)
        peer.wait(after_reply.received.is_set, "HUP replacement post-exit GET command")
        after_reply.release.set()
        peer.wait(after_reply.finished.is_set, "HUP replacement post-exit GET reply")
        after_response = response(after_client)
        after_client.close()
        after_client = None
        peer.wait(
            lambda: f"{new} {after_reply.identity} 200" in access(),
            "HUP replacement post-exit HTTP completion",
        )
        new_log = worker_log(log(), new)
        assert_new_get(new_log, after_reply.identity)
        peer.wait(
            lambda: session_settled(worker_log(log(), new)),
            "HUP replacement command/timer did not settle",
            4,
        )
        final_new = snapshot(new, peer.port, port, log())
        assert_ready_session(final_new)
        assert_settled_get(final_new)
        if final_new["redis_sockets"] != simultaneous_new["redis_sockets"]:
            raise AssertionError("HUP replacement Redis socket changed")
        if len(child_pids(master)) != 1 or child_pids(master)[0] != new:
            raise AssertionError("HUP replacement worker unavailable after old exit")
        if not peer.history or [session for session, _ in peer.history] != [
            1,
            1,
            1,
            2,
            2,
            2,
            2,
        ]:
            raise AssertionError("HUP per-session command FIFO history")
        evidence = {
            "case": name,
            "binding": binding,
            "config_sha256": config_sha,
            "master": master,
            "old_worker": old,
            "new_worker": new,
            "old_before": before,
            "simultaneous_old": simultaneous_old,
            "simultaneous_new": simultaneous_new,
            "new_final": final_new,
            "old_events": events(old_log()),
            "old_get_kinds": re.findall(r"EA_SCRIPT get_kind=(\d+)", old_log()),
            "old_redis_eof": 1 in peer.eof_sessions,
            "history_hex": [
                [number, [item.hex() for item in command]]
                for number, command in peer.history
            ],
            "access": access(),
            "new_response_hex": new_response.hex(),
            "after_response_hex": after_response.hex(),
        }
    finally:
        cleanup_case(
            (
                old_client,
                new_client,
                after_client,
                hold_client,
                upstream,
                slow_listener,
            ),
            nginx,
            peer,
            sys.exception(),
        )
    assert_old_reference_settled(old_log(), forced=forced)
    assert_new_get(worker_log(log(), new), after_reply.identity)
    nginx.assert_clean_logs()
    evidence_path.write_text(json.dumps(evidence, indent=2) + "\n")
    print(f"OK: HUP shutdown {name} old={old} new={new}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx-binary", type=pathlib.Path, required=True)
    parser.add_argument("--module", type=pathlib.Path, required=True)
    parser.add_argument("--root", type=pathlib.Path, required=True)
    parser.add_argument("--port", type=int, default=18988)
    parser.add_argument("--case", choices=[*CASES, "all"], default="all")
    parser.add_argument(
        "--source-sha", help="Exact source digest for a rebuilt mutation control"
    )
    args = parser.parse_args()
    source = (
        pathlib.Path(__file__).resolve().parents[2]
        / "src/ngx_http_error_abuse_module.c"
    )
    names = CASES if args.case == "all" else (args.case,)
    roots = [args.root.resolve() / name for name in names]
    for root in roots:
        (root / "hup-shutdown-evidence.json").unlink(missing_ok=True)
    binding = bind_build(
        args.nginx_binary.resolve(),
        args.module.resolve(),
        source,
        args.source_sha or SOURCE_SHA,
    )
    for index, (name, root) in enumerate(zip(names, roots, strict=True)):
        root.mkdir(parents=True, exist_ok=True)
        run_case(
            args.nginx_binary.resolve(),
            args.module.resolve(),
            root,
            args.port + index,
            name,
            binding,
        )


if __name__ == "__main__":
    main()
