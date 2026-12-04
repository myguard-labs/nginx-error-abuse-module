#!/usr/bin/env python3
"""EA-02g: consumed Redis GET prefix across a real nginx master HUP."""

import argparse
import contextlib
import errno
import hashlib
import hmac
import json
import os
import pathlib
import re
import select
import signal
import socket
import socketserver
import subprocess
import sys
import threading
from unittest import mock

from test_runtime import Nginx, fetch
from test_runtime_get import (
    Reply,
    assert_completion,
    block_key,
    digest,
    events,
    prefix_consumed,
    read_command,
    scripts,
    states,
    wait_until,
)
from test_runtime_protocol import script_states

SOURCE_SHA = "ae4d4cc21ee7404b42dd661b018aef8dea1b890da69c4697db215ca94005afee"
CORE_SHA = {
    "src/core/ngx_cycle.c": "9f4474071bc95db1e0b51e4db39c12bad09be0ac126760b3643f95abe95f9ad6",
    "src/os/unix/ngx_process_cycle.c": (
        "622971b0d2510ed2edc748cba0bc54d2dd184729d3ee4c1e8d665cc20ed43eec"
    ),
}
CASES = {
    "before": (b"$-1\r\n", 1, False, "nil"),
    "after": (b"$-1\r\n", 1, True, "nil"),
    "boundary": (b"$-1\r\n", 4, True, "nil"),
    "error": (b"-ERR old-generation\r\n", 4, True, "error"),
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bind_build(binary, module, source, source_sha=None):
    if not binary.is_file() or not module.is_file():
        raise AssertionError("HUP binary or module missing")
    if sha(source) != (source_sha or SOURCE_SHA):
        raise AssertionError("HUP candidate module source differs from admission")
    core = binary.parent.parent
    for relative, expected in CORE_SHA.items():
        if sha(core / relative) != expected:
            raise AssertionError(f"HUP nginx core differs from admission: {relative}")
    actual = {
        "binary_sha256": sha(binary),
        "module_sha256": sha(module),
        "source_sha256": sha(source),
        "core_sha256": CORE_SHA,
    }
    identity_path = core / ".build-identity"
    manifest_path = core / ".hup-build-manifest.json"
    try:
        identity = identity_path.read_text(encoding="ascii").strip()
        manifest = json.loads(manifest_path.read_text(encoding="ascii"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise AssertionError(
            "HUP successful trace build manifest missing or invalid"
        ) from error
    if not re.fullmatch(r"[0-9a-f]{64}", identity):
        raise AssertionError("HUP trace build identity invalid")
    expected = {
        "schema": "hup-trace-build-v1",
        "build_identity": identity,
        **actual,
    }
    if manifest != expected:
        raise AssertionError("HUP trace build manifest digest or identity mismatch")
    version = subprocess.run(
        [str(binary), "-V"], capture_output=True, text=True, timeout=5, check=True
    ).stderr
    if (
        "nginx/1.31.3" not in version
        or "NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE=1" not in version
    ):
        raise AssertionError("HUP requires the admitted nginx 1.31.3 GET-trace build")
    return expected


def worker_log(log, pid):
    return (
        "\n".join(
            line for line in log.splitlines() if re.search(rf"\b{pid}#\d+: ", line)
        )
        + "\n"
    )


def child_pids(master):
    return [
        int(value)
        for value in (
            pathlib.Path(f"/proc/{master}/task/{master}/children")
            .read_text(encoding="ascii")
            .split()
        )
    ]


def snapshot(pid, redis_port, http_port, log):
    """Keep live per-PID descriptors, Redis socket and adapter timer counters."""
    proc = pathlib.Path(f"/proc/{pid}")
    fds = live_fds(proc / "fd")
    owned = set(fds.values())
    redis = []
    http = []
    for line in (proc / "net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        inode = f"socket:[{fields[9]}]"
        if inode not in owned:
            continue
        local_port = int(fields[1].split(":")[1], 16)
        remote_port = int(fields[2].split(":")[1], 16)
        if remote_port == redis_port:
            redis.append(inode)
        if local_port == http_port and fields[3] != "0A":
            http.append(inode)
    own_log = worker_log(log, pid)
    get = states(own_log)
    script = script_states(own_log)
    if len(redis) != 1 or not get or not script:
        raise AssertionError(f"HUP worker {pid} lacks live Redis socket/adapter trace")
    return {
        "pid": pid,
        "fds": fds,
        "redis_sockets": sorted(redis),
        "http_sockets": sorted(http),
        "get": get[-1],
        "script": script[-1],
    }


def live_fds(directory):
    fds = {}
    for fd in directory.iterdir():
        try:
            fds[fd.name] = str(fd.readlink())
        except FileNotFoundError:
            try:
                fd.lstat()
            except FileNotFoundError:
                continue
            raise
    return fds


def script_session_ready(script):
    return (
        script["gen"] == 1
        and script["queued"] == 2
        and script["called"] == 2
        and script["outstanding"] == 0
        and script["ready"] == 1
        and script["connected"] == 1
        and script["reconnect"] == 0
    )


def assert_ready_session(owned):
    if not script_session_ready(owned["script"]):
        raise AssertionError("HUP worker SCRIPT callbacks/session not ready")


def wait_worker_ready(peer, log, pid, generation):
    def ready():
        rows = script_states(worker_log(log(), pid))
        return bool(rows and script_session_ready(rows[-1]))

    peer.wait(ready, f"HUP {generation} SCRIPT callbacks/session not ready", 4)


def session_settled(own):
    rows = states(own)
    scripts_rows = script_states(own)
    # A live Redis connection keeps its read deadline armed for the full 45s.
    # Completion means no command/request or reconnect remains outstanding.
    return bool(
        rows
        and scripts_rows
        and all(rows[-1][key] == 0 for key in ("pending", "tokens", "parked"))
        and rows[-1]["timer"] == 1
        and all(scripts_rows[-1][key] == 0 for key in ("outstanding", "reconnect"))
        and scripts_rows[-1]["timer"] == 1
    )


def assert_old_completion(old_log, access, identity, status):
    """Named old-generation oracle; a replacement callback cannot satisfy it."""
    assert_completion(old_log)
    if re.findall(r"EA_SCRIPT get_kind=(\d+)", old_log) != (
        ["6"] if status == "error" else ["4"]
    ):
        raise AssertionError("HUP old-generation reply kind/callback count")
    assert_hup_completion(access, old_log_pid(old_log), identity, "200")
    assert_phase_finalize(old_log, identity)
    final = states(old_log)[-1]
    if any(final[key] for key in ("pending", "tokens", "parked")):
        raise AssertionError("HUP old-generation stale command or request reference")
    return final


def assert_replacement_completion(new_log, access, pid, identity):
    """Recount the replacement lifecycle and HTTP completion from current logs."""
    assert_completion(new_log)
    first_get = new_log.index("EA_GET park id=")
    assert_replacement_pre_get(new_log[:first_get])
    assert_phase_finalize(new_log, identity)
    assert_hup_completion(access, str(pid), identity, "200")


def assert_replacement_pre_get(new_log):
    if events(new_log) or "http finalize request:" in new_log:
        raise AssertionError("HUP replacement GET lifecycle before request")


def assert_old_held(old_log):
    if [kind for kind, _ in events(old_log)] != ["park"]:
        raise AssertionError("HUP old callback fired before suffix release")


def assert_settled_get(owned):
    if any(owned["get"][key] != 0 for key in ("pending", "tokens", "parked")):
        raise AssertionError("HUP GET remains unsettled in final snapshot")


def old_log_pid(log):
    match = re.search(r"\b(\d+)#\d+: EA_GET park id=", log)
    if match is None:
        raise AssertionError("HUP old-generation park owner missing")
    return match[1]


def assert_hup_completion(access, pid, identity, status):
    own = [line for line in access if f" {identity} " in line]
    if own != [f"{pid} {identity} {status}"]:
        raise AssertionError("HUP worker-owned exactly-once HTTP completion")


def assert_phase_finalize(log, identity):
    final = re.findall(
        rf'http finalize request: 0, "/get\.gif\?client={re.escape(identity)}"', log
    )
    if len(final) != 1:
        raise AssertionError("HUP exactly-once phase finalize")


class HupPeer:
    """Two independent Redis sessions, each with exact SCRIPT and GET vectors."""

    def __init__(self, scripts_pair, *, drain_old=False, followups=()):
        self.scripts = scripts_pair
        self.drain_old = drain_old
        self.followups = followups
        self.replies = {}
        self.history = []
        self.sessions = 0
        self.eof_sessions = set()
        self.connections = set()
        self.session_numbers = {}
        self.condition = threading.Condition()
        self.stopping = threading.Event()
        self.registration_waiting = {1: threading.Event(), 2: threading.Event()}
        self.error = None

    def check(self):
        if self.error is not None:
            raise AssertionError("HUP Redis peer failed") from self.error

    def wait(self, predicate, label, timeout=2):
        return wait_until(predicate, label, self, timeout)

    def record_handler_error(self, error):
        socket_close = isinstance(error, OSError) and error.errno in {
            errno.EBADF,
            errno.ECONNABORTED,
            errno.ECONNRESET,
            errno.ENOTCONN,
            errno.EPIPE,
            errno.ESHUTDOWN,
        }
        if self.stopping.is_set() and socket_close:
            return
        with self.condition:
            if isinstance(error, AssertionError) or self.error is None:
                self.error = error

    def serve(self, number, stream, writer, connection):
        for slot, script in enumerate(self.scripts):
            command = read_command(stream)
            with self.condition:
                self.history.append((number, command))
            if command != [b"SCRIPT", b"LOAD", script]:
                raise AssertionError(f"HUP session {number} SCRIPT vector {slot}")
            writer.write(b"$40\r\n" + digest(script) + b"\r\n")
            writer.flush()

        # Foreground SCRIPT readiness can take 4s after the peer sends replies.
        def registered_reply():
            self.registration_waiting[number].set()
            return self.replies.get(number)

        reply = self.wait(registered_reply, "HUP reply not prepared", 10)
        for current in (reply, *(self.followups if number == 2 else ())):
            command = read_command(stream)
            if command is None and self.stopping.is_set():
                return
            with self.condition:
                self.history.append((number, command))
            expected = [
                b"EVALSHA",
                digest(self.scripts[0]),
                b"1",
                block_key(current.identity),
            ]
            if command != expected:
                raise AssertionError(
                    f"HUP session {number} GET vector: {command!r} != {expected!r}"
                )
            current.received.set()
            writer.write(current.wire[: current.split])
            writer.flush()
            if number == 1 and self.drain_old:
                # The suffix stays withheld. EOF is observed on the Redis peer
                # socket, independently of nginx PID disappearance.
                while not self.stopping.is_set():
                    if current.release.is_set():
                        raise AssertionError("HUP old suffix released during drain")
                    if select.select([connection], [], [], 0.02)[0]:
                        # The buffered command reader may have prefetched an
                        # extra frame before the raw socket becomes readable.
                        if stream.peek(1) != b"":
                            raise AssertionError(
                                "HUP old Redis session wrote command while suffix held"
                            )
                        with self.condition:
                            self.eof_sessions.add(number)
                        return
                return
            # HUP setup, replacement readiness, and GET each have local waits.
            if not current.release.wait(25):
                raise AssertionError("HUP prefix release was never authorized")
            if self.stopping.is_set():
                return
            writer.write(current.wire[current.split :])
            writer.flush()
            current.finished.set()
        while not self.stopping.is_set():
            command = read_command(stream)
            if command is None:
                with self.condition:
                    self.eof_sessions.add(number)
                return
            raise AssertionError(f"HUP session {number} unexpected extra command")

    def await_eof(self):
        self.wait(
            lambda: self.eof_sessions == {1, 2},
            "HUP Redis sessions did not reach EOF after nginx stopped",
            4,
        )
        self.check()

    def start(self):
        parent = self

        class Handler(socketserver.StreamRequestHandler):
            def setup(self):
                self.number = parent.session_numbers[self.request]
                super().setup()

            def handle(self):
                try:
                    parent.serve(self.number, self.rfile, self.wfile, self.request)
                except Exception as error:  # noqa: BLE001 - foreground observes peer failure
                    parent.record_handler_error(error)
                finally:
                    with parent.condition:
                        parent.connections.discard(self.request)
                        parent.session_numbers.pop(self.request, None)

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = False

            def verify_request(self, request, client_address):
                del client_address
                with parent.condition:
                    parent.sessions += 1
                    if parent.sessions > 2:
                        parent.error = AssertionError("HUP unexpected Redis session")
                        return False
                    parent.connections.add(request)
                    parent.session_numbers[request] = parent.sessions
                return True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever)
        try:
            self.thread.start()
        except Exception:
            self.server.server_close()
            raise

    @property
    def port(self):
        return self.server.server_address[1]

    def stop(self):
        self.stopping.set()
        for reply in self.replies.values():
            reply.release.set()
        self.server.shutdown()
        for connection in tuple(self.connections):
            with contextlib.suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)
        self.server.server_close()
        self.thread.join(timeout=3)
        if self.thread.is_alive():
            raise AssertionError("HUP Redis peer did not stop")
        self.check()


def http_request(port, identity):
    client = socket.create_connection(("127.0.0.1", port), timeout=2)
    client.sendall(
        f"GET /get.gif?client={identity} HTTP/1.0\r\nHost: localhost\r\n\r\n".encode()
    )
    return client


def response(client):
    data = b""
    while chunk := client.recv(65536):
        data += chunk
    if data.count(b"HTTP/1.") != 1 or data.split(b" ", 2)[1:2] != [b"200"]:
        raise AssertionError("HUP GET exactly-once HTTP 200")
    return data


def publish_success(root, evidence, nginx, name, old, new):
    nginx.assert_clean_logs()
    (root / "hup-evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print(f"OK: HUP {name} old={old} new={new}", flush=True)


def cleanup_case(clients, nginx, peer, primary):
    failure = None
    for cleanup in (
        *[client.close for client in clients if client is not None],
        *([nginx.stop] if nginx is not None else []),
    ):
        try:
            cleanup()
        except Exception as error:  # noqa: BLE001 - report cleanup after all resources stop
            if failure is None:
                failure = error
            else:
                failure.add_note(f"Additional HUP cleanup failure: {error!r}")
    if primary is None and failure is None and nginx is not None:
        try:
            peer.await_eof()
        except Exception as error:  # noqa: BLE001 - stop the peer after drain failure
            failure = error
    try:
        peer.stop()
    except Exception as error:  # noqa: BLE001 - preserve the first failure
        if failure is None:
            failure = error
        else:
            failure.add_note(f"Additional HUP cleanup failure: {error!r}")
    if failure is not None:
        if primary is not None:
            raise primary from failure
        raise failure


def run_case(binary, module, root, port, name, binding):
    evidence_path = root / "hup-evidence.json"
    evidence_path.unlink(missing_ok=True)
    wire, split, across_hup, expected_kind = CASES[name]
    source = (
        pathlib.Path(__file__).resolve().parents[2]
        / "src/ngx_http_error_abuse_module.c"
    )
    peer = HupPeer(scripts(source))
    peer.start()
    nginx = None
    old_client = None
    new_client = None
    hold_client = None
    upstream = None
    old_response = None
    slow_listener = None
    try:
        nginx = Nginx(binary, module, root, port, "", False, peer.port)
        slow_listener = socket.socket()
        slow_listener.bind(("127.0.0.1", 0))
        slow_listener.listen()
        slow_listener.settimeout(3)
        slow_port = slow_listener.getsockname()[1]
        (root / "conf").mkdir(parents=True)
        (root / "logs").mkdir()
        # Cover the peer's 25s hold and the worker's 35s drain, plus 10s.
        config = f"""load_module {module};
worker_processes 1;
worker_shutdown_timeout 35s;
pid {root}/nginx.pid;
error_log {root}/logs/error.log debug;
events {{ worker_connections 64; }}
http {{
    log_format hup '$pid $arg_client $status';
    access_log {root}/access.log hup;
    error_abuse_redis host=127.0.0.1 port={peer.port} prefix=ea02-get: timeout=45s;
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
            "HUP initial request worker missing",
        )[0]
        peer.wait(lambda: len(peer.history) >= 2, "HUP initial SCRIPT vectors")
        fetch(port, "/health.gif")
        wait_worker_ready(peer, log, old, "initial")
        old_reply = Reply(f"old-{name}", wire, split)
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
        if [kind for kind, _ in events(old_log())] != ["park"]:
            raise AssertionError("HUP old prefix advanced request lifecycle")
        if select.select([old_client], [], [], 0)[0]:
            raise AssertionError("HUP old prefix completed HTTP early")
        before = snapshot(old, peer.port, port, log())
        assert_ready_session(before)
        if (
            before["get"]["pending"] != 1
            or before["get"]["tokens"] != 1
            or before["get"]["parked"] != 1
        ):
            raise AssertionError("HUP old GET park reference accounting")
        if len(before["http_sockets"]) != 1:
            raise AssertionError("HUP old HTTP socket missing before reload")
        hold_client = socket.create_connection(("127.0.0.1", port), timeout=2)
        hold_client.sendall(b"GET /hold HTTP/1.0\r\nHost: localhost\r\n\r\n")
        upstream, _ = slow_listener.accept()
        if not across_hup:
            old_reply.release.set()
            peer.wait(old_reply.finished.is_set, "HUP old suffix before reload")
            old_response = response(old_client)
            old_client.close()
            old_client = None
            peer.wait(
                lambda: any(f" {old_reply.identity} " in line for line in access()),
                "HUP old HTTP before reload",
            )
            assert_old_completion(
                old_log(), access(), old_reply.identity, expected_kind
            )
        if not hmac.compare_digest(sha(root / "conf/nginx.conf"), config_sha):
            raise AssertionError("HUP Redis zone/config changed before reload")
        new_reply = Reply(f"new-{name}", b"$-1\r\n")
        peer.replies[2] = new_reply
        os.kill(master, signal.SIGHUP)
        peer.wait(
            lambda: len(child_pids(master)) >= 2, "HUP replacement worker missing"
        )
        new = next(pid for pid in child_pids(master) if pid != old)
        peer.wait(
            lambda: peer.sessions == 2 and len(peer.history) >= 4,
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
        if across_hup:
            simultaneous_old = snapshot(old, peer.port, port, log())
            simultaneous_new = snapshot(new, peer.port, port, log())
            assert_ready_session(simultaneous_old)
            assert_ready_session(simultaneous_new)
            if simultaneous_old["redis_sockets"] == simultaneous_new["redis_sockets"]:
                raise AssertionError("HUP workers share a Redis session")
            assert_old_held(old_log())
        assert_replacement_pre_get(worker_log(log(), new))
        new_client = http_request(port, new_reply.identity)
        peer.wait(new_reply.received.is_set, "HUP replacement GET command")
        new_reply.release.set()
        peer.wait(new_reply.finished.is_set, "HUP replacement GET reply")
        new_response = response(new_client)
        new_client.close()
        new_client = None
        peer.wait(
            lambda: any(f" {new_reply.identity} " in line for line in access()),
            "HUP replacement HTTP completion",
        )
        assert_replacement_completion(
            worker_log(log(), new), access(), new, new_reply.identity
        )
        if across_hup:
            if select.select([old_client], [], [], 0)[0]:
                raise AssertionError("HUP old HTTP completed while replacement ran")
            assert_old_held(old_log())
            old_reply.release.set()
            peer.wait(old_reply.finished.is_set, "HUP old suffix after reload")
            old_response = response(old_client)
            old_client.close()
            old_client = None
            peer.wait(
                lambda: any(f" {old_reply.identity} " in line for line in access()),
                "HUP old HTTP after reload",
            )
            assert_old_completion(
                old_log(), access(), old_reply.identity, expected_kind
            )
        if not hmac.compare_digest(sha(root / "conf/nginx.conf"), config_sha):
            raise AssertionError("HUP changed Redis zone/config")
        if peer.history != [
            (session, vector)
            for session, identity in ((1, old_reply.identity), (2, new_reply.identity))
            for vector in (
                [b"SCRIPT", b"LOAD", peer.scripts[0]],
                [b"SCRIPT", b"LOAD", peer.scripts[1]],
                [b"EVALSHA", digest(peer.scripts[0]), b"1", block_key(identity)],
            )
        ]:
            raise AssertionError("HUP exact per-session FIFO command history")

        peer.wait(
            lambda: (
                session_settled(worker_log(log(), old))
                and session_settled(worker_log(log(), new))
            ),
            "HUP per-generation command or reconnect did not settle",
            4,
        )
        final_old = snapshot(old, peer.port, port, log())
        final_new = snapshot(new, peer.port, port, log())
        assert_ready_session(final_old)
        assert_ready_session(final_new)
        assert_settled_get(final_old)
        assert_settled_get(final_new)
        if final_old["redis_sockets"] != before["redis_sockets"]:
            raise AssertionError("HUP old Redis socket changed across reload")
        if (
            across_hup
            and final_new["redis_sockets"] != simultaneous_new["redis_sockets"]
        ):
            raise AssertionError("HUP replacement Redis socket changed after GET")
        if final_new["http_sockets"] or len(final_old["http_sockets"]) != 1:
            raise AssertionError("HUP completed HTTP sockets did not close")
        if old_response is None:
            raise AssertionError("HUP old response missing")
        evidence = {
            "case": name,
            "binding": binding,
            "config_sha256": config_sha,
            "master": master,
            "old_worker": old,
            "new_worker": new,
            "old_before": before,
            "old_final": final_old,
            "new_final": final_new,
            "history_hex": [
                [session, [item.hex() for item in vector]]
                for session, vector in peer.history
            ],
            "old_response_hex": old_response.hex(),
            "new_response_hex": new_response.hex(),
            "access": access(),
        }
        if across_hup:
            evidence["simultaneous_old"] = simultaneous_old
            evidence["simultaneous_new"] = simultaneous_new
    finally:
        cleanup_case(
            (old_client, new_client, hold_client, upstream, slow_listener),
            nginx,
            peer,
            sys.exception(),
        )
    assert_old_completion(old_log(), access(), old_reply.identity, expected_kind)
    assert_replacement_completion(
        worker_log(log(), new), access(), new, new_reply.identity
    )
    publish_success(root, evidence, nginx, name, old, new)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx-binary", type=pathlib.Path, required=True)
    parser.add_argument("--module", type=pathlib.Path, required=True)
    parser.add_argument("--root", type=pathlib.Path, required=True)
    parser.add_argument("--port", type=int, default=18978)
    parser.add_argument("--case", choices=[*CASES, "all"], default="all")
    args = parser.parse_args()
    binary = args.nginx_binary.resolve()
    module = args.module.resolve()
    source = (
        pathlib.Path(__file__).resolve().parents[2]
        / "src/ngx_http_error_abuse_module.c"
    )
    cases = CASES if args.case == "all" else {args.case: CASES[args.case]}
    # A previous success must not survive setup or build validation failure.
    roots = [args.root.resolve() / name for name in cases]
    for root in roots:
        (root / "hup-evidence.json").unlink(missing_ok=True)
    if args.case == "all":
        import test_runtime_hup_shutdown as shutdown

        for name in shutdown.CASES:
            (
                args.root.resolve() / "shutdown" / name / "hup-shutdown-evidence.json"
            ).unlink(missing_ok=True)
    binding = bind_build(binary, module, source)
    for index, (name, root) in enumerate(zip(cases, roots, strict=True)):
        root.mkdir(parents=True)
        run_case(binary, module, root, args.port + index, name, binding)
    if args.case == "all":
        subprocess.run(
            [
                sys.executable,
                str(pathlib.Path(shutdown.__file__)),
                "--nginx-binary",
                str(binary),
                "--module",
                str(module),
                "--root",
                str(args.root.resolve() / "shutdown"),
                "--port",
                str(args.port + len(CASES)),
            ],
            check=True,
        )


if __name__ == "__main__":
    main()
