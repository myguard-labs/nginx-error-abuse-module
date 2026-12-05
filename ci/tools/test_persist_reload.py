#!/usr/bin/env python3
"""Check snapshot ownership while nginx replaces a draining worker."""

import argparse
import json
import os
import pathlib
import signal
import socket
import struct
import time
from unittest import mock

from test_runtime import Nginx, fetch


def wait_for(predicate, message, seconds=12):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.025)
    raise AssertionError(message)


def workers(master):
    path = pathlib.Path(f"/proc/{master}/task/{master}/children")
    return [int(pid) for pid in path.read_text().split()]


def record_count(path):
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    if len(data) < 24 or data[:8] != b"NGEAB01\x00":
        raise AssertionError("snapshot header missing")
    return struct.unpack_from("<I", data, 16)[0]


def config(root, module, port, upstream_port, size, persist=True):
    persist_args = f"persist={root}/snapshot persist_interval=3s" if persist else ""
    return f"""load_module {module};
worker_processes 1;
worker_shutdown_timeout 30s;
thread_pool default threads=2 max_queue=64;
pid {root}/nginx.pid;
error_log {root}/logs/error.log notice;
events {{ worker_connections 64; }}
http {{
    error_abuse_zone zone=persisted:{size} key=$arg_client statuses=404
                     interval=60s threshold=1 block=60s
                     {persist_args};
    server {{
        listen 127.0.0.1:{port};
        location = /err {{ error_abuse zone=persisted; root {root}/empty; }}
        location = /ok {{ error_abuse zone=persisted; empty_gif; }}
        location = /hold {{ proxy_pass http://127.0.0.1:{upstream_port}; }}
    }}
}}
"""


def run_case(binary, module, root, port, size):
    root.mkdir(parents=True)
    (root / "conf").mkdir()
    (root / "logs").mkdir()
    (root / "empty").mkdir()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(4)
    upstream = None
    held = None
    nginx = Nginx(binary, module, root, port, "", False)
    state = root / "snapshot"
    old = new = intermediate = None
    new_stopped = False
    try:
        (root / "conf/nginx.conf").write_text(
            config(root, module, port, listener.getsockname()[1], "1m")
        )
        with mock.patch.object(nginx, "write_config"):
            nginx.start()
        master = nginx.process.pid
        old = wait_for(
            lambda: workers(master)[0] if len(workers(master)) == 1 else None,
            "initial worker missing",
        )
        if fetch(port, "/err?client=old")[0] != 404:
            raise AssertionError("old ban setup failed")
        if fetch(port, "/ok?client=old")[0] != 429:
            raise AssertionError("old ban absent")
        wait_for(lambda: record_count(state) == 1, "old snapshot missing", 8)

        held = socket.create_connection(("127.0.0.1", port), 2)
        held.sendall(b"GET /hold HTTP/1.0\r\nHost: localhost\r\n\r\n")
        upstream, _ = listener.accept()
        next_size = "2m" if size == "toggle" else size
        (root / "conf/nginx.conf").write_text(
            config(
                root,
                module,
                port,
                listener.getsockname()[1],
                "1m" if size == "toggle" else next_size,
                persist=size != "toggle",
            )
        )
        os.kill(master, signal.SIGHUP)
        if size == "invalid":
            wait_for(
                lambda: (
                    "error_abuse zone has invalid size"
                    in (root / "logs/error.log").read_text()
                ),
                "invalid reload was not rejected",
            )
            if workers(master) != [old]:
                raise AssertionError("invalid reload replaced the old worker")
            if fetch(port, "/err?client=after-error")[0] != 404:
                raise AssertionError("old worker stopped after invalid reload")
            wait_for(
                lambda: record_count(state) == 2,
                "old worker could not persist after rejected reload",
                8,
            )
            print("OK: rejected reload kept old writer active", flush=True)
            return
        new = wait_for(
            lambda: next((pid for pid in workers(master) if pid != old), None),
            "replacement worker missing",
        )
        if size == "toggle":
            intermediate = new
            if old not in workers(master):
                raise AssertionError("A exited before persistence was restored")
            (root / "conf/nginx.conf").write_text(
                config(root, module, port, listener.getsockname()[1], "2m")
            )
            os.kill(master, signal.SIGHUP)
            new = wait_for(
                lambda: next(
                    (pid for pid in workers(master) if pid not in (old, intermediate)),
                    None,
                ),
                "C worker missing after persistence toggle",
            )
            wait_for(
                lambda: intermediate not in workers(master),
                "B worker still serving after persistence toggle",
            )
            if old not in workers(master):
                raise AssertionError("A exited before C could publish")
        wait_for(
            lambda: (
                f"{old}#{old}: gracefully shutting down"
                in (root / "logs/error.log").read_text()
            ),
            "old worker did not begin shutdown",
        )
        if fetch(port, "/err?client=new")[0] != 404:
            raise AssertionError("new ban setup failed")
        if fetch(port, "/ok?client=new")[0] != 429:
            raise AssertionError("new ban absent")
        wait_for(
            lambda: record_count(state) == 2,
            "replacement snapshot missing second ban",
            8,
        )
        os.kill(new, signal.SIGSTOP)
        new_stopped = True
        wait_for(
            lambda: "State:\tT" in pathlib.Path(f"/proc/{new}/status").read_text(),
            "replacement worker did not pause",
        )
        before = state.stat()
        if size in ("2m", "toggle"):
            # The draining worker still has its periodic timer and may have
            # posted a thread task before shutdown. The replacement is paused
            # so only old-worker activity can change this snapshot.
            time.sleep(3.5)
            if record_count(state) != 2 or state.stat().st_ino != before.st_ino:
                raise AssertionError("old periodic save replaced newer snapshot")
        upstream.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n")
        upstream.close()
        upstream = None
        held.settimeout(3)
        while held.recv(4096):
            pass
        held.close()
        held = None
        wait_for(lambda: old not in workers(master), "old worker did not exit")
        after = record_count(state)
        if after != 2:
            raise AssertionError(
                f"old worker replaced newer snapshot: records={after}, expected=2"
            )
        if state.stat().st_ino != before.st_ino:
            raise AssertionError("old worker replaced newer snapshot inode")
        evidence = {
            "case": size,
            "master": master,
            "old_worker": old,
            "intermediate_worker": intermediate,
            "new_worker": new,
            "snapshot_before_release_inode": before.st_ino,
            "snapshot_after_release_inode": state.stat().st_ino,
            "records_after_release": after,
        }
        (root / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
        print(f"OK: persisted reload {size}: {evidence}", flush=True)
    finally:
        if new_stopped:
            try:
                os.kill(new, signal.SIGCONT)
            except ProcessLookupError:
                pass
        if held is not None:
            held.close()
        if upstream is not None:
            upstream.close()
        listener.close()
        nginx.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx-binary", type=pathlib.Path, required=True)
    parser.add_argument("--module", type=pathlib.Path, required=True)
    parser.add_argument("--root", type=pathlib.Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument(
        "--size", choices=("1m", "2m", "invalid", "toggle"), required=True
    )
    args = parser.parse_args()
    run_case(
        args.nginx_binary.resolve(),
        args.module.resolve(),
        args.root.resolve(),
        args.port,
        args.size,
    )


if __name__ == "__main__":
    main()
