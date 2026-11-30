#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Compile production deadline settlement at both timer widths and trace modes."""

import argparse
import os
import pathlib
import shlex
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--negative-controls", action="store_true")
    args = parser.parse_args()
    source = (ROOT / "src/ngx_http_error_abuse_module.c").read_text()
    start = source.index("static void\nngx_http_error_abuse_redis_command_done(")
    body = source[start : source.index("\n}\n", start) + 3]
    start = source.index("static void\nngx_http_error_abuse_redis_handshake_callback(")
    handshake = source[start : source.index("\n}\n", start) + 3]
    # The handshake's trace snapshots are separate instrumentation; retain its
    # exact production error path while varying the completion wrapper's trace.
    handshake = handshake.replace("#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)", "#if 0")
    with tempfile.TemporaryDirectory(prefix="redis-deadline-") as directory:
        build = pathlib.Path(directory)

        def run(code, label, width, trace):
            (build / "redis_deadline.inc").write_text(handshake + code)
            binary = build / label
            command = [
                *shlex.split(os.environ.get("CC", "cc")),
                "-std=gnu11",
                "-O1",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wno-unused-parameter",  # nginx callbacks may ignore privdata
                "-fsanitize=undefined",
                "-fno-sanitize-recover=all",
                f"-DMSEC_TYPE=uint{width}_t",
                f"-DMSEC_INT_TYPE=int{width}_t",
                f"-DNGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE={trace}",
                "-I",
                str(build),
                str(ROOT / "ci/tests/unit/test_redis_deadline.c"),
                "-o",
                str(binary),
            ]
            print(shlex.join(command), flush=True)
            subprocess.run(command, check=True)
            info = binary.stat()
            print(
                f"binary={binary} mtime_ns={info.st_mtime_ns} size={info.st_size}",
                flush=True,
            )
            result = subprocess.run(
                [str(binary)], capture_output=True, text=True, check=False
            )
            print(result.stdout + result.stderr, end="", flush=True)
            return result

        for width in (32, 64):
            for trace in (0, 1):
                run(body, f"green-{width}-{trace}", width, trace).check_returncode()
        if args.negative_controls:
            mutants = {
                "missing-expiry": body.replace("reply = NULL;", "/* removed expiry */"),
                "stale-clock": body.replace("ngx_time_update();", "/* stale clock */"),
                "missing-handshake-exception": body.replace(
                    "&& !(callback == ngx_http_error_abuse_redis_handshake_callback",
                    "&& !(0 && callback == ngx_http_error_abuse_redis_handshake_callback",
                ),
            }
            for label, code in mutants.items():
                # Keep the stub referenced when deliberately removing its only call.
                if label == "stale-clock":
                    code = code.replace("/* stale clock */", "(void) ngx_time_update;")
                result = run(code, label, 32, 0)
                expected = (
                    "handshake error clears ready and disconnects"
                    if label == "missing-handshake-exception"
                    else "completion deadline reply classification"
                )
                if result.returncode == 0 or expected not in result.stderr:
                    raise AssertionError(f"{label} not observed red")
                print(f"OK: {label} observed red", flush=True)
            run(body, "restored", 32, 0).check_returncode()


if __name__ == "__main__":
    main()
