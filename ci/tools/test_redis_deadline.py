#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Compile production deadline settlement at both timer widths and trace modes."""

import argparse
import hashlib
import os
import pathlib
import shlex
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--negative-controls", action="store_true")
    parser.add_argument("--case", choices=("all", "rejected-submission"), default="all")
    args = parser.parse_args()
    source = (ROOT / "src/ngx_http_error_abuse_module.c").read_text()
    start = source.index(
        "static ngx_inline void\nngx_http_error_abuse_redis_update_timer("
    )
    timer_update = source[start : source.index("\n}\n", start) + 3]
    start = source.index("static void\nngx_http_error_abuse_redis_command_done(")
    body = source[start : source.index("\n}\n", start) + 3]
    start = source.index("static void\nngx_http_error_abuse_redis_handshake_callback(")
    handshake = source[start : source.index("\n}\n", start) + 3]
    submissions = ""
    for name, result in (
        ("command_begin", "static ngx_http_error_abuse_redis_command_t *"),
        ("command_end", "static int"),
        ("command", "static int"),
    ):
        start = source.index(f"{result}\nngx_http_error_abuse_redis_{name}(")
        submissions += source[start : source.index("\n}\n", start) + 3]
    # Keep the existing SCRIPT recovery boundary stub while compiling the exact
    # production submission wrapper under a fixture-local symbol alias.
    submission_prefix = (
        "\n#define ngx_http_error_abuse_redis_command "
        "ngx_http_error_abuse_redis_submit\n"
    )
    submission_suffix = "\n#undef ngx_http_error_abuse_redis_command\n"
    records = ""
    for name in (
        "record_callback_impl",
        "record_done",
        "record_callback",
        "record_local_callback",
    ):
        start = source.index(f"static void\nngx_http_error_abuse_redis_{name}(")
        records += source[start : source.index("\n}\n", start) + 3]
    # The handshake's trace snapshots are separate instrumentation; retain its
    # exact production error path while varying the completion wrapper's trace.
    handshake = handshake.replace("#if (NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE)", "#if 0")
    start = source.index("static void\nngx_http_error_abuse_redis_read_handler(")
    read_handler = source[start : source.index("\n}\n", start) + 3]
    with tempfile.TemporaryDirectory(prefix="redis-deadline-") as directory:
        build = pathlib.Path(directory)
        timer_variant = timer_update
        read_variant = read_handler
        submission_variant = submissions

        def run(code, label, width, trace, record_code=records):
            (build / "redis_deadline.inc").write_text(
                timer_variant
                + handshake
                + record_code
                + code
                + submission_prefix
                + submission_variant
                + submission_suffix
                + read_variant
            )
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
                f"binary={binary} mtime_ns={info.st_mtime_ns} size={info.st_size} "
                f"sha256={hashlib.sha256(binary.read_bytes()).hexdigest()}",
                flush=True,
            )
            result = subprocess.run(
                [str(binary), "--case", args.case],
                capture_output=True,
                text=True,
                check=False,
            )
            print(result.stdout + result.stderr, end="", flush=True)
            return result

        for width in (32, 64):
            for trace in (0, 1):
                run(body, f"green-{width}-{trace}", width, trace).check_returncode()
        if args.negative_controls:
            submission_variant = submissions.replace(
                "        ngx_queue_remove(&command->queue);",
                "        /* removed rejected-submission rollback */",
            )
            result = run(body, "missing-submission-rollback", 32, 0)
            if (
                result.returncode == 0
                or "rejected submission removed from queue before free"
                not in result.stderr
            ):
                raise AssertionError("missing-submission-rollback not observed red")
            print("OK: missing-submission-rollback observed red", flush=True)
            submission_variant = submissions
            if args.case == "rejected-submission":
                return
            read_variant = read_handler.replace(
                "if ((ngx_msec_int_t) (oldest->due - ngx_current_msec) <= 0)",
                "if (0 && (ngx_msec_int_t) (oldest->due - ngx_current_msec) <= 0)",
            )
            result = run(body, "missing-read-yield", 32, 0)
            if (
                result.returncode == 0
                or "read loop yields at oldest deadline" not in result.stderr
            ):
                raise AssertionError("missing-read-yield not observed red")
            print("OK: missing-read-yield observed red", flush=True)
            # Cache only the command pointer, preserving all other guards.
            read_variant = read_handler.replace(
                "    while (ev->context != NULL) {",
                "    oldest = ngx_queue_data(ngx_queue_head(&ev->commands),\n"
                "                            ngx_http_error_abuse_redis_command_t, queue);\n"
                "    while (ev->context != NULL) {",
            ).replace(
                "            oldest = ngx_queue_data(ngx_queue_head(&ev->commands),\n"
                "                                   ngx_http_error_abuse_redis_command_t, queue);",
                "            /* mutated: cached command pointer */",
            )
            result = run(body, "cached-read-head", 32, 0)
            if (
                result.returncode == 0
                or "read loop yields at oldest deadline" not in result.stderr
            ):
                raise AssertionError("cached-read-head not observed red")
            print("OK: cached-read-head observed red", flush=True)
            read_variant = read_handler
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
            focused = (
                (
                    "missing-late-disconnect",
                    body.replace(
                        "        redisAsyncDisconnect(ac);", "        (void) ac;"
                    ),
                    records,
                    "late read disconnects before pending drain",
                ),
                (
                    "missing-late-forced-drain",
                    body.replace("        redisAsyncFree(ac);", "        (void) ac;"),
                    records,
                    "late read forces pending NULL drain",
                ),
                (
                    "missing-readiness-clear",
                    body.replace(
                        "ngx_http_error_abuse_redis_worker.ready = 0;", "(void) ac;"
                    ),
                    records,
                    "callback observes readiness before synchronous log phase",
                ),
                (
                    "missing-null-readiness-clear",
                    body.replace(
                        "    if (timed_out) {\n        /* A resumed request",
                        "    if (timed_out && original_reply != NULL) {\n        /* A resumed request",
                    ),
                    records,
                    "callback observes readiness before synchronous log phase",
                ),
                (
                    "doomed-late-check-reload",
                    body.replace(
                        "        callback(ac, reply, data);",
                        """        if (timed_out && original_reply != NULL
            && callback == ngx_http_error_abuse_redis_check_callback) {
            (void) ngx_http_error_abuse_redis_command(ac,
                ngx_http_error_abuse_redis_handshake_callback, NULL,
                "SCRIPT LOAD %b", ngx_http_error_abuse_redis_check_script,
                sizeof(ngx_http_error_abuse_redis_check_script)-1);
        }
        callback(ac, reply, data);""",
                    ),
                    records,
                    "late check never reloads doomed connection",
                ),
                (
                    "doomed-late-record-reload",
                    body,
                    records.replace(
                        "if (!timed_out && reply->type == REDIS_REPLY_ERROR && reply->str",
                        "if (reply->type == REDIS_REPLY_ERROR && reply->str",
                    ),
                    "record cache recovery without replay",
                ),
                (
                    "discarded-record-ack",
                    body.replace(
                        "ngx_http_error_abuse_redis_record_done(ac, original_reply, data,",
                        "ngx_http_error_abuse_redis_record_done(ac, NULL, data,",
                    ),
                    records,
                    "record acknowledgement owns ban accounting",
                ),
                (
                    "lost-record-timeout",
                    body.replace(
                        "callback == ngx_http_error_abuse_redis_record_local_callback, 1);",
                        "callback == ngx_http_error_abuse_redis_record_local_callback, 0);",
                    ),
                    records,
                    "record timeout failure classification preserved",
                ),
            )
            for label, code, record_code, expected in focused:
                result = run(code, label, 32, 0, record_code)
                if result.returncode == 0 or expected not in result.stderr:
                    raise AssertionError(f"{label} not observed red")
                print(f"OK: {label} observed red", flush=True)
            timer_mutant = timer_update.replace(
                "timer->timer.key == key", "timer->timer.key != key"
            )
            timer_variant = timer_mutant
            result = run(body, "timer-same-key-update", 32, 0)
            if result.returncode == 0 or "timer tree changes only" not in result.stderr:
                raise AssertionError("timer-same-key-update not observed red")
            print("OK: timer-same-key-update observed red", flush=True)
            timer_variant = timer_update
            run(body, "restored", 32, 0).check_returncode()


if __name__ == "__main__":
    main()
