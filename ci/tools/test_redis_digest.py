#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Compile the production Redis digest initialization with a synthetic SHA1 API."""

import argparse
import hashlib
import os
import pathlib
import shlex
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src/ngx_http_error_abuse_module.c"
TEMPLATE = ROOT / "ci/tests/unit/test_redis_digest.c.in"


def fixture_source(source, template):
    start = source.index("static ngx_int_t\nngx_http_error_abuse_init_process(")
    end = source.index("\n#if !(NGX_WIN32)", start)
    body = (
        source[start:end]
        + "\n    (void) i;\n    (void) zones;\n    return NGX_OK;\n}\n"
    )
    if template.count("/* REDIS_INITIALIZATION */") != 1:
        raise AssertionError("fixture insertion point changed")
    return template.replace("/* REDIS_INITIALIZATION */", body)


def run_case(build, generated, label):
    source = build / f"{label}.c"
    source.write_text(generated)
    binary = build / label
    command = [
        *shlex.split(os.environ.get("CC", "cc")),
        "-O2",
        "-g",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wshadow",
        str(source),
        "-o",
        str(binary),
    ]
    print(shlex.join(command), flush=True)
    compiled = subprocess.run(command, capture_output=True, text=True, check=False)
    print(compiled.stdout + compiled.stderr, end="", flush=True)
    compiled.check_returncode()
    info = binary.stat()
    print(
        f"binary={binary} mtime_ns={info.st_mtime_ns} size={info.st_size} "
        f"sha256={hashlib.sha256(binary.read_bytes()).hexdigest()}",
        flush=True,
    )
    result = subprocess.run(
        [str(binary)], capture_output=True, text=True, timeout=10, check=False
    )
    print(result.stdout + result.stderr, end="", flush=True)
    print(f"case={label} exit={result.returncode}", flush=True)
    return result


def negative_control(build, source, template, label, old, new, expected):
    if source.count(old) != 1:
        raise AssertionError(f"production mutation site changed: {label}")
    result = run_case(build, fixture_source(source.replace(old, new), template), label)
    if result.returncode != 1 or result.stderr.strip() != f"FAIL: {expected}":
        raise AssertionError(f"{label} did not fail its named assertion")
    print(f"OK: {label} observed red on: {expected}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--negative-controls", action="store_true")
    args = parser.parse_args()
    source = SOURCE.read_text()
    template = TEMPLATE.read_text()
    (ROOT / ".build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="redis-digest-", dir=ROOT / ".build"
    ) as tmp:
        build = pathlib.Path(tmp)
        candidate = fixture_source(source, template)
        run_case(build, candidate, "candidate").check_returncode()
        if args.negative_controls:
            for label, script in (
                ("first-guard-off", "check"),
                ("second-guard-off", "record"),
            ):
                old = f'"error_abuse: failed to digest Redis {script} script");\n            return NGX_ERROR;'
                new = f'"error_abuse: failed to digest Redis {script} script");\n            /* guard removed for control */'
                negative_control(
                    build,
                    source,
                    template,
                    label,
                    old,
                    new,
                    f"failed {script} SHA1 must stop before connection",
                )
            old = "        ngx_memcpy(ngx_http_error_abuse_check_script_sha, check_sha,\n                   sizeof(check_sha));"
            before_second = "        if (SHA1((const unsigned char *)\n                 ngx_http_error_abuse_redis_record_script,"
            if source.count(before_second) != 1:
                raise AssertionError("second digest site changed")
            mutant = source.replace(old, "", 1).replace(
                before_second, old + "\n\n" + before_second, 1
            )
            result = run_case(
                build, fixture_source(mutant, template), "early-publication"
            )
            expected = "failed second SHA1 must not publish either identifier"
            if result.returncode != 1 or result.stderr.strip() != f"FAIL: {expected}":
                raise AssertionError(
                    "early-publication did not fail its named assertion"
                )
            print(f"OK: early-publication observed red on: {expected}", flush=True)
            run_case(build, candidate, "restored").check_returncode()


if __name__ == "__main__":
    main()
