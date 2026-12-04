#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Compile the production request preparation and preaccess null gate with a synthetic SHA256 API."""

import argparse
import hashlib
import os
import pathlib
import shlex
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src/ngx_http_error_abuse_module.c"
TEMPLATE = ROOT / "ci/tests/unit/test_request_digest.c.in"


def extract(source, signature):
    start = source.index(signature)
    return source[start : source.index("\n}\n", start) + 3]


def fixture_source(source, template):
    preparation = extract(
        source,
        "static ngx_http_error_abuse_req_ctx_t *\nngx_http_error_abuse_prepare_ctx(",
    )
    preaccess = extract(source, "static ngx_int_t\nngx_http_error_abuse_preaccess(")
    gate_start = preaccess.index("    ctx = ngx_http_error_abuse_prepare_ctx(r, conf);")
    gate_end = preaccess.index("    if (ctx->zone == NULL)", gate_start)
    null_gate = preaccess[gate_start:gate_end]
    if null_gate.count("return NGX_HTTP_INTERNAL_SERVER_ERROR;") != 1:
        raise AssertionError("production preaccess error gate changed")
    if (
        template.count("/* REQUEST_PREPARATION */") != 1
        or template.count("/* PREACCESS_NULL_GATE */") != 1
    ):
        raise AssertionError("fixture insertion points changed")
    return template.replace("/* REQUEST_PREPARATION */", preparation).replace(
        "/* PREACCESS_NULL_GATE */", null_gate
    )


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
        "-Wshadow",
        "-Wstrict-prototypes",
        "-Werror",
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


def negative_control(build, template, source, label, old, new, expected):
    if source.count(old) != 1:
        raise AssertionError(f"production mutation site changed: {label}")
    mutant = fixture_source(source.replace(old, new), template)
    result = run_case(build, mutant, label)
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
        prefix="request-digest-", dir=ROOT / ".build"
    ) as tmp:
        build = pathlib.Path(tmp)
        candidate = fixture_source(source, template)
        run_case(build, candidate, "candidate").check_returncode()
        if args.negative_controls:
            negative_control(
                build,
                template,
                source,
                "digest-guard-off",
                "if (SHA256(key.data, key.len, ctx->key.data) == NULL) {",
                "if (SHA256(key.data, key.len, ctx->key.data) == NULL && 0) {",
                "failed SHA256 must become enabled zoned request error",
            )
            wipe = (
                "ngx_explicit_memzero(ctx->key.data, NGX_HTTP_ERROR_ABUSE_DIGEST_LEN);"
            )
            if source.count(wipe) != 2:
                raise AssertionError("production digest failure wipes changed")
            mutant = fixture_source(
                source.replace(wipe, "ngx_explicit_memzero(ctx->key.data, 8);", 1),
                template,
            )
            result = run_case(build, mutant, "digest-wipe-short")
            expected = "failed SHA256 output must be cleared"
            if result.returncode != 1 or result.stderr.strip() != f"FAIL: {expected}":
                raise AssertionError(
                    "digest-wipe-short did not fail its named assertion"
                )
            print(f"OK: digest-wipe-short observed red on: {expected}", flush=True)
            reuse_guard = "return ctx->prepare_failed ? NULL : ctx;"
            if source.count(reuse_guard) != 2:
                raise AssertionError(
                    "production direct and anchor reuse guards changed"
                )
            mutant = fixture_source(
                source.replace(reuse_guard, "return ctx;", 1), template
            )
            result = run_case(build, mutant, "direct-reuse-guard-off")
            expected = "enabled zoned direct reuse must keep preparation error"
            if result.returncode != 1 or result.stderr.strip() != f"FAIL: {expected}":
                raise AssertionError(
                    "direct-reuse-guard-off did not fail its named assertion"
                )
            print(f"OK: direct-reuse-guard-off observed red on: {expected}", flush=True)
            first, _, tail = source.partition(reuse_guard)
            mutant = fixture_source(
                first + reuse_guard + tail.replace(reuse_guard, "return ctx;", 1),
                template,
            )
            result = run_case(build, mutant, "anchor-reuse-guard-off")
            expected = "enabled zoned redirect reuse must keep preparation error"
            if result.returncode != 1 or result.stderr.strip() != f"FAIL: {expected}":
                raise AssertionError(
                    "anchor-reuse-guard-off did not fail its named assertion"
                )
            print(f"OK: anchor-reuse-guard-off observed red on: {expected}", flush=True)
            run_case(build, candidate, "restored").check_returncode()


if __name__ == "__main__":
    main()
