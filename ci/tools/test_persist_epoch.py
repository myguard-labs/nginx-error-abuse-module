#!/usr/bin/env python3
"""Compile production epoch callbacks against ordered reload controls."""

import hashlib
import os
import pathlib
import re
import shlex
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]


def function(source, name):
    start = source.index("\n" + name + "(")
    start = source.rindex("\nstatic ", 0, start) + 1
    return source[start : source.index("\n}\n", start) + 3]


def check_wiring(source):
    init = function(source, "ngx_http_error_abuse_init")
    callback = function(source, "ngx_http_error_abuse_init_module")
    assert "ngx_shmtx_lock" not in callback, "master reload waits on worker lock"
    assert "ngx_process == NGX_PROCESS_SINGLE" in callback, (
        "single-process reload advanced epoch"
    )
    registration = function(source, "ngx_http_error_abuse_register_persist_epoch")
    assert 'ngx_string("{__error_abuse_persist_epoch}")' in registration, (
        "internal epoch name can collide with a user zone"
    )
    block = init.split("/* Keep one publication lock", 1)[1].split("#endif", 1)[0]
    assert re.search(
        r"if \(ngx_http_error_abuse_register_persist_epoch\(cf, mcf\) != NGX_OK\)",
        block,
    ), "nonpersistent cycle lost publication lock"
    assert "zones[i]->persist.len" not in block, (
        "nonpersistent cycle lost publication lock"
    )
    assert "ngx_http_error_abuse_retire_old_epoch(cycle);" in callback, (
        "no-http cycle did not retire old epoch"
    )
    process = function(source, "ngx_http_error_abuse_init_process")
    assert "ngx_http_error_abuse_adopt_persist_epoch(mcf);" in process
    assert "ngx_atomic_fetch_add" not in process, "worker start advanced epoch"
    assert re.search(
        r"NGX_HTTP_MODULE,\s*NULL,\s*#if !\(NGX_WIN32\)\s*"
        r"ngx_http_error_abuse_init_module,",
        source,
    ), "accepted-cycle callback is not installed"
    writer = function(source, "ngx_http_error_abuse_write_file")
    assert (
        0
        <= writer.find("ngx_shmtx_trylock")
        < writer.index(
            "if (*(ngx_atomic_t *) ngx_http_error_abuse_persist_epoch_pool->data"
        )
        < writer.index("ngx_http_error_abuse_platform_replace")
    ), "publication is not ordered with epoch advance"
    assert writer.rindex("ngx_shmtx_unlock") > writer.index(
        "ngx_http_error_abuse_platform_replace"
    ), "publication lock released before rename"
    noflock = function(
        source[source.index(writer) + len(writer) :],
        "ngx_http_error_abuse_write_file",
    )
    assert (
        0
        <= noflock.find("ngx_shmtx_trylock")
        < noflock.index(
            "if (*(ngx_atomic_t *) ngx_http_error_abuse_persist_epoch_pool->data"
        )
        < noflock.index("ngx_http_error_abuse_platform_replace")
    ), "no-flock publication is not ordered with epoch advance"


def main():
    source = (ROOT / "src/ngx_http_error_abuse_module.c").read_text()
    template = (ROOT / "ci/tests/unit/test_persist_epoch.c.in").read_text()
    check_wiring(source)
    functions = "\n".join(
        function(source, "ngx_http_error_abuse_" + name)
        for name in (
            "init_persist_epoch",
            "register_persist_epoch",
            "retire_old_epoch",
            "init_module",
            "adopt_persist_epoch",
        )
    )

    with tempfile.TemporaryDirectory(prefix="persist-epoch-") as directory:
        build = pathlib.Path(directory)

        def compile_run(label, body):
            generated = build / f"{label}.c"
            generated.write_text(template.replace("/* PRODUCTION_FUNCTIONS */", body))
            binary = build / label
            command = [
                *shlex.split(os.environ.get("CC", "cc")),
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wno-unused-parameter",
                str(generated),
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
            result = subprocess.run([str(binary)], capture_output=True, check=False)
            print(
                f"{label}: exit={result.returncode} " + result.stdout.decode().strip()
            )
            if result.stderr:
                print(result.stderr.decode().strip(), flush=True)
            return result

        restored = compile_run("restored", functions)
        assert restored.returncode == 0, "restored epoch control failed"

        registration_mutant = source.replace(
            "if (ngx_http_error_abuse_register_persist_epoch(cf, mcf) != NGX_OK)",
            "if (mcf->zones.nelts != 0 && "
            "ngx_http_error_abuse_register_persist_epoch(cf, mcf) != NGX_OK)",
            1,
        )
        try:
            check_wiring(registration_mutant)
        except AssertionError as error:
            assert str(error) == "nonpersistent cycle lost publication lock"
            print(f"OBSERVED RED: conditional-registration: {error}", flush=True)
        else:
            raise AssertionError("conditional-registration mutant survived")

        name_mutant = source.replace(
            'ngx_string("{__error_abuse_persist_epoch}")',
            'ngx_string("__error_abuse_persist_epoch")',
            1,
        )
        try:
            check_wiring(name_mutant)
        except AssertionError as error:
            assert str(error) == "internal epoch name can collide with a user zone"
            print(f"OBSERVED RED: user-zone-collision: {error}", flush=True)
        else:
            raise AssertionError("user-zone-collision mutant survived")

        lock_mutant = source.replace(
            "if (!ngx_shmtx_trylock(&ngx_http_error_abuse_persist_epoch_pool->mutex))",
            "if (0)",
            1,
        )
        try:
            check_wiring(lock_mutant)
        except AssertionError as error:
            assert str(error) == "publication is not ordered with epoch advance"
            print(f"OBSERVED RED: publication-order: {error}", flush=True)
        else:
            raise AssertionError("publication-order mutant survived")

        lock_mutant = source.replace(
            "mcf->persist_generation =\n"
            "        ngx_atomic_fetch_add((ngx_atomic_t *) pool->data, 1) + 1;",
            "ngx_shmtx_lock(&pool->mutex);\n"
            "    mcf->persist_generation =\n"
            "        ngx_atomic_fetch_add((ngx_atomic_t *) pool->data, 1) + 1;",
            1,
        )
        try:
            check_wiring(lock_mutant)
        except AssertionError as error:
            assert str(error) == "master reload waits on worker lock"
            print(f"OBSERVED RED: reload-lock: {error}", flush=True)
        else:
            raise AssertionError("reload-lock mutant survived")

        single_mutant = source.replace(
            "if (ngx_process == NGX_PROCESS_SINGLE) {",
            "if (ngx_process == -1) {",
            1,
        )
        result = compile_run(
            "single-process-advance",
            "\n".join(
                function(single_mutant, "ngx_http_error_abuse_" + name)
                for name in (
                    "init_persist_epoch",
                    "register_persist_epoch",
                    "retire_old_epoch",
                    "init_module",
                    "adopt_persist_epoch",
                )
            ),
        )
        assert result.returncode == 1 and (
            b"FAIL: single-process reload invalidated active writer" in result.stderr
        )
        print(
            "OBSERVED RED: single-process-advance: "
            "FAIL: single-process reload invalidated active writer",
            flush=True,
        )

        old = (
            "mcf->persist_generation =\n"
            "        ngx_atomic_fetch_add((ngx_atomic_t *) pool->data, 1) + 1;"
        )
        assert old in functions
        mutant = functions.replace(
            old,
            "mcf->persist_generation = *(ngx_atomic_t *) pool->data;",
            1,
        )
        result = compile_run("no-accept-advance", mutant)
        assert result.returncode == 1 and b"FAIL: A generation 1" in result.stderr
        print("OBSERVED RED: no-accept-advance: FAIL: A generation 1", flush=True)

        old = "(void) ngx_atomic_fetch_add((ngx_atomic_t *) pool->data, 1);"
        assert old in functions
        result = compile_run(
            "no-http-retirement", functions.replace(old, "(void) pool;", 1)
        )
        assert result.returncode == 1 and (
            b"FAIL: A survived module-loaded B without http block" in result.stderr
        )
        print(
            "OBSERVED RED: no-http-retirement: "
            "FAIL: A survived module-loaded B without http block",
            flush=True,
        )

        old = "ngx_http_error_abuse_persist_generation = mcf->persist_generation;"
        assert old in functions
        mutant = functions.replace(
            old,
            "ngx_http_error_abuse_persist_generation = "
            "*(ngx_atomic_t *) mcf->persist_epoch_pool->data;",
            1,
        )
        result = compile_run("late-worker-advance", mutant)
        assert result.returncode == 1 and (
            b"FAIL: delayed B worker start superseded C" in result.stderr
        )
        print(
            "OBSERVED RED: late-worker-advance: "
            "FAIL: delayed B worker start superseded C",
            flush=True,
        )


if __name__ == "__main__":
    main()
