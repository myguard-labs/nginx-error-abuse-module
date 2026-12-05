#!/usr/bin/env python3
"""Compile the no-flock writer and pause an old rename across a new cycle."""

import hashlib
import os
import pathlib
import selectors
import shlex
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]


def function(source, name, start=0):
    start = source.index("\n" + name + "(", start)
    start = source.rindex("\nstatic ", 0, start) + 1
    return source[start : source.index("\n}\n", start) + 3]


def run_case(binary, root, expect_locked):
    snapshot = root / "snapshot"
    old = subprocess.Popen(
        [str(binary), str(snapshot), "old"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**os.environ, "EA_PAUSE_REPLACE": "1"},
    )
    try:
        with selectors.DefaultSelector() as ready:
            ready.register(old.stdout, selectors.EVENT_READ)
            assert ready.select(5), "old writer did not reach rename"
        assert old.stdout.readline().strip() == "READY"
        assert not snapshot.exists(), "old writer published before pause"
        contender = subprocess.run(
            [str(binary), str(snapshot), "new"],
            capture_output=True,
            timeout=5,
            check=False,
        )
        if expect_locked:
            assert contender.returncode == 3, (
                f"new writer crossed old lock: {contender.returncode} "
                f"{contender.stderr.decode()}"
            )
            assert not snapshot.exists(), "new writer published while old paused"
            sidecar = root / "snapshot.eab-publish"
            assert sidecar.stat().st_mode & 0o777 == 0o600
        else:
            assert contender.returncode == 0
            assert snapshot.read_bytes() == b"new"
        _, stderr = old.communicate(input="\n", timeout=5)
        assert old.returncode == 0, stderr
        assert snapshot.read_bytes() == b"old"
        if expect_locked:
            retry = subprocess.run(
                [str(binary), str(snapshot), "new"],
                capture_output=True,
                timeout=5,
                check=False,
            )
            assert retry.returncode == 0, retry.stderr.decode()
            assert snapshot.read_bytes() == b"new"
    finally:
        if old.poll() is None:
            old.kill()
            old.wait(timeout=5)


def reject_unsafe_sidecars(binary, root):
    snapshot = root / "snapshot"
    sidecar = root / "snapshot.eab-publish"
    for kind in ("wrong-mode", "symlink"):
        if kind == "wrong-mode":
            sidecar.write_bytes(b"")
            sidecar.chmod(0o644)
        else:
            sidecar.symlink_to(snapshot)
        result = subprocess.run(
            [str(binary), str(snapshot), "new"],
            capture_output=True,
            timeout=5,
            check=False,
        )
        assert result.returncode == 4, f"unsafe {kind} sidecar was accepted"
        assert not snapshot.exists(), f"unsafe {kind} sidecar published"
        assert b"publication lease" in result.stderr, result.stderr.decode()
        assert str(sidecar).encode() in result.stderr, result.stderr.decode()
        sidecar.unlink()


def run_retired_before_lock(binary, root, expect_decline):
    snapshot = root / "snapshot"
    old = subprocess.Popen(
        [str(binary), str(snapshot), "old"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**os.environ, "EA_PAUSE_BEFORE_LOCK": "1"},
    )
    try:
        with selectors.DefaultSelector() as ready:
            ready.register(old.stdout, selectors.EVENT_READ)
            assert ready.select(5), "old writer did not reach prelock pause"
        assert old.stdout.readline().strip() == "PRELOCK"
        newer = subprocess.run(
            [str(binary), str(snapshot), "new"],
            capture_output=True,
            timeout=5,
            check=False,
        )
        assert newer.returncode == 0, newer.stderr.decode()
        assert snapshot.read_bytes() == b"new"
        _, stderr = old.communicate(input="\n", timeout=5)
        assert old.returncode == (5 if expect_decline else 0), stderr
        assert snapshot.read_bytes() == (b"new" if expect_decline else b"old")
    finally:
        if old.poll() is None:
            old.kill()
            old.wait(timeout=5)


def run_restrictive_umask(binary, root, expect_success):
    snapshot = root / "snapshot"
    sidecar = root / "snapshot.eab-publish"
    result = subprocess.run(
        [str(binary), str(snapshot), "new"],
        capture_output=True,
        timeout=5,
        check=False,
        env={**os.environ, "EA_UMASK": "0200"},
    )
    assert result.returncode == (0 if expect_success else 4), result.stderr.decode()
    assert (sidecar.stat().st_mode & 0o777) == (0o600 if expect_success else 0o400)
    assert snapshot.exists() == expect_success
    if not expect_success:
        retry = subprocess.run(
            [str(binary), str(snapshot), "new"],
            capture_output=True,
            timeout=5,
            check=False,
        )
        assert retry.returncode == 4, "bad sidecar was silently repaired"


def main():
    source = (ROOT / "src/ngx_http_error_abuse_module.c").read_text()
    noflock = source.index("/* Preserve snapshot writing on Unix targets")
    helper_names = (
        "platform_interrupted",
        "platform_create_temp",
        "platform_flush_file",
        "platform_replace",
        "write_all",
        "platform_sync_parent",
    )
    helpers = [
        function(source, f"ngx_http_error_abuse_{name}") for name in helper_names
    ]
    replace = helpers[3]
    helpers[3] = replace.replace(
        "    return ngx_rename_file(from, to->data)",
        '    if (getenv("EA_PAUSE_REPLACE") != NULL) {\n'
        '        puts("READY"); fflush(stdout); (void) getchar();\n'
        "    }\n    return ngx_rename_file(from, to->data)",
        1,
    )
    assert helpers[3] != replace, "replace pause was not installed"
    lease = function(source, "ngx_http_error_abuse_publication_lease", noflock)
    writer = function(source, "ngx_http_error_abuse_write_file", noflock)
    prelock = "    /* No flock lease exists on this Unix target."
    assert prelock in writer
    writer = writer.replace(
        prelock,
        '    if (getenv("EA_PAUSE_BEFORE_LOCK") != NULL) {\n'
        "        epoch = 2;\n"
        '        puts("PRELOCK"); fflush(stdout); (void) getchar();\n'
        "    }\n" + prelock,
        1,
    )
    template = (ROOT / "ci/tests/unit/test_snapshot_no_flock.c.in").read_text()
    with tempfile.TemporaryDirectory(prefix="snapshot-no-flock-") as directory:
        build = pathlib.Path(directory)

        def compile_writer(label, writer_body, lease_body=lease):
            generated = build / f"{label}.c"
            generated.write_text(
                template.replace(
                    "/* PRODUCTION_FUNCTIONS */",
                    "\n".join([*helpers, lease_body, writer_body]),
                )
            )
            binary = build / label
            command = [
                *shlex.split(os.environ.get("CC", "cc")),
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wno-unused-parameter",
                "-Wno-unused-function",
                str(generated),
                "-o",
                str(binary),
            ]
            subprocess.run(command, check=True)
            stat = binary.stat()
            print(
                f"{label}: binary={binary} mtime_ns={stat.st_mtime_ns} "
                f"size={stat.st_size} sha256={hashlib.sha256(binary.read_bytes()).hexdigest()}",
                flush=True,
            )
            return binary

        good = compile_writer("restored", writer)
        with tempfile.TemporaryDirectory(dir=build) as root:
            run_case(good, pathlib.Path(root), expect_locked=True)
        print("OK: paused old writer excludes a new cycle", flush=True)
        with tempfile.TemporaryDirectory(dir=build) as root:
            reject_unsafe_sidecars(good, pathlib.Path(root))
        print("OK: unsafe publication sidecars are rejected", flush=True)
        with tempfile.TemporaryDirectory(dir=build) as root:
            run_restrictive_umask(good, pathlib.Path(root), expect_success=True)
        print("OK: fresh lease survives restrictive umask", flush=True)
        with tempfile.TemporaryDirectory(dir=build) as root:
            run_retired_before_lock(good, pathlib.Path(root), expect_decline=True)
        print("OK: retired old writer declines after new publication", flush=True)

        old = "lease = ngx_http_error_abuse_publication_lease(persist, log, &status);"
        assert old in writer
        mutant = writer.replace(
            old, 'lease = open("/dev/null", O_RDONLY); status = NGX_OK;', 1
        )
        broken = compile_writer("no-cross-cycle-lock", mutant)
        with tempfile.TemporaryDirectory(dir=build) as root:
            run_case(broken, pathlib.Path(root), expect_locked=False)
        print(
            "OBSERVED RED: no-cross-cycle-lock: new published before old rename",
            flush=True,
        )

        epoch_check = (
            "if (*(ngx_atomic_t *) ngx_http_error_abuse_persist_epoch_pool->data\n"
            "        != ngx_http_error_abuse_persist_generation)"
        )
        assert epoch_check in writer
        no_epoch = compile_writer(
            "no-final-epoch-check",
            writer.replace(
                epoch_check, "if (ngx_http_error_abuse_persist_generation == 0)", 1
            ),
        )
        with tempfile.TemporaryDirectory(dir=build) as root:
            run_retired_before_lock(no_epoch, pathlib.Path(root), expect_decline=False)
        print("OBSERVED RED: no-final-epoch-check: old replaced new", flush=True)

        chmod_check = "if (fresh && fchmod(fd, 0600) == -1)"
        assert chmod_check in lease
        no_chmod = compile_writer(
            "no-fresh-chmod", writer, lease.replace(chmod_check, "if (0)", 1)
        )
        with tempfile.TemporaryDirectory(dir=build) as root:
            run_restrictive_umask(no_chmod, pathlib.Path(root), expect_success=False)
        print("OBSERVED RED: no-fresh-chmod: lease remains unusable", flush=True)


if __name__ == "__main__":
    main()
