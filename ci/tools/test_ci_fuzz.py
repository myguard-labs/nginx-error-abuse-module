#!/usr/bin/env python3
"""Fuzz orchestration controls, including a bounded real ASan merge probe."""

import argparse
import ctypes
import errno
import importlib.util
import json
import os
import runpy
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import unittest
from builtins import BaseExceptionGroup
from contextlib import nullcontext, suppress
from itertools import groupby
from pathlib import Path
from unittest import mock

import yaml

SPEC = importlib.util.spec_from_file_location(
    "fuzz_runner", Path(__file__).resolve().parents[1] / "fuzz/run.py"
)
if SPEC is None or SPEC.loader is None:
    raise ImportError("unable to load fuzz runner")
fuzz = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fuzz)


@unittest.skipUnless(os.name == "posix", "merge process groups are POSIX")
class MergeProcessTests(unittest.TestCase):
    @staticmethod
    def worker_stopped(pid):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        if sys.platform == "linux":
            try:
                status = Path(f"/proc/{pid}/stat").read_text()
            except (FileNotFoundError, ProcessLookupError):
                return True  # Reaped between kill(0) and the state read.
            # The command name may contain spaces and parentheses.
            fields = status.rpartition(")")[2].split()
            return bool(fields and fields[0] == "Z")
        return False

    @unittest.skipUnless(sys.platform == "linux", "Linux zombie state control")
    def test_worker_liveness_distinguishes_owned_zombie(self):
        with subprocess.Popen([sys.executable, "-c", "pass"]) as child:
            deadline = time.monotonic() + 5
            while (
                os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
                is None
            ):
                self.assertLess(time.monotonic(), deadline, "child did not exit")
                time.sleep(0.01)
            # WNOWAIT leaves this test-owned child unreaped until context exit.
            os.kill(child.pid, 0)
            self.assertTrue(
                self.worker_stopped(child.pid), "zombie reported as running"
            )
        with self.assertRaises(ProcessLookupError):
            os.kill(child.pid, 0)

    @unittest.skipUnless(sys.platform == "linux", "Linux proc read race control")
    def test_worker_liveness_handles_proc_read_exit_races_and_errors(self):
        for code in (errno.ENOENT, errno.ESRCH):
            error = OSError(code, os.strerror(code))
            with (
                self.subTest(errno=code),
                mock.patch.object(os, "kill", return_value=None) as kill,
                mock.patch.object(Path, "read_text", side_effect=error) as read,
            ):
                try:
                    stopped = self.worker_stopped(123)
                except (FileNotFoundError, ProcessLookupError) as read_error:
                    self.fail(
                        f"exited worker proc read escaped: errno={read_error.errno}"
                    )
                self.assertTrue(stopped, "exited worker reported as running")
                kill.assert_called_once_with(123, 0)
                read.assert_called_once_with()
        for status, stopped in (
            ("123 (worker (name)) S 1 2", False),
            ("123 (worker) R 1 2", False),
            ("123 (worker (name)) Z 1 2", True),
        ):
            with (
                self.subTest(status=status),
                mock.patch.object(os, "kill", return_value=None) as kill,
                mock.patch.object(Path, "read_text", return_value=status) as read,
            ):
                self.assertEqual(self.worker_stopped(123), stopped)
                kill.assert_called_once_with(123, 0)
                read.assert_called_once_with()
        for code in (errno.EACCES, errno.EIO):
            error = OSError(code, os.strerror(code))
            with (
                self.subTest(errno=code),
                mock.patch.object(os, "kill", return_value=None) as kill,
                mock.patch.object(Path, "read_text", side_effect=error) as read,
                self.assertRaises(type(error)) as raised,
            ):
                self.worker_stopped(123)
            self.assertIs(raised.exception, error)
            kill.assert_called_once_with(123, 0)
            read.assert_called_once_with()

    @unittest.skipUnless(sys.platform == "linux", "Linux process state control")
    def test_worker_liveness_keeps_running_processes_live(self):
        for status in ("123 (worker (name)) S 1 2", "123 (worker) R 1 2", ""):
            with (
                self.subTest(status=status),
                mock.patch.object(os, "kill"),
                mock.patch.object(Path, "read_text", return_value=status),
            ):
                self.assertFalse(self.worker_stopped(123))
        with (
            mock.patch.object(os, "kill"),
            mock.patch.object(Path, "read_text", side_effect=FileNotFoundError),
        ):
            self.assertTrue(self.worker_stopped(123))
        with (
            mock.patch.object(sys, "platform", "darwin"),
            mock.patch.object(os, "kill"),
            mock.patch.object(Path, "read_text") as read,
        ):
            self.assertFalse(self.worker_stopped(123))
            read.assert_not_called()
        with mock.patch.object(os, "kill", side_effect=ProcessLookupError):
            self.assertTrue(self.worker_stopped(123))

    def test_merge_result_and_spawn_errors_propagate(self):
        for status in (0, 7):
            with (
                self.subTest(status=status),
                mock.patch.object(fuzz.subprocess, "Popen") as popen,
                mock.patch.object(fuzz.os, "killpg") as kill,
            ):
                process = popen.return_value.__enter__.return_value
                process.communicate.return_value = ("output", "error")
                process.returncode = status
                process.pid = 123
                if status:
                    with self.assertRaises(subprocess.CalledProcessError) as raised:
                        fuzz.run_merge(["merge"], cwd="fixture", timeout=600)
                    self.assertEqual(raised.exception.returncode, status)
                else:
                    result = fuzz.run_merge(["merge"], cwd="fixture", timeout=600)
                    self.assertEqual(
                        (result.stdout, result.stderr), ("output", "error")
                    )
                popen.assert_called_once_with(
                    ["merge"], cwd="fixture", start_new_session=True
                )
                self.assertEqual(
                    process.communicate.call_args_list,
                    [mock.call(timeout=600)] + ([mock.call()] if status else []),
                )
                self.assertEqual(
                    kill.call_args_list,
                    [mock.call(123, signal.SIGKILL)] if status else [],
                )
        with (
            mock.patch.object(
                fuzz.subprocess, "Popen", side_effect=FileNotFoundError("missing")
            ),
            self.assertRaises(FileNotFoundError),
        ):
            fuzz.run_merge(["merge"], cwd="fixture", timeout=600)

    def test_timeout_reaps_direct_child_and_kills_group_after_grace(self):
        for group_missing in (False, True):
            with (
                self.subTest(group_missing=group_missing),
                mock.patch.object(fuzz.subprocess, "Popen") as popen,
                mock.patch.object(fuzz.os, "killpg") as kill,
            ):
                process = popen.return_value.__enter__.return_value
                process.pid = 123
                expired = subprocess.TimeoutExpired("merge", 600)
                process.communicate.side_effect = [
                    expired,
                    subprocess.TimeoutExpired("merge", 5),
                    (None, None),
                ]
                if group_missing:
                    kill.side_effect = ProcessLookupError
                with self.assertRaises(subprocess.TimeoutExpired) as raised:
                    fuzz.run_merge(["merge"], cwd="fixture", timeout=600)
                self.assertIs(raised.exception, expired)
                self.assertEqual(
                    kill.call_args_list,
                    [mock.call(123, signal.SIGTERM), mock.call(123, signal.SIGKILL)],
                )
                self.assertEqual(
                    process.communicate.call_args_list,
                    [mock.call(timeout=600), mock.call(timeout=5), mock.call()],
                )

    def test_interrupted_merge_kills_group_and_reaps_before_reraising(self):
        for error in (KeyboardInterrupt(), RuntimeError("wait failed")):
            for group_missing in (False, True):
                with (
                    self.subTest(
                        error=type(error).__name__, group_missing=group_missing
                    ),
                    mock.patch.object(fuzz.subprocess, "Popen") as popen,
                    mock.patch.object(fuzz.os, "killpg") as kill,
                ):
                    process = popen.return_value.__enter__.return_value
                    process.pid = 123
                    process.communicate.side_effect = [error, (None, None)]
                    if group_missing:
                        kill.side_effect = ProcessLookupError
                    with self.assertRaises(type(error)) as raised:
                        fuzz.run_merge(["merge"], cwd="fixture", timeout=600)
                    self.assertIs(raised.exception, error)
                    kill.assert_called_once_with(123, signal.SIGKILL)
                    self.assertEqual(
                        process.communicate.call_args_list,
                        [mock.call(timeout=600), mock.call()],
                    )

    def test_nonposix_retains_direct_subprocess_timeout(self):
        with (
            mock.patch.object(fuzz.os, "name", "nt"),
            mock.patch.object(fuzz.subprocess, "run") as run,
            mock.patch.object(fuzz.subprocess, "Popen") as popen,
        ):
            result = fuzz.run_merge(["merge"], cwd="fixture", timeout=600)
            self.assertIs(result, run.return_value)
            run.assert_called_once_with(
                ["merge"], check=True, cwd="fixture", timeout=600
            )
            popen.assert_not_called()

    def test_timeout_stops_descendant_before_workspace_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            corpus = root / "corpus"
            corpus.mkdir()
            binary = root / "merge_probe"
            pidfile = root / "child.pid"
            # The parent reaps its worker on SIGTERM. SIGKILL of only the parent
            # (subprocess.run's timeout) leaves that real worker alive.
            binary.write_text(
                f"#!{sys.executable}\n"
                "import os, signal, subprocess, sys, time\n"
                "time.sleep(0.3)\n"
                "from pathlib import Path\n"
                "child = subprocess.Popen([sys.executable, '-c', "
                "'import signal; signal.pause()'])\n"
                "def stop(*_):\n"
                "    child.wait()\n"
                "    sys.exit(0)\n"
                "signal.signal(signal.SIGTERM, stop)\n"
                f"Path({str(pidfile)!r}).write_text(str(child.pid))\n"
                "signal.pause()\n"
            )
            binary.chmod(0o700)
            original_communicate = subprocess.Popen.communicate
            ready = False

            def communicate(process, *args, **kwargs):
                nonlocal ready
                if not ready:
                    deadline = time.monotonic() + 30
                    while not pidfile.is_file():
                        if process.poll() is not None or time.monotonic() >= deadline:
                            self.fail("merge probe failed to become ready")
                        time.sleep(0.01)
                    ready = True
                return original_communicate(process, *args, **kwargs)

            original_cleanup = shutil.rmtree
            checked_workspaces = []

            def cleanup(path, *args, **kwargs):
                if Path(path).name.startswith(".corpus-"):
                    checked_workspaces.append(Path(path))
                    self.assertTrue(pidfile.is_file(), "worker never started")
                    with self.assertRaises(
                        ProcessLookupError,
                        msg="merge descendant is still alive at cleanup",
                    ):
                        os.kill(int(pidfile.read_text()), 0)
                return original_cleanup(path, *args, **kwargs)

            try:
                with (
                    mock.patch.object(fuzz, "MERGE_SECONDS", 0.1),
                    mock.patch.object(subprocess.Popen, "communicate", new=communicate),
                    mock.patch.object(fuzz.shutil, "rmtree", side_effect=cleanup),
                    self.assertRaises(subprocess.TimeoutExpired),
                ):
                    fuzz.minimize(binary, corpus, root)
                self.assertEqual(
                    len(checked_workspaces), 1, "workspace cleanup not checked"
                )
            finally:
                if pidfile.exists():
                    try:
                        os.kill(int(pidfile.read_text()), signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_nonzero_merge_stops_surviving_worker_before_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            corpus = root / "corpus"
            corpus.mkdir()
            pidfile = root / "worker.pid"
            binary = root / "merge_probe"
            binary.write_text(
                f"#!{sys.executable}\n"
                "import subprocess, sys\nfrom pathlib import Path\n"
                "child=subprocess.Popen([sys.executable, '-c', "
                "'import signal; signal.pause()'])\n"
                f"Path({str(pidfile)!r}).write_text(str(child.pid))\n"
                "sys.exit(7)\n"
            )
            binary.chmod(0o700)
            original_cleanup = shutil.rmtree
            checked = []

            def cleanup(path, *args, **kwargs):
                if Path(path).name.startswith(".corpus-"):
                    checked.append(path)
                    self.assertTrue(pidfile.is_file(), "merge worker never started")
                    deadline = time.monotonic() + 2
                    while not self.worker_stopped(int(pidfile.read_text())):
                        self.assertLess(
                            time.monotonic(),
                            deadline,
                            "worker survived nonzero merge exit at cleanup",
                        )
                        time.sleep(0.01)
                return original_cleanup(path, *args, **kwargs)

            try:
                with (
                    mock.patch.object(fuzz.shutil, "rmtree", side_effect=cleanup),
                    self.assertRaises(subprocess.CalledProcessError) as raised,
                ):
                    fuzz.minimize(binary, corpus, root)
                self.assertEqual(raised.exception.returncode, 7)
                self.assertEqual(len(checked), 1)
            finally:
                if pidfile.exists():
                    try:
                        os.kill(int(pidfile.read_text()), signal.SIGKILL)
                    except ProcessLookupError:
                        pass


class FuzzTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "regressions").mkdir()
        for name in ("snapshot", "statuses", "accept"):
            (self.root / f"fuzz_{name}.c").touch()
            (self.root / f"fuzz_{name}").touch()
            (self.root / ("corpus" if name == "snapshot" else f"corpus_{name}")).mkdir()
            (self.root / f"regressions/{name}-boundary.bin").touch()
        (self.root / "fuzz.dict").touch()
        patcher = mock.patch.object(
            fuzz,
            "run_merge",
            side_effect=lambda args, **kwargs: fuzz.subprocess.run(
                args, check=True, **kwargs
            ),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_standalone_timeout_matches_admission(self):
        repo = Path(__file__).resolve().parents[2]
        doc = yaml.safe_load((repo / ".github/workflows/fuzzing.yml").read_text())
        self.assertEqual(
            doc["jobs"]["fuzz-regression"]["timeout-minutes"] * 60,
            fuzz.RUNNER_BUDGETS["github-hosted"],
        )

    def test_minimization_rejects_symlinked_root(self):
        (self.root / "corpus/input.bin").write_bytes(b"keep")
        (self.root / "minimized").symlink_to(self.root, target_is_directory=True)
        with (
            mock.patch.object(fuzz, "run_merge") as merge,
            self.assertRaisesRegex(OSError, "symlink"),
        ):
            fuzz.minimize(self.root / "fuzz_snapshot", self.root / "corpus", self.root)
        merge.assert_not_called()
        self.assertEqual((self.root / "corpus/input.bin").read_bytes(), b"keep")

    def test_minimization_rejects_unprocessed_inputs(self):
        corpus = self.root / "corpus"
        (corpus / "input.bin").write_bytes(b"input")
        previous = self.root / "minimized/corpus"
        previous.mkdir(parents=True)
        (previous / "keep.bin").write_bytes(b"keep")
        for records in (
            None,
            "",
            "1\n0\ninput.bin\n",
            "2\n0\ninput.bin\nother.bin\nSTARTED 0 5\n",
        ):
            with self.subTest(records=records):

                def merge(args, records=records, **kwargs):
                    if records is not None:
                        control = Path(
                            next(
                                a.split("=", 1)[1]
                                for a in args
                                if a.startswith("-merge_control_file=")
                            )
                        )
                        control.write_text(records)

                with (
                    mock.patch.object(fuzz, "run_merge", side_effect=merge),
                    self.assertRaises(OSError),
                ):
                    fuzz.minimize(self.root / "fuzz_snapshot", corpus, self.root)
                self.assertEqual((previous / "keep.bin").read_bytes(), b"keep")

        # No new features is valid after every input actually ran.
        def complete(args, **kwargs):
            control = Path(
                next(
                    a.split("=", 1)[1]
                    for a in args
                    if a.startswith("-merge_control_file=")
                )
            )
            control.write_text(
                f"1\n0\n{Path(args[3]) / 'input.bin'}\nSTARTED 0 5\nFT 0\n"
            )

        with mock.patch.object(fuzz, "run_merge", side_effect=complete):
            fuzz.minimize(self.root / "fuzz_snapshot", corpus, self.root)
        self.assertEqual(list(previous.iterdir()), [])

    def test_directory_build_rejects_source_collision_before_compiler(self):
        repo = Path(__file__).resolve().parents[2]
        build = self.root / "build.sh"
        shutil.copyfile(repo / "ci/fuzz/build.sh", build)
        nginx = self.root / "nginx"
        (nginx / "objs").mkdir(parents=True)
        (nginx / "objs/ngx_auto_config.h").touch()
        compiler = self.root / "compiler"
        marker = self.root / "compiled"
        compiler.write_text(f'#!/bin/sh\ntouch "{marker}"\n')
        compiler.chmod(0o700)
        source = self.root / "fuzz_accept.c"
        source.write_bytes(b"preserved source")
        for alias in (False, True):
            with self.subTest(alias=alias):
                if alias:
                    (self.root / "fuzz_accept").unlink()
                    (self.root / "fuzz_accept").symlink_to(source)
                else:
                    (self.root / "fuzz_accept.c.c").touch()
                result = subprocess.run(
                    ["bash", str(build), str(self.root)],
                    env=dict(os.environ, NGX_SRC=str(nginx), CC=str(compiler)),
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(b"collides with source", result.stderr)
                self.assertFalse(
                    marker.exists(), "compiler ran before output validation"
                )
                self.assertEqual(source.read_bytes(), b"preserved source")
                if not alias:
                    (self.root / "fuzz_accept.c.c").unlink()
                else:
                    (self.root / "fuzz_accept").unlink()

    def test_monthly_build_receives_exact_cache_identity(self):
        repo = Path(__file__).resolve().parents[2]
        doc = yaml.safe_load((repo / ".github/workflows/ci-deep.yml").read_text())
        steps = doc["jobs"]["fuzz"]["steps"]
        cache = next(
            s for s in steps if s.get("uses") == "./.github/actions/build-cache"
        )
        configure = next(s for s in steps if s.get("name") == "Configure nginx tree")
        self.assertEqual(
            configure.get("env"),
            {
                "CI_BUILD_CACHE_HIT": "${{ steps."
                + cache["id"]
                + ".outputs.exact-hit }}",
                "CI_BUILD_CACHE_IDENTITY": "${{ steps."
                + cache["id"]
                + ".outputs.identity }}",
            },
        )

    def test_regression_budget_does_not_double_charge_discovery(self):
        # 18 targets and 10 fixtures admit a 60s discovery pass (21000s),
        # even though charging regression as discovery again needs 22080s.
        for path in self.root.glob("fuzz_*.c"):
            path.unlink()
        for path in (self.root / "regressions").glob("*.bin"):
            path.unlink()
        for index in range(18):
            (self.root / f"fuzz_scale{index}.c").touch()
            (self.root / f"fuzz_scale{index}").touch()
            (self.root / f"corpus_scale{index}").mkdir()
        for index in range(10):
            (self.root / f"regressions/scale0-{index}.bin").touch()
        fuzz.check_budget(self.root, "60")
        with mock.patch.object(fuzz.subprocess, "run") as run:
            fuzz.run(self.root, "120")
        self.assertEqual(run.call_count, 28)
        # The regression pass still rejects a pass that cannot fit by itself.
        for index in range(18, 100):
            (self.root / f"fuzz_scale{index}.c").touch()
        with (
            mock.patch.object(fuzz.subprocess, "run") as run,
            self.assertRaisesRegex(ValueError, "total job budget"),
        ):
            fuzz.run(self.root, "120")
        run.assert_not_called()

    def test_campaign_deadline_and_timeout_continues_later_targets(self):
        expired = subprocess.TimeoutExpired("campaign", 180)

        def execute(args, **kwargs):
            if "-max_total_time=120" in args:
                self.assertEqual(kwargs.get("timeout"), 180)
                if Path(args[0]).name == "fuzz_accept":
                    raise expired

        with (
            mock.patch.object(fuzz.subprocess, "run", side_effect=execute) as run,
            self.assertRaises(subprocess.TimeoutExpired) as raised,
        ):
            fuzz.run(self.root, "120", True)
        self.assertIs(raised.exception, expired)
        self.assertEqual(Path(run.call_args.args[0][0]).name, "fuzz_statuses")
        self.assertEqual(run.call_count, 8)  # failed campaign is not minimized

    def test_fuzz_ignore_policy_excludes_local_checkout_state(self):
        repo = Path(__file__).resolve().parents[2]
        environment = {
            name: value
            for name, value in os.environ.items()
            if not name.startswith("GIT_")
        }
        with tempfile.TemporaryDirectory() as directory:
            hostile = Path(directory)
            subprocess.run(
                ["git", "init", "-q", "--template=", directory],
                check=True,
                env=environment,
            )
            shutil.copyfile(repo / ".gitignore", hostile / ".gitignore")
            (hostile / ".git/info").mkdir(exist_ok=True)
            (hostile / ".git/info/exclude").write_text("ci/fuzz/corpus_headers/\n")
            # Prove the host checkout would wrongly ignore a curated seed.
            result = subprocess.run(
                [
                    "git",
                    "-c",
                    "core.excludesFile=/dev/null",
                    "check-ignore",
                    "--no-index",
                    "-q",
                    "ci/fuzz/corpus_headers/seed.bin",
                ],
                cwd=hostile,
                env=environment,
                check=False,
            )
            self.assertEqual(result.returncode, 0)
            # Use that checkout's policy; its local exclude must not propagate
            # into the independent policy-check repository.
            with mock.patch.object(
                sys.modules[__name__],
                "__file__",
                str(hostile / "ci/tools/test_ci_fuzz.py"),
            ):
                self.test_dynamic_fuzz_outputs_ignored_and_sources_addable()

    def test_dynamic_fuzz_outputs_ignored_and_sources_addable(self):
        repo = Path(__file__).resolve().parents[2]
        paths = {
            "ci/fuzz/fuzz_headers": True,
            "ci/fuzz/fuzz_headers.v2": True,
            "ci/fuzz/fuzz_headers.v2.c": False,
            "ci/fuzz/fuzz_common.h": False,
            "ci/fuzz/fuzz_headers.v2.h": False,
            "ci/fuzz/fuzz_headers.v2.dict": False,
            "ci/fuzz/corpus_headers/0123456789abcdef": True,
            "ci/fuzz/corpus_headers/seed.bin": False,
            "ci/fuzz/fuzz_headers.c": False,
            "ci/fuzz/fuzz_headers.dict": False,
            "ci/fuzz/corpus_statuses/typical": False,
            "ci/fuzz/corpus_statuses/0123456789abcdef": True,
        }
        # Check tracked policy in a new repository with no local excludes or
        # inherited repository environment; the active checkout is read-only.
        environment = {
            name: value
            for name, value in os.environ.items()
            if not name.startswith("GIT_")
        }
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            shutil.copyfile(repo / ".gitignore", fixture / ".gitignore")
            subprocess.run(
                ["git", "init", "-q", "--template=", directory],
                check=True,
                env=environment,
            )
            for path, ignored in paths.items():
                with self.subTest(path=path):
                    result = subprocess.run(
                        [
                            "git",
                            "-c",
                            "core.excludesFile=/dev/null",
                            "check-ignore",
                            "--no-index",
                            "-q",
                            path,
                        ],
                        cwd=fixture,
                        check=False,
                        env=environment,
                    )
                    self.assertEqual(result.returncode, 0 if ignored else 1)

    def test_documented_budget_command_matches_workflow(self):
        repo = Path(__file__).resolve().parents[2]
        command = 'python3 ci/fuzz/run.py "$FUZZ_SECS" --runner-class "$RUNNER_ENVIRONMENT" --check-budget'
        documented = (repo / "ci/fuzz/README.md").read_text(encoding="utf-8")
        self.assertIn(f"`{command}`", " ".join(documented.split()))

    def test_replay_and_merge_timeout_continues_later_targets(self):
        for phase in ("replay", "merge"):
            with self.subTest(phase=phase):
                error = subprocess.TimeoutExpired(
                    phase, 60 if phase == "replay" else 600
                )

                def execute(args, phase=phase, error=error, **kwargs):
                    if "-merge=1" in args:
                        self.assertEqual(kwargs.get("timeout"), 600)
                        if phase == "merge" and Path(args[0]).name == "fuzz_accept":
                            raise error
                    elif args[-1].endswith(".bin") and phase == "replay":
                        self.assertEqual(kwargs.get("timeout"), 60)
                        if Path(args[0]).name == "fuzz_accept":
                            raise error

                with (
                    mock.patch.object(
                        fuzz.subprocess, "run", side_effect=execute
                    ) as run,
                    self.assertRaises(subprocess.TimeoutExpired) as raised,
                ):
                    fuzz.run(self.root, "120", True)
                self.assertIs(raised.exception, error)
                self.assertEqual(run.call_count, 3 if phase == "replay" else 9)
                self.assertEqual(Path(run.call_args.args[0][0]).name, "fuzz_statuses")
                self.assertEqual(list(self.root.glob(".corpus*-*")), [])

    def test_timeout_cli_reports_failure(self):
        with (
            mock.patch.object(
                fuzz, "run", side_effect=subprocess.TimeoutExpired("replay", 60)
            ),
            mock.patch.object(sys, "argv", ["run.py", "120"]),
            self.assertRaises(SystemExit) as raised,
        ):
            fuzz.main()
        self.assertEqual(raised.exception.code, 1)

    def test_all_targets_replay_full_duration_dictionary_and_merge(self):
        with mock.patch.object(fuzz.subprocess, "run") as run:
            fuzz.run(self.root, "3600", True)
        calls = [call.args[0] for call in run.call_args_list]
        self.assertEqual(len(calls), 9)
        for name in ("snapshot", "statuses", "accept"):
            self.assertTrue(
                any(
                    args[0].endswith(f"fuzz_{name}") and "-max_total_time=3600" in args
                    for args in calls
                )
            )
            self.assertTrue(
                any(
                    args[0].endswith(f"fuzz_{name}")
                    and args[-1].endswith(f"{name}-boundary.bin")
                    for args in calls
                )
            )
            self.assertTrue(
                any(
                    args[0].endswith(f"fuzz_{name}") and "-merge=1" in args
                    for args in calls
                )
            )
        status = next(
            args
            for args in calls
            if "-max_total_time=3600" in args and args[0].endswith("statuses")
        )
        self.assertIn(f"-dict={self.root}/fuzz.dict", status)
        self.assertTrue(all(call.kwargs["check"] for call in run.call_args_list))

    def test_minimization_replaces_stale_output_from_empty_unique_workspace(self):
        corpora = ("corpus", "corpus_accept", "corpus_statuses")
        for name in corpora:
            (self.root / name / "input.bin").write_bytes(b"input")
            minimized = self.root / "minimized" / name
            (minimized / "nested").mkdir(parents=True)
            (minimized / "nested/stale.bin").write_bytes(b"stale")
        expected_paths = set(self.root.iterdir())
        destinations = []
        for payload in (b"first", b"second"):

            def execute(args, *, check, cwd, payload=payload, **_kwargs):
                self.assertTrue(check)
                self.assertEqual(cwd, self.root)
                if "-merge=1" in args:
                    pending, corpus = map(Path, args[2:4])
                    self.assertEqual(list(pending.iterdir()), [])
                    self.assertEqual(pending.parent.parent, self.root)
                    self.assertNotEqual(pending, self.root / "minimized" / corpus.name)
                    self.assertEqual((corpus / "input.bin").read_bytes(), b"input")
                    destinations.append(pending)
                    (pending / "fresh.bin").write_bytes(payload)
                    control = Path(
                        next(
                            a.split("=", 1)[1]
                            for a in args
                            if a.startswith("-merge_control_file=")
                        )
                    )
                    control.write_text(
                        f"1\n0\n{corpus / 'input.bin'}\nSTARTED 0 5\nFT 0\n"
                    )

            with mock.patch.object(fuzz.subprocess, "run", side_effect=execute) as run:
                fuzz.run(self.root, "120", True)
            self.assertEqual(run.call_count, 9)
            for name in corpora:
                minimized = self.root / "minimized" / name
                self.assertEqual(list(minimized.iterdir()), [minimized / "fresh.bin"])
                self.assertEqual((minimized / "fresh.bin").read_bytes(), payload)
            self.assertEqual(set(self.root.iterdir()), expected_paths)
        self.assertEqual(len(set(destinations)), 6)

    def test_minimization_can_publish_empty_output_without_previous_corpus(self):
        expected_paths = set(self.root.iterdir())
        with mock.patch.object(fuzz.subprocess, "run"):
            fuzz.run(self.root, "120", True)
        for name in ("corpus", "corpus_accept", "corpus_statuses"):
            minimized = self.root / "minimized" / name
            expected_paths.add(self.root / "minimized")
            self.assertTrue(minimized.is_dir())
            self.assertEqual(list(minimized.iterdir()), [])
        self.assertEqual(set(self.root.iterdir()), expected_paths)

    def test_minimization_failure_preserves_previous_corpus_and_continues(self):
        minimized = self.root / "minimized/corpus_accept"
        minimized.mkdir(parents=True)
        (minimized / "previous.bin").write_bytes(b"previous")
        for error in (
            subprocess.CalledProcessError(17, "merge"),
            OSError("merge could not start"),
        ):
            with self.subTest(error=type(error).__name__):

                def execute(args, error=error, **_kwargs):
                    if "-merge=1" in args:
                        pending = Path(args[2])
                        self.assertEqual(list(pending.iterdir()), [])
                        (pending / "partial.bin").write_bytes(b"partial")
                        if Path(args[0]).name == "fuzz_accept":
                            self.assertEqual(
                                (minimized / "previous.bin").read_bytes(), b"previous"
                            )
                            raise error

                with (
                    mock.patch.object(
                        fuzz.subprocess, "run", side_effect=execute
                    ) as run,
                    self.assertRaises(type(error)) as raised,
                ):
                    fuzz.run(self.root, "120", True)
                self.assertIs(raised.exception, error)
                self.assertEqual(run.call_count, 9)
                self.assertEqual(
                    list(minimized.iterdir()), [minimized / "previous.bin"]
                )
                self.assertEqual((minimized / "previous.bin").read_bytes(), b"previous")
                self.assertEqual(list(self.root.glob(".corpus*-*")), [])
                for name in ("corpus", "corpus_statuses"):
                    self.assertTrue(
                        (self.root / "minimized" / name / "partial.bin").is_file()
                    )

    def test_minimization_preparation_failure_preserves_previous_corpus(self):
        minimized = self.root / "minimized/corpus_accept"
        minimized.mkdir(parents=True)
        (minimized / "previous.bin").write_bytes(b"previous")
        expected_paths = set(self.root.iterdir())
        with (
            mock.patch.object(fuzz.subprocess, "run") as run,
            mock.patch.object(
                fuzz.tempfile,
                "mkdtemp",
                side_effect=PermissionError("workspace denied"),
            ),
            self.assertRaisesRegex(PermissionError, "workspace denied"),
        ):
            fuzz.run(self.root, "120", True)
        self.assertEqual(run.call_count, 6)
        self.assertEqual((minimized / "previous.bin").read_bytes(), b"previous")
        self.assertEqual(set(self.root.iterdir()), expected_paths)

    def test_minimization_publication_failure_restores_previous_corpus(self):
        minimized = self.root / "minimized/corpus_accept"
        original_rename = Path.rename
        for previous, stage in (
            (True, "backup"),
            (True, "publish"),
            (False, "publish"),
        ):
            with self.subTest(previous=previous, stage=stage):
                if previous:
                    minimized.mkdir(parents=True, exist_ok=True)
                    (minimized / "previous.bin").write_bytes(b"previous")
                else:
                    shutil.rmtree(minimized)
                error = PermissionError(f"{stage} denied")

                def rename(path, destination, stage=stage, error=error):
                    if (stage == "backup" and path == minimized) or (
                        stage == "publish"
                        and path.name == "new"
                        and destination == minimized
                    ):
                        raise error
                    return original_rename(path, destination)

                with (
                    mock.patch.object(fuzz.subprocess, "run") as run,
                    mock.patch.object(Path, "rename", new=rename),
                    self.assertRaisesRegex(
                        PermissionError, f"{stage} denied"
                    ) as raised,
                ):
                    fuzz.run(self.root, "120", True)
                self.assertIs(raised.exception, error)
                self.assertEqual(run.call_count, 9)
                self.assertEqual(minimized.exists(), previous)
                if previous:
                    self.assertEqual(
                        (minimized / "previous.bin").read_bytes(), b"previous"
                    )
                self.assertEqual(list(self.root.glob(".corpus*-*")), [])

    def test_minimization_failed_rollback_retains_recoverable_previous_output(self):
        minimized = self.root / "minimized/corpus_accept"
        minimized.mkdir(parents=True)
        (minimized / "previous.bin").write_bytes(b"previous")
        original_rename = Path.rename

        def rename(path, destination):
            if destination == minimized:
                raise PermissionError("publication and rollback denied")
            return original_rename(path, destination)

        with (
            mock.patch.object(fuzz.subprocess, "run") as run,
            mock.patch.object(Path, "rename", new=rename),
            self.assertRaisesRegex(PermissionError, "publication and rollback denied"),
        ):
            fuzz.run(self.root, "120", True)
        self.assertEqual(run.call_count, 9)
        workspaces = list(self.root.glob(".corpus*-*"))
        self.assertEqual(len(workspaces), 1)
        self.assertEqual(
            (workspaces[0] / "previous/previous.bin").read_bytes(), b"previous"
        )

    def test_minimization_cleanup_failure_keeps_successful_output_and_propagates(self):
        minimized = self.root / "minimized/corpus_accept"
        minimized.mkdir(parents=True)
        (minimized / "previous.bin").write_bytes(b"previous")
        original_rmtree = shutil.rmtree

        def execute(args, **_kwargs):
            if "-merge=1" in args:
                (Path(args[2]) / "fresh.bin").write_bytes(b"fresh")

        def cleanup(path, *args, **kwargs):
            if Path(path).name.startswith(".corpus_accept-"):
                raise PermissionError("workspace cleanup denied")
            return original_rmtree(path, *args, **kwargs)

        with (
            mock.patch.object(fuzz.subprocess, "run", side_effect=execute) as run,
            mock.patch.object(fuzz.shutil, "rmtree", side_effect=cleanup),
            self.assertRaisesRegex(PermissionError, "workspace cleanup denied"),
        ):
            fuzz.run(self.root, "120", True)
        self.assertEqual(run.call_count, 9)
        self.assertEqual((minimized / "fresh.bin").read_bytes(), b"fresh")
        self.assertEqual(list(minimized.iterdir()), [minimized / "fresh.bin"])
        workspaces = list(self.root.glob(".corpus*-*"))
        self.assertEqual(len(workspaces), 1)
        self.assertEqual(
            (workspaces[0] / "previous/previous.bin").read_bytes(), b"previous"
        )

    def test_regression_duration_and_no_merge(self):
        with mock.patch.object(fuzz.subprocess, "run") as run:
            fuzz.run(self.root, "120")
        self.assertEqual(len(run.call_args_list), 6)
        self.assertEqual(
            sum("-max_total_time=120" in call.args[0] for call in run.call_args_list), 3
        )

    def test_regression_enumeration_errors_reject_before_campaigns(self):
        directory = self.root / "regressions"
        original = Path.iterdir

        def denied(path):
            if path == directory:
                raise PermissionError("unreadable regression directory")
            return original(path)

        for caller in ("admission", "replay"):
            with (
                self.subTest(caller=caller),
                mock.patch.object(Path, "iterdir", denied),
                mock.patch.object(fuzz.subprocess, "run") as run,
            ):
                with self.assertRaisesRegex(PermissionError, "unreadable regression"):
                    if caller == "admission":
                        fuzz.check_budget(self.root, "120")
                    else:
                        with mock.patch.object(fuzz, "check_budget"):
                            fuzz.run(self.root, "120")
                run.assert_not_called()

        shutil.rmtree(directory)
        directory.touch()
        for caller in ("admission", "replay"):
            with (
                self.subTest(caller=caller),
                mock.patch.object(fuzz.subprocess, "run") as run,
            ):
                with self.assertRaises(NotADirectoryError):
                    if caller == "admission":
                        fuzz.check_budget(self.root, "120")
                    else:
                        with mock.patch.object(fuzz, "check_budget"):
                            fuzz.run(self.root, "120")
                run.assert_not_called()

    def test_regression_missing_empty_and_fixture_count_and_replay(self):
        directory = self.root / "regressions"
        shutil.rmtree(directory)
        for state in ("missing", "empty"):
            if state == "empty":
                directory.mkdir()
            with (
                self.subTest(state=state),
                mock.patch.object(fuzz.subprocess, "run") as run,
            ):
                fuzz.check_budget(self.root, "5160")
                fuzz.run(self.root, "120")
                self.assertEqual(run.call_count, 3)

        (directory / "snapshot-boundary.bin").touch()
        (directory / "unknown.txt").touch()
        with self.assertRaisesRegex(ValueError, "total job budget"):
            fuzz.check_budget(self.root, "5160")
        with mock.patch.object(fuzz.subprocess, "run") as run:
            fuzz.run(self.root, "120")
        self.assertEqual(run.call_count, 4)
        self.assertEqual(
            Path(run.call_args_list[0].args[0][1]).name, "snapshot-boundary.bin"
        )
        (directory / "unknown-boundary.bin").touch()
        with mock.patch.object(fuzz.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "regression has no target"):
                fuzz.run(self.root, "120")
            run.assert_not_called()

    def test_regression_routing_rejects_overlapping_registered_names(self):
        for name in ("header", "header-list"):
            (self.root / f"fuzz_{name}.c").touch()
            (self.root / f"fuzz_{name}").touch()
            (self.root / f"corpus_{name}").mkdir()
        (self.root / "regressions/header-list-boundary.bin").touch()
        with mock.patch.object(fuzz.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "ambiguous regression target"):
                fuzz.run(self.root, "120")
            run.assert_not_called()

    def test_invalid_regression_names_fail_before_any_execution(self):
        for name in ("header", "header-list", "header-list-long"):
            (self.root / f"fuzz_{name}.c").touch()
            (self.root / f"fuzz_{name}").touch()
            (self.root / f"corpus_{name}").mkdir()
        for filename in (
            "unknown-boundary.bin",
            "zzz-unknown-boundary.bin",
            "header.bin",
            "header-list.bin",
            "header-list-long.bin",
            "headerboundary.bin",
            "headerly-boundary.bin",
            "snapshot.bin",
            "snapshotboundary.bin",
            "snapshot-.bin",
            "header-list-.bin",
            "header-list-long-.bin",
        ):
            with self.subTest(filename=filename):
                fixture = self.root / "regressions" / filename
                fixture.touch()
                try:
                    with (
                        mock.patch.object(fuzz.subprocess, "run") as run,
                        self.assertRaisesRegex(ValueError, "regression has no target"),
                    ):
                        fuzz.run(self.root, "120")
                    run.assert_not_called()
                finally:
                    fixture.unlink()

    def test_regression_directory_fails_before_any_execution(self):
        fixture = self.root / "regressions" / "snapshot-extra.bin"
        fixture.mkdir()
        with (
            mock.patch.object(fuzz.subprocess, "run") as run,
            self.assertRaisesRegex(ValueError, "regression is not a file"),
        ):
            fuzz.run(self.root, "120")
        run.assert_not_called()

    def test_duration_boundaries_and_errors(self):
        for value in ("1", "3600", "86400", "00001"):
            self.assertEqual(fuzz.duration(value), value)
        for value in (
            "",
            "0",
            "86401",
            "999999999999999999999999",
            "-1",
            "1.5",
            "1\nPATH=x",
            "1\n",
            "１",
        ):
            with (
                self.subTest(value=value),
                self.assertRaises(argparse.ArgumentTypeError),
            ):
                fuzz.duration(value)

    def test_missing_binary_corpus_unknown_regression_empty_targets(self):
        binary = self.root / "fuzz_accept"
        binary.unlink()
        with self.assertRaisesRegex(ValueError, "missing fuzz binary or corpus"):
            fuzz.targets(self.root)
        binary.touch()
        (self.root / "corpus_accept").rmdir()
        with self.assertRaisesRegex(ValueError, "missing fuzz binary or corpus"):
            fuzz.targets(self.root)
        (self.root / "corpus_accept").mkdir()
        (self.root / "regressions/unknown-crash.bin").touch()
        with (
            self.assertRaisesRegex(ValueError, "regression has no target"),
            mock.patch.object(fuzz.subprocess, "run") as run,
        ):
            fuzz.run(self.root, "120")
        run.assert_not_called()
        for source in self.root.glob("fuzz_*.c"):
            source.unlink()
        with self.assertRaisesRegex(ValueError, "no fuzz targets"):
            fuzz.targets(self.root)

    def test_main_cli_and_replay_all_before_failing(self):
        with (
            mock.patch.object(fuzz, "__file__", str(self.root / "run.py")),
            mock.patch.object(sys, "argv", ["run.py", "120", "--merge"]),
            mock.patch.object(fuzz.subprocess, "run") as run,
        ):
            fuzz.main()
            self.assertEqual(len(run.call_args_list), 9)
        with mock.patch.object(
            fuzz.subprocess,
            "run",
            side_effect=[
                subprocess.CalledProcessError(7, "first"),
                None,
                None,
                None,
                None,
                None,
            ],
        ) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                fuzz.run(self.root, "120")
            self.assertEqual(run.call_count, 3)
        with (
            mock.patch.object(fuzz, "__file__", str(self.root / "run.py")),
            mock.patch.object(sys, "argv", ["run.py", "120"]),
            self.assertRaises(SystemExit) as exit_,
        ):
            fuzz.main()
        self.assertEqual(exit_.exception.code, 1)
        with (
            mock.patch.object(sys, "argv", ["run.py", "0"]),
            self.assertRaises(SystemExit) as exit_,
        ):
            fuzz.main()
        self.assertEqual(exit_.exception.code, 2)

    def test_all_campaigns_attempted_after_crash(self):
        with (
            mock.patch.object(
                fuzz.subprocess,
                "run",
                side_effect=[
                    None,
                    None,
                    None,
                    subprocess.CalledProcessError(7, "first-campaign"),
                    None,
                    None,
                ],
            ) as run,
            self.assertRaises(subprocess.CalledProcessError),
        ):
            fuzz.run(self.root, "120")
        self.assertEqual(run.call_count, 6)

    def test_cli_entry(self):
        with (
            mock.patch.object(sys, "argv", ["run.py", "0"]),
            self.assertRaises(SystemExit) as exit_,
        ):
            runpy.run_path(str(Path(fuzz.__file__)), run_name="__main__")
        self.assertEqual(exit_.exception.code, 2)

    def test_validation_installs_bounded_asan_probe_toolchain(self):
        repo = Path(__file__).resolve().parents[2]
        workflow = yaml.safe_load(
            (repo / ".github/workflows/build-test.yml").read_text()
        )
        steps = workflow["jobs"]["validation"]["steps"]
        install_index = next(
            index
            for index, step in enumerate(steps)
            if step["name"] == "Install validation tools"
        )
        validate_index = next(
            index
            for index, step in enumerate(steps)
            if step["name"] == "Validate scripts and source"
        )
        self.assertLess(install_index, validate_index)
        validate = steps[validate_index]["run"]
        invocation = "python3 ci/tools/test_ci_fuzz.py"
        self.assertIn(invocation, validate)

        def assert_toolchain_packages(document):
            steps = document["jobs"]["validation"]["steps"]
            install_step = next(
                step for step in steps if step["name"] == "Install validation tools"
            )
            self.assertNotIn(
                "if", install_step, "toolchain install must be unconditional"
            )
            install = install_step["run"]
            packages = []
            previous = ";"
            required_chain = False
            for line in install.replace("\\\n", " ").splitlines():
                lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|")
                lexer.whitespace_split = True
                for separator, words in groupby(
                    lexer, lambda word: word in {";", "&&", "||", "|", "&"}
                ):
                    if separator:
                        previous = next(words)
                        continue
                    command = list(words)
                    conditional = previous in {"||", "|", "&"} or (
                        previous == "&&" and not required_chain
                    )
                    previous = ";"
                    if command[:1] == ["sudo"]:
                        command = command[1:]
                    required_chain = (
                        not conditional
                        and len(command) >= 2
                        and command[0] in {"apt", "apt-get"}
                        and command[1] in {"install", "update"}
                    )
                    if (
                        required_chain
                        and len(command) >= 2
                        and command[0] in {"apt", "apt-get"}
                        and command[1] == "install"
                        # Only real installs count, regardless of a runner's
                        # pre-existing toolchain satisfying the later probe.
                        and all(
                            word
                            in {
                                "-y",
                                "--yes",
                                "--assume-yes",
                                "--no-install-recommends",
                                "--no-install-suggests",
                                "-q",
                                "-qq",
                            }
                            or not word.startswith("-")
                            for word in command[2:]
                        )
                    ):
                        packages.extend(
                            word for word in command[2:] if not word.startswith("-")
                        )
            for package in ("clang", "libclang-rt-dev"):
                self.assertIn(package, packages)

        split = yaml.safe_load(yaml.safe_dump(workflow))
        split_step = next(
            step
            for step in split["jobs"]["validation"]["steps"]
            if step["name"] == "Install validation tools"
        )
        for script in (
            "sudo apt-get install -y clang\nsudo apt-get install -y libclang-rt-dev\n",
            "sudo apt-get install -y clang && sudo apt-get install -y libclang-rt-dev",
            "sudo apt-get update; sudo apt install -y clang libclang-rt-dev",
            "sudo apt install --yes --no-install-recommends clang libclang-rt-dev",
            "sudo apt install -y clang libclang-rt-dev || echo failed",
        ):
            with self.subTest(script=script):
                split_step["run"] = script
                assert_toolchain_packages(split)
        for script in (
            "sudo apt-get install --simulate clang libclang-rt-dev",
            "sudo apt-get install --download-only clang libclang-rt-dev",
            "sudo apt install -s clang libclang-rt-dev",
            "sudo apt-get install -dy clang libclang-rt-dev",
            "sudo apt-get install -o APT::Get::Simulate=true clang libclang-rt-dev",
            "sudo apt-get install -y clang; false && sudo apt-get install -y libclang-rt-dev",
            "false && sudo apt-get install -y clang libclang-rt-dev",
            "sudo apt-get install -y clang || sudo apt-get install -y libclang-rt-dev",
            "sudo apt-get install -y clang ||\nsudo apt-get install -y libclang-rt-dev",
        ):
            split_step["run"] = script
            with self.subTest(fallback=script), self.assertRaises(AssertionError):
                assert_toolchain_packages(split)
        assert_toolchain_packages(workflow)
        disabled = yaml.safe_load(yaml.safe_dump(workflow))
        next(
            step
            for step in disabled["jobs"]["validation"]["steps"]
            if step["name"] == "Install validation tools"
        )["if"] = "${{ false }}"
        with self.assertRaisesRegex(AssertionError, "must be unconditional"):
            assert_toolchain_packages(disabled)
        continued = yaml.safe_load(yaml.safe_dump(workflow))
        install_step = next(
            step
            for step in continued["jobs"]["validation"]["steps"]
            if step["name"] == "Install validation tools"
        )
        install_step["run"] = (
            install_step["run"]
            .replace(" clang", " \\\n  clang", 1)
            .replace(" libclang-rt-dev", " \\\n  libclang-rt-dev", 1)
        )
        assert_toolchain_packages(continued)
        commented = yaml.safe_load(yaml.safe_dump(workflow))
        for step in commented["jobs"]["validation"]["steps"]:
            if step["name"] == "Install validation tools":
                step["run"] = "sudo apt-get install -y clang # libclang-rt-dev"
        with self.assertRaises(AssertionError):
            assert_toolchain_packages(commented)
        for missing_package in ("clang", "libclang-rt-dev"):
            fixture = yaml.safe_load(yaml.safe_dump(workflow))
            install_step = next(
                step
                for step in fixture["jobs"]["validation"]["steps"]
                if step["name"] == "Install validation tools"
            )
            install_step["run"] = install_step["run"].replace(f" {missing_package}", "")
            with (
                self.subTest(missing_package=missing_package),
                self.assertRaises(AssertionError),
            ):
                assert_toolchain_packages(fixture)

    def test_validation_runs_namespace_controls(self):
        repo = Path(__file__).resolve().parents[2]
        workflow = yaml.safe_load(
            (repo / ".github/workflows/build-test.yml").read_text()
        )
        validate = next(
            step["run"]
            for step in workflow["jobs"]["validation"]["steps"]
            if step["name"] == "Validate scripts and source"
        )
        self.assertIn(
            "python3 -m unittest ci.tools.test_fuzz_namespace", validate.splitlines()
        )

    def test_workflow_duration_selection(self):
        repo = Path(__file__).resolve().parents[2]
        doc = yaml.safe_load((repo / ".github/workflows/ci-deep.yml").read_text())
        command = next(
            step["run"]
            for step in doc["jobs"]["fuzz"]["steps"]
            if step["name"] == "Select fuzz duration"
        )
        for value, expected in [
            ("1", 0),
            ("86400", 0),
            ("00001", 0),
            ("0", 1),
            ("86401", 1),
            ("", 1),
            ("9" * 26, 1),
            ("1\nPATH=x", 1),
        ]:
            output = self.root / "github-env"
            output.write_text("")
            env = dict(
                os.environ,
                EVENT_NAME="workflow_dispatch",
                FUZZ_SECONDS_INPUT=value,
                GITHUB_ENV=str(output),
            )
            result = subprocess.run(
                ["bash", "-c", command],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertEqual(
                output.read_text(), f"FUZZ_SECS={value}\n" if expected == 0 else ""
            )
            if expected:
                self.assertIn("::error::", result.stdout)
        result = subprocess.run(
            ["bash", "-c", command],
            env=dict(env, EVENT_NAME="schedule"),
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(output.read_text(), "FUZZ_SECS=3600\n")

    def budget_pair(self):
        (self.root / "fuzz_accept.c").unlink()
        (self.root / "regressions/accept-boundary.bin").unlink()

    def test_runner_class_budget_boundaries_and_invalid_inputs(self):
        self.budget_pair()
        for fixture in (self.root / "regressions").glob("*.bin"):
            fixture.unlink()
        for runner, accepted, rejected in (
            ("github-hosted", "8160", "8161"),
            ("self-hosted", "15360", "15361"),
        ):
            for seconds in ("3600", accepted):
                with self.subTest(runner=runner, seconds=seconds):
                    fuzz.check_budget(self.root, seconds, runner)
            with (
                self.subTest(runner=runner, seconds=rejected),
                mock.patch.object(fuzz.subprocess, "run") as run,
                self.assertRaisesRegex(ValueError, "total job budget"),
            ):
                fuzz.run(self.root, rejected, True, runner_class=runner)
            run.assert_not_called()
        for runner, seconds in (
            ("unknown", "3600"),
            ("GitHub-hosted", "3600"),
            ("", "3600"),
            ("self-hosted", "1\nPATH=x"),
        ):
            with (
                self.subTest(runner=runner, seconds=seconds),
                mock.patch.object(fuzz.subprocess, "run") as run,
                self.assertRaises((ValueError, argparse.ArgumentTypeError)),
            ):
                fuzz.run(self.root, seconds, runner_class=runner)
            run.assert_not_called()

    def test_workflow_runner_class_budget_is_forwarded_before_build(self):
        repo = Path(__file__).resolve().parents[2]
        doc = yaml.safe_load((repo / ".github/workflows/ci-deep.yml").read_text())
        steps = doc["jobs"]["fuzz"]["steps"]
        command = next(
            s["run"] for s in steps if s["name"] == "Check total fuzz job budget"
        )
        for name in (
            "Check total fuzz job budget",
            "Fuzz regression (120s/target)",
            "Fuzz each target",
        ):
            step = next(s for s in steps if s["name"] == name)
            self.assertIn('--runner-class "$RUNNER_ENVIRONMENT"', step["run"])
        fixture = self.root / "ci/fuzz"
        fixture.mkdir(parents=True)
        shutil.copyfile(repo / "ci/fuzz/run.py", fixture / "run.py")
        for name in ("snapshot", "statuses"):
            (fixture / f"fuzz_{name}.c").touch()
        for runner, seconds, expected in (
            ("github-hosted", "3600", 0),
            ("self-hosted", "3600", 0),
            ("github-hosted", "8160", 0),
            ("github-hosted", "8161", 1),
            ("self-hosted", "15360", 0),
            ("self-hosted", "15361", 1),
            ("unknown", "3600", 2),
            ("", "3600", 2),
            ("self-hosted", "1\nPATH=x", 2),
        ):
            with self.subTest(runner=runner, seconds=seconds):
                result = subprocess.run(
                    ["bash", "-c", command],
                    cwd=self.root,
                    env=dict(os.environ, FUZZ_SECS=seconds, RUNNER_ENVIRONMENT=runner),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_runner_class_budget_with_two_regression_fixtures(self):
        self.budget_pair()
        for runner, accepted, rejected in (
            ("github-hosted", "8040", "8041"),
            ("self-hosted", "15240", "15241"),
        ):
            with self.subTest(runner=runner):
                fuzz.check_budget(self.root, accepted, runner)
                with (
                    mock.patch.object(fuzz.subprocess, "run") as run,
                    self.assertRaisesRegex(ValueError, "total job budget"),
                ):
                    fuzz.run(self.root, rejected, True, runner_class=runner)
                run.assert_not_called()

    def test_total_budget_accepts_current_two_target_defaults(self):
        repo = Path(__file__).resolve().parents[2]
        doc = yaml.load(
            (repo / ".github/workflows/ci-deep.yml").read_text(), Loader=yaml.BaseLoader
        )
        seconds = doc["on"]["workflow_dispatch"]["inputs"]["fuzz_seconds"]["default"]
        self.assertEqual(seconds, "3600")
        self.assertEqual(int(doc["jobs"]["fuzz"]["timeout-minutes"]), 600)
        with mock.patch.object(fuzz.subprocess, "run") as run:
            fuzz.check_budget(repo / "ci/fuzz", seconds)
        run.assert_not_called()
        self.budget_pair()
        with mock.patch.object(fuzz.subprocess, "run") as run:
            fuzz.run(self.root, seconds, True)
        self.assertEqual(run.call_count, 6)
        campaigns = [
            call.args[0]
            for call in run.call_args_list
            if "-max_total_time=3600" in call.args[0]
        ]
        self.assertEqual(len(campaigns), 2)

    def test_total_budget_boundary_and_excess_before_any_execution(self):
        self.budget_pair()
        # 3600 setup + 2*(120 regression + 2*60 grace + 600 merge)
        # + 2 passes*2 fixtures*60 replay leaves 30480s for discovery.
        with mock.patch.object(fuzz.subprocess, "run") as run:
            fuzz.run(self.root, "15240", True, "self-hosted")
        self.assertEqual(run.call_count, 6)
        self.assertEqual(
            sum("-max_total_time=15240" in call.args[0] for call in run.call_args_list),
            2,
        )
        for seconds in ("15241", "86400"):
            with (
                self.subTest(seconds=seconds),
                mock.patch.object(fuzz.subprocess, "run") as run,
                self.assertRaisesRegex(
                    ValueError, "total job budget.*2 targets.*15240"
                ),
            ):
                fuzz.run(self.root, seconds, True, "self-hosted")
            run.assert_not_called()

    def test_total_budget_added_discovered_target_changes_admission(self):
        self.budget_pair()
        with mock.patch.object(fuzz.subprocess, "run"):
            fuzz.run(self.root, "15240", True, "self-hosted")
        (self.root / "fuzz_accept.c").touch()
        with (
            mock.patch.object(fuzz.subprocess, "run") as run,
            self.assertRaisesRegex(ValueError, "total job budget.*3 targets.*9880"),
        ):
            fuzz.run(self.root, "15240", True, "self-hosted")
        run.assert_not_called()
        with mock.patch.object(fuzz.subprocess, "run") as run:
            fuzz.run(self.root, "9880", True, "self-hosted")
        self.assertEqual(run.call_count, 8)
        self.assertEqual(
            sum("-max_total_time=9880" in call.args[0] for call in run.call_args_list),
            3,
        )

    def test_total_budget_counts_both_fixture_replay_passes(self):
        self.budget_pair()
        (self.root / "regressions/snapshot-extra.bin").touch()
        with (
            mock.patch.object(fuzz.subprocess, "run") as run,
            self.assertRaisesRegex(ValueError, "total job budget.*15180"),
        ):
            fuzz.run(self.root, "15240", True, runner_class="self-hosted")
        run.assert_not_called()
        with mock.patch.object(fuzz.subprocess, "run") as run:
            fuzz.run(self.root, "15180", True, runner_class="self-hosted")
        self.assertEqual(run.call_count, 7)

    def test_total_budget_check_cli_without_binaries_and_errors(self):
        self.budget_pair()
        for binary in self.root.glob("fuzz_*"):
            if binary.suffix != ".c":
                binary.unlink()
        for seconds, expected in (("3600", None), ("15240", None), ("15241", 1)):
            with (
                self.subTest(seconds=seconds),
                mock.patch.object(fuzz, "__file__", str(self.root / "run.py")),
                mock.patch.object(
                    sys,
                    "argv",
                    [
                        "run.py",
                        seconds,
                        "--runner-class",
                        "self-hosted",
                        "--check-budget",
                    ],
                ),
                mock.patch.object(fuzz.subprocess, "run") as run,
            ):
                if expected is None:
                    fuzz.main()
                else:
                    with self.assertRaises(SystemExit) as raised:
                        fuzz.main()
                    self.assertEqual(raised.exception.code, expected)
                run.assert_not_called()
        for source in self.root.glob("fuzz_*.c"):
            source.unlink()
        with self.assertRaisesRegex(ValueError, "no fuzz targets"):
            fuzz.check_budget(self.root, "3600")

    def test_workflow_total_budget_preflight_before_build(self):
        repo = Path(__file__).resolve().parents[2]
        doc = yaml.safe_load((repo / ".github/workflows/ci-deep.yml").read_text())
        steps = doc["jobs"]["fuzz"]["steps"]
        names = [step["name"] for step in steps]
        preflight = names.index("Check total fuzz job budget")
        for phase in (
            "Build fuzz targets",
            "Fuzz regression (120s/target)",
            "Fuzz each target",
        ):
            self.assertLess(preflight, names.index(phase))
        command = steps[preflight]["run"]
        self.assertIn("--check-budget", command)
        self.assertIn('"$FUZZ_SECS"', command)
        fixture_root = self.root / "ci/fuzz"
        (fixture_root / "regressions").mkdir(parents=True)
        shutil.copyfile(repo / "ci/fuzz/run.py", fixture_root / "run.py")
        for name in ("snapshot", "statuses"):
            (fixture_root / f"fuzz_{name}.c").touch()
            (fixture_root / f"regressions/{name}-boundary.bin").touch()
        for seconds, expected in (("3600", 0), ("15240", 0), ("15241", 1)):
            result = subprocess.run(
                ["bash", "-c", command],
                cwd=self.root,
                env=dict(
                    os.environ, FUZZ_SECS=seconds, RUNNER_ENVIRONMENT="self-hosted"
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, expected, result.stderr)
            if expected:
                self.assertIn("total job budget", result.stderr)

    def test_build_discovery_flags_and_missing_compiler(self):
        repo = Path(__file__).resolve().parents[2]
        build = self.root / "build.sh"
        shutil.copyfile(repo / "ci/fuzz/build.sh", build)
        nginx = self.root / "nginx"
        (nginx / "objs").mkdir(parents=True)
        (nginx / "objs/ngx_auto_config.h").touch()
        compiler = self.root / "compiler"
        log = self.root / "compiler.log"
        compiler.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$COMPILER_LOG"\n')
        compiler.chmod(0o700)
        env = dict(
            os.environ, NGX_SRC=str(nginx), CC=str(compiler), COMPILER_LOG=str(log)
        )
        for name in ("CFLAGS", "LIB_FUZZING_ENGINE"):
            env.pop(name, None)
        (self.root / "fuzz_headers.v2.c").touch()
        result = subprocess.run(
            ["bash", str(build), str(self.root)],
            env=env,
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        commands = log.read_text().splitlines()
        self.assertEqual(len(commands), 4)
        for name in ("snapshot", "statuses", "accept", "headers.v2"):
            self.assertTrue(any(f"fuzz_{name}.c" in command for command in commands))
        for command in commands:
            self.assertIn("-fsanitize=address,undefined", command)
            self.assertIn("-fno-sanitize-recover=undefined", command)
            self.assertIn("-fsanitize=fuzzer", command)
        for suffix in ("dict", "h", "c"):
            reserved = self.root / f"fuzz_reserved.{suffix}.c"
            reserved.touch()
            result = subprocess.run(
                ["bash", str(build), str(self.root)],
                env=env,
                capture_output=True,
                check=False,
                text=True,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("reserved source extension", result.stderr)
            self.assertEqual(len(log.read_text().splitlines()), 4)
            reserved.unlink()
        env["CC"] = str(self.root / "absent-compiler")
        result = subprocess.run(
            ["bash", str(build), str(self.root)],
            env=env,
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertEqual(result.returncode, 127)
        self.assertIn("absent-compiler", result.stderr)

    def test_missing_tool_and_crash_fail_visibly(self):
        # Real non-executable/missing-tool failure, without running a fuzzer.
        with self.assertRaises(PermissionError):
            fuzz.run(self.root, "120")
        with (
            mock.patch.object(
                fuzz.subprocess,
                "run",
                side_effect=subprocess.CalledProcessError(77, "fuzzer"),
            ),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            fuzz.run(self.root, "120")


def merge_timeout_snapshot(process, *, proc_root=Path("/proc")):
    """Best-effort, non-atomic Linux snapshot; never read argv or environment."""
    snapshot = {
        "pid": process.pid,
        "poll": process.returncode,
        # run_merge starts a new session, so both IDs equal the original PID,
        # even after that parent exits and leaves descendants holding pipes.
        "owned_pgrp": process.pid,
        "pipes": {},
        "processes": [],
    }
    # Observation must leave an exited leader waitable, reserving its PID
    # through run_merge's first group signal. Only the caller may reap it.
    if snapshot["poll"] is None:
        try:
            status = os.waitid(
                os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
            )
            if status is not None:
                snapshot["poll"] = (
                    status.si_status
                    if status.si_code == os.CLD_EXITED
                    else -status.si_status
                )
        except (AttributeError, OSError):
            snapshot["poll"] = "unavailable"
    for name in ("stdout", "stderr"):
        stream = getattr(process, name)
        try:
            info = os.fstat(stream.fileno())
            snapshot["pipes"][name] = (
                info.st_ino if stat.S_ISFIFO(info.st_mode) else "not-pipe"
            )
        except (AttributeError, OSError, ValueError):
            snapshot["pipes"][name] = "unavailable"
    if sys.platform != "linux":
        snapshot["scan"] = "unsupported"
        return snapshot

    deadline = time.monotonic() + 0.2
    errors = {"missing": 0, "inaccessible": 0, "other": 0}
    snapshot["detail_limits"] = {"fds": 8, "name": 48, "bytes": 3072}
    detail_remaining = 3072
    budget_expired = False

    def read_small(path, limit):
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("proc field exceeds limit")
        return data

    def unavailable(error):
        if isinstance(error, FileNotFoundError):
            return "missing"
        if isinstance(error, PermissionError):
            return "inaccessible"
        return "truncated" if isinstance(error, ValueError) else "unavailable"

    def executable_identity(directory):
        # Pin the executable inode before reading its safe display name.
        # comm is deliberately ignored, and no full path leaves this scope.
        executable = os.open(directory / "exe", os.O_PATH | os.O_CLOEXEC)
        try:
            info = os.fstat(executable)
            name = os.readlink(f"/proc/self/fd/{executable}").rpartition("/")[2]
            safe = "".join(
                c if c.isascii() and (c.isalnum() or c in ".+_-") else "_"
                for c in name[:48]
            )
            return {
                "name": safe,
                "dev": info.st_dev,
                "ino": info.st_ino,
                "name_truncated": len(name) > 48,
            }
        finally:
            os.close(executable)

    def pipe_endpoint(directory, fd):
        endpoint = {"fd": fd}
        try:
            target = os.readlink(directory / "fd" / str(fd))
            inode = target.removeprefix("pipe:[").removesuffix("]")
            if not (
                len(inode) <= 20
                and inode.isascii()
                and inode.isdecimal()
                and target == f"pipe:[{inode}]"
            ):
                return None
            data = read_small(directory / "fdinfo" / str(fd), 4096)
            flags = next(
                line[6:].strip()
                for line in data.splitlines()
                if line.startswith(b"flags:")
            )
            parsed_flags = int(flags, 8)
            if parsed_flags & os.O_PATH:
                return None
            mode = parsed_flags & os.O_ACCMODE
            if mode not in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR):
                raise ValueError("invalid access mode")
            record_inode = next(
                line[4:].strip()
                for line in data.splitlines()
                if line.startswith(b"ino:")
            )
            if not (
                len(record_inode) <= 20
                and record_inode.isdigit()
                and int(record_inode) <= 18446744073709551615
            ):
                endpoint["state"] = "malformed"
                return endpoint
            # Bind flags to this fdinfo record's inode even when both links
            # match. This remains a best-effort, non-atomic observation.
            if os.readlink(directory / "fd" / str(fd)) != target or int(
                record_inode
            ) != int(inode):
                endpoint["state"] = "raced"
            else:
                endpoint.update(
                    pipe=int(inode),
                    mode={
                        os.O_RDONLY: "read",
                        os.O_WRONLY: "write",
                        os.O_RDWR: "read-write",
                    }[mode],
                )
        except StopIteration:
            endpoint["state"] = "malformed"
        except (OSError, ValueError) as error:
            endpoint["state"] = unavailable(error)
        return endpoint

    def details(directory, fields):
        nonlocal budget_expired
        detail = {
            "identity": "unavailable",
            "exe": "unavailable",
            "fds": [],
            "fd_scan": "identity-unavailable",
        }
        start = fields[19]
        if not start.isdigit() or len(start) > 20:
            detail["identity"] = "truncated"
            return detail
        detail["starttime"] = int(start)
        try:
            detail["exe"] = executable_identity(directory)
        except (OSError, ValueError) as error:
            detail["exe"] = unavailable(error)
        else:
            # Without executable access, do not imply an identified pipe owner.
            # Zombies commonly have no exe or usable descriptors at all.
            detail["fd_scan"] = "complete"
            detail["non_pipe"] = 0
            try:
                with os.scandir(directory / "fd") as entries:
                    for count, entry in enumerate(entries):
                        if time.monotonic() >= deadline:
                            budget_expired = True
                            detail["fd_scan"] = "time-limit"
                            break
                        if count >= 8:
                            detail["fd_scan"] = "fd-limit"
                            break
                        if not entry.name.isascii() or not entry.name.isdecimal():
                            detail["fd_scan"] = "malformed"
                            continue
                        if len(entry.name) > 10 or int(entry.name) > 2147483647:
                            detail["fd_scan"] = "truncated"
                            continue
                        fd = int(entry.name)
                        endpoint = pipe_endpoint(directory, fd)
                        if endpoint is None:
                            detail["non_pipe"] += 1
                        else:
                            detail["fds"].append(endpoint)
            except OSError as error:
                detail["fd_scan"] = unavailable(error)
        try:
            after = read_small(directory / "stat", 4096).rpartition(b")")[2].split()
            if len(after) < 20 or after[19] != fields[19] or after[2:4] != fields[2:4]:
                # Retain the member, but never mix a reused PID's exe/fds with it.
                return {
                    "identity": "raced",
                    "exe": "raced",
                    "fds": [],
                    "fd_scan": "raced",
                }
        except (OSError, ValueError) as error:
            state = unavailable(error)
            return {"identity": state, "exe": state, "fds": [], "fd_scan": state}
        detail["identity"] = "stable"
        return detail

    def record(pid):
        nonlocal detail_remaining
        directory = proc_root / str(pid)
        # Drop comm entirely: process names can contain spaces/parentheses.
        fields = read_small(directory / "stat", 4096).rpartition(b")")[2].split()
        if len(fields) < 20:
            raise ValueError("short proc stat")
        ppid, pgrp, session = map(int, fields[1:4])
        if pgrp != process.pid or session != process.pid:
            return
        member = {
            "pid": pid,
            "ppid": ppid,
            "pgrp": pgrp,
            "state": fields[0].decode("ascii")[:1],
        }
        snapshot["processes"].append(member)
        try:
            wchan = read_small(directory / "wchan", 64).strip()
            member["wchan"] = (
                wchan.decode("ascii")
                if wchan.replace(b"_", b"").isalnum()
                else "unknown"
            )
        except (OSError, ValueError):
            member["wchan"] = "unavailable"
        for fd, name in ((1, "stdout"), (2, "stderr")):
            try:
                target = os.readlink(directory / "fd" / str(fd))
                inode = target.removeprefix("pipe:[").removesuffix("]")
                member[name] = (
                    int(inode)
                    if target == f"pipe:[{inode}]"
                    and inode.isascii()
                    and inode.isdecimal()
                    else "not-pipe"
                )
            except (OSError, ValueError):
                member[name] = "unavailable"

        detail = details(directory, fields)
        size = len(json.dumps(detail, sort_keys=True))
        if size > detail_remaining:
            detail = {
                "identity": "output-limit",
                "exe": "output-limit",
                "fds": [],
                "fd_scan": "output-limit",
            }
        else:
            detail_remaining -= size
        member["detail"] = detail

    def observe(pid):
        try:
            record(pid)
        except FileNotFoundError:
            errors["missing"] += 1
        except PermissionError:
            errors["inaccessible"] += 1
        except (OSError, ValueError):
            errors["other"] += 1

    observe(process.pid)  # The direct child takes priority over the bounded scan.
    snapshot["scan"] = "complete"
    try:
        with os.scandir(proc_root) as entries:
            for count, entry in enumerate(entries):
                if budget_expired or time.monotonic() >= deadline:
                    snapshot["scan"] = "time-limit"
                    break
                if count >= 4096:
                    snapshot["scan"] = "entry-limit"
                    break
                if len(snapshot["processes"]) >= 8:
                    snapshot["scan"] = "group-limit"
                    break
                if entry.name.isascii() and entry.name.isdecimal():
                    pid = int(entry.name)
                    if pid != process.pid:
                        observe(pid)
    except OSError:
        snapshot["scan"] = "error"
        errors["other"] += 1
    snapshot["errors"] = errors
    return snapshot


def sanitizer_merge_execute(original_run, completed, *args, **kwargs):
    kwargs["timeout"] = 30
    original_communicate = subprocess.Popen.communicate
    first_communicate = True

    def communicate(process, *call_args, **call_kwargs):
        nonlocal first_communicate
        first = first_communicate
        first_communicate = False
        try:
            return original_communicate(process, *call_args, **call_kwargs)
        except subprocess.TimeoutExpired as error:
            if first:
                note = "merge pre-termination: <observer-error>"
                # Failed/interrupted diagnostics must preserve the timeout and
                # leave run_merge's termination/reaping path intact.
                with suppress(BaseException):
                    snapshot = merge_timeout_snapshot(process)
                    payload = json.dumps(snapshot, sort_keys=True)
                    suffix = " <truncated>" if len(payload) > 8192 else ""
                    note = "merge pre-termination: " + payload[:8192] + suffix
                error.add_note(note)
            raise

    try:
        with mock.patch.object(subprocess.Popen, "communicate", new=communicate):
            result = original_run(
                *args,
                **kwargs,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
    except subprocess.TimeoutExpired as error:
        limit = 4096

        def bounded(value):
            if value is None:
                return "<absent>"
            suffix = " <truncated>" if len(value) > limit else ""
            return repr(value[:limit]) + suffix

        control = next(
            (
                arg.partition("=")[2]
                for arg in args[0]
                if arg.startswith("-merge_control_file=")
            ),
            None,
        )
        try:
            if control is None:
                control_data = "<absent>"
            else:
                with open(control, "rb") as stream:
                    control_data = bounded(stream.read(limit + 1))
        except FileNotFoundError:
            control_data = "<absent>"
        except OSError as read_error:
            control_data = f"<read-error: {read_error}>"
        error.add_note(
            f"merge timeout stdout: {bounded(error.stdout)}\n"
            f"merge timeout stderr: {bounded(error.stderr)}\n"
            f"merge timeout control: {control_data}"
        )
        raise
    completed.append(result)
    return result


class MergeTimeoutObserverTests(unittest.TestCase):
    def identity_fixture(self, root, pid=123, *, start="7", name="python3.13"):
        directory = root / str(pid)
        (directory / "fd").mkdir(parents=True)
        (directory / "fdinfo").mkdir()
        (directory / "stat").write_bytes(
            f"{pid} (llvm-symbolizer (private comm)) S 1 123 123 ".encode()
            + b"0 " * 15
            + start.encode()
        )
        executable = root / "private-directory" / name
        executable.parent.mkdir(exist_ok=True)
        executable.touch()
        (directory / "exe").symlink_to(executable)
        return directory, executable

    def identity_pipe(self, directory, fd, inode, flags):
        (directory / "fd" / str(fd)).symlink_to(f"pipe:[{inode}]")
        (directory / "fdinfo" / str(fd)).write_text(
            f"flags:\t{flags:o}\nino:\t{inode}\n"
        )

    @unittest.skipUnless(sys.platform == "linux", "Linux executable/fd identity")
    def test_identity_fdinfo_inode_mismatch_is_raced(self):
        process = mock.Mock(pid=123, returncode=0, stdout=None, stderr=None)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory, _ = self.identity_fixture(root)
            self.identity_pipe(directory, 3, 901, os.O_WRONLY)
            (directory / "fdinfo/3").write_bytes(b"flags: 1\nino: 902\n")
            with (
                mock.patch.object(time, "monotonic", return_value=0),
                mock.patch.object(os, "readlink", wraps=os.readlink) as links,
            ):
                result = merge_timeout_snapshot(process, proc_root=root)
            self.assertEqual(
                result["processes"][0]["detail"]["fds"],
                [{"fd": 3, "state": "raced"}],
            )
            self.assertEqual(
                sum(
                    call.args == (directory / "fd/3",) for call in links.call_args_list
                ),
                2,
            )

    @unittest.skipUnless(sys.platform == "linux", "Linux executable/fd identity")
    def test_identity_fdinfo_inode_validation_and_matching_modes(self):
        process = mock.Mock(pid=123, returncode=0, stdout=None, stderr=None)
        cases = (
            ("901", os.O_RDONLY, b"ino: 901\n", {"pipe": 901, "mode": "read"}),
            ("901", os.O_WRONLY, b"ino: 901\n", {"pipe": 901, "mode": "write"}),
            ("901", os.O_RDWR, b"ino: 901\n", {"pipe": 901, "mode": "read-write"}),
            ("0", os.O_RDONLY, b"ino: 0\n", {"pipe": 0, "mode": "read"}),
            (
                "18446744073709551615",
                os.O_RDONLY,
                b"ino: 18446744073709551615\n",
                {"pipe": 18446744073709551615, "mode": "read"},
            ),
            ("901", os.O_RDONLY, b"other: 901\n", {"state": "malformed"}),
            ("901", os.O_RDONLY, b"ino:\n", {"state": "malformed"}),
            ("901", os.O_RDONLY, b"ino: bad\n", {"state": "malformed"}),
            ("901", os.O_RDONLY, b"ino: -901\n", {"state": "malformed"}),
            ("901", os.O_RDONLY, b"ino: +901\n", {"state": "malformed"}),
            ("901", os.O_RDONLY, b"ino: 0x385\n", {"state": "malformed"}),
            ("901", os.O_RDONLY, b"ino: 9\x0001\n", {"state": "malformed"}),
            ("901", os.O_RDONLY, b"ino: \xff\n", {"state": "malformed"}),
            (
                "901",
                os.O_RDONLY,
                b"ino: 18446744073709551616\n",
                {"state": "malformed"},
            ),
            ("901", os.O_RDONLY, b"ino: " + b"1" * 21 + b"\n", {"state": "malformed"}),
        )
        for inode, flags, record, expected in cases:
            with (
                self.subTest(inode=inode, flags=flags, record=record),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary)
                directory, _ = self.identity_fixture(root)
                self.identity_pipe(directory, 3, inode, flags)
                (directory / "fdinfo/3").write_bytes(
                    f"flags: {flags:o}\n".encode() + record
                )
                with mock.patch.object(time, "monotonic", return_value=0):
                    result = merge_timeout_snapshot(process, proc_root=root)
                self.assertEqual(
                    result["processes"][0]["detail"]["fds"],
                    [{"fd": 3, **expected}],
                )

    @unittest.skipUnless(sys.platform == "linux", "Linux executable/fd identity")
    def test_identity_opath_is_omitted_and_access_modes_are_preserved(self):
        process = mock.Mock(pid=123, returncode=0, stdout=None, stderr=None)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory, _ = self.identity_fixture(root)
            cases = (
                (os.O_PATH, None),
                (os.O_PATH | os.O_CLOEXEC, None),
                (os.O_RDONLY, {"fd": 3, "pipe": 901, "mode": "read"}),
                (os.O_WRONLY, {"fd": 4, "pipe": 902, "mode": "write"}),
                (os.O_RDWR, {"fd": 5, "pipe": 903, "mode": "read-write"}),
            )
            for fd, (flags, _) in enumerate(cases, start=3):
                self.identity_pipe(directory, fd, 898 + fd, flags)
            self.identity_pipe(directory, 8, 906, os.O_RDONLY)
            (directory / "fdinfo/8").write_text("other: 1\n")
            self.identity_pipe(directory, 9, 907, os.O_RDONLY)
            (directory / "fdinfo/9").write_text("flags: bad\n")
            (directory / "fd/10").symlink_to("socket:[908]")
            (directory / "fdinfo/10").write_text(f"flags: {os.O_RDONLY:o}\n")
            with mock.patch.object(time, "monotonic", return_value=0):
                result = merge_timeout_snapshot(process, proc_root=root)
            endpoints = sorted(
                result["processes"][0]["detail"]["fds"], key=lambda item: item["fd"]
            )
            self.assertEqual(
                endpoints,
                [
                    {"fd": 5, "pipe": 903, "mode": "read"},
                    {"fd": 6, "pipe": 904, "mode": "write"},
                    {"fd": 7, "pipe": 905, "mode": "read-write"},
                    {"fd": 8, "state": "malformed"},
                    {"fd": 9, "state": "truncated"},
                ],
            )
            self.assertNotIn("path-only", json.dumps(result))

    @unittest.skipUnless(sys.platform == "linux", "Linux executable/fd identity")
    def test_identity_modes_distinguish_internal_edge_from_shared_stderr(self):
        process = mock.Mock(pid=123, returncode=0, stdout=None, stderr=None)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            reporter, executable = self.identity_fixture(root)
            leaf, _ = self.identity_fixture(root, 124)
            for directory in (reporter, leaf):
                self.identity_pipe(directory, 2, 900, os.O_WRONLY)
            self.identity_pipe(reporter, 3, 901, os.O_RDONLY)
            self.identity_pipe(leaf, 4, 901, os.O_WRONLY)
            self.identity_pipe(reporter, 5, 902, os.O_WRONLY)
            self.identity_pipe(leaf, 6, 902, os.O_RDONLY)
            with mock.patch.object(time, "monotonic", return_value=0):
                result = merge_timeout_snapshot(process, proc_root=root)
            members = {
                member["pid"]: member["detail"] for member in result["processes"]
            }
            info = executable.stat()
            self.assertEqual(members[123]["exe"]["name"], "python3.13")
            self.assertEqual(members[123]["exe"]["dev"], info.st_dev)
            self.assertEqual(members[123]["exe"]["ino"], info.st_ino)
            self.assertEqual(members[123]["identity"], "stable")
            self.assertEqual(members[123]["starttime"], 7)
            endpoints = {
                (pid, fd["fd"], fd["pipe"], fd["mode"])
                for pid, detail in members.items()
                for fd in detail["fds"]
            }
            self.assertEqual(
                endpoints,
                {
                    (123, 2, 900, "write"),
                    (124, 2, 900, "write"),
                    (123, 3, 901, "read"),
                    (124, 4, 901, "write"),
                    (123, 5, 902, "write"),
                    (124, 6, 902, "read"),
                },
            )
            self.assertNotIn("llvm-symbolizer", json.dumps(result))
            self.assertNotIn("private", json.dumps(result))

    @staticmethod
    def ready_json_script(ready):
        return (
            f"ready = pathlib.Path({str(ready)!r})\n"
            "pending = ready.with_name(ready.name + '.tmp')\n"
            "pending.write_text(json.dumps(data))\n"
            "pending.replace(ready)\n"
        )

    def test_ready_json_is_absent_during_write_and_complete_on_publication(self):
        for data in ({}, {"leaf": 123, "read_fd": 4}, {"value": '"\nλ'}):
            with (
                self.subTest(data=data),
                tempfile.TemporaryDirectory() as temporary,
            ):
                ready = Path(temporary) / "ready"
                script = ready.parent / "publish.py"
                script.write_text(
                    "import json, pathlib\n" + self.ready_json_script(ready)
                )
                pauses = []

                def assert_unpublished(ready=ready, data=data, pauses=pauses):
                    if ready.exists():
                        try:
                            published = json.loads(ready.read_text())
                        except json.JSONDecodeError as error:
                            self.fail(f"ready exposed incomplete JSON: {error}")
                        self.assertEqual(published, data)
                    self.assertFalse(ready.exists())
                    pauses.append(True)

                def paused_write(path, text, ready=ready, check=assert_unpublished):
                    self.assertEqual(path.parent, ready.parent)
                    with path.open("w") as stream:
                        check()
                        stream.write(text[:1])
                        stream.flush()
                        self.assertEqual(path.read_text(), text[:1])
                        check()
                        stream.write(text[1:])
                    check()
                    return len(text)

                with mock.patch.object(Path, "write_text", paused_write):
                    runpy.run_path(str(script), init_globals={"data": data})
                self.assertEqual(pauses, [True, True, True])
                self.assertEqual(json.loads(ready.read_text()), data)
                self.assertEqual(set(ready.parent.iterdir()), {ready, script})

    def test_ready_json_write_or_rename_failure_does_not_publish(self):
        for operation in ("write_text", "replace"):
            with (
                self.subTest(operation=operation),
                tempfile.TemporaryDirectory() as temporary,
            ):
                ready = Path(temporary) / "ready"
                script = ready.parent / "publish.py"
                script.write_text(
                    "import json, pathlib\n" + self.ready_json_script(ready)
                )
                with (
                    mock.patch.object(
                        Path, operation, side_effect=OSError("publication failed")
                    ),
                    self.assertRaisesRegex(OSError, "publication failed"),
                ):
                    runpy.run_path(str(script), init_globals={"data": {"leaf": 123}})
                self.assertFalse(ready.exists())

    @staticmethod
    def finish_pipe_fixture(process, *, startup_error=None, q_refusal=False):
        def signal_owned_group(sig):
            if process.returncode is not None:
                return False
            try:
                # Verify a waitable child without releasing its PID. This fixture
                # alone waits for it, so the PID stays reserved through signaling.
                os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if (
                    os.getpgid(process.pid) != process.pid
                    or os.getsid(process.pid) != process.pid
                ):
                    return False
                os.killpg(process.pid, sig)
            except (ChildProcessError, ProcessLookupError):
                return False
            return True

        try:
            if startup_error is not None:
                raise startup_error
            if q_refusal:
                output, stderr = MergeTimeoutObserverTests.wait_pipe_fixture_q_ack(
                    process
                )
                try:
                    # The refusal clock begins only after the actual Q read.
                    process.communicate(timeout=5)
                except subprocess.TimeoutExpired as error:
                    error.output = output + (error.output or b"")
                    error.stderr = stderr + (error.stderr or b"")
                    raise
            else:
                process.communicate(b"Q", timeout=5)
        except BaseException as expired:
            try:
                try:
                    if signal_owned_group(signal.SIGTERM):
                        grace_error = None
                        try:
                            deadline = time.monotonic() + 5
                            while (
                                os.waitid(
                                    os.P_PID,
                                    process.pid,
                                    os.WEXITED | os.WNOHANG | os.WNOWAIT,
                                )
                                is None
                            ):
                                if time.monotonic() >= deadline:
                                    break
                                time.sleep(0.01)
                        except BaseException as error:
                            grace_error = error
                            raise
                        finally:
                            # An interruption must not strand pipe-holding
                            # children. Escalate before releasing the group ID.
                            try:
                                signal_owned_group(signal.SIGKILL)
                            except BaseException as escalation_error:
                                if grace_error is not None:
                                    # Re-raising grace changes its context to
                                    # escalation; retain the earlier primary too.
                                    escalation_error.__context__ = (
                                        grace_error.__context__
                                    )
                                    raise grace_error from escalation_error
                                raise
                finally:
                    # Popen.kill checks its child status before signaling. This
                    # also handles a child that moved out of the owned group.
                    if process.returncode is None:
                        process.kill()
                    process.wait(timeout=5)
            except Exception as cleanup_error:
                raise expired from cleanup_error
            raise
        finally:
            # An explicit lifetime avoids Popen.__exit__'s unbounded wait if a
            # final bounded wait itself fails (for example an unkillable child).
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None:
                    stream.close()

    @unittest.skipUnless(sys.platform == "linux", "Linux nonreaping fixture cleanup")
    def test_pipe_fixture_cleanup_bounds_escalation_and_reaping(self):
        for mode in (
            "normal",
            "no-streams",
            "communicate-error",
            "startup-error",
            "term-exit",
            "term-timeout",
            "reaped",
            "not-child",
            "foreign-group",
            "foreign-session",
            "gone",
            "signal-error",
            "wait-error",
        ):
            with self.subTest(mode=mode):
                process = mock.Mock(pid=123, returncode=None)
                expired = (
                    AssertionError("fixture startup failed")
                    if mode == "startup-error"
                    else BrokenPipeError("fixture communication failed")
                    if mode == "communicate-error"
                    else subprocess.TimeoutExpired("pipe fixture", 5)
                )
                if mode == "no-streams":
                    process.stdin = process.stdout = process.stderr = None
                if mode not in ("normal", "no-streams"):
                    process.communicate.side_effect = expired
                if mode == "reaped":
                    process.returncode = 0
                events = []

                def signal_group(
                    pid, sig, *, process=process, events=events, mode=mode
                ):
                    self.assertIsNone(process.returncode, "group signaled after reap")
                    events.append(("signal", pid, sig))
                    if mode == "gone":
                        raise ProcessLookupError
                    if mode == "signal-error":
                        raise PermissionError("group signal denied")

                def wait(*, timeout=None, process=process, events=events, mode=mode):
                    self.assertEqual(timeout, 5, "fixture wait must be bounded")
                    events.append(("wait", timeout))
                    if mode == "wait-error":
                        raise subprocess.TimeoutExpired("final reap", timeout)
                    process.returncode = 0

                process.wait.side_effect = wait
                status = None if mode == "term-timeout" else mock.Mock(si_pid=123)
                with (
                    mock.patch.object(
                        os,
                        "waitid",
                        return_value=status,
                        side_effect=ChildProcessError if mode == "not-child" else None,
                    ) as observe,
                    mock.patch.object(
                        os,
                        "getpgid",
                        return_value=124 if mode == "foreign-group" else 123,
                    ),
                    mock.patch.object(
                        os,
                        "getsid",
                        return_value=124 if mode == "foreign-session" else 123,
                    ),
                    mock.patch.object(os, "killpg", side_effect=signal_group) as kill,
                    mock.patch.object(time, "monotonic", side_effect=[0, 0, 5]),
                    mock.patch.object(time, "sleep") as sleep,
                ):
                    if mode in ("normal", "no-streams"):
                        self.finish_pipe_fixture(process)
                    else:
                        with self.assertRaises(type(expired)) as raised:
                            self.finish_pipe_fixture(
                                process,
                                startup_error=expired
                                if mode == "startup-error"
                                else None,
                            )
                        self.assertIs(raised.exception, expired)
                if mode == "startup-error":
                    process.communicate.assert_not_called()
                else:
                    process.communicate.assert_called_once_with(b"Q", timeout=5)
                if mode in ("normal", "no-streams"):
                    observe.assert_not_called()
                    process.kill.assert_not_called()
                    process.wait.assert_not_called()
                else:
                    process.wait.assert_called_once_with(timeout=5)
                    self.assertEqual(events[-1], ("wait", 5))
                    if mode == "reaped":
                        observe.assert_not_called()
                        process.kill.assert_not_called()
                    else:
                        process.kill.assert_called_once_with()
                if mode in (
                    "communicate-error",
                    "startup-error",
                    "term-exit",
                    "term-timeout",
                    "wait-error",
                ):
                    self.assertEqual(
                        kill.call_args_list,
                        [
                            mock.call(123, signal.SIGTERM),
                            mock.call(123, signal.SIGKILL),
                        ],
                        "fixture timeout must escalate before reaping",
                    )
                    for call in observe.call_args_list:
                        self.assertEqual(
                            call,
                            mock.call(
                                os.P_PID, 123, os.WEXITED | os.WNOHANG | os.WNOWAIT
                            ),
                        )
                elif mode in ("gone", "signal-error"):
                    kill.assert_called_once_with(123, signal.SIGTERM)
                else:
                    kill.assert_not_called()
                self.assertEqual(sleep.call_count, int(mode == "term-timeout"))
                if mode == "signal-error":
                    self.assertIsInstance(raised.exception.__cause__, PermissionError)
                if mode == "wait-error":
                    self.assertEqual(raised.exception.__cause__.cmd, "final reap")
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        stream.close.assert_called_once_with()

    @unittest.skipUnless(sys.platform == "linux", "Linux nonreaping fixture cleanup")
    def test_pipe_fixture_cleanup_escalates_when_grace_is_interrupted(self):
        interruptions = [
            (site, kind)
            for site in ("waitid", "sleep", "deadline-clock", "loop-clock")
            for kind in (TimeoutError, KeyboardInterrupt, SystemExit)
        ] + [("none", None)]
        for site, kind in interruptions:
            for primary_kind in (subprocess.TimeoutExpired, KeyboardInterrupt):
                for escalation_kind in (None, PermissionError, KeyboardInterrupt):
                    with self.subTest(
                        site=site,
                        interrupt=kind,
                        primary=primary_kind,
                        escalation=escalation_kind,
                    ):
                        primary = (
                            subprocess.TimeoutExpired("pipe fixture", 5)
                            if primary_kind is subprocess.TimeoutExpired
                            else primary_kind("primary interruption")
                        )
                        interrupt = kind("grace interruption") if kind else None
                        escalation = (
                            escalation_kind("group escalation failed")
                            if escalation_kind
                            else None
                        )
                        process = mock.Mock(pid=123, returncode=None)
                        process.communicate.side_effect = primary
                        events = []
                        observations = 0
                        ticks = 0

                        def observe(*args, site=site, interrupt=interrupt):
                            nonlocal observations
                            self.assertEqual(
                                args,
                                (os.P_PID, 123, os.WEXITED | os.WNOHANG | os.WNOWAIT),
                            )
                            observations += 1
                            if site == "waitid" and observations == 2:
                                raise interrupt
                            return mock.Mock(si_pid=123) if site == "none" else None

                        def clock(site=site, interrupt=interrupt):
                            nonlocal ticks
                            ticks += 1
                            if (site, ticks) in (
                                ("deadline-clock", 1),
                                ("loop-clock", 2),
                            ):
                                raise interrupt
                            return 0

                        def pause(duration, site=site, interrupt=interrupt):
                            self.assertEqual(duration, 0.01)
                            self.assertEqual(site, "sleep")
                            raise interrupt

                        def signal_group(
                            pid,
                            sig,
                            process=process,
                            events=events,
                            escalation=escalation,
                        ):
                            self.assertEqual(pid, process.pid)
                            self.assertIsNone(process.returncode)
                            events.append(("group", sig))
                            if sig == signal.SIGKILL and escalation is not None:
                                raise escalation

                        def kill_leader(events=events):
                            events.append(("leader-kill",))

                        def reap(*, timeout, events=events, process=process):
                            self.assertEqual(timeout, 5)
                            events.append(("leader-wait",))
                            process.returncode = -signal.SIGKILL

                        process.kill.side_effect = kill_leader
                        process.wait.side_effect = reap
                        expected = (
                            interrupt
                            if interrupt is not None
                            and not isinstance(interrupt, Exception)
                            else escalation
                            if interrupt is None
                            and escalation is not None
                            and not isinstance(escalation, Exception)
                            else primary
                        )
                        with (
                            mock.patch.object(os, "waitid", side_effect=observe),
                            mock.patch.object(os, "getpgid", return_value=123),
                            mock.patch.object(os, "getsid", return_value=123),
                            mock.patch.object(os, "killpg", side_effect=signal_group),
                            mock.patch.object(time, "monotonic", side_effect=clock),
                            mock.patch.object(time, "sleep", side_effect=pause),
                            self.assertRaises(type(expected)) as raised,
                        ):
                            self.finish_pipe_fixture(process)
                        self.assertEqual(
                            events,
                            [
                                ("group", signal.SIGTERM),
                                ("group", signal.SIGKILL),
                                ("leader-kill",),
                                ("leader-wait",),
                            ],
                            "owned-group SIGKILL must precede leader operations "
                            "even when grace is interrupted",
                        )
                        self.assertIs(raised.exception, expected)
                        if interrupt is not None:
                            if isinstance(interrupt, Exception):
                                self.assertIs(primary.__cause__, interrupt)
                            elif escalation is not None:
                                self.assertIs(escalation.__context__, primary)
                            else:
                                self.assertIs(interrupt.__context__, primary)
                            self.assertIs(interrupt.__cause__, escalation)
                        elif escalation is not None:
                            if isinstance(escalation, Exception):
                                self.assertIs(primary.__cause__, escalation)
                            else:
                                self.assertIs(escalation.__context__, primary)
                        process.communicate.assert_called_once_with(b"Q", timeout=5)
                        process.wait.assert_called_once_with(timeout=5)
                        process.kill.assert_called_once_with()
                        process.poll.assert_not_called()
                        for stream in (process.stdin, process.stdout, process.stderr):
                            stream.close.assert_called_once_with()

    @unittest.skipUnless(sys.platform == "linux", "Linux nonreaping fixture cleanup")
    def test_pipe_fixture_interrupted_escalation_rechecks_group_ownership(self):
        for mode in ("reaped", "not-child", "foreign-group", "foreign-session", "gone"):
            with self.subTest(mode=mode):
                primary = subprocess.TimeoutExpired("pipe fixture", 5)
                interrupt = KeyboardInterrupt("grace interruption")
                process = mock.Mock(pid=123, returncode=None)
                process.communicate.side_effect = primary
                observations = 0
                events = []

                def observe(*args, mode=mode, process=process, interrupt=interrupt):
                    nonlocal observations
                    self.assertEqual(
                        args, (os.P_PID, 123, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    )
                    observations += 1
                    if observations == 2:
                        if mode == "reaped":
                            process.returncode = 0
                        raise interrupt
                    if observations == 3 and mode == "not-child":
                        raise ChildProcessError

                def signal_group(_pid, sig, process=process, events=events, mode=mode):
                    self.assertIsNone(process.returncode)
                    events.append(("group", sig))
                    if sig == signal.SIGKILL:
                        self.assertEqual(mode, "gone")
                        raise ProcessLookupError

                def reap(*, timeout, events=events, process=process):
                    self.assertEqual(timeout, 5)
                    events.append(("leader-wait",))
                    process.returncode = 0

                process.kill.side_effect = lambda events=events: events.append(
                    ("leader-kill",)
                )
                process.wait.side_effect = reap
                with (
                    mock.patch.object(os, "waitid", side_effect=observe),
                    mock.patch.object(
                        os,
                        "getpgid",
                        side_effect=[123, 124 if mode == "foreign-group" else 123],
                    ),
                    mock.patch.object(
                        os,
                        "getsid",
                        side_effect=[123, 124 if mode == "foreign-session" else 123],
                    ),
                    mock.patch.object(os, "killpg", side_effect=signal_group) as kill,
                    mock.patch.object(time, "monotonic", return_value=0),
                    mock.patch.object(time, "sleep") as sleep,
                    self.assertRaises(KeyboardInterrupt) as raised,
                ):
                    self.finish_pipe_fixture(process)
                self.assertIs(raised.exception, interrupt)
                self.assertIs(interrupt.__context__, primary)
                self.assertEqual(
                    kill.call_args_list,
                    [mock.call(123, signal.SIGTERM)]
                    + ([mock.call(123, signal.SIGKILL)] if mode == "gone" else []),
                )
                self.assertEqual(events[-1], ("leader-wait",))
                self.assertEqual(process.kill.call_count, int(mode != "reaped"))
                process.wait.assert_called_once_with(timeout=5)
                process.poll.assert_not_called()
                sleep.assert_not_called()
                for stream in (process.stdin, process.stdout, process.stderr):
                    stream.close.assert_called_once_with()

    @staticmethod
    def wait_pipe_fixture_q_ack(process):
        output = {"stdout": b"", "stderr": b""}
        deadline = time.monotonic() + 5
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")
            process.stdin.write(b"Q")
            process.stdin.flush()
            while b"q-consumed\n" not in output["stdout"]:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.get_map():
                    raise AssertionError(
                        "refusal fixture did not acknowledge q-consumed"
                    )
                for key, _ in selector.select(timeout=remaining):
                    chunk = os.read(key.fd, 65536)
                    if chunk:
                        output[key.data] += chunk
                    else:
                        selector.unregister(key.fileobj)
        return output["stdout"], output["stderr"]

    def test_pipe_fixture_q_ack_bounds_reads_and_preserves_output(self):
        for mode in (
            "ack",
            "deadline",
            "eof",
            "read-error",
            "select-error",
            "write-error",
        ):
            with self.subTest(mode=mode):
                process = mock.Mock()
                stdout = mock.Mock(fd=10, data="stdout", fileobj=process.stdout)
                stderr = mock.Mock(fd=11, data="stderr", fileobj=process.stderr)
                selector = mock.MagicMock()
                selector.__enter__.return_value = selector
                selector.get_map.side_effect = [True, mode != "eof"]
                selector.select.side_effect = (
                    OSError("select failed")
                    if mode == "select-error"
                    else [[(stderr, 1), (stdout, 1)], [(stdout, 1)]]
                )
                if mode == "write-error":
                    process.stdin.write.side_effect = BrokenPipeError("write failed")
                error = (
                    BrokenPipeError
                    if mode == "write-error"
                    else OSError
                    if mode in ("read-error", "select-error")
                    else AssertionError
                )
                with (
                    mock.patch.object(
                        selectors, "DefaultSelector", return_value=selector
                    ),
                    mock.patch.object(time, "monotonic", side_effect=[10, 14.7, 14.95]),
                    mock.patch.object(
                        os,
                        "read",
                        side_effect=OSError("read failed")
                        if mode == "read-error"
                        else [b"diagnostic\n", b"ready 456\nq-cons", b"umed\nextra\n"]
                        if mode == "ack"
                        else [b"", b""],
                    ) as read,
                ):
                    if mode == "deadline":
                        with (
                            mock.patch.object(time, "monotonic", side_effect=[10, 15]),
                            self.assertRaisesRegex(AssertionError, "q-consumed"),
                        ):
                            self.wait_pipe_fixture_q_ack(process)
                    elif mode == "ack":
                        self.assertEqual(
                            self.wait_pipe_fixture_q_ack(process),
                            (b"ready 456\nq-consumed\nextra\n", b"diagnostic\n"),
                        )
                    else:
                        with self.assertRaises(error) as raised:
                            self.wait_pipe_fixture_q_ack(process)
                        self.assertIn(
                            "q-consumed" if mode == "eof" else "failed",
                            str(raised.exception),
                        )
                process.stdin.write.assert_called_once_with(b"Q")
                self.assertEqual(
                    process.stdin.flush.call_count, int(mode != "write-error")
                )
                selector.register.assert_has_calls(
                    [
                        mock.call(process.stdout, selectors.EVENT_READ, "stdout"),
                        mock.call(process.stderr, selectors.EVENT_READ, "stderr"),
                    ]
                )
                selector.__exit__.assert_called_once()
                if mode == "ack":
                    self.assertEqual(
                        read.call_args_list,
                        [
                            mock.call(11, 65536),
                            mock.call(10, 65536),
                            mock.call(10, 65536),
                        ],
                    )
                    self.assertEqual(selector.select.call_count, 2)
                    self.assertAlmostEqual(
                        selector.select.call_args_list[0].kwargs["timeout"], 0.3
                    )
                    self.assertAlmostEqual(
                        selector.select.call_args_list[1].kwargs["timeout"], 0.05
                    )
                if mode == "eof":
                    self.assertEqual(
                        selector.unregister.call_args_list,
                        [mock.call(process.stderr), mock.call(process.stdout)],
                    )
                process.communicate.assert_not_called()
                process.poll.assert_not_called()

    def test_pipe_fixture_q_ack_keeps_passive_timeout_and_primary(self):
        for mode in (
            "normal",
            "timeout",
            "empty-timeout",
            "ack-error",
            "communicate-error",
        ):
            with self.subTest(mode=mode):
                process = mock.Mock(pid=123, returncode=None)
                primary = (
                    KeyboardInterrupt("ack interrupted")
                    if mode == "ack-error"
                    else BrokenPipeError("communicate failed")
                    if mode == "communicate-error"
                    else subprocess.TimeoutExpired(
                        "refusal", 5, output=b"tail", stderr=b"err"
                    )
                    if mode == "timeout"
                    else subprocess.TimeoutExpired("refusal", 5)
                )
                if mode not in ("normal", "ack-error"):
                    process.communicate.side_effect = primary
                with (
                    mock.patch.object(
                        self.__class__,
                        "wait_pipe_fixture_q_ack",
                        return_value=(b"ready 456\nq-consumed\n", b"prefix\n"),
                        side_effect=primary if mode == "ack-error" else None,
                    ) as acknowledge,
                    mock.patch.object(os, "waitid", return_value=mock.Mock(si_pid=123)),
                    mock.patch.object(os, "getpgid", return_value=123),
                    mock.patch.object(os, "getsid", return_value=123),
                    mock.patch.object(os, "killpg") as kill,
                ):
                    if mode == "normal":
                        self.finish_pipe_fixture(process, q_refusal=True)
                    else:
                        with self.assertRaises(type(primary)) as raised:
                            self.finish_pipe_fixture(process, q_refusal=True)
                        self.assertIs(raised.exception, primary)
                acknowledge.assert_called_once_with(process)
                if mode == "ack-error":
                    process.communicate.assert_not_called()
                else:
                    process.communicate.assert_called_once_with(timeout=5)
                if mode in ("timeout", "empty-timeout"):
                    self.assertEqual(
                        primary.output,
                        b"ready 456\nq-consumed\n"
                        + (b"tail" if mode == "timeout" else b""),
                    )
                    self.assertEqual(
                        primary.stderr,
                        b"prefix\n" + (b"err" if mode == "timeout" else b""),
                    )
                    self.assertEqual(primary.timeout, 5)
                if mode == "normal":
                    kill.assert_not_called()
                    process.wait.assert_not_called()
                else:
                    self.assertEqual(
                        kill.call_args_list,
                        [
                            mock.call(123, signal.SIGTERM),
                            mock.call(123, signal.SIGKILL),
                        ],
                    )
                    process.wait.assert_called_once_with(timeout=5)
                for stream in (process.stdin, process.stdout, process.stderr):
                    stream.close.assert_called_once_with()

    @unittest.skipUnless(sys.platform == "linux", "Linux owned fixture lifecycle")
    def test_pipe_fixture_refusal_observes_full_interval_after_q_ack(self):
        self.run_pipe_fixture_adopter("check_pipe_fixture_q_clock")

    def check_pipe_fixture_q_clock(self):
        popen, killpg, finish = subprocess.Popen, os.killpg, self.finish_pipe_fixture
        for offset in (0.0, 4.7, 4.95):
            with (
                self.subTest(offset=offset),
                tempfile.TemporaryDirectory() as temporary,
            ):
                acknowledgement = Path(temporary) / "ack-time"
                timers, terms = [], []

                def paused_popen(
                    argv, *, offset=offset, acknowledgement=acknowledgement, **kwargs
                ):
                    if kwargs.get("stdout") == subprocess.PIPE:
                        argv = list(argv)
                        read = "assert sys.stdin.buffer.read(1) == b'Q'\n"
                        self.assertEqual(argv[2].count(read), 1)
                        argv[2] = argv[2].replace(
                            read,
                            ("signal.raise_signal(signal.SIGSTOP)\n" if offset else "")
                            + read
                            + f"pathlib.Path({str(acknowledgement)!r}).write_text(str(time.monotonic()))\n",
                        )
                    return popen(argv, **kwargs)

                def resume_then_finish(
                    process, *, offset=offset, timers=timers, **kwargs
                ):
                    if offset:
                        timer = threading.Timer(
                            offset, os.kill, args=(process.pid, signal.SIGCONT)
                        )
                        timer.start()
                        timers.append(timer)
                    return finish(process, **kwargs)

                def record_signal(pid, sig, *, terms=terms):
                    if sig == signal.SIGTERM:
                        terms.append(time.monotonic())
                    return killpg(pid, sig)

                try:
                    with (
                        mock.patch.object(
                            subprocess, "Popen", side_effect=paused_popen
                        ),
                        mock.patch.object(
                            self, "finish_pipe_fixture", side_effect=resume_then_finish
                        ),
                        mock.patch.object(os, "killpg", side_effect=record_signal),
                    ):
                        self.check_pipe_fixture_q_refusal()
                finally:
                    for timer in timers:
                        timer.join(timeout=5)
                        self.assertFalse(
                            timer.is_alive(), "Q resume timer survived cleanup"
                        )
                self.assertEqual(len(terms), 1)
                self.assertGreaterEqual(
                    terms[0] - float(acknowledgement.read_text()),
                    5.0,
                    "passive refusal observation shortened after Q acknowledgement",
                )

    def wait_pipe_fixture_ready(self, process, ready):
        deadline = time.monotonic() + 5
        while not ready.is_file():
            self.assertIsNone(
                os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT),
                "refusal fixture exited before readiness",
            )
            self.assertLess(
                time.monotonic(), deadline, "refusal fixture startup timed out"
            )
            time.sleep(0.01)

    @unittest.skipUnless(sys.platform == "linux", "Linux nonreaping readiness probe")
    def test_pipe_fixture_readiness_is_bounded_and_reports_startup_errors(self):
        for mode in ("ready", "delayed", "deadline", "exited", "stat-error"):
            with self.subTest(mode=mode):
                process = mock.Mock(pid=123)
                ready = mock.Mock()
                ready.is_file.side_effect = {
                    "ready": [True],
                    "delayed": [False, True],
                    "deadline": [False],
                    "exited": [False],
                    "stat-error": OSError("readiness unavailable"),
                }[mode]
                outcome = (
                    self.assertRaisesRegex(OSError, "readiness unavailable")
                    if mode == "stat-error"
                    else self.assertRaisesRegex(
                        AssertionError,
                        "startup timed out"
                        if mode == "deadline"
                        else "exited before readiness",
                    )
                    if mode in ("deadline", "exited")
                    else nullcontext()
                )
                with (
                    mock.patch.object(
                        time,
                        "monotonic",
                        side_effect=[10, 15 if mode == "deadline" else 14.99],
                    ),
                    mock.patch.object(time, "sleep") as sleep,
                    mock.patch.object(
                        os,
                        "waitid",
                        return_value=mock.Mock(si_pid=123)
                        if mode == "exited"
                        else None,
                    ) as observe,
                    outcome,
                ):
                    self.wait_pipe_fixture_ready(process, ready)
                self.assertEqual(sleep.call_count, int(mode == "delayed"))
                self.assertEqual(
                    observe.call_count,
                    int(mode in ("delayed", "deadline", "exited")),
                )
                for call in observe.call_args_list:
                    self.assertEqual(
                        call,
                        mock.call(os.P_PID, 123, os.WEXITED | os.WNOHANG | os.WNOWAIT),
                    )
                process.poll.assert_not_called()
                process.communicate.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux owned fixture lifecycle")
    def test_pipe_fixture_cleanup_reaps_real_q_refusal_and_preserves_bystander(self):
        self.run_pipe_fixture_adopter("check_pipe_fixture_q_refusal")

    def run_pipe_fixture_adopter(self, method):
        # Only this helper adopts the fixture's orphans. The test runner keeps
        # its original subreaper state; no generic wait(-1) can reap a bystander.
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / "owned-leaf"
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    (
                        "import ctypes, pathlib, runpy, signal, sys\n"
                        "def expired(signum, frame):\n"
                        "    raise TimeoutError('owned adopter deadline')\n"
                        "signal.signal(signal.SIGALRM, expired)\n"
                        "signal.signal(signal.SIGTERM, expired)\n"
                        "signal.alarm(60)\n"
                        "libc = ctypes.CDLL(None, use_errno=True)\n"
                        "assert libc.prctl(36, 1, 0, 0, 0) == 0\n"
                        f"namespace = runpy.run_path({__file__!r})\n"
                        "case = namespace['MergeTimeoutObserverTests']()\n"
                        f"record = pathlib.Path({str(record)!r})\n"
                        "case.pipe_fixture_leaf_record = record\n"
                        "try:\n"
                        f"    getattr(case, {method!r})()\n"
                        "finally:\n"
                        "    primary = sys.exc_info()[1]\n"
                        "    try:\n"
                        "        case.drain_pipe_fixture_children()\n"
                        "    except BaseException as cleanup_error:\n"
                        "        if primary is not None:\n"
                        "            raise primary from cleanup_error\n"
                        "        raise\n"
                    ),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                try:
                    _, stderr = process.communicate(timeout=90)
                except BaseException as primary:
                    # Give every primary failure, including interruption, the
                    # same chance to finish the adopter's owned-child cleanup.
                    try:
                        process.terminate()
                        _, stderr = process.communicate(timeout=30)
                    except BaseException as cleanup_error:
                        raise primary from cleanup_error
                    raise primary from RuntimeError(stderr.decode(errors="replace"))
                self.assertEqual(process.returncode, 0, stderr.decode(errors="replace"))
            finally:
                primary_error = sys.exc_info()[1]
                cleanup_errors = []
                for operation in (process.kill, lambda: process.wait(timeout=5)):
                    try:
                        operation()
                    except BaseException as error:  # noqa: BLE001 - defer cleanup errors
                        cleanup_errors.append(error)
                for stream in (process.stdout, process.stderr):
                    try:
                        stream.close()
                    except BaseException as error:  # noqa: BLE001 - defer cleanup errors
                        cleanup_errors.append(error)
                if cleanup_errors:
                    final_error = BaseExceptionGroup(
                        "pipe adopter cleanup failed", cleanup_errors
                    )
                    if primary_error is not None:
                        if primary_error.__cause__ is not None:
                            combined_error = BaseExceptionGroup(
                                "pipe cleanup failures",
                                [primary_error.__cause__, final_error],
                            )
                            raise primary_error from combined_error
                        raise primary_error from final_error
                    raise final_error

    @staticmethod
    def drain_pipe_fixture_children():
        # Called only by the exclusive adopter after all fixture checks and
        # named-child cleanup unwind. A generic wait here cannot consume a
        # child still needed by a later fixture assertion, or require its PID
        # record to have been published before startup failed.
        deadline = time.monotonic() + 5
        while True:
            try:
                child, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if time.monotonic() >= deadline:
                raise TimeoutError("pipe fixture children remain unreaped")
            if child == 0:
                time.sleep(0.01)

    def test_pipe_fixture_remaining_child_drain_is_bounded(self):
        for mode in ("empty", "unpublished", "delayed", "timeout", "busy", "error"):
            with self.subTest(mode=mode):
                failure = OSError("child drain failed")
                waits = {
                    "empty": [ChildProcessError()],
                    "unpublished": [(456, 0), ChildProcessError()],
                    "delayed": [(0, 0), (456, 0), ChildProcessError()],
                    "timeout": [(0, 0)],
                    "busy": [(456, 0)],
                    "error": [failure],
                }[mode]
                outcome = (
                    self.assertRaisesRegex(TimeoutError, "children remain unreaped")
                    if mode in ("timeout", "busy")
                    else self.assertRaises(OSError)
                    if mode == "error"
                    else nullcontext()
                )
                with (
                    mock.patch.object(os, "waitpid", side_effect=waits) as wait,
                    mock.patch.object(
                        time,
                        "monotonic",
                        side_effect=[10, 15, 15]
                        if mode in ("timeout", "busy")
                        else [10, 11, 12],
                    ) as clock,
                    mock.patch.object(time, "sleep") as sleep,
                    mock.patch.object(os, "kill") as kill,
                    mock.patch.object(os, "killpg") as killpg,
                    outcome as raised,
                ):
                    self.drain_pipe_fixture_children()
                self.assertEqual(wait.call_count, len(waits))
                for call in wait.call_args_list:
                    self.assertEqual(call, mock.call(-1, os.WNOHANG))
                self.assertEqual(sleep.call_count, int(mode == "delayed"))
                self.assertEqual(
                    clock.call_count, 1 + sum(isinstance(w, tuple) for w in waits)
                )
                kill.assert_not_called()
                killpg.assert_not_called()
                if mode == "error":
                    self.assertIs(raised.exception, failure)

    def test_pipe_fixture_adopter_drains_only_after_checks_unwind(self):
        for mode in (
            "normal-q",
            "unpublished",
            "published",
            "drain-error",
            "primary-drain-error",
        ):
            with self.subTest(mode=mode):
                process = mock.Mock(returncode=0)
                process.communicate.return_value = (b"", b"")
                with mock.patch.object(
                    subprocess, "Popen", return_value=process
                ) as popen:
                    self.run_pipe_fixture_adopter("fixture_check")
                script = popen.call_args.args[0][2]
                finalizer = script[script.index("try:\n") :]
                events = []
                primary = AssertionError("unpublished startup failure")
                drain_error = OSError("drain failed")
                case = mock.Mock()

                def check(events=events, mode=mode, primary=primary):
                    try:
                        events.append("later-child-assertion")
                        if mode in ("unpublished", "published", "primary-drain-error"):
                            raise primary
                    finally:
                        events.append("named-child-cleanup")

                def drain(events=events, mode=mode, drain_error=drain_error):
                    self.assertEqual(
                        events, ["later-child-assertion", "named-child-cleanup"]
                    )
                    events.append("remaining-child-drain")
                    if mode in ("drain-error", "primary-drain-error"):
                        raise drain_error

                case.fixture_check.side_effect = check
                case.drain_pipe_fixture_children.side_effect = drain
                outcome = (
                    self.assertRaises(AssertionError)
                    if mode in ("unpublished", "published", "primary-drain-error")
                    else self.assertRaises(OSError)
                    if mode == "drain-error"
                    else nullcontext()
                )
                record = mock.Mock()
                record.is_file.return_value = mode == "published"
                record.read_text.return_value = "456"
                with outcome as raised:
                    exec(  # noqa: S102 - local adopter script
                        finalizer, {"case": case, "sys": sys, "record": record}
                    )
                self.assertEqual(
                    events[-1],
                    "remaining-child-drain",
                    "unpublished child drain was skipped",
                )
                case.drain_pipe_fixture_children.assert_called_once_with()
                case.reap_pipe_fixture_leaf.assert_not_called()
                if mode in ("unpublished", "published", "primary-drain-error"):
                    self.assertIs(raised.exception, primary)
                    self.assertIs(
                        raised.exception.__cause__,
                        drain_error if mode == "primary-drain-error" else None,
                    )
                elif mode == "drain-error":
                    self.assertIs(raised.exception, drain_error)

    @unittest.skipUnless(sys.platform == "linux", "Linux isolated adopter bounds")
    def test_pipe_fixture_adopter_bounds_and_retains_errors(self):
        for mode in (
            "success",
            "nonzero",
            "timeout",
            "timeout-cleanup",
            "terminate-error",
            "interrupt",
            "system-exit",
            "final-cleanup",
            "nonzero-final-cleanup",
        ):
            with self.subTest(mode=mode):
                process = mock.Mock(returncode=1 if mode.startswith("nonzero") else 0)
                process.communicate.return_value = (b"", b"helper diagnostic")
                expired = (
                    KeyboardInterrupt("adopter interrupted")
                    if mode == "interrupt"
                    else SystemExit("adopter exiting")
                    if mode == "system-exit"
                    else subprocess.TimeoutExpired("adopter", 90)
                )
                cleanup_error = OSError("adopter cleanup failed")
                primary_failure = mode in (
                    "timeout",
                    "timeout-cleanup",
                    "terminate-error",
                    "interrupt",
                    "system-exit",
                )
                if primary_failure:
                    process.communicate.side_effect = [
                        expired,
                        cleanup_error
                        if mode == "timeout-cleanup"
                        else (b"", b"deadline"),
                    ]
                if mode == "terminate-error":
                    cleanup_error = ProcessLookupError("adopter exited at deadline")
                    process.terminate.side_effect = cleanup_error
                if mode in ("final-cleanup", "nonzero-final-cleanup"):
                    process.wait.side_effect = cleanup_error
                outcome = (
                    self.assertRaises(type(expired))
                    if primary_failure
                    else self.assertRaisesRegex(AssertionError, "helper diagnostic")
                    if mode.startswith("nonzero")
                    else self.assertRaises(BaseExceptionGroup)
                    if mode == "final-cleanup"
                    else nullcontext()
                )
                with (
                    mock.patch.object(subprocess, "Popen", return_value=process),
                    outcome as raised,
                ):
                    self.run_pipe_fixture_adopter("check_pipe_fixture_q_refusal")
                process.kill.assert_called_once_with()
                process.wait.assert_called_once_with(timeout=5)
                for stream in (process.stdout, process.stderr):
                    stream.close.assert_called_once_with()
                if primary_failure:
                    self.assertIs(raised.exception, expired)
                    process.terminate.assert_called_once_with()
                    self.assertEqual(
                        process.communicate.call_args_list,
                        [mock.call(timeout=90)]
                        if mode == "terminate-error"
                        else [mock.call(timeout=90), mock.call(timeout=30)],
                    )
                    if mode in ("timeout-cleanup", "terminate-error"):
                        self.assertIs(raised.exception.__cause__, cleanup_error)
                    else:
                        self.assertIsInstance(raised.exception.__cause__, RuntimeError)
                else:
                    process.terminate.assert_not_called()
                    process.communicate.assert_called_once_with(timeout=90)
                    if mode == "nonzero-final-cleanup":
                        self.assertIs(
                            raised.exception.__cause__.exceptions[0], cleanup_error
                        )

    def reap_pipe_fixture_leaf(self, leaf, *, allow_reaped=False):
        deadline = time.monotonic() + 5
        while True:
            try:
                waited, _ = os.waitpid(leaf, os.WNOHANG)
            except ChildProcessError:
                if allow_reaped:
                    return
                raise
            if waited == leaf:
                return
            self.assertLess(
                time.monotonic(),
                deadline,
                "fixture leaf was not reaped before deadline",
            )
            time.sleep(0.01)

    @unittest.skipUnless(sys.platform == "linux", "Linux owned leaf reaping")
    def test_pipe_fixture_leaf_reaping_is_bounded_and_exact(self):
        for mode in ("exited", "delayed", "deadline", "not-child", "reaped", "error"):
            with self.subTest(mode=mode):
                outcome = (
                    self.assertRaisesRegex(AssertionError, "leaf was not reaped")
                    if mode == "deadline"
                    else self.assertRaises(ChildProcessError)
                    if mode == "not-child"
                    else self.assertRaisesRegex(OSError, "wait denied")
                    if mode == "error"
                    else nullcontext()
                )
                with (
                    mock.patch.object(
                        os,
                        "waitpid",
                        side_effect=ChildProcessError
                        if mode in ("not-child", "reaped")
                        else OSError("wait denied")
                        if mode == "error"
                        else [(0, 0), (456, 0)]
                        if mode == "delayed"
                        else [(0, 0)]
                        if mode == "deadline"
                        else [(456, 0)],
                    ) as wait,
                    mock.patch.object(
                        time,
                        "monotonic",
                        side_effect=[10, 15 if mode == "deadline" else 14.99],
                    ),
                    mock.patch.object(time, "sleep") as sleep,
                    outcome,
                ):
                    self.reap_pipe_fixture_leaf(456, allow_reaped=mode == "reaped")
                self.assertEqual(wait.call_count, 2 if mode == "delayed" else 1)
                for call in wait.call_args_list:
                    self.assertEqual(call, mock.call(456, os.WNOHANG))
                self.assertEqual(sleep.call_count, int(mode == "delayed"))

    def check_pipe_fixture_q_refusal(self):
        bystander = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            start_new_session=True,
        )
        process = None
        try:
            with tempfile.TemporaryDirectory() as temporary:
                ready = Path(temporary) / "ready"
                leaf_record = getattr(
                    self, "pipe_fixture_leaf_record", ready.parent / "leaf"
                )
                process = subprocess.Popen(
                    [
                        sys.executable,
                        "-c",
                        (
                            "import os, pathlib, signal, sys, time\n"
                            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                            "leaf = os.fork()\n"
                            "if not leaf:\n"
                            "    while True: time.sleep(1)\n"
                            f"pathlib.Path({str(leaf_record)!r}).write_text(str(leaf))\n"
                            "print('ready', leaf, flush=True)\n"
                            f"pathlib.Path({str(ready)!r}).touch()\n"
                            "assert sys.stdin.buffer.read(1) == b'Q'\n"
                            "print('q-consumed', flush=True)\n"
                            "while True: time.sleep(1)\n"
                        ),
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                )
                try:
                    self.wait_pipe_fixture_ready(process, ready)
                except BaseException as error:
                    try:
                        self.finish_pipe_fixture(process, startup_error=error)
                    except BaseException as cleanup_error:
                        if cleanup_error is not error:
                            raise error from cleanup_error
                        raise
                    raise
                with self.assertRaises(subprocess.TimeoutExpired) as raised:
                    self.finish_pipe_fixture(process, q_refusal=True)
                self.assertEqual(raised.exception.timeout, 5)
                self.assertIn(b"ready", raised.exception.output)
                self.assertIn(b"q-consumed\n", raised.exception.output)
                self.assertEqual(process.returncode, -signal.SIGKILL)
                leaf = int(raised.exception.output.split()[1])
                deadline = time.monotonic() + 5
                while not MergeProcessTests.worker_stopped(leaf):
                    self.assertLess(
                        time.monotonic(), deadline, "fixture leaf survived cleanup"
                    )
                    time.sleep(0.01)
                self.assertEqual(int(leaf_record.read_text()), leaf)
                self.reap_pipe_fixture_leaf(leaf)
                self.assertFalse(
                    Path(f"/proc/{leaf}").exists(), "fixture leaf remains unreaped"
                )
                with self.assertRaises(ChildProcessError):
                    os.waitpid(process.pid, os.WNOHANG)
                self.assertIsNone(
                    bystander.poll(), "cleanup signaled an unrelated group"
                )
        finally:
            primary_error = sys.exc_info()[1]
            cleanup_errors = []
            for child in (process, bystander):
                if child is not None:
                    try:
                        child.kill()
                    except BaseException as error:  # noqa: BLE001 - defer cleanup errors
                        cleanup_errors.append(error)
                    try:
                        child.wait(timeout=5)
                    except BaseException as error:  # noqa: BLE001 - defer cleanup errors
                        cleanup_errors.append(error)
            if process is not None:
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except BaseException as error:  # noqa: BLE001 - defer cleanup errors
                            cleanup_errors.append(error)
            if cleanup_errors:
                final_error = BaseExceptionGroup(
                    "pipe refusal fixture cleanup failed", cleanup_errors
                )
                if primary_error is not None:
                    if primary_error.__cause__ is not None:
                        combined_error = BaseExceptionGroup(
                            "pipe cleanup failures",
                            [primary_error.__cause__, final_error],
                        )
                        raise primary_error from combined_error
                    raise primary_error from final_error
                raise final_error

    @unittest.skipUnless(sys.platform == "linux", "Linux owned fixture lifecycle")
    def test_pipe_fixture_refusal_rejects_startup_and_pre_q_pauses(self):
        self.run_pipe_fixture_adopter("check_pipe_fixture_startup_and_pre_q_pauses")

    def check_pipe_fixture_startup_and_pre_q_pauses(self):
        popen = subprocess.Popen
        for stage in (
            "interpreter-start",
            "post-fork-pre-ready",
            "post-fork-exit",
            "post-ready-pre-q",
        ):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as temporary:
                leaf_path = Path(temporary) / "leaf"
                probes = []

                def paused_popen(
                    argv, *, stage=stage, probes=probes, leaf_path=leaf_path, **kwargs
                ):
                    if kwargs.get("stdout") == subprocess.PIPE:
                        argv = list(argv)
                        pause = "import signal; signal.raise_signal(signal.SIGSTOP)\n"
                        if stage == "interpreter-start":
                            argv[2] = pause + argv[2]
                        else:
                            before_q = (
                                "print('ready', leaf, flush=True)\n"
                                if stage in ("post-fork-pre-ready", "post-fork-exit")
                                else "assert sys.stdin.buffer.read(1) == b'Q'\n"
                            )
                            self.assertEqual(argv[2].count(before_q), 1)
                            record_leaf = f"__import__('pathlib').Path({str(leaf_path)!r}).write_text(str(leaf))\n"
                            stopped = (
                                "os._exit(23)\n" if stage == "post-fork-exit" else pause
                            )
                            argv[2] = argv[2].replace(
                                before_q, record_leaf + stopped + before_q
                            )
                    child = popen(argv, **kwargs)
                    child.communicate = mock.Mock(wraps=child.communicate)
                    probes.append(child)
                    return child

                with (
                    mock.patch.object(subprocess, "Popen", side_effect=paused_popen),
                    mock.patch.object(
                        self, "finish_pipe_fixture", wraps=self.finish_pipe_fixture
                    ) as finish,
                    self.assertRaisesRegex(
                        AssertionError,
                        "q-consumed"
                        if stage == "post-ready-pre-q"
                        else "exited before readiness"
                        if stage == "post-fork-exit"
                        else "startup timed out",
                    ),
                ):
                    self.check_pipe_fixture_q_refusal()
                finish.assert_called_once()
                self.assertEqual(probes[1].communicate.call_count, 0)
                self.assertEqual(len(probes), 2)
                for child in probes:
                    self.assertIsNotNone(child.returncode)
                for stream in (probes[1].stdin, probes[1].stdout, probes[1].stderr):
                    self.assertTrue(stream.closed)
                if stage != "interpreter-start":
                    leaf = int(leaf_path.read_text())
                    deadline = time.monotonic() + 5
                    while not MergeProcessTests.worker_stopped(leaf):
                        self.assertLess(
                            time.monotonic(), deadline, "startup leaf survived cleanup"
                        )
                        time.sleep(0.01)
                    self.reap_pipe_fixture_leaf(leaf)
                    self.assertFalse(
                        Path(f"/proc/{leaf}").exists(), "startup leaf remains unreaped"
                    )

    @unittest.skipUnless(sys.platform == "linux", "Linux owned fixture lifecycle")
    def test_pipe_fixture_refusal_startup_failure_retains_primary(self):
        primary = AssertionError("startup failure")
        for cleanup_error in (
            None,
            primary,
            OSError("stream close failed"),
            KeyboardInterrupt(),
        ):
            with self.subTest(cleanup_error=type(cleanup_error).__name__):
                process = mock.Mock()
                bystander = mock.Mock()
                with (
                    mock.patch.object(
                        subprocess, "Popen", side_effect=[bystander, process]
                    ),
                    mock.patch.object(
                        self, "wait_pipe_fixture_ready", side_effect=primary
                    ),
                    mock.patch.object(
                        self, "finish_pipe_fixture", side_effect=cleanup_error
                    ) as finish,
                    self.assertRaises(AssertionError) as raised,
                ):
                    self.check_pipe_fixture_q_refusal()
                self.assertIs(raised.exception, primary)
                if cleanup_error is not None and cleanup_error is not primary:
                    self.assertIs(raised.exception.__cause__, cleanup_error)
                finish.assert_called_once_with(process, startup_error=primary)
                for child in (process, bystander):
                    child.kill.assert_called_once_with()
                    child.wait.assert_called_once_with(timeout=5)
                for stream in (process.stdin, process.stdout, process.stderr):
                    stream.close.assert_called_once_with()

    def test_pipe_fixture_nested_cleanup_diagnostics(self):
        for adopter in (False, True):
            for first_failure in (False, True):
                for final_failure in (False, True):
                    with self.subTest(
                        adopter=adopter, first=first_failure, final=final_failure
                    ):
                        primary = KeyboardInterrupt("primary marker")
                        first = OSError("first cleanup marker")
                        final = SystemExit("final cleanup marker")
                        process = mock.Mock()
                        bystander = mock.Mock()
                        process.kill.side_effect = final if final_failure else None
                        if adopter:
                            process.communicate.side_effect = [
                                primary,
                                first
                                if first_failure
                                else (b"", b"adopter diagnostic"),
                            ]
                            patches = (
                                mock.patch.object(
                                    subprocess, "Popen", return_value=process
                                ),
                            )

                            def run():
                                self.run_pipe_fixture_adopter("fixture_check")
                        else:
                            patches = (
                                mock.patch.object(
                                    subprocess,
                                    "Popen",
                                    side_effect=[bystander, process],
                                ),
                                mock.patch.object(
                                    self, "wait_pipe_fixture_ready", side_effect=primary
                                ),
                                mock.patch.object(
                                    self,
                                    "finish_pipe_fixture",
                                    side_effect=first if first_failure else None,
                                ),
                            )
                            run = self.check_pipe_fixture_q_refusal
                        with (
                            patches[0],
                            patches[1] if not adopter else nullcontext(),
                            patches[2] if not adopter else nullcontext(),
                        ):
                            try:
                                run()
                            except KeyboardInterrupt as observed:
                                self.assertIs(observed, primary)
                                rendered = "".join(traceback.format_exception(observed))
                                cause = observed.__cause__
                                if first_failure and final_failure:
                                    self.assertIs(cause.exceptions[0], first)
                                    self.assertIs(
                                        cause.exceptions[1].exceptions[0], final
                                    )
                                elif first_failure:
                                    self.assertIs(cause, first)
                                elif final_failure:
                                    if adopter:
                                        self.assertIsInstance(
                                            cause.exceptions[0], RuntimeError
                                        )
                                        self.assertIs(
                                            cause.exceptions[1].exceptions[0], final
                                        )
                                    else:
                                        self.assertIs(cause.exceptions[0], final)
                                self.assertEqual(
                                    "first cleanup marker" in rendered, first_failure
                                )
                                self.assertEqual(
                                    "final cleanup marker" in rendered, final_failure
                                )
                            else:
                                self.fail("primary exception was lost")

    @unittest.skipUnless(sys.platform == "linux", "Linux owned fixture lifecycle")
    def test_pipe_fixture_refusal_cleanup_failures_remain_independent(self):
        refusal_test = self.check_pipe_fixture_q_refusal
        for primary_type in (None, AssertionError, KeyboardInterrupt, SystemExit):
            for failures in (
                None,
                (),
                ("probe.kill",),
                ("probe.wait",),
                ("probe.kill", "probe.wait"),
                ("bystander.kill",),
                ("bystander.wait",),
                ("probe.wait", "bystander.kill", "bystander.wait"),
                ("stdin.close", "stdout.close"),
            ):
                with self.subTest(primary=primary_type, failures=failures):
                    process = mock.Mock(returncode=-signal.SIGKILL)
                    bystander = mock.Mock()
                    bystander.poll.return_value = None
                    operations = {
                        "probe.kill": process.kill,
                        "probe.wait": process.wait,
                        "bystander.kill": bystander.kill,
                        "bystander.wait": bystander.wait,
                    }
                    if failures is None:
                        process.stdin = process.stdout = process.stderr = None
                        failures = ()
                    else:
                        operations.update(
                            {
                                "stdin.close": process.stdin.close,
                                "stdout.close": process.stdout.close,
                                "stderr.close": process.stderr.close,
                            }
                        )
                    errors = []
                    for name in failures:
                        error = (
                            subprocess.TimeoutExpired(name, 5)
                            if name.endswith(".wait")
                            else OSError(name)
                        )
                        operations[name].side_effect = error
                        errors.append(error)
                    primary = primary_type("primary failure") if primary_type else None
                    refusal = subprocess.TimeoutExpired(
                        "probe", 5, output=b"ready 456\nq-consumed\n"
                    )
                    outcome = (
                        self.assertRaises(BaseException)
                        if primary is not None or errors
                        else nullcontext()
                    )
                    with (
                        mock.patch.object(
                            subprocess, "Popen", side_effect=[bystander, process]
                        ),
                        mock.patch.object(self, "wait_pipe_fixture_ready"),
                        mock.patch.object(
                            self, "finish_pipe_fixture", side_effect=primary or refusal
                        ),
                        mock.patch.object(
                            MergeProcessTests, "worker_stopped", return_value=True
                        ),
                        mock.patch.object(self, "reap_pipe_fixture_leaf"),
                        mock.patch.object(Path, "read_text", return_value="456"),
                        mock.patch.object(Path, "exists", return_value=False),
                        mock.patch.object(os, "waitpid", side_effect=ChildProcessError),
                        mock.patch.object(os, "kill") as kill,
                        mock.patch.object(os, "killpg") as killpg,
                        outcome as raised,
                    ):
                        refusal_test()
                    observed = raised.exception if raised is not None else None
                    if primary is not None:
                        self.assertIs(observed, primary)
                        cleanup_error = observed.__cause__
                    else:
                        cleanup_error = observed
                    if errors:
                        self.assertIsInstance(cleanup_error, BaseExceptionGroup)
                        self.assertEqual(list(cleanup_error.exceptions), errors)
                    else:
                        self.assertIsNone(cleanup_error)
                    for name, operation in operations.items():
                        if name.endswith(".wait"):
                            operation.assert_called_once_with(timeout=5)
                        else:
                            operation.assert_called_once_with()
                    kill.assert_not_called()
                    killpg.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux owned fixture lifecycle")
    def test_pipe_fixture_refusal_spawn_failure_cleans_bystander(self):
        bystander = mock.Mock()
        for spawned in ([], [bystander]):
            with (
                self.subTest(bystander_spawned=bool(spawned)),
                mock.patch.object(
                    subprocess, "Popen", side_effect=[*spawned, OSError("spawn failed")]
                ) as popen,
                self.assertRaisesRegex(OSError, "spawn failed"),
            ):
                self.check_pipe_fixture_q_refusal()
            self.assertEqual(popen.call_count, len(spawned) + 1)
        bystander.kill.assert_called_once_with()
        bystander.wait.assert_called_once_with(timeout=5)

    @unittest.skipUnless(sys.platform == "linux", "Linux owned fixture lifecycle")
    def test_pipe_fixture_normal_q_exit_uses_cleanup_without_signals(self):
        with (
            mock.patch.object(
                self, "finish_pipe_fixture", wraps=self.finish_pipe_fixture
            ) as cleanup,
            mock.patch.object(os, "killpg") as kill,
        ):
            self.test_live_two_way_pipe_executable_and_exact_access_identities()
        cleanup.assert_called_once()
        kill.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux executable/fd identity")
    def test_live_two_way_pipe_executable_and_exact_access_identities(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ready = root / "ready"
            script = (
                "import ctypes, json, os, pathlib, sys\n"
                "a, b = os.pipe()\n"
                "c, d = os.pipe()\n"
                "leaf = os.fork()\n"
                "ctypes.CDLL(None).prctl(15, b'llvm-symbolizer', 0, 0, 0)\n"
                "if not leaf:\n"
                "    os.close(b); os.close(c)\n"
                "    os.write(d, b'R')\n"
                "    os.read(a, 1)\n"
                "    os._exit(0)\n"
                "os.close(a); os.close(d)\n"
                "assert os.read(c, 1) == b'R'\n"
                "data = {'leaf': leaf, 'read_fd': c, 'write_fd': b,\n"
                "        'leaf_read': a, 'leaf_write': d,\n"
                "        'read_pipe': os.fstat(c).st_ino,\n"
                "        'write_pipe': os.fstat(b).st_ino}\n"
                + self.ready_json_script(ready)
                + "sys.stdin.buffer.read(1)\n"
                "os.write(b, b'Q')\n"
                "assert os.waitpid(leaf, 0)[0] == leaf\n"
            )
            process = subprocess.Popen(
                [sys.executable, "-c", script],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                deadline = time.monotonic() + 5
                while not ready.exists():
                    self.assertLess(
                        time.monotonic(), deadline, "pipe fixture not ready"
                    )
                    time.sleep(0.01)
                data = json.loads(ready.read_text())
                proc = root / "proc"
                proc.mkdir()
                for pid in (process.pid, data["leaf"]):
                    (proc / str(pid)).symlink_to(f"/proc/{pid}")
                with mock.patch.object(time, "monotonic", return_value=0):
                    result = merge_timeout_snapshot(process, proc_root=proc)
                members = {
                    member["pid"]: member["detail"] for member in result["processes"]
                }
                expected_exe = Path(sys.executable).resolve()
                for detail in members.values():
                    self.assertEqual(detail["identity"], "stable")
                    self.assertEqual(detail["exe"]["name"], expected_exe.name)
                    self.assertEqual(detail["exe"]["ino"], expected_exe.stat().st_ino)
                    self.assertEqual(detail["exe"]["dev"], expected_exe.stat().st_dev)
                    self.assertEqual(detail["fd_scan"], "complete")
                self.assertEqual(set(members), {process.pid, data["leaf"]})
                endpoints = {
                    (pid, fd["fd"], fd["pipe"], fd["mode"])
                    for pid, detail in members.items()
                    for fd in detail["fds"]
                }
                self.assertIn(
                    (process.pid, data["read_fd"], data["read_pipe"], "read"),
                    endpoints,
                )
                self.assertIn(
                    (data["leaf"], data["leaf_write"], data["read_pipe"], "write"),
                    endpoints,
                )
                self.assertIn(
                    (process.pid, data["write_fd"], data["write_pipe"], "write"),
                    endpoints,
                )
                self.assertIn(
                    (data["leaf"], data["leaf_read"], data["write_pipe"], "read"),
                    endpoints,
                )
                for pid in members:
                    self.assertIn(
                        (pid, 2, result["pipes"]["stderr"], "write"), endpoints
                    )
                    self.assertNotIn(
                        (pid, 2, result["pipes"]["stderr"], "read"), endpoints
                    )
                self.assertNotIn("llvm-symbolizer", json.dumps(result))
            finally:
                self.finish_pipe_fixture(process)
            self.assertEqual(process.returncode, 0)
            with self.assertRaises(ProcessLookupError):
                os.kill(data["leaf"], 0)

    def test_exact_identity_fixtures_freeze_observer_clock_during_host_pause(self):
        def make_advancing_clock(state, original):
            def advancing_clock():
                if state["observer_active"]:
                    state["injected_calls"].append(True)
                    return (0, 1)[len(state["injected_calls"]) - 1]
                return original()

            return advancing_clock

        def make_observer_pause(state, observer):
            def pause_during_observer(*args, **kwargs):
                state["calls"].append(True)
                state["observer_active"] = True
                try:
                    return observer(*args, **kwargs)
                finally:
                    state["observer_active"] = False

            return pause_during_observer

        original_observer = merge_timeout_snapshot
        for name in (
            "test_identity_modes_distinguish_internal_edge_from_shared_stderr",
            "test_live_two_way_pipe_executable_and_exact_access_identities",
        ):
            with self.subTest(fixture=name):
                state = {"calls": [], "injected_calls": [], "observer_active": False}
                advancing_clock = make_advancing_clock(state, time.monotonic)
                pause_during_observer = make_observer_pause(state, original_observer)
                with (
                    mock.patch.object(time, "monotonic", advancing_clock),
                    mock.patch(
                        __name__ + ".merge_timeout_snapshot", pause_during_observer
                    ),
                ):
                    getattr(self, name)()
                self.assertEqual(state["calls"], [True])
                self.assertEqual(state["injected_calls"], [])

    @unittest.skipUnless(sys.platform == "linux", "Linux executable/fd identity")
    def test_identity_unavailable_and_starttime_race_are_explicit(self):
        process = mock.Mock(pid=123, returncode=0, stdout=None, stderr=None)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory, _ = self.identity_fixture(root)
            self.identity_pipe(directory, 3, 901, os.O_RDONLY)
            original_open = os.open
            for failure, expected in (
                (FileNotFoundError(), "missing"),
                (PermissionError(), "inaccessible"),
            ):

                def open_exe(path, *args, failure=failure, **kwargs):
                    if path == directory / "exe":
                        raise failure
                    return original_open(path, *args, **kwargs)

                with (
                    self.subTest(expected=expected),
                    mock.patch.object(os, "open", side_effect=open_exe),
                ):
                    result = merge_timeout_snapshot(process, proc_root=root)
                detail = result["processes"][0]["detail"]
                self.assertEqual(detail["exe"], expected)
                self.assertEqual(detail["fds"], [])
                self.assertEqual(detail["fd_scan"], "identity-unavailable")
                self.assertNotIn("private", json.dumps(result))
            original_read = Path.open
            reads = 0

            def race(path, *args, **kwargs):
                nonlocal reads
                if path == directory / "stat":
                    reads += 1
                    if reads == 2:
                        return mock.mock_open(
                            read_data=b"123 (different) S 1 123 123 "
                            + b"0 " * 15
                            + b"8"
                        )()
                return original_read(path, *args, **kwargs)

            with mock.patch.object(Path, "open", new=race):
                detail = merge_timeout_snapshot(process, proc_root=root)["processes"][
                    0
                ]["detail"]
            self.assertEqual(
                detail,
                {"identity": "raced", "exe": "raced", "fds": [], "fd_scan": "raced"},
            )
            for failure, expected in (
                (FileNotFoundError(), "missing"),
                (PermissionError(), "inaccessible"),
            ):
                reads = 0

                def gone(path, *args, failure=failure, **kwargs):
                    nonlocal reads
                    if path == directory / "stat":
                        reads += 1
                        if reads == 2:
                            raise failure
                    return original_read(path, *args, **kwargs)

                with (
                    self.subTest(after=expected),
                    mock.patch.object(Path, "open", new=gone),
                ):
                    detail = merge_timeout_snapshot(process, proc_root=root)[
                        "processes"
                    ][0]["detail"]
                self.assertEqual(detail["identity"], expected)
                self.assertEqual(detail["fds"], [])

    @unittest.skipUnless(sys.platform == "linux", "Linux executable/fd identity")
    def test_identity_fd_errors_races_and_time_budget(self):
        process = mock.Mock(pid=123, returncode=0, stdout=None, stderr=None)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory, _ = self.identity_fixture(root)
            self.identity_pipe(directory, 3, 901, os.O_RDONLY)
            info = directory / "fdinfo/3"
            for content, expected in (
                (b"other: 1\n", "malformed"),
                (b"flags: bad\n", "truncated"),
                (b"x" * 4097, "truncated"),
            ):
                info.write_bytes(content)
                detail = merge_timeout_snapshot(process, proc_root=root)["processes"][
                    0
                ]["detail"]
                self.assertEqual(detail["fds"], [{"fd": 3, "state": expected}])
            info.unlink()
            detail = merge_timeout_snapshot(process, proc_root=root)["processes"][0][
                "detail"
            ]
            self.assertEqual(detail["fds"], [{"fd": 3, "state": "missing"}])
            info.write_bytes(b"flags: 0\nino: 901\n")
            original_read = Path.open

            def denied(path, *args, **kwargs):
                if path == info:
                    raise PermissionError("private path")
                return original_read(path, *args, **kwargs)

            with mock.patch.object(Path, "open", new=denied):
                result = merge_timeout_snapshot(process, proc_root=root)
            self.assertEqual(
                result["processes"][0]["detail"]["fds"],
                [{"fd": 3, "state": "inaccessible"}],
            )
            self.assertNotIn("private", json.dumps(result))
            original_link = os.readlink
            reads = 0

            def replaced(path, *args, **kwargs):
                nonlocal reads
                if path == directory / "fd/3":
                    reads += 1
                    if reads == 2:
                        return "pipe:[902]"
                return original_link(path, *args, **kwargs)

            with mock.patch.object(os, "readlink", side_effect=replaced):
                detail = merge_timeout_snapshot(process, proc_root=root)["processes"][
                    0
                ]["detail"]
            self.assertEqual(detail["fds"], [{"fd": 3, "state": "raced"}])
            with mock.patch.object(time, "monotonic", side_effect=[0, 0.2]):
                result = merge_timeout_snapshot(process, proc_root=root)
            self.assertEqual(result["scan"], "time-limit")
            self.assertEqual(result["processes"][0]["detail"]["fd_scan"], "time-limit")

    @unittest.skipUnless(sys.platform == "linux", "Linux executable/fd identity")
    def test_identity_partial_fd_scan_and_unusable_starttime(self):
        process = mock.Mock(pid=123, returncode=0, stdout=None, stderr=None)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory, _ = self.identity_fixture(root, name="python private")
            self.identity_pipe(directory, 3, 901, os.O_RDONLY)
            original_scan = os.scandir

            def interrupted():
                entry = mock.Mock()
                entry.name = "3"
                yield entry
                raise PermissionError("private path")

            def scan(path):
                if path == directory / "fd":
                    entries = mock.MagicMock()
                    entries.__enter__.return_value = interrupted()
                    return entries
                return original_scan(path)

            with mock.patch.object(os, "scandir", side_effect=scan):
                result = merge_timeout_snapshot(process, proc_root=root)
            detail = result["processes"][0]["detail"]
            self.assertEqual(detail["fd_scan"], "inaccessible")
            self.assertEqual(detail["fds"], [{"fd": 3, "pipe": 901, "mode": "read"}])
            self.assertEqual(detail["exe"]["name"], "python_private")
            self.assertNotIn(str(root), json.dumps(result))
            for start in (b"x", b"1" * 21):
                (directory / "stat").write_bytes(
                    b"123 (private) S 1 123 123 " + b"0 " * 15 + start
                )
                detail = merge_timeout_snapshot(process, proc_root=root)["processes"][
                    0
                ]["detail"]
                self.assertEqual(detail["identity"], "truncated")
                self.assertEqual(detail["fds"], [])
                self.assertEqual(detail["exe"], "unavailable")

    @unittest.skipUnless(sys.platform == "linux", "Linux executable/fd identity")
    def test_identity_fd_name_and_serialized_output_limits(self):
        process = mock.Mock(pid=123, returncode=0, stdout=None, stderr=None)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory, _ = self.identity_fixture(root, name="p" * 60)
            for fd in range(8):
                self.identity_pipe(directory, fd, 900 + fd, os.O_RDWR)
            result = merge_timeout_snapshot(process, proc_root=root)
            detail = result["processes"][0]["detail"]
            self.assertEqual(detail["fd_scan"], "complete")
            self.assertEqual(len(detail["fds"]), 8)
            self.assertEqual({fd["mode"] for fd in detail["fds"]}, {"read-write"})
            self.assertEqual(detail["exe"]["name"], "p" * 48)
            self.assertTrue(detail["exe"]["name_truncated"])
            self.identity_pipe(directory, 8, 908, os.O_RDONLY)
            detail = merge_timeout_snapshot(process, proc_root=root)["processes"][0][
                "detail"
            ]
            self.assertEqual(detail["fd_scan"], "fd-limit")
            self.assertEqual(len(detail["fds"]), 8)
            for pid in range(124, 131):
                child, _ = self.identity_fixture(root, pid, name="p" * 60)
                for fd in range(8):
                    self.identity_pipe(child, fd, 18446744073709551615, os.O_WRONLY)
            with mock.patch.object(time, "monotonic", return_value=0):
                result = merge_timeout_snapshot(process, proc_root=root)
            self.assertEqual(len(result["processes"]), 8)
            self.assertIn(
                "output-limit",
                [member["detail"]["identity"] for member in result["processes"]],
            )
            self.assertLess(len(json.dumps(result)), 8192)
            self.assertEqual(
                result["detail_limits"], {"fds": 8, "name": 48, "bytes": 3072}
            )

    @unittest.skipUnless(sys.platform == "linux", "Linux nonreaping wait status")
    def test_nonreaping_poll_states_and_unavailable_status(self):
        process = mock.Mock(pid=123, returncode=None, stdout=None, stderr=None)
        process.poll.side_effect = AssertionError("observer must not reap")
        for status, expected in (
            (None, None),
            (mock.Mock(si_code=os.CLD_EXITED, si_status=7), 7),
            (
                mock.Mock(si_code=os.CLD_KILLED, si_status=signal.SIGTERM),
                -signal.SIGTERM,
            ),
            (
                mock.Mock(si_code=os.CLD_DUMPED, si_status=signal.SIGABRT),
                -signal.SIGABRT,
            ),
        ):
            with (
                self.subTest(expected=expected),
                mock.patch.object(os, "waitid", return_value=status) as wait,
                mock.patch.object(sys, "platform", "darwin"),
            ):
                snapshot = merge_timeout_snapshot(process)
            self.assertEqual(snapshot["poll"], expected)
            self.assertIsNone(process.returncode)
            json.dumps(snapshot)
            wait.assert_called_once_with(
                os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
            )
        for failure in (ChildProcessError(), PermissionError(), OSError()):
            with (
                self.subTest(failure=type(failure).__name__),
                mock.patch.object(os, "waitid", side_effect=failure),
                mock.patch.object(sys, "platform", "darwin"),
            ):
                snapshot = merge_timeout_snapshot(process)
            self.assertEqual(snapshot["poll"], "unavailable")
            json.dumps(snapshot)
        with (
            mock.patch.object(os, "WNOWAIT"),
            mock.patch.object(os, "waitid") as wait,
            mock.patch.object(sys, "platform", "darwin"),
        ):
            del os.WNOWAIT
            self.assertEqual(merge_timeout_snapshot(process)["poll"], "unavailable")
        wait.assert_not_called()
        process.returncode = 9
        with (
            mock.patch.object(os, "waitid") as wait,
            mock.patch.object(sys, "platform", "darwin"),
        ):
            self.assertEqual(merge_timeout_snapshot(process)["poll"], 9)
        wait.assert_not_called()
        process.poll.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux nonreaping wait status")
    def test_exited_leader_reserved_until_first_caller_signal(self):
        original_wait = subprocess.Popen.communicate
        original_kill = os.killpg
        expired = subprocess.TimeoutExpired("merge", 30, output="retained output")
        processes = []
        signals = []

        def wait(process, *args, **kwargs):
            if not processes:
                processes.append(process)
                # Synchronize with actual exit without consuming the wait status.
                status = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
                self.assertEqual(status.si_pid, process.pid)
                self.assertEqual(status.si_status, 7)
                raise expired
            return original_wait(process, *args, **kwargs)

        def kill(pid, sig):
            process = processes[0]
            self.assertEqual(pid, process.pid)
            if not signals:
                self.assertEqual(sig, signal.SIGTERM)
                self.assertIsNone(process.returncode, "observer reaped the leader")
                status = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                self.assertEqual(status.si_pid, pid)
                self.assertIn('"poll": 7', expired.__notes__[0])
                # This signal is safe: the waitable child still owns the PID.
                original_kill(pid, sig)
            # Do not send a real signal after the caller has reaped our fixture.
            signals.append((pid, sig))

        with (
            mock.patch.object(subprocess.Popen, "communicate", new=wait),
            mock.patch.object(fuzz.os, "killpg", side_effect=kill),
            self.assertRaises(subprocess.TimeoutExpired) as raised,
        ):
            sanitizer_merge_execute(
                fuzz.run_merge,
                [],
                [sys.executable, "-c", "raise SystemExit(7)"],
                cwd=Path.cwd(),
            )
        self.assertIs(raised.exception, expired)
        self.assertEqual(expired.output, "retained output")
        process = processes[0]
        self.assertEqual(process.returncode, 7)
        self.assertEqual(
            signals, [(process.pid, signal.SIGTERM), (process.pid, signal.SIGKILL)]
        )
        snapshot = json.loads(expired.__notes__[0].partition(": ")[2])
        self.assertEqual(snapshot["poll"], 7)
        self.assertEqual(snapshot["processes"][0]["state"], "Z")
        with self.assertRaises(ChildProcessError):
            os.waitpid(process.pid, os.WNOHANG)

    def test_success_and_first_timeout_only(self):
        process = mock.Mock(pid=123)
        first = subprocess.TimeoutExpired("merge", 30)
        later = subprocess.TimeoutExpired("merge", 5)

        def run(*_args, **_kwargs):
            try:
                process.communicate = lambda **kw: subprocess.Popen.communicate(
                    process, **kw
                )
                process.communicate(timeout=30)
            except subprocess.TimeoutExpired as error:
                self.assertIs(error, first)
                self.assertEqual(
                    error.__notes__, ['merge pre-termination: {"pid": 123}']
                )
                with self.assertRaises(subprocess.TimeoutExpired) as raised:
                    process.communicate(timeout=5)
                self.assertIs(raised.exception, later)
                raise

        with (
            mock.patch.object(
                subprocess.Popen, "communicate", side_effect=[first, later]
            ) as wait,
            mock.patch.object(
                sys.modules[__name__],
                "merge_timeout_snapshot",
                return_value={"pid": 123},
            ) as observe,
            self.assertRaises(subprocess.TimeoutExpired) as raised,
        ):
            sanitizer_merge_execute(run, [], ["merge"])
        self.assertIs(raised.exception, first)
        self.assertEqual(wait.call_count, 2)
        observe.assert_called_once_with(process)
        self.assertFalse(hasattr(later, "__notes__"))
        completed = []
        with (
            mock.patch.object(subprocess.Popen, "communicate", return_value=("ok", "")),
            mock.patch.object(
                sys.modules[__name__], "merge_timeout_snapshot"
            ) as observe,
        ):

            def success(*_args, **kwargs):
                self.assertEqual(kwargs["timeout"], 30)
                subprocess.Popen.communicate(process, timeout=30)
                return "success"

            self.assertEqual(
                sanitizer_merge_execute(success, completed, ["merge"]), "success"
            )
        observe.assert_not_called()
        self.assertEqual(completed, ["success"])

    def test_observer_errors_leave_same_timeout_and_cleanup(self):
        for failure in (
            OSError("unavailable"),
            RuntimeError("broken"),
            KeyboardInterrupt(),
        ):
            expired = subprocess.TimeoutExpired("merge", 30)
            cleaned = []
            process = mock.Mock(pid=123)

            def run(*_args, process=process, cleaned=cleaned, **_kwargs):
                try:
                    subprocess.Popen.communicate(process, timeout=30)
                finally:
                    cleaned.append(True)

            with (
                self.subTest(failure=type(failure).__name__),
                mock.patch.object(subprocess.Popen, "communicate", side_effect=expired),
                mock.patch.object(
                    sys.modules[__name__], "merge_timeout_snapshot", side_effect=failure
                ),
                self.assertRaises(subprocess.TimeoutExpired) as raised,
            ):
                sanitizer_merge_execute(run, [], ["merge"])
            self.assertIs(raised.exception, expired)
            self.assertEqual(cleaned, [True])
            self.assertIn("merge pre-termination: <observer-error>", expired.__notes__)

    def test_snapshot_note_output_is_bounded(self):
        expired = subprocess.TimeoutExpired("merge", 30)
        process = mock.Mock()

        def run(*_args, **_kwargs):
            subprocess.Popen.communicate(process, timeout=30)

        with (
            mock.patch.object(subprocess.Popen, "communicate", side_effect=expired),
            mock.patch.object(
                sys.modules[__name__],
                "merge_timeout_snapshot",
                return_value={"oversized": "x" * 10000},
            ),
            self.assertRaises(subprocess.TimeoutExpired) as raised,
        ):
            sanitizer_merge_execute(run, [], ["merge"])
        self.assertIs(raised.exception, expired)
        self.assertEqual(
            len(expired.__notes__[0]),
            len("merge pre-termination: ") + 8192 + len(" <truncated>"),
        )
        self.assertTrue(expired.__notes__[0].endswith(" <truncated>"))

    @unittest.skipUnless(sys.platform == "linux", "Linux proc snapshot")
    def test_missing_inaccessible_malformed_and_oversized_processes(self):
        process = mock.Mock(pid=123, returncode=None, stdout=None, stderr=None)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for failure, counter in (
                (FileNotFoundError(), "missing"),
                (PermissionError(), "inaccessible"),
                (OSError(), "other"),
            ):
                with mock.patch.object(Path, "open", side_effect=failure):
                    result = merge_timeout_snapshot(process, proc_root=root)
                self.assertEqual(result["errors"][counter], 1)
                self.assertEqual(result["processes"], [])
                self.assertEqual(
                    result["pipes"], {"stdout": "unavailable", "stderr": "unavailable"}
                )
            child = root / "123"
            child.mkdir()
            for data in (b"short", b"x" * 4097):
                (child / "stat").write_bytes(data)
                self.assertEqual(
                    merge_timeout_snapshot(process, proc_root=root)["errors"]["other"],
                    1,
                )
            (child / "stat").write_bytes(
                b"123 (private (name)) S 1 123 123 " + b"0 " * 16
            )
            (child / "wchan").write_bytes(b"w" * 65)
            result = merge_timeout_snapshot(process, proc_root=root)
            self.assertEqual(result["processes"][0]["wchan"], "unavailable")
            self.assertEqual(result["processes"][0]["stdout"], "unavailable")
            self.assertNotIn("private", json.dumps(result))
        with mock.patch.object(sys, "platform", "darwin"):
            self.assertEqual(merge_timeout_snapshot(process)["scan"], "unsupported")

    @unittest.skipUnless(sys.platform == "linux", "Linux proc snapshot")
    def test_scan_errors_retain_partial_snapshot(self):
        process = mock.Mock(pid=123, returncode=None, stdout=None, stderr=None)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for pid in (123, 124):
                child = root / str(pid)
                (child / "fd").mkdir(parents=True)
                (child / "stat").write_bytes(
                    f"{pid} (private name) S 1 123 123 ".encode() + b"0 " * 16
                )
                (child / "fd/1").symlink_to("pipe:[456]")

            def interrupted_entries():
                entry = mock.Mock()
                entry.name = "124"
                yield entry
                raise OSError("private host path")

            for failure in (
                PermissionError("private host path"),
                OSError("private host path"),
            ):
                with self.subTest(failure=type(failure).__name__):
                    with mock.patch.object(os, "scandir", side_effect=failure):
                        result = merge_timeout_snapshot(process, proc_root=root)
                    self.assertEqual([p["pid"] for p in result["processes"]], [123])
                    self.assertEqual(result["processes"][0]["stdout"], 456)
                    self.assertEqual(result["scan"], "error")
                    self.assertEqual(result["errors"]["other"], 1)
                    self.assertEqual(result["pid"], 123)
                    self.assertEqual(result["pipes"]["stdout"], "unavailable")
                    self.assertNotIn("private", json.dumps(result))

            entries = mock.MagicMock()
            entries.__enter__.return_value = interrupted_entries()
            with mock.patch.object(os, "scandir", return_value=entries):
                result = merge_timeout_snapshot(process, proc_root=root)
            self.assertEqual([p["pid"] for p in result["processes"]], [123, 124])
            self.assertEqual(result["scan"], "error")
            self.assertEqual(result["errors"]["other"], 1)
            self.assertNotIn("private", json.dumps(result))

            result = merge_timeout_snapshot(process, proc_root=root)
            self.assertEqual(result["scan"], "complete")
            self.assertEqual(result["errors"]["other"], 0)
            self.assertEqual({p["pid"] for p in result["processes"]}, {123, 124})
            (root / "123" / "stat").unlink()
            with mock.patch.object(os, "scandir", side_effect=PermissionError):
                result = merge_timeout_snapshot(process, proc_root=root)
            self.assertEqual(result["processes"], [])
            self.assertEqual(
                result["errors"], {"missing": 1, "inaccessible": 0, "other": 1}
            )
            self.assertEqual(result["scan"], "error")
            json.dumps(result)

    @unittest.skipUnless(sys.platform == "linux", "Linux proc snapshot")
    def test_scan_error_keeps_timeout_and_cleanup_order(self):
        expired = subprocess.TimeoutExpired("merge", 30, output="retained output")
        process = mock.Mock(pid=123, returncode=0, stdout=None, stderr=None)
        events = []
        original_snapshot = merge_timeout_snapshot

        def observe(child):
            events.append("observe")
            return original_snapshot(child, proc_root=Path(directory))

        def run(*_args, **_kwargs):
            try:
                subprocess.Popen.communicate(process, timeout=30)
            except subprocess.TimeoutExpired:
                events.append("signal")
                raise
            finally:
                events.append("cleanup")

        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.object(
                os, "scandir", side_effect=PermissionError("private path")
            ),
            mock.patch.object(subprocess.Popen, "communicate", side_effect=expired),
            mock.patch.object(
                sys.modules[__name__], "merge_timeout_snapshot", side_effect=observe
            ),
            self.assertRaises(subprocess.TimeoutExpired) as raised,
        ):
            sanitizer_merge_execute(run, [], ["merge"])
        self.assertIs(raised.exception, expired)
        self.assertEqual(expired.output, "retained output")
        self.assertEqual(events, ["observe", "signal", "cleanup"])
        snapshot = json.loads(expired.__notes__[0].partition(": ")[2])
        self.assertEqual(snapshot["pid"], 123)
        self.assertEqual(snapshot["scan"], "error")
        self.assertEqual(snapshot["errors"]["other"], 1)
        self.assertNotIn("private", expired.__notes__[0])

    @unittest.skipUnless(sys.platform == "linux", "Linux proc snapshot")
    def test_scan_time_entry_group_and_read_bounds(self):
        process = mock.Mock(pid=123, returncode=None, stdout=None, stderr=None)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for pid in range(123, 133):
                child = root / str(pid)
                (child / "fd").mkdir(parents=True)
                (child / "stat").write_bytes(
                    f"{pid} (hidden name) S 1 123 123 ".encode() + b"0 " * 16
                )
                (child / "wchan").write_bytes(b"wait_for_test")
                (child / "fd/1").symlink_to("pipe:[456]")
                (child / "fd/2").symlink_to("/hidden/path")
            with mock.patch.object(time, "monotonic", return_value=0):
                result = merge_timeout_snapshot(process, proc_root=root)
            self.assertEqual(result["scan"], "group-limit")
            self.assertEqual(len(result["processes"]), 8)
            self.assertEqual(result["processes"][0]["stdout"], 456)
            self.assertEqual(result["processes"][0]["stderr"], "not-pipe")
            self.assertLess(len(json.dumps(result)), 4096)
            with mock.patch.object(time, "monotonic", side_effect=[0, 0.3]):
                self.assertEqual(
                    merge_timeout_snapshot(process, proc_root=root)["scan"],
                    "time-limit",
                )
            entries = mock.MagicMock()
            entry = mock.Mock()
            entry.name = "999"
            entries.__enter__.return_value = iter([entry] * 5000)
            with (
                mock.patch.object(os, "scandir", return_value=entries),
                mock.patch.object(Path, "open", side_effect=FileNotFoundError) as read,
                mock.patch.object(time, "monotonic", return_value=0),
            ):
                result = merge_timeout_snapshot(process, proc_root=root)
            self.assertEqual(result["scan"], "entry-limit")
            self.assertEqual(read.call_count, 4097)

    @unittest.skipUnless(sys.platform == "linux", "Linux descendant ownership control")
    def test_live_child_and_exited_parent_pipe_holder_before_termination(self):
        # Adopt only this fixture's orphan, then restore the caller's setting.
        libc = ctypes.CDLL(None, use_errno=True)
        previous = ctypes.c_int()
        self.assertEqual(libc.prctl(37, ctypes.byref(previous), 0, 0, 0), 0)
        self.assertEqual(libc.prctl(36, 1, 0, 0, 0), 0)
        self.addCleanup(lambda: libc.prctl(36, previous.value, 0, 0, 0))
        for mode in ("success", "live", "holder", "observer-error"):
            with self.subTest(mode=mode):
                self.check_observed_process(mode)

    @unittest.skipUnless(sys.platform == "linux", "Linux descendant ownership control")
    def test_known_holder_membership_with_partial_host_snapshot(self):
        libc = ctypes.CDLL(None, use_errno=True)
        previous = ctypes.c_int()
        self.assertEqual(libc.prctl(37, ctypes.byref(previous), 0, 0, 0), 0)
        self.assertEqual(libc.prctl(36, 1, 0, 0, 0), 0)
        self.addCleanup(lambda: libc.prctl(36, previous.value, 0, 0, 0))
        for limit in ("entry-limit", "time-limit"):
            with self.subTest(limit=limit):
                self.check_observed_process("holder", partial_scan=limit)

    @unittest.skipUnless(sys.platform == "linux", "Linux process ownership control")
    def test_success_does_not_signal_reaped_process_group(self):
        original_wait = subprocess.Popen.communicate
        reaped = []

        def wait(process, *args, **kwargs):
            result = original_wait(process, *args, **kwargs)
            self.assertEqual(process.returncode, 0)
            with self.assertRaises(ProcessLookupError):
                os.kill(process.pid, 0)
            with self.assertRaises(ChildProcessError):
                os.waitpid(process.pid, os.WNOHANG)
            reaped.append(process.pid)
            return result

        with (
            mock.patch.object(subprocess.Popen, "communicate", new=wait),
            # Suppress every signal, including any stale numeric group identity.
            mock.patch.object(os, "killpg", side_effect=ProcessLookupError) as kill,
        ):
            self.check_observed_process("success")
        self.assertEqual(len(reaped), 1)
        kill.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux process ownership control")
    def test_delayed_success_retains_normal_timeout_without_signals(self):
        original_run = fuzz.run_merge

        def run(*args, **kwargs):
            self.assertEqual(
                kwargs["timeout"],
                30,
                "delayed success must retain the normal merge timeout",
            )
            return original_run(*args, **kwargs)

        with mock.patch.object(fuzz, "run_merge", side_effect=run):
            self.check_observed_process("success", success_delay=0.2)

    def check_observed_process(self, mode, *, partial_scan=None, success_delay=0):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ready = root / "ready"
            release = root / "release"
            descendant = root / "descendant"
            script = root / "probe.py"
            script.write_text(
                "import os, pathlib, sys, time\n"
                "print('diagnostic marker', flush=True)\n"
                "print('diagnostic marker', file=sys.stderr, flush=True)\n"
                f"mode = {mode!r}\n"
                "if mode == 'holder':\n"
                "    pid = os.fork()\n"
                "    if pid: os._exit(0)\n"
                f"    pathlib.Path({str(descendant)!r}).write_text(str(os.getpid()))\n"
                f"pathlib.Path({str(ready)!r}).touch()\n"
                f"if mode == 'success' and {success_delay!r}:\n"
                f"    while not pathlib.Path({str(release)!r}).exists(): time.sleep(0.01)\n"
                f"    time.sleep({success_delay!r})\n"
                "if mode != 'success': time.sleep(60)\n"
            )
            original_wait = subprocess.Popen.communicate
            original_kill = os.killpg
            errors = []
            termination_observations = []
            holder_members = []
            pids = []
            first = True
            original_snapshot = merge_timeout_snapshot

            def observe(process):
                if partial_scan is None:
                    snapshot = original_snapshot(process)
                else:
                    # Exhaust the real observer's unchanged bounds without
                    # depending on host process count, ordering or scheduler.
                    entries = mock.MagicMock()
                    entry = mock.Mock()
                    entry.name = "fixture-unrelated"
                    entries.__enter__.return_value = iter([entry] * 4097)
                    clock = {"return_value": 0}
                    if partial_scan == "time-limit":
                        clock = {"side_effect": [0, 0.2]}
                    with (
                        mock.patch.object(os, "scandir", return_value=entries),
                        mock.patch.object(time, "monotonic", **clock),
                    ):
                        snapshot = original_snapshot(process)
                    self.assertEqual(snapshot["scan"], partial_scan)
                    self.assertNotIn(
                        int(descendant.read_text()),
                        [member["pid"] for member in snapshot["processes"]],
                    )
                if mode == "holder":
                    # The bounded host scan may omit this known fixture PID.
                    # Capture its real ownership/pipes directly, before any
                    # signal; keep the diagnostic host snapshot unmodified.
                    target = int(descendant.read_text())
                    member = {
                        "pid": target,
                        "pgrp": os.getpgid(target),
                        "session": os.getsid(target),
                    }
                    self.assertEqual(termination_observations, [])
                    self.assertEqual(member["pgrp"], process.pid)
                    self.assertEqual(member["session"], process.pid)
                    for fd, name in ((1, "stdout"), (2, "stderr")):
                        self.assertEqual(
                            os.readlink(f"/proc/{target}/fd/{fd}"),
                            f"pipe:[{snapshot['pipes'][name]}]",
                        )
                        member[name] = snapshot["pipes"][name]
                    holder_members.append(member)
                return snapshot

            def wait(process, *args, **kwargs):
                nonlocal first
                if first:
                    first = False
                    pids.append(process.pid)
                    deadline = time.monotonic() + 5
                    while not ready.exists() or (
                        mode == "holder"
                        and os.waitid(
                            os.P_PID,
                            process.pid,
                            os.WEXITED | os.WNOHANG | os.WNOWAIT,
                        )
                        is None
                    ):
                        self.assertLess(
                            time.monotonic(),
                            deadline,
                            "fixture did not become ready",
                        )
                        time.sleep(0.01)
                    release.touch()
                try:
                    return original_wait(process, *args, **kwargs)
                except subprocess.TimeoutExpired as error:
                    errors.append(error)
                    raise

            def kill(pid, sig):
                # No termination may precede the observation note.
                termination_observations.append(
                    bool(errors)
                    and any(
                        note.startswith("merge pre-termination: ")
                        for note in getattr(errors[0], "__notes__", [])
                    )
                )
                return original_kill(pid, sig)

            def run(*args, **kwargs):
                if mode != "success":
                    kwargs["timeout"] = 0.1
                return fuzz.run_merge(*args, **kwargs)

            completed = []
            try:
                with (
                    mock.patch.object(subprocess.Popen, "communicate", new=wait),
                    mock.patch.object(fuzz.os, "killpg", side_effect=kill),
                    mock.patch.object(
                        sys.modules[__name__],
                        "merge_timeout_snapshot",
                        side_effect=RuntimeError("observer failed")
                        if mode == "observer-error"
                        else observe,
                    ),
                ):
                    if mode == "success":
                        sanitizer_merge_execute(
                            run, completed, [sys.executable, str(script)], cwd=root
                        )
                        self.assertEqual(len(completed), 1)
                        self.assertEqual(errors, [])
                        self.assertEqual(termination_observations, [])
                    else:
                        with self.assertRaises(subprocess.TimeoutExpired) as raised:
                            sanitizer_merge_execute(
                                run,
                                completed,
                                [sys.executable, str(script)],
                                cwd=root,
                            )
                        self.assertIs(raised.exception, errors[0])
                        self.assertTrue(termination_observations)
                        self.assertTrue(
                            all(termination_observations),
                            "termination preceded observation",
                        )
                        note = next(
                            n
                            for n in raised.exception.__notes__
                            if n.startswith("merge pre-termination: ")
                        )
                        if mode == "observer-error":
                            self.assertEqual(
                                note, "merge pre-termination: <observer-error>"
                            )
                            self.assertEqual(completed, [])
                            return
                        snapshot = json.loads(note.partition(": ")[2])
                        self.assertEqual(snapshot["pid"], pids[0])
                        self.assertEqual(
                            snapshot["poll"], None if mode == "live" else 0
                        )
                        target = (
                            pids[0] if mode == "live" else int(descendant.read_text())
                        )
                        members = (
                            holder_members
                            if mode == "holder"
                            else snapshot["processes"]
                        )
                        member = next((p for p in members if p["pid"] == target), None)
                        self.assertIsNotNone(member, "known owned member absent")
                        self.assertEqual(member["pgrp"], pids[0])
                        self.assertEqual(member["stdout"], snapshot["pipes"]["stdout"])
                        self.assertEqual(member["stderr"], snapshot["pipes"]["stderr"])
                        self.assertEqual(completed, [])
                with self.assertRaises(ProcessLookupError):
                    os.kill(pids[0], 0)
            finally:
                # run_merge owns group termination and direct-child reaping.
                for pid in pids:
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
                if descendant.exists():
                    pid = int(descendant.read_text())
                    deadline = time.monotonic() + 5
                    while True:
                        waited, _ = os.waitpid(pid, os.WNOHANG)
                        if waited == pid:
                            break
                        self.assertLess(
                            time.monotonic(),
                            deadline,
                            "owned orphan was not reaped",
                        )
                        time.sleep(0.01)
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)


class FuzzMergeSanitizerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.build = Path(cls.tmp.name)
        source = cls.build / "merge_probe.c"
        source.write_text(
            "#include <stdint.h>\n#include <stddef.h>\n"
            "int LLVMFuzzerTestOneInput(const uint8_t *p, size_t n) {\n"
            "  if (n && p[0] == 'B') { volatile int *q = (int *)0; *q = 1; }\n"
            "  return 0;\n}\n"
        )
        cls.binary = cls.build / "merge_probe"
        subprocess.run(
            [
                "clang",
                "-g",
                "-O1",
                "-fsanitize=fuzzer,address",
                str(source),
                "-o",
                str(cls.binary),
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.corpus = self.root / "corpus"
        self.corpus.mkdir()
        self.minimized = self.root / "minimized/corpus"
        self.minimized.mkdir(parents=True)
        (self.minimized / "previous.bin").write_bytes(b"previous")
        self.completed = []
        original_run = fuzz.run_merge
        self.production_run = original_run

        def execute(*args, **kwargs):
            return sanitizer_merge_execute(
                original_run, self.completed, *args, **kwargs
            )

        patcher = mock.patch.object(fuzz, "run_merge", side_effect=execute)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_timeout_captures_stalled_child_before_cleanup(self):
        script = self.root / "stall.py"
        pidfile = self.root / "pid"
        readyfile = self.root / "ready"
        script.write_text(
            f"#!{sys.executable}\n"
            "import os, pathlib, sys, time\n"
            # Startup must not consume the deliberate 0.5s stall timeout.
            "time.sleep(0.8)\n"
            f"pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid()))\n"
            "control = next(a.split('=', 1)[1] for a in sys.argv if a.startswith('-merge_control_file='))\n"
            "pathlib.Path(control).write_bytes(b'control marker\\xff')\n"
            "print('stdout marker', flush=True)\n"
            "print('stderr marker', file=sys.stderr, flush=True)\n"
            f"pathlib.Path({str(readyfile)!r}).touch()\n"
            "time.sleep(60)\n"
        )
        script.chmod(0o755)
        (self.corpus / "good").write_bytes(b"AA")
        original_communicate = subprocess.Popen.communicate
        first_communicate = True
        timeout_errors = []

        def communicate(process, *args, **kwargs):
            nonlocal first_communicate
            if first_communicate:
                # Consume the handshake even on failure so cleanup can reap.
                first_communicate = False
                deadline = time.monotonic() + 30
                while not readyfile.is_file():
                    if process.poll() is not None or time.monotonic() >= deadline:
                        self.fail("stall probe failed to become ready")
                    time.sleep(0.01)
            try:
                return original_communicate(process, *args, **kwargs)
            except subprocess.TimeoutExpired as error:
                timeout_errors.append(error)
                raise

        with (
            mock.patch.object(fuzz, "run_merge") as merge,
            mock.patch.object(subprocess.Popen, "communicate", new=communicate),
        ):

            def stalled(*args, **kwargs):
                kwargs["timeout"] = 0.5
                return self.production_run(*args, **kwargs)

            merge.side_effect = lambda *a, **kw: sanitizer_merge_execute(
                stalled, self.completed, *a, **kw
            )
            with self.assertRaises(subprocess.TimeoutExpired) as raised:
                fuzz.minimize(script, self.corpus, self.root)
        self.assertIs(raised.exception, timeout_errors[0])
        notes = "\n".join(getattr(raised.exception, "__notes__", []))
        self.assertIn("stdout marker", notes)
        self.assertIn("stderr marker", notes)
        self.assertIn(r"control marker\xff", notes)
        self.assertEqual(self.completed, [])
        self.assertEqual((self.minimized / "previous.bin").read_bytes(), b"previous")
        self.assertEqual(list(self.root.glob(".corpus*-*")), [])
        with self.assertRaises(ProcessLookupError):
            os.kill(int(pidfile.read_text()), 0)

    def test_timeout_diagnostics_bound_and_report_missing_or_unreadable_control(self):
        for control, expected in (
            (self.root / "missing", "<absent>"),
            (self.root, "<read-error:"),
        ):
            with self.subTest(control=control):
                error = subprocess.TimeoutExpired(
                    "merge", 30, output=b"x" * 4097, stderr=None
                )
                with self.assertRaises(subprocess.TimeoutExpired) as raised:
                    sanitizer_merge_execute(
                        mock.Mock(side_effect=error),
                        self.completed,
                        [f"-merge_control_file={control}"],
                        cwd=self.root,
                    )
                self.assertIs(raised.exception, error)
                notes = "\n".join(error.__notes__)
                self.assertIn("<truncated>", notes)
                self.assertIn("merge timeout stderr: <absent>", notes)
                self.assertIn(expected, notes)
                self.assertEqual(self.completed, [])

    def test_timeout_diagnostics_truncate_control_bytes(self):
        control = self.root / "control"
        control.write_bytes(b"z" * 4097)
        error = subprocess.TimeoutExpired("merge", 30)
        with self.assertRaises(subprocess.TimeoutExpired):
            sanitizer_merge_execute(
                mock.Mock(side_effect=error),
                self.completed,
                [f"-merge_control_file={control}"],
                cwd=self.root,
            )
        self.assertIn("<truncated>", error.__notes__[0])

    def test_safe_merge_ignores_preexisting_crashes(self):
        stale = self.root / "crash-unrelated"
        stale.write_bytes(b"unrelated")
        (self.corpus / "good").write_bytes(b"AA")
        fuzz.minimize(self.binary, self.corpus, self.root)
        self.assertEqual(self.completed[0].returncode, 0)
        self.assertIn(b"AA", [p.read_bytes() for p in self.minimized.iterdir()])
        self.assertFalse((self.minimized / "previous.bin").exists())
        self.assertEqual(list(self.root.glob("crash-*")), [stale])
        self.assertEqual(stale.read_bytes(), b"unrelated")
        self.assertEqual(list(self.root.glob(".corpus*-*")), [])

    def test_sanitizer_merge_retains_exact_reproducer_and_previous_output(self):
        for mixed in (False, True):
            with self.subTest(mixed=mixed):
                (self.corpus / "bad").write_bytes(b"B")
                if mixed:
                    (self.corpus / "good").write_bytes(b"AA")
                previous_artifacts = set(self.root.glob("crash-*"))
                with self.assertRaisesRegex(OSError, "merge produced crash artifacts"):
                    fuzz.minimize(self.binary, self.corpus, self.root)
                self.assertEqual(self.completed[-1].returncode, 0)
                self.assertIn("ERROR: AddressSanitizer:", self.completed[-1].stderr)
                if mixed:
                    self.assertIn(
                        "MERGE-OUTER: successful in 2 attempt(s)",
                        self.completed[-1].stderr,
                    )
                artifacts = set(self.root.glob("crash-*")) - previous_artifacts
                self.assertEqual(len(artifacts), 1)
                retained = [p for d in artifacts for p in d.rglob("*") if p.is_file()]
                self.assertEqual([p.read_bytes() for p in retained], [b"B"])
                self.assertEqual(
                    list(self.minimized.iterdir()), [self.minimized / "previous.bin"]
                )
                self.assertEqual(
                    (self.minimized / "previous.bin").read_bytes(), b"previous"
                )
                self.assertEqual(list(self.root.glob(".corpus*-*")), [])


if __name__ == "__main__":
    unittest.main()
