#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Focused, socket-free controls for the Redis TLS integration probe."""

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import test_redis_tls as probe


class ProbeControls(unittest.TestCase):
    def test_certificate_rejection_status_is_specific(self):
        for success, status in ((True, 0), (False, 3)):
            probe.check_client_status(
                subprocess.CompletedProcess([], status, stderr=b""), success, "case"
            )
        for status in (-11, -6, 1, 2, 127):
            with (
                self.subTest(status=status),
                self.assertRaisesRegex(AssertionError, "unexpected client status"),
            ):
                probe.check_client_status(
                    subprocess.CompletedProcess([], status, stderr=b""), False, "case"
                )
        with self.assertRaisesRegex(AssertionError, "unexpected client status 3"):
            probe.check_client_status(
                subprocess.CompletedProcess([], 3, stderr=b""), True, "case"
            )

    def test_optimized_execution_stops_before_fixture_creation(self):
        for arguments in ([], ["--nginx-binary", "unused", "--module", "unused"]):
            with (
                self.subTest(arguments=arguments),
                tempfile.TemporaryDirectory() as tmp,
            ):
                result = subprocess.run(
                    [
                        sys.executable,
                        str(pathlib.Path(probe.__file__).resolve()),
                        *arguments,
                    ],
                    env={**os.environ, "PYTHONOPTIMIZE": "1", "TMPDIR": tmp},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn("requires Python without optimization", result.stderr)
                self.assertEqual(list(pathlib.Path(tmp).iterdir()), [])

    def test_docker_guard_stops_before_fixture_creation(self):
        with (
            mock.patch.object(
                sys, "argv", ["probe", "--nginx-binary", "unused", "--module", "unused"]
            ),
            mock.patch.object(pathlib.Path, "exists", return_value=False),
            mock.patch.object(probe.tempfile, "TemporaryDirectory") as directory,
            self.assertRaisesRegex(AssertionError, "requires Docker"),
        ):
            probe.main()
        directory.assert_not_called()

    def test_nginx_fixture_keeps_ca_out_of_system_store(self):
        for failure in ("write", "probe", None):
            with self.subTest(failure=failure):
                self.check_fixture_cleanup(failure)

    def test_ca_directory_is_hashed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "ca.pem").write_bytes(b"fixture")
            with mock.patch.object(probe, "command") as command:
                probe.ca_directory(root)
            self.assertEqual((root / "trusted/ca.pem").read_bytes(), b"fixture")
            command.assert_called_once_with("openssl", "rehash", str(root / "trusted"))

    def check_fixture_cleanup(self, failure):
        path_type = pathlib.Path
        with tempfile.TemporaryDirectory() as tmp:
            root = path_type(tmp)
            certs = root / "certs"
            certs.mkdir()
            hosts = root / "hosts"
            hosts.write_bytes(b"127.0.0.1 localhost\n")
            (root / "ca.pem").write_bytes(b"fixture")
            writes = []
            host_writes = []

            def mapped_path(value):
                return {"/etc/ssl/certs": certs, "/etc/hosts": hosts}.get(
                    str(value), path_type(value)
                )

            original_write = path_type.write_bytes

            def write(path, data):
                if path.parent == certs:
                    writes.append(path)
                if path == hosts:
                    host_writes.append(path)
                result = original_write(path, data)
                if path == hosts and failure == "write" and len(host_writes) == 1:
                    raise OSError("fixture write failure")
                return result

            def run_fixture():
                with probe.nginx_fixtures(root):
                    self.assertIn(b"redis1.example.test", hosts.read_bytes())
                    if failure == "probe":
                        raise OSError("fixture probe failure")

            with (
                mock.patch.object(probe.pathlib, "Path", side_effect=mapped_path),
                mock.patch.object(probe, "command") as command,
                mock.patch.object(path_type, "write_bytes", write),
            ):
                if failure:
                    with self.assertRaisesRegex(OSError, f"fixture {failure} failure"):
                        run_fixture()
                else:
                    run_fixture()
            command.assert_not_called()
            self.assertEqual(writes, [])
            self.assertEqual(list(certs.iterdir()), [])
            self.assertEqual(hosts.read_bytes(), b"127.0.0.1 localhost\n")


if __name__ == "__main__":
    unittest.main()
