#!/usr/bin/env python3
"""Focused old-generation cleanup, NULL and replacement GET oracles."""

import pathlib
import tempfile
import unittest
from unittest import mock

import test_runtime_hup as hup
from test_runtime_get import Reply, block_key, digest
from test_runtime_hup import HupPeer
from test_runtime_hup_shutdown import assert_new_get, assert_old_reference_settled


def old_log(*, cleanup=True, cancelled=True, parked=0, kind=0):
    lines = ["EA_GET park id=3", "shutdown timeout"]
    if cleanup:
        lines += [
            "EA_GET cleanup id=3",
            "error_abuse: Redis check request invalidated",
        ]
    lines.append(f"EA_SCRIPT get_kind={kind}")
    if cancelled:
        lines += [
            f"EA_GET cancelled tokens=0 parked={parked}",
            "error_abuse: Redis check completed after cleanup (null=1)",
        ]
    else:
        lines += ["EA_GET callback id=3", "EA_GET release id=3", "EA_GET resume id=3"]
    lines.append(
        "EA_SCRIPT state=cleanup gen=1 slot=0 queued=2 called=2 outstanding=0 "
        "ready=1 connected=0 timer=0 disconnecting=0 reconnect=0 cleanup=1 "
        "kind=0 length=0 bytes="
    )
    return "\n".join(lines) + "\n"


class OldReference(unittest.TestCase):
    def test_forced_cleanup_and_null_positive(self):
        self.assertEqual(
            assert_old_reference_settled(old_log(), forced=True),
            ["park", "cleanup"],
        )

    def test_production_cleanup_action_missing(self):
        with self.assertRaisesRegex(AssertionError, "old-generation reference cleanup"):
            assert_old_reference_settled(
                old_log(cleanup=False, cancelled=False), forced=True
            )

    def test_stale_parked_reference(self):
        with self.assertRaisesRegex(AssertionError, "stale parked reference"):
            assert_old_reference_settled(old_log(parked=1), forced=True)

    def test_missing_drain_or_socket_timer_cleanup(self):
        with self.assertRaisesRegex(AssertionError, "bounded forced drain"):
            assert_old_reference_settled(
                old_log().replace("shutdown timeout\n", ""), forced=True
            )
        with self.assertRaisesRegex(AssertionError, "socket/command/timer cleanup"):
            assert_old_reference_settled(
                old_log().replace("connected=0 timer=0", "connected=1 timer=1"),
                forced=True,
            )

    def test_missing_null_settlement(self):
        with self.assertRaisesRegex(AssertionError, "NULL callback count"):
            assert_old_reference_settled(old_log(kind=4), forced=True)
        with self.assertRaisesRegex(AssertionError, "old-generation reference cleanup"):
            assert_old_reference_settled(
                old_log(cancelled=False, cleanup=True), forced=True
            )

    def test_inverted_cleanup_null_order(self):
        reversed_log = old_log().replace(
            "error_abuse: Redis check request invalidated\nEA_SCRIPT get_kind=0",
            "EA_SCRIPT get_kind=0\nerror_abuse: Redis check request invalidated",
        )
        with self.assertRaisesRegex(AssertionError, "cleanup/NULL settlement order"):
            assert_old_reference_settled(reversed_log, forced=True)

    def test_duplicate_cleanup_or_callback(self):
        log = old_log().replace(
            "EA_GET cleanup id=3", "EA_GET cleanup id=3\nEA_GET cleanup id=3"
        )
        with self.assertRaisesRegex(AssertionError, "old-generation reference cleanup"):
            assert_old_reference_settled(log, forced=True)
        log = old_log().replace(
            "EA_SCRIPT get_kind=0", "EA_SCRIPT get_kind=0\nEA_SCRIPT get_kind=0"
        )
        with self.assertRaisesRegex(AssertionError, "NULL callback count"):
            assert_old_reference_settled(log, forced=True)

    def test_live_error_has_one_completion(self):
        live = (
            "EA_GET park id=3\nEA_SCRIPT get_kind=6\nEA_GET callback id=3\n"
            "EA_GET release id=3\nEA_GET resume id=3\n"
        )
        self.assertEqual(
            assert_old_reference_settled(live, forced=False),
            ["park", "callback", "release", "resume"],
        )
        with self.assertRaisesRegex(AssertionError, "live request was cancelled"):
            assert_old_reference_settled(
                live + "EA_GET cancelled tokens=0 parked=0\n", forced=False
            )


class ReplacementAfterExit(unittest.TestCase):
    def test_two_distinct_gets_positive(self):
        self.assertIsNone(assert_new_get(self.log(), "new-after-forced-drain"))

    def test_missing_or_duplicate_second_get(self):
        first = self.log().split("EA_GET park id=4", 1)[0]
        with self.assertRaisesRegex(AssertionError, "replacement GET count"):
            assert_new_get(first, "new-after-forced-drain")
        with self.assertRaisesRegex(AssertionError, "replacement GET count"):
            assert_new_get(self.log() + "EA_GET park id=5\n", "new-after-forced-drain")

    def test_duplicate_replacement_request_id(self):
        with self.assertRaisesRegex(AssertionError, "distinct replacement GET IDs"):
            assert_new_get(self.log().replace("id=4", "id=3"), "new-after-forced-drain")

    def test_missing_second_release_or_finalize(self):
        with self.assertRaisesRegex(AssertionError, "unique callback/release/resume"):
            assert_new_get(
                self.log().replace("EA_GET release id=4\n", ""),
                "new-after-forced-drain",
            )
        with self.assertRaisesRegex(AssertionError, "post-exit finalize count"):
            assert_new_get(
                self.log().replace(
                    "http finalize request: 0", "http finalize request: 1"
                ),
                "new-after-forced-drain",
            )

    @staticmethod
    def log():
        return (
            "EA_GET park id=3\nEA_GET callback id=3\nEA_GET release id=3\n"
            "EA_GET resume id=3\nEA_GET park id=4\nEA_GET callback id=4\n"
            "EA_GET release id=4\nEA_GET resume id=4\n"
            'http finalize request: 0, "/get.gif?client=new-after-forced-drain"\n'
        )


class HeldPeerFrame(unittest.TestCase):
    def test_prefetched_old_command_is_rejected(self):
        peer = HupPeer((b"check", b"record"), drain_old=True)
        reply = Reply("old-forced-drain", b"$-1\r\n", 1)
        peer.replies[1] = reply
        commands = [
            [b"SCRIPT", b"LOAD", b"check"],
            [b"SCRIPT", b"LOAD", b"record"],
            [b"EVALSHA", digest(b"check"), b"1", block_key(reply.identity)],
        ]
        stream = mock.Mock()
        stream.peek.return_value = b"*1\r\n"
        writer = mock.Mock()
        connection = mock.Mock()
        with (
            mock.patch("test_runtime_hup.read_command", side_effect=commands),
            mock.patch(
                "test_runtime_hup.select.select", return_value=([connection], [], [])
            ),
            self.assertRaisesRegex(AssertionError, "wrote command while suffix held"),
        ):
            peer.serve(1, stream, writer, connection)
        self.assertEqual(len(peer.history), 3)
        stream.peek.assert_called_once_with(1)


class CiDispatch(unittest.TestCase):
    def test_all_runs_shutdown_cases_once(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            argv = [
                "test_runtime_hup.py",
                "--nginx-binary",
                "nginx",
                "--module",
                "module.so",
                "--root",
                str(root),
                "--port",
                "19000",
                "--case",
                "all",
            ]
            with (
                mock.patch.object(hup.sys, "argv", argv),
                mock.patch.object(hup, "bind_build", return_value={}),
                mock.patch.object(hup, "run_case") as live,
                mock.patch.object(hup.subprocess, "run") as child,
            ):
                hup.main()
            self.assertEqual(live.call_count, 4)
            child.assert_called_once()
            self.assertEqual(child.call_args.kwargs, {"check": True})
            command = child.call_args.args[0]
            self.assertEqual(
                command[1],
                str(
                    pathlib.Path(hup.__file__).with_name("test_runtime_hup_shutdown.py")
                ),
            )
            self.assertEqual(command[-2:], ["--port", "19004"])

    def test_build_failure_clears_previous_shutdown_success(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            artifact = root / "shutdown/forced-drain/hup-shutdown-evidence.json"
            artifact.parent.mkdir(parents=True)
            artifact.write_text('{"case": "forced-drain"}')
            argv = [
                "test_runtime_hup.py",
                "--nginx-binary",
                "nginx",
                "--module",
                "module.so",
                "--root",
                str(root),
                "--case",
                "all",
            ]
            with (
                mock.patch.object(hup.sys, "argv", argv),
                mock.patch.object(
                    hup, "bind_build", side_effect=AssertionError("invalid build")
                ),
                mock.patch.object(hup, "run_case") as live,
                mock.patch.object(hup.subprocess, "run") as child,
                self.assertRaisesRegex(AssertionError, "invalid build"),
            ):
                hup.main()
            self.assertFalse(artifact.exists())
            live.assert_not_called()
            child.assert_not_called()

    def test_single_case_keeps_shutdown_dispatch_out(self):
        with tempfile.TemporaryDirectory() as temp:
            argv = [
                "test_runtime_hup.py",
                "--nginx-binary",
                "nginx",
                "--module",
                "module.so",
                "--root",
                temp,
                "--case",
                "before",
            ]
            with (
                mock.patch.object(hup.sys, "argv", argv),
                mock.patch.object(hup, "bind_build", return_value={}),
                mock.patch.object(hup, "run_case") as live,
                mock.patch.object(hup.subprocess, "run") as child,
            ):
                hup.main()
            live.assert_called_once()
            child.assert_not_called()


if __name__ == "__main__":
    unittest.main()
