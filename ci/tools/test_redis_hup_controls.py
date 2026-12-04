#!/usr/bin/env python3
"""Focused EA-02g worker ownership and Redis error controls."""

import ast
import contextlib
import errno
import hashlib
import inspect
import io
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

import test_runtime_hup as hup
from test_runtime import Nginx
from test_runtime_get import Reply, block_key, digest, events
from test_runtime_hup import (
    HupPeer,
    assert_old_completion,
    assert_old_held,
    assert_ready_session,
    assert_settled_get,
    bind_build,
    cleanup_case,
    publish_success,
    session_settled,
    wait_worker_ready,
    worker_log,
)
from test_runtime_protocol import script_states


def old_log(pid=10, *, omit_release=False, duplicate_callback=False):
    prefix = f"2026/12/04 00:00:00 [notice] {pid}#{pid}: "
    entries = [
        "EA_GET park id=3",
        "EA_SCRIPT get_kind=4",
        "EA_GET callback id=3",
        "EA_GET release id=3",
        "EA_GET resume id=3",
        'http finalize request: 0, "/get.gif?client=old-after" a:1, c:1',
        (
            "EA_GET state=read len=99 pos=99 task=0 pending=0 tokens=0 "
            "parked=0 timer=1 bytes=242d310d0a"
        ),
    ]
    if omit_release:
        entries.remove("EA_GET release id=3")
    if duplicate_callback:
        entries.insert(entries.index("EA_GET release id=3"), "EA_GET callback id=3")
    return "\n".join(prefix + item for item in entries) + "\n"


def script_log(pid, called, ready=1):
    return (
        f"2026/12/04 00:00:00 [notice] {pid}#{pid}: "
        f"EA_SCRIPT state=callback gen=1 slot={called} queued=2 "
        f"called={called} outstanding={2 - called} ready={ready} "
        "connected=1 timer=1 disconnecting=0 reconnect=0 cleanup=0 "
        "kind=1 length=40 bytes=\n"
    )


class ReplacementReadiness(unittest.TestCase):
    def test_waits_for_initial_callback_after_command_history(self):
        # The peer has recorded two SCRIPT commands, but only one callback ran.
        phase = [0]
        observed = []
        logs = [script_log(10, 1), script_log(10, 2)]
        history = [(1, [b"SCRIPT"]), (1, [b"SCRIPT"])]

        def wait(predicate, label, timeout):
            if (
                label != "HUP initial SCRIPT callbacks/session not ready"
                or timeout != 4
                or len(history) != 2
            ):
                raise AssertionError("HUP initial readiness wait not bounded")
            observed.append(predicate())
            phase[0] = 1
            observed.append(predicate())
            if not observed[-1]:
                raise AssertionError(label)

        peer = mock.Mock()
        peer.wait.side_effect = wait
        wait_worker_ready(peer, lambda: logs[phase[0]], 10, "initial")
        self.assertEqual(observed, [False, True])

    def test_waits_for_replacement_callback_after_command_history(self):
        # Both commands can be recorded before this worker reads the second reply.
        phase = [0]
        observed = []
        logs = [
            script_log(10, 2) + script_log(12, 1),
            script_log(10, 2) + script_log(12, 2),
        ]

        class Peer:
            def wait(self, predicate, label, timeout):
                if (
                    label != "HUP replacement SCRIPT callbacks/session not ready"
                    or timeout != 4
                ):
                    raise AssertionError(
                        "HUP readiness wait is unbounded or mislabeled"
                    )
                observed.append(predicate())
                phase[0] = 1
                observed.append(predicate())
                if not observed[-1]:
                    raise AssertionError(label)

        wait_worker_ready(Peer(), lambda: logs[phase[0]], 12, "replacement")
        self.assertEqual(observed, [False, True])

    def test_ready_replacement_positive(self):
        log = script_log(10, 2) + script_log(12, 2)
        script = script_states(worker_log(log, 12))[-1]
        assert_ready_session({"script": script})
        observed = []

        class Peer:
            def wait(self, predicate, label, timeout):
                observed.append(predicate())
                if not observed[-1]:
                    raise AssertionError(label)
                if timeout != 4:
                    raise AssertionError("HUP readiness wait timeout changed")

        wait_worker_ready(Peer(), lambda: log, 12, "replacement")
        self.assertEqual(observed, [True])

    def test_not_ready_even_after_callbacks(self):
        log = script_log(12, 2, ready=0)
        with self.assertRaisesRegex(AssertionError, "callbacks/session not ready"):
            assert_ready_session({"script": script_states(log)[-1]})


class OldGeneration(unittest.TestCase):
    def test_held_reply_rejects_callback_before_release(self):
        parked = old_log().splitlines()[0] + "\n"
        assert_old_held(parked)
        with self.assertRaisesRegex(AssertionError, "before suffix release"):
            assert_old_held(parked + old_log().splitlines()[2] + "\n")

    def test_completed_commands_keep_live_read_timer(self):
        log = old_log() + script_log(10, 2)
        self.assertTrue(session_settled(log))
        self.assertFalse(
            session_settled(log.replace("parked=0 timer=1", "parked=1 timer=1"))
        )
        self.assertFalse(session_settled(log.replace("reconnect=0", "reconnect=1")))

    def test_old_generation_completion_positive(self):
        self.assertEqual(
            assert_old_completion(old_log(), ["10 old-after 200"], "old-after", "nil")[
                "parked"
            ],
            0,
        )

    def test_old_generation_completion_rejects_replacement_owner(self):
        with self.assertRaisesRegex(AssertionError, "worker-owned exactly-once"):
            assert_old_completion(old_log(), ["12 old-after 200"], "old-after", "nil")

    def test_old_generation_completion_rejects_missing_release(self):
        log = old_log(omit_release=True)
        self.assertEqual(worker_log(log, 10), log)
        self.assertEqual(
            [kind for kind, _ in events(log)], ["park", "callback", "resume"]
        )
        with self.assertRaisesRegex(AssertionError, "unique callback/release/resume"):
            assert_old_completion(
                log,
                ["10 old-after 200"],
                "old-after",
                "nil",
            )

    def test_old_generation_completion_rejects_duplicate_callback(self):
        log = old_log(duplicate_callback=True)
        self.assertEqual(worker_log(log, 10), log)
        self.assertEqual(
            [kind for kind, _ in events(log)],
            ["park", "callback", "callback", "release", "resume"],
        )
        with self.assertRaisesRegex(AssertionError, "unique callback/release/resume"):
            assert_old_completion(
                log,
                ["10 old-after 200"],
                "old-after",
                "nil",
            )

    def test_late_duplicate_after_hup_rejected_before_publication(self):
        before_hup = old_log()
        after_hup = before_hup + (
            "2026/12/04 00:00:01 [notice] 10#10: EA_GET callback id=3\n"
        )
        assert_old_completion(before_hup, ["10 old-after 200"], "old-after", "nil")
        with self.assertRaisesRegex(AssertionError, "unique callback/release/resume"):
            assert_old_completion(after_hup, ["10 old-after 200"], "old-after", "nil")

        # The final read must be wired into run_case after shutdown.
        tree = ast.parse(inspect.getsource(hup.run_case))
        calls = {
            node.func.id: node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"cleanup_case", "publish_success"}
        }
        self.assertTrue(
            any(
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "assert_old_completion"
                and calls["cleanup_case"] < node.lineno < calls["publish_success"]
                for node in ast.walk(tree)
            ),
            "HUP final old lifecycle is not recounted before evidence",
        )

    def test_worker_filter_excludes_other_generation(self):
        combined = old_log(10) + old_log(12)
        self.assertIn("10#10", worker_log(combined, 10))
        self.assertNotIn("12#12", worker_log(combined, 10))

    def test_old_generation_completion_rejects_stale_reference(self):
        stale = old_log().replace("parked=0 timer=1", "parked=1 timer=1")
        with self.assertRaisesRegex(
            AssertionError, "stale command or request reference"
        ):
            assert_old_completion(stale, ["10 old-after 200"], "old-after", "nil")

    def test_old_generation_completion_error_kind(self):
        with self.assertRaisesRegex(AssertionError, "reply kind/callback count"):
            assert_old_completion(old_log(), ["10 old-after 200"], "old-after", "error")


class ReplacementGeneration(unittest.TestCase):
    def test_pre_get_lifecycle_rejected_from_worker_startup(self):
        clean = script_log(12, 2)
        hup.assert_replacement_pre_get(clean)
        for event in (
            "EA_GET callback id=99",
            "EA_GET park id=99",
            "EA_GET resume id=99",
            'http finalize request: 0, "/get.gif?client=stray"',
        ):
            with (
                self.subTest(event=event),
                self.assertRaisesRegex(AssertionError, "lifecycle before request"),
            ):
                hup.assert_replacement_pre_get(clean + event)
        complete = old_log(12).replace("old-after", "new-after")
        with self.assertRaisesRegex(AssertionError, "unique callback/release/resume"):
            hup.assert_replacement_completion(
                clean + "EA_GET callback id=99\n" + complete,
                ["12 new-after 200"],
                12,
                "new-after",
            )
        with self.assertRaisesRegex(AssertionError, "lifecycle before request"):
            hup.assert_replacement_completion(
                clean
                + 'http finalize request: 0, "/get.gif?client=stray"\n'
                + complete,
                ["12 new-after 200"],
                12,
                "new-after",
            )

    def test_completion_reads_replacement_log_from_startup(self):
        tree = ast.parse(inspect.getsource(hup.run_case))
        completion_logs = [
            ast.unparse(node.args[0])
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "assert_replacement_completion"
        ]
        self.assertEqual(completion_logs, ["worker_log(log(), new)"] * 2)

    def test_late_replacement_callback_rejected_before_publication(self):
        tree = ast.parse(inspect.getsource(hup.run_case))
        calls = {
            node.func.id: node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"cleanup_case", "publish_success"}
        }
        self.assertTrue(
            any(
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "assert_replacement_completion"
                and calls["cleanup_case"] < node.lineno < calls["publish_success"]
                for node in ast.walk(tree)
            ),
            "HUP final replacement lifecycle is not recounted before evidence",
        )
        complete = old_log(12).replace("old-after", "new-after")
        hup.assert_replacement_completion(
            complete, ["12 new-after 200"], 12, "new-after"
        )
        late = complete + "2026/12/04 00:00:01 [notice] 12#12: EA_GET callback id=3\n"
        with self.assertRaisesRegex(AssertionError, "unique callback/release/resume"):
            hup.assert_replacement_completion(
                late, ["12 new-after 200"], 12, "new-after"
            )


class DescriptorSnapshot(unittest.TestCase):
    def test_final_replacement_snapshot_rejects_unsettled_get(self):
        settled = {"get": {"pending": 0, "tokens": 0, "parked": 0}}
        assert_settled_get(settled)
        for key in settled["get"]:
            with self.subTest(key=key):
                unsettled = {"get": {**settled["get"], key: 1}}
                with self.assertRaisesRegex(AssertionError, "final snapshot"):
                    assert_settled_get(unsettled)

    def test_vanished_descriptor_is_skipped(self):
        directory = mock.Mock()
        gone = mock.Mock(name="gone")
        gone.name = "4"
        gone.readlink.side_effect = FileNotFoundError("fd closed")
        gone.lstat.side_effect = FileNotFoundError("fd closed")
        live = mock.Mock(name="live")
        live.name = "5"
        live.readlink.return_value = pathlib.Path("socket:[123]")
        directory.iterdir.return_value = [gone, live]
        self.assertEqual(hup.live_fds(directory), {"5": "socket:[123]"})
        gone.lstat.assert_called_once_with()

    def test_permission_and_missing_fd_root_are_not_hidden(self):
        directory = mock.Mock()
        denied = mock.Mock(name="denied")
        denied.name = "4"
        denied.readlink.side_effect = PermissionError(errno.EACCES, "denied")
        directory.iterdir.return_value = [denied]
        with self.assertRaises(PermissionError):
            hup.live_fds(directory)
        denied.readlink.side_effect = FileNotFoundError("fd read failed")
        denied.lstat.return_value = mock.Mock()
        with self.assertRaises(FileNotFoundError):
            hup.live_fds(directory)
        directory.iterdir.side_effect = FileNotFoundError("/proc root missing")
        with self.assertRaises(FileNotFoundError):
            hup.live_fds(directory)

    def test_missing_required_redis_socket_is_rejected(self):
        log = old_log() + script_log(10, 2)
        with (
            mock.patch.object(hup, "live_fds", return_value={}),
            mock.patch.object(pathlib.Path, "read_text", return_value="header\n"),
            self.assertRaisesRegex(AssertionError, "lacks live Redis socket"),
        ):
            hup.snapshot(10, 6379, 8080, log)


class PeerShutdown(unittest.TestCase):
    def test_thread_start_failure_closes_bound_listener(self):
        peer = HupPeer((b"check", b"record"))
        with (
            mock.patch.object(
                threading.Thread, "start", side_effect=RuntimeError("start failed")
            ),
            self.assertRaisesRegex(RuntimeError, "start failed"),
        ):
            peer.start()
        self.assertEqual(peer.server.fileno(), -1)

    def test_drain_requires_both_session_eofs(self):
        peer = HupPeer((b"check", b"record"))

        def wait(predicate, label, timeout):
            self.assertEqual(timeout, 4)
            if not predicate():
                raise AssertionError(label)

        with mock.patch.object(peer, "wait", side_effect=wait):
            peer.eof_sessions.add(1)
            with self.assertRaisesRegex(AssertionError, "did not reach EOF"):
                peer.await_eof()
            peer.eof_sessions.add(2)
            peer.await_eof()

    def test_unread_extra_command_rejected_before_successful_shutdown(self, peer=None):
        if peer is None:
            peer = HupPeer((b"check", b"record"))
        reply = Reply("extra-command", b"$-1\r\n")
        peer.replies[1] = reply
        gate = threading.Event()
        finished_set = reply.finished.set
        original_stop = peer.stop
        original_drain = getattr(peer, "await_eof", None)

        def command(*parts):
            return (
                b"*"
                + str(len(parts)).encode()
                + b"\r\n"
                + b"".join(
                    b"$" + str(len(part)).encode() + b"\r\n" + part + b"\r\n"
                    for part in parts
                )
            )

        def pause_after_reply():
            finished_set()
            if not gate.wait(2):
                raise AssertionError("HUP control handler was never released")

        def drain():
            gate.set()
            if original_drain is not None:
                original_drain()

        def forced_stop():
            # Reproduce the old ordering: stopping wins before the final read.
            peer.stopping.set()
            gate.set()
            original_stop()

        peer.start()
        client = None
        try:
            client = socket.create_connection(("127.0.0.1", peer.port), timeout=2)
            with (
                mock.patch.object(reply.finished, "set", side_effect=pause_after_reply),
                mock.patch.object(peer, "await_eof", side_effect=drain, create=True),
                mock.patch.object(peer, "stop", side_effect=forced_stop),
            ):
                client.sendall(
                    b"".join(
                        command(b"SCRIPT", b"LOAD", script) for script in peer.scripts
                    )
                )
                client.sendall(
                    command(
                        b"EVALSHA",
                        digest(peer.scripts[0]),
                        b"1",
                        block_key(reply.identity),
                    )
                )
                self.assertTrue(reply.received.wait(2))
                reply.release.set()
                self.assertTrue(reply.finished.wait(2))
                client.sendall(command(b"PING"))
                nginx = mock.Mock()
                nginx.stop.side_effect = lambda: client.shutdown(socket.SHUT_WR)
                with self.assertRaisesRegex(
                    AssertionError, "HUP Redis peer failed"
                ) as caught:
                    cleanup_case((), nginx, peer, None)
                self.assertRegex(
                    str(caught.exception.__cause__), "unexpected extra command"
                )
                nginx.stop.assert_called_once_with()
                self.assertFalse(peer.thread.is_alive())
        finally:
            gate.set()
            if client is not None:
                client.close()
            if not peer.stopping.is_set() or peer.thread.is_alive():
                original_stop()

    def test_extra_command_socket_setup_failure_stops_peer(self):
        peer = HupPeer((b"check", b"record"))
        try:
            with (
                mock.patch.object(
                    socket,
                    "create_connection",
                    side_effect=OSError(errno.EMFILE, "too many files"),
                ),
                self.assertRaises(OSError) as caught,
            ):
                self.test_unread_extra_command_rejected_before_successful_shutdown(peer)
            self.assertEqual(caught.exception.errno, errno.EMFILE)
            self.assertTrue(peer.stopping.is_set())
            self.assertFalse(peer.thread.is_alive(), "HUP extra-command peer leaked")
        finally:
            if peer.thread.is_alive():
                peer.stop()

    def test_reply_registration_survives_slow_readiness(self):
        scripts = (b"check", b"record")
        peer = HupPeer(scripts)
        reply = Reply("slow-ready", b"$-1\r\n")

        def command(*parts):
            return (
                b"*"
                + str(len(parts)).encode()
                + b"\r\n"
                + b"".join(
                    b"$" + str(len(part)).encode() + b"\r\n" + part + b"\r\n"
                    for part in parts
                )
            )

        peer.start()
        try:
            with socket.create_connection(
                ("127.0.0.1", peer.port), timeout=2
            ) as client:
                client.sendall(
                    b"".join(command(b"SCRIPT", b"LOAD", script) for script in scripts)
                )
                peer.wait(
                    peer.registration_waiting[1].is_set,
                    "HUP reply registration wait missing",
                )
                # Foreground readiness remains valid after the peer's old 2s deadline.
                time.sleep(2.5)
                peer.replies[1] = reply
                client.sendall(
                    command(
                        b"EVALSHA", digest(scripts[0]), b"1", block_key(reply.identity)
                    )
                )
                self.assertTrue(
                    reply.received.wait(2), "HUP GET lost after slow readiness"
                )
                reply.release.set()
                self.assertTrue(reply.finished.wait(2), "HUP GET reply did not finish")
                peer.stop()
        finally:
            if not peer.stopping.is_set():
                peer.stop()

    def test_normal_stop(self):
        peer = HupPeer((b"check", b"record"))
        peer.start()
        peer.stop()
        self.assertFalse(peer.thread.is_alive())

    def test_late_protocol_error_surfaces_after_cleanup(self):
        peer = HupPeer((b"check", b"record"))
        peer.start()
        try:
            with socket.create_connection(
                ("127.0.0.1", peer.port), timeout=2
            ) as client:
                peer.wait(lambda: peer.sessions == 1, "HUP control session missing")
                client.sendall(b"*1\r\n$4\r\nPING\r\n")
                deadline = time.monotonic() + 2
                while peer.error is None and time.monotonic() < deadline:
                    time.sleep(0.002)
                self.assertIsInstance(peer.error, AssertionError)
            with self.assertRaisesRegex(
                AssertionError, "HUP Redis peer failed"
            ) as caught:
                peer.stop()
            self.assertRegex(str(caught.exception.__cause__), "SCRIPT vector 0")
            self.assertFalse(peer.thread.is_alive())
        finally:
            if not peer.stopping.is_set():
                peer.stop()

    def test_assertion_detected_before_stop_surfaces_after_cleanup(self):
        peer = HupPeer((b"check", b"record"))
        detected = threading.Event()
        record = peer.record_handler_error

        def extra_command(*_args):
            raise AssertionError("HUP session 1 unexpected extra command")

        def stop_between_detection_and_record(error):
            peer.stopping.set()
            record(error)
            detected.set()

        with (
            mock.patch.object(peer, "serve", side_effect=extra_command),
            mock.patch.object(
                peer,
                "record_handler_error",
                side_effect=stop_between_detection_and_record,
            ),
        ):
            peer.start()
            try:
                with socket.create_connection(("127.0.0.1", peer.port), timeout=2):
                    self.assertTrue(detected.wait(2))
                with self.assertRaisesRegex(
                    AssertionError, "HUP Redis peer failed"
                ) as caught:
                    peer.stop()
                self.assertRegex(
                    str(caught.exception.__cause__), "unexpected extra command"
                )
                self.assertFalse(peer.thread.is_alive())
            finally:
                if not peer.stopping.is_set() or peer.thread.is_alive():
                    peer.stop()

    def test_expected_socket_close_during_stop_is_suppressed(self):
        peer = HupPeer((b"check", b"record"))
        peer.stopping.set()
        peer.record_handler_error(BrokenPipeError(errno.EPIPE, "socket closed"))
        peer.check()

    def test_socket_close_before_stop_is_reported(self):
        peer = HupPeer((b"check", b"record"))
        peer.record_handler_error(BrokenPipeError(errno.EPIPE, "socket closed"))
        with self.assertRaisesRegex(AssertionError, "HUP Redis peer failed") as caught:
            peer.check()
        self.assertIsInstance(caught.exception.__cause__, BrokenPipeError)

    def test_unexpected_socket_error_during_stop_is_reported(self):
        peer = HupPeer((b"check", b"record"))
        peer.stopping.set()
        peer.record_handler_error(OSError(errno.ETIMEDOUT, "socket timed out"))
        with self.assertRaisesRegex(AssertionError, "HUP Redis peer failed") as caught:
            peer.check()
        self.assertEqual(caught.exception.__cause__.errno, errno.ETIMEDOUT)


class CaseCleanup(unittest.TestCase):
    def test_hold_listener_setup_failure_stops_started_peer(self):
        class Peer:
            port = 12345

            def __init__(self):
                self.release = threading.Event()
                self.thread = threading.Thread(target=self.release.wait)
                self.stopped = False

            def start(self):
                self.thread.start()

            def stop(self):
                self.stopped = True
                self.release.set()
                self.thread.join(timeout=2)

        peer = Peer()
        with (
            tempfile.TemporaryDirectory() as temp,
            mock.patch.object(hup, "HupPeer", return_value=peer),
            mock.patch.object(hup, "scripts", return_value=(b"a", b"b")),
            mock.patch.object(hup, "Nginx") as nginx,
            mock.patch.object(
                hup.socket,
                "socket",
                side_effect=OSError(errno.EMFILE, "too many files"),
            ),
        ):
            try:
                with self.assertRaises(OSError) as caught:
                    hup.run_case(
                        pathlib.Path("nginx"),
                        pathlib.Path("module"),
                        pathlib.Path(temp),
                        18978,
                        "after",
                        {},
                    )
                self.assertEqual(caught.exception.errno, errno.EMFILE)
                self.assertTrue(peer.stopped, "HUP peer leaked after setup failure")
                self.assertFalse(peer.thread.is_alive())
                nginx.return_value.stop.assert_called_once_with()
            finally:
                if peer.thread.is_alive():
                    peer.stop()

    def test_successful_body_and_cleanup(self):
        client, nginx, peer = mock.Mock(), mock.Mock(), mock.Mock()
        order = []
        nginx.stop.side_effect = lambda: order.append("nginx")
        peer.await_eof.side_effect = lambda: order.append("eof")
        peer.stop.side_effect = lambda: order.append("peer")
        cleanup_case((client,), nginx, peer, None)
        client.close.assert_called_once_with()
        nginx.stop.assert_called_once_with()
        peer.await_eof.assert_called_once_with()
        peer.stop.assert_called_once_with()
        self.assertEqual(order, ["nginx", "eof", "peer"])

    def test_body_failure_stays_primary_when_peer_stop_fails(self):
        nginx, peer = mock.Mock(), mock.Mock()
        primary = AssertionError("initial SCRIPT-vector timeout")
        cleanup = AssertionError("HUP Redis peer failed")
        peer.stop.side_effect = cleanup
        with self.assertRaises(AssertionError) as caught:
            cleanup_case((), nginx, peer, primary)
        self.assertIs(caught.exception, primary)
        self.assertIs(caught.exception.__cause__, cleanup)
        nginx.stop.assert_called_once_with()
        peer.await_eof.assert_not_called()
        peer.stop.assert_called_once_with()

    def test_peer_stop_failure_is_primary_after_successful_body(self):
        nginx, peer = mock.Mock(), mock.Mock()
        cleanup = AssertionError("HUP Redis peer failed")
        peer.stop.side_effect = cleanup
        with self.assertRaises(AssertionError) as caught:
            cleanup_case((), nginx, peer, None)
        self.assertIs(caught.exception, cleanup)
        nginx.stop.assert_called_once_with()
        peer.await_eof.assert_called_once_with()
        peer.stop.assert_called_once_with()

    def test_drain_failure_stays_primary_when_forced_stop_fails(self):
        nginx, peer = mock.Mock(), mock.Mock()
        drain = AssertionError("HUP Redis peer failed")
        peer.await_eof.side_effect = drain
        peer.stop.side_effect = AssertionError("forced stop failed")
        with self.assertRaises(AssertionError) as caught:
            cleanup_case((), nginx, peer, None)
        self.assertIs(caught.exception, drain)
        self.assertIn("forced stop failed", "".join(caught.exception.__notes__))
        peer.stop.assert_called_once_with()


class BuildBinding(unittest.TestCase):
    def test_source_pin_matches_module(self):
        root = pathlib.Path(hup.__file__).resolve().parents[2]

        if os.environ.get("LINT_MODE") != "staged":
            self.assertEqual(
                hup.SOURCE_SHA, hup.sha(root / "src/ngx_http_error_abuse_module.c")
            )
            return

        def staged(path):
            return subprocess.check_output(["git", "show", f":{path}"], cwd=root)

        source = staged("src/ngx_http_error_abuse_module.c")
        script = ast.parse(staged("ci/tools/test_runtime_hup.py"))
        pins = [
            node.value
            for node in script.body
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == "SOURCE_SHA"
                for target in node.targets
            )
        ]
        self.assertEqual(len(pins), 1)
        self.assertEqual(ast.literal_eval(pins[0]), hashlib.sha256(source).hexdigest())

    def fixture(self, temp):
        tree = pathlib.Path(temp)
        (tree / "objs").mkdir()
        source = tree / "source.c"
        binary = tree / "objs/nginx"
        module = tree / "objs/module.so"
        core_paths = {
            "src/core/ngx_cycle.c": tree / "src/core/ngx_cycle.c",
            "src/os/unix/ngx_process_cycle.c": tree / "src/os/unix/ngx_process_cycle.c",
        }
        for path, content in (
            (source, b"admitted source"),
            (binary, b"trace nginx"),
            (module, b"built module"),
            *[(path, name.encode()) for name, path in core_paths.items()],
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        core_sha = {name: hup.sha(path) for name, path in core_paths.items()}
        identity = "a" * 64
        manifest = {
            "schema": "hup-trace-build-v1",
            "build_identity": identity,
            "source_sha256": hup.sha(source),
            "core_sha256": core_sha,
            "binary_sha256": hup.sha(binary),
            "module_sha256": hup.sha(module),
        }
        (tree / ".build-identity").write_text(identity + "\n")
        (tree / ".hup-build-manifest.json").write_text(json.dumps(manifest))
        return tree, binary, module, source, core_sha, manifest

    def test_trace_manifest_binds_exact_module_and_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            tree, binary, module, source, core_sha, manifest = self.fixture(temp)
            version = mock.Mock(
                stderr="nginx/1.31.3 NGX_HTTP_ERROR_ABUSE_TEST_GET_TRACE=1"
            )
            with (
                mock.patch.object(hup, "SOURCE_SHA", hup.sha(source)),
                mock.patch.object(hup, "CORE_SHA", core_sha),
                mock.patch.object(hup.subprocess, "run", return_value=version) as run,
            ):
                self.assertEqual(bind_build(binary, module, source), manifest)
                run.assert_called_once_with(
                    [str(binary), "-V"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=True,
                )
                module.write_bytes(b"alternate trace module")
                with self.assertRaisesRegex(AssertionError, "manifest digest"):
                    bind_build(binary, module, source)
                module.write_bytes(b"built module")
                (tree / ".build-identity").write_text("b" * 64 + "\n")
                with self.assertRaisesRegex(AssertionError, "manifest digest"):
                    bind_build(binary, module, source)
                (tree / ".build-identity").write_text(manifest["build_identity"] + "\n")
                self.assertEqual(bind_build(binary, module, source), manifest)
                binary.unlink()
                with self.assertRaisesRegex(AssertionError, "binary or module missing"):
                    bind_build(binary, module, source)
                binary.write_bytes(b"trace nginx")
                module.unlink()
                with self.assertRaisesRegex(AssertionError, "binary or module missing"):
                    bind_build(binary, module, source)

    def test_tampered_binary_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            _, binary, module, source, core_sha, _ = self.fixture(temp)
            binary.write_bytes(b"tampered binary, never executed")
            with (
                mock.patch.object(hup, "SOURCE_SHA", hup.sha(source)),
                mock.patch.object(hup, "CORE_SHA", core_sha),
                mock.patch.object(hup.subprocess, "run") as run,
                self.assertRaisesRegex(AssertionError, "manifest digest"),
            ):
                bind_build(binary, module, source)
            run.assert_not_called()

    def test_changed_source_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            _, binary, module, source, _, _ = self.fixture(temp)
            admitted = hup.sha(source)
            source.write_bytes(b"changed source")
            with (
                mock.patch.object(hup, "SOURCE_SHA", admitted),
                mock.patch.object(hup.subprocess, "run") as run,
                self.assertRaisesRegex(AssertionError, "source differs from admission"),
            ):
                bind_build(binary, module, source)
            run.assert_not_called()

    def test_tampered_module_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            _, binary, module, source, core_sha, _ = self.fixture(temp)
            module.write_bytes(b"tampered module")
            with (
                mock.patch.object(hup, "SOURCE_SHA", hup.sha(source)),
                mock.patch.object(hup, "CORE_SHA", core_sha),
                mock.patch.object(hup.subprocess, "run") as run,
                self.assertRaisesRegex(AssertionError, "manifest digest"),
            ):
                bind_build(binary, module, source)
            run.assert_not_called()


class SuccessPublication(unittest.TestCase):
    def test_reused_error_root_clears_success_before_setup_and_build_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)
            case = base / "error"
            artifact = case / "hup-evidence.json"
            other = base / "after"
            other.mkdir()
            (other / "hup-evidence.json").write_text("other case")
            argv = [
                "test_runtime_hup.py",
                "--nginx-binary",
                "nginx",
                "--module",
                "module",
                "--root",
                str(base),
                "--case",
                "error",
            ]

            def succeed(*args):
                artifact.write_text('{"case": "error"}')

            with (
                mock.patch.object(hup.sys, "argv", argv),
                mock.patch.object(hup, "bind_build", return_value={}),
                mock.patch.object(hup, "run_case", side_effect=succeed),
            ):
                hup.main()
                self.assertTrue(artifact.exists())
                with self.assertRaises(FileExistsError):
                    hup.main()
                self.assertFalse(artifact.exists(), "HUP stale setup success evidence")

            artifact.write_text('{"case": "error"}')
            with (
                mock.patch.object(hup.sys, "argv", argv),
                mock.patch.object(
                    hup, "bind_build", side_effect=AssertionError("bad build")
                ),
                self.assertRaisesRegex(AssertionError, "bad build"),
            ):
                hup.main()
            self.assertFalse(artifact.exists(), "HUP stale build success evidence")
            self.assertEqual((other / "hup-evidence.json").read_text(), "other case")

    def test_late_log_failure_has_no_artifact_or_success_verdict(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            nginx = mock.Mock(spec=Nginx)
            nginx.assert_clean_logs.side_effect = AssertionError("late log failure")
            output = io.StringIO()
            with (
                self.assertRaisesRegex(AssertionError, "late log failure"),
                contextlib.redirect_stdout(output),
            ):
                publish_success(root, {"case": "after"}, nginx, "after", 10, 12)
            self.assertFalse((root / "hup-evidence.json").exists())
            self.assertNotIn("OK: HUP", output.getvalue())


if __name__ == "__main__":
    unittest.main()
