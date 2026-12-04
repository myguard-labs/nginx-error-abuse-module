#!/usr/bin/env python3
"""Causal malformed/negative controls for SCRIPT and RECORD fixtures."""

import contextlib
import copy
import dataclasses
import io
import itertools
import math
import pathlib
import re
import signal
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

import test_runtime_protocol as protocol
from test_redis_get_controls import command
from test_runtime_get import Reply, block_key, digest, scripts, states
from test_runtime_protocol import (
    ERROR,
    FIELDS,
    RECORD_FIELDS,
    CoalescedBatch,
    CoalescedBoundaryControls,  # noqa: F401 - unittest discovers imported cases
    CoalescedFrame,
    CoalescedPeer,
    DeadlineInconclusive,
    ErrorContext,
    RecordPeer,
    RecordReply,
    ScriptPeer,
    assert_error_post,
    assert_fds,
    assert_ledger,
    assert_record_callback,
    assert_resources,
    capture_error_snapshot,
    clean_logs,
    coalesced_callbacks,
    coalesced_check_sanitizers,
    coalesced_drain,
    coalesced_drain_order,
    coalesced_fds,
    coalesced_final_idle,
    coalesced_http,
    coalesced_position,
    coalesced_prefix,
    coalesced_receive_queue,
    coalesced_release,
    coalesced_teardown,
    deadline_abandon_batch,
    deadline_acquire_prefix,
    deadline_completion,
    deadline_drip_reconnect_timer,
    deadline_drip_settlement,
    deadline_mixed_handoff,
    deadline_mixed_ready,
    deadline_observed_completion,
    deadline_owner,
    deadline_reconnected_fds,
    deadline_redis_socket,
    deadline_release_on_time,
    deadline_release_prefix,
    deadline_rows,
    deadline_shutdown_settled,
    deadline_stop_after_prefix,
    deadline_suffix_dispatch,
    deadline_teardown,
    error_snapshot_evidence,
    integer_reply,
    read_record_command,
    record_fd_baseline,
    record_keys,
    record_prefix_state,
    record_reader_position,
    record_scenario,
    record_split_frames,
    record_states,
    reset_cases,
    script_states,
    truncate_complete,
    truncate_frames,
    truncate_prefix,
    truncate_settlement,
    truncate_shutdown,
    wait_until,
)
from test_runtime_protocol import (
    main as protocol_main,
)


class DeadlineDripControls(unittest.TestCase):
    def test_pre_timeout_non_redis_fd_baseline_survives_fast_reconnect(self):
        old = "socket:[101]"
        new = "socket:[202]"
        warm = {"0": "/evidence/error.log", "1": old}
        reconnected = {"0": "/evidence/error.log", "1": new}
        self.assertEqual(
            deadline_reconnected_fds(warm, old, reconnected, new),
            {"0": "/evidence/error.log"},
        )
        for invalid, inode in (
            (reconnected, old),
            ({"0": "/evidence/error.log", "1": old}, new),
            ({"0": "/evidence/error.log", "1": new, "2": "socket:[303]"}, new),
            ({"0": "/evidence/error.log"}, new),
        ):
            with (
                self.subTest(fds=invalid, inode=inode),
                self.assertRaisesRegex(AssertionError, "later generation fd drift"),
            ):
                deadline_reconnected_fds(warm, old, invalid, inode)

    def test_drip_socket_snapshot_survives_closed_fd(self):
        class SnapshotReached(Exception):
            pass

        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            fd_dir = root / "fd"
            fd_dir.mkdir()
            transient = fd_dir / "0"
            transient.symlink_to("socket:[99]")
            redis = fd_dir / "1"
            redis.symlink_to("socket:[101]")
            worker = pathlib.Path("/proc/1357")
            master = pathlib.Path("/proc/2468/task/2468/children")
            tcp = worker / "net/tcp"
            log_path = root / "logs/error.log"

            def row(inode):
                return (
                    "0: 0100007F:AAAA 0100007F:3039 01 "
                    f"00000000:00000000 00:00000000 00000000 0 0 {inode}\n"
                )

            table = "sl local rem st tx tr tm retr uid timeout inode\n" + row(99)
            table += row(101)
            original_iterdir = pathlib.Path.iterdir
            original_readlink = pathlib.Path.readlink
            original_read_text = pathlib.Path.read_text

            def fd_entries(path):
                if path == worker / "fd":
                    return iter(
                        (transient, redis) if transient.is_symlink() else (redis,)
                    )
                return original_iterdir(path)

            def closing_readlink(path):
                if path == transient:
                    transient.unlink()
                return original_readlink(path)

            def proc_text(path, *args, **kwargs):
                if path == master:
                    return "1357\n"
                if path == tcp:
                    return table
                if path == log_path:
                    return ""
                return original_read_text(path, *args, **kwargs)

            peer = mock.Mock(port=12345)
            peer.wait.side_effect = lambda *_args: transient.symlink_to("socket:[99]")
            nginx = mock.Mock()
            nginx.process.pid = 2468
            target = {"id": 3, "queued": 1000, "due": 2000}
            with (
                mock.patch.object(protocol, "scripts", return_value=(b"", b"")),
                mock.patch.object(protocol, "DeadlineDripPeer", return_value=peer),
                mock.patch.object(protocol, "Nginx", return_value=nginx),
                mock.patch.object(protocol, "fetch"),
                mock.patch.object(protocol, "deadline_rows", return_value=[target]),
                mock.patch.object(protocol, "states", return_value=[]),
                mock.patch.object(
                    protocol, "deadline_wait", side_effect=SnapshotReached
                ) as wait,
                mock.patch.object(protocol, "coalesced_teardown"),
                mock.patch.object(
                    pathlib.Path, "iterdir", autospec=True, side_effect=fd_entries
                ),
                mock.patch.object(
                    pathlib.Path,
                    "readlink",
                    autospec=True,
                    side_effect=closing_readlink,
                ),
                mock.patch.object(
                    pathlib.Path, "read_text", autospec=True, side_effect=proc_text
                ),
                self.assertRaises(SnapshotReached),
            ):
                protocol.test_deadline_drip(
                    root / "nginx", root / "module.so", root, 18080, "script"
                )
            wait.assert_called_once_with(1150)

    def test_consumed_prefix_requires_one_owned_bounded_null_settlement(self):
        expiry = "EA_DEADLINE expiry owner=3 due=1000 now=1015\n"
        complete = "EA_DEADLINE complete id=3 queued=0 due=1000 now=1015 null=1\n"
        valid = expiry + complete
        self.assertEqual(deadline_drip_settlement(valid, 3, 1000)["expiry"], 1015)
        for invalid in (
            complete,
            expiry + expiry + complete,
            expiry + complete + complete,
            complete + expiry,
            valid.replace("owner=3", "owner=4"),
            valid.replace("null=1", "null=0"),
            valid.replace("now=1015", "now=1201"),
            expiry.replace("now=1015", "now=1016") + complete,
            valid.replace("due=1000", "due=1001"),
        ):
            with (
                self.subTest(log=invalid),
                self.assertRaisesRegex(
                    AssertionError, "consumed prefix did not settle"
                ),
            ):
                deadline_drip_settlement(invalid, 3, 1000)

    def test_consumed_prefix_expiry_owner_due_and_window(self):
        complete = "EA_DEADLINE complete id=3 queued=0 due=1000 now=1015 null=1\n"
        expiry = "EA_DEADLINE expiry owner=3 due=1000 now=1015\n"
        for now in (1000, 1200):
            with self.subTest(now=now):
                bounded = expiry.replace("now=1015", f"now={now}")
                bounded_complete = complete.replace("now=1015", f"now={now}")
                self.assertEqual(
                    deadline_drip_settlement(bounded + bounded_complete, 3, 1000)[
                        "expiry"
                    ],
                    now,
                )
        self.assertEqual(
            deadline_drip_settlement(
                "EA_DEADLINE expiry owner=30 due=1000 now=1015\n" + expiry + complete,
                3,
                1000,
            )["expiry"],
            1015,
        )
        for invalid in (
            expiry.replace("now=1015", "now=999") + complete,
            expiry.replace("now=1015", "now=1201") + complete,
            expiry.replace("due=1000", "due=1001") + complete,
            expiry.replace("due=1000", "due=bad") + complete,
            expiry + "EA_DEADLINE expiry owner=3\n" + complete,
            expiry.replace("due=1000", "due=1001") + expiry + complete,
            expiry + expiry.replace("due=1000", "due=1001") + complete,
        ):
            with (
                self.subTest(log=invalid),
                self.assertRaisesRegex(
                    AssertionError, "consumed prefix did not settle"
                ),
            ):
                deadline_drip_settlement(invalid, 3, 1000)

    def test_reconnect_timer_is_one_add_and_matching_delete(self):
        cleanup = "EA_SCRIPT state=cleanup gen=1 slot=0\n"
        add = "event timer add: 0: 875:1875\n"
        delete = "event timer del: 0: 1875\n"
        previous = "EA_SCRIPT state=previous gen=1 slot=0\n"
        valid = cleanup + add + delete + previous
        self.assertEqual(deadline_drip_reconnect_timer(valid)["due"], 1875)
        for invalid in (
            valid.replace(add, ""),
            valid.replace(delete, ""),
            valid.replace(add, add + add),
            valid.replace(delete, delete + delete),
            valid.replace("del: 0: 1875", "del: 0: 1876"),
            cleanup + delete + add + previous,
        ):
            with (
                self.subTest(log=invalid),
                self.assertRaisesRegex(
                    AssertionError, "reconnect timer accounting drift"
                ),
            ):
                deadline_drip_reconnect_timer(invalid)


class DeadlineMixedControls(unittest.TestCase):
    def test_mixed_final_requires_callback_settled_reader_and_idle(self):
        complete = "EA_DEADLINE complete id=4 queued=350 due=1350 now=1170 null=0\n"
        callback = "EA_COALESCE record id=1 kind=2 failures=0\n"
        reader = "EA_GET state=read len=1 pos=1 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=24\n"
        idle = "EA_DEADLINE idle owner=0 now=1170\n"
        valid = complete + callback + reader + idle
        self.assertEqual(deadline_mixed_ready(valid, 4), valid)
        for invalid in (
            complete + reader + idle,
            complete + callback + idle,
            complete + reader + callback + idle,
            complete + callback + reader,
            complete + callback + reader + idle.replace("owner=0", "owner=4"),
            valid + callback,
            valid.replace("len=1", "len=2"),
            valid.replace("task=0", "task=1"),
        ):
            with self.subTest(log=invalid):
                self.assertIsNone(deadline_mixed_ready(invalid, 4))

    def test_shutdown_rechecks_exact_settlement_and_drained_owner(self):
        complete = "EA_DEADLINE complete id=4 queued=350 due=1350 now=1170 null=0\n"
        callback = "EA_COALESCE record id=1 kind=2 failures=0\n"
        idle = "EA_DEADLINE idle owner=0 now=1170\n"
        valid = complete + callback + idle
        row = deadline_rows(valid, "complete")[0]
        deadline_shutdown_settled(valid, [row], [("record", "1", 2, 0)], row)
        for invalid in (
            complete + callback,
            complete + callback + idle.replace("owner=0", "owner=4"),
            complete + callback + idle.replace("now=1170", "now=1169"),
            valid + complete,
            valid + callback,
        ):
            with (
                self.subTest(log=invalid),
                self.assertRaisesRegex(AssertionError, "shutdown settlement drift"),
            ):
                deadline_shutdown_settled(invalid, [row], [("record", "1", 2, 0)], row)

    def test_redis_socket_ignores_closed_fd_but_requires_one_owned_inode(self):
        with tempfile.TemporaryDirectory() as temp:
            worker = pathlib.Path(temp)
            (worker / "fd").mkdir()
            (worker / "net").mkdir()
            transient = worker / "fd/0"
            transient.symlink_to("socket:[99]")
            redis = worker / "fd/1"
            redis.symlink_to("socket:[101]")
            tcp = worker / "net/tcp"

            def row(inode):
                return (
                    "0: 0100007F:AAAA 0100007F:3039 01 "
                    f"00000000:00000000 00:00000000 00000000 0 0 {inode}\n"
                )

            tcp.write_text(
                "sl local rem st tx tr tm retr uid timeout inode\n" + row(99) + row(101)
            )
            original_readlink = pathlib.Path.readlink

            def closing_readlink(fd):
                if fd == transient:
                    transient.unlink()
                return original_readlink(fd)

            with mock.patch.object(
                pathlib.Path, "readlink", autospec=True, side_effect=closing_readlink
            ):
                self.assertEqual(deadline_redis_socket(worker, 12345), "socket:[101]")

            redis.unlink()
            with self.assertRaisesRegex(AssertionError, "socket identity drift"):
                deadline_redis_socket(worker, 12345)
            redis.symlink_to("socket:[101]")
            (worker / "fd/2").symlink_to("socket:[102]")
            tcp.write_text(tcp.read_text() + row(102))
            with self.assertRaisesRegex(AssertionError, "socket identity drift"):
                deadline_redis_socket(worker, 12345)

    def test_oldest_owner_then_live_younger_handoff(self):
        log = (
            "EA_DEADLINE queue id=2 queued=0 due=1000\n"
            "EA_DEADLINE complete id=2 queued=0 due=1000 now=0 null=0\n"
            "EA_DEADLINE queue id=3 queued=100 due=1100\n"
            "EA_DEADLINE arm owner=3 queued=100 due=1100 now=100 timer=1100\n"
            "EA_DEADLINE queue id=4 queued=350 due=1350\n"
            "EA_DEADLINE arm owner=3 queued=100 due=1100 now=350 timer=1100\n"
            "EA_DEADLINE arm owner=3 queued=100 due=1100 now=750 timer=1100\n"
            "EA_DEADLINE complete id=3 queued=100 due=1100 now=750 null=0\n"
            "EA_DEADLINE arm owner=4 queued=350 due=1350 now=750 timer=1350\n"
            "EA_DEADLINE arm owner=4 queued=350 due=1350 now=1170 timer=1350\n"
            "EA_DEADLINE complete id=4 queued=350 due=1350 now=1170 null=0\n"
        )
        result = deadline_mixed_handoff(log, 3, 4)
        self.assertEqual([row["owner"] for row in result["overlap"]], [3, 3])
        self.assertEqual([row["owner"] for row in result["handoff"]], [4, 4])
        for invalid in (
            log.replace(
                "owner=3 queued=100 due=1100 now=350 timer=1100",
                "owner=4 queued=350 due=1350 now=350 timer=1350",
            ),
            log.replace("now=350 timer=1100", "now=350 timer=1350"),
            log.replace(
                "owner=4 queued=350 due=1350 now=750 timer=1350",
                "owner=3 queued=100 due=1100 now=750 timer=1100",
            ),
            log.replace("now=1170 null=0", "now=1370 null=0"),
            log.replace("now=1170 null=0", "now=1170 null=1"),
            log.replace(
                "complete id=4 queued=350 due=1350", "complete id=4 queued=350 due=1400"
            ),
            log.replace(
                "complete id=4 queued=350 due=1350", "complete id=4 queued=351 due=1350"
            ),
            log + "EA_DEADLINE complete id=4 queued=350 due=1350 now=1170 null=0\n",
        ):
            with self.subTest(log=invalid), self.assertRaises(AssertionError):
                deadline_mixed_handoff(invalid, 3, 4)


class DeadlineBaselineControls(unittest.TestCase):
    def test_deadline_abandoned_shutdown_arm_markers(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        setup = "EA_DEADLINE arm owner=0 queued=0 due=0 now=0 timer=1000\n"
        arm = "EA_DEADLINE arm owner=2 queued=0 due=1000 now=850 timer=1000\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1000\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        callback = "EA_COALESCE get id=7 kind=0 failures=1\n"
        timeout = queue + arm + expiry + complete + callback
        bare = "EA_DEADLINE arm\n"
        partial = "EA_DEADLINE arm owner=0\n"
        malformed = "DEADLINE malformed arm marker"
        late = "late release"

        for name, initial, shutdown, error, message in (
            ("valid-timeout", timeout, "", DeadlineInconclusive, late),
            (
                "valid-owner-zero",
                queue,
                setup + arm + expiry + complete + callback,
                DeadlineInconclusive,
                late,
            ),
            ("bare-shutdown", timeout, bare, AssertionError, malformed),
            ("bare-shutdown-eof", timeout, bare.rstrip(), AssertionError, malformed),
            ("partial-shutdown", timeout, partial, AssertionError, malformed),
            (
                "extra-field-shutdown",
                timeout,
                arm.rstrip() + " owner=2\n",
                AssertionError,
                malformed,
            ),
            (
                "bare-live",
                timeout.replace(expiry, bare + expiry),
                "",
                AssertionError,
                malformed,
            ),
            (
                "partial-owner-zero-live",
                queue + partial + arm + expiry + complete + callback,
                "",
                AssertionError,
                malformed,
            ),
            ("bare-live-suffix", timeout + bare, "", AssertionError, malformed),
            (
                "invalid-owner-shutdown",
                timeout,
                arm.replace("owner=2", "owner=3").replace("now=850", "now=1002"),
                AssertionError,
                "DEADLINE invalid abandoned command timer",
            ),
        ):
            with self.subTest(case=name):
                # The full snapshot and lifecycle must agree on marker syntax.
                if message == malformed:
                    with self.assertRaisesRegex(AssertionError, malformed):
                        deadline_rows(initial + shutdown, "arm")
                else:
                    self.assertTrue(deadline_rows(initial + shutdown, "arm"))
                lines = [initial]
                nginx, peer = mock.Mock(), mock.Mock()
                nginx.stop.side_effect = lambda lines=lines, shutdown=shutdown: (
                    lines.append(shutdown)
                )
                started = CoalescedBatch(
                    [CoalescedFrame("get", "deadline-get", b"$-1\r\n")]
                )
                started.queued.set()
                unstarted = CoalescedBatch(
                    [CoalescedFrame("record", "deadline-record", b":1\r\n", status=404)]
                )
                with self.assertRaisesRegex(error, message) as caught:
                    deadline_teardown(
                        nginx,
                        peer,
                        lambda lines=lines: "".join(lines),
                        None,
                        inconclusive=late,
                        abandoned=(2, 1000),
                        abandoned_get="7",
                        batches=[started, unstarted],
                        access=list,
                    )
                self.assertIs(type(caught.exception), error)
                nginx.stop.assert_called_once_with()
                peer.wait_closed.assert_called_once_with()
                peer.stop.assert_called_once_with()

    def test_deadline_due_yield_cannot_settle_read_local(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        begin = "EA_DRAIN begin id=8 fd=10 now=999\n"
        yielded = "EA_DRAIN yield id=8 owner=2 due=1000 now=1000\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        end = (
            "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        # A hiredis call begun before due can finish with NULL in that read.
        self.assertTrue(
            protocol.deadline_read_local_timeout(
                queue + begin + complete + end, 2, 1000
            )
        )
        self.assertIsNone(
            protocol.deadline_read_local_timeout(
                queue + begin + complete, 2, 1000, allow_pending=True
            )
        )
        for tail in ("", end):
            with (
                self.subTest(closed=bool(tail)),
                self.assertRaisesRegex(
                    AssertionError, "DEADLINE read-local settlement after due yield"
                ),
            ):
                protocol.deadline_read_local_timeout(
                    queue + begin + yielded + complete + tail,
                    2,
                    1000,
                    allow_pending=True,
                )
        # Yield leaves the command pending; only the later timer settles it.
        pending = queue + begin + yielded + end
        self.assertFalse(protocol.deadline_read_local_timeout(pending, 2, 1000))
        timer = pending + "EA_DEADLINE expiry owner=2 due=1000 now=1000\n" + complete
        with self.assertRaisesRegex(DeadlineInconclusive, "read loop reached due"):
            deadline_suffix_dispatch(timer, 7, 1000, 2)

    def test_deadline_suffix_clock_follows_selected_prefix_yield(self):
        queue = "EA_DEADLINE queue id=1 queued=0 due=1000\n"
        prefix = "EA_DRAIN begin id=7 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=150\n"
        arm = "EA_DEADLINE arm owner=1 queued=0 due=1000 now=150 timer=1000\n"
        yielded = "EA_DRAIN yield id=7 owner=1 due=1000 now=1000\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        suffix = (
            "EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=991\n"
            "EA_DEADLINE complete id=1 queued=0 due=1000 now=991 null=0\n"
            "EA_COALESCE record id=1 kind=2 failures=0\n"
            "EA_GET state=read len=5 pos=5 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=3a310d0a00\n"
            "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        timely = queue + prefix + arm + end + suffix
        dispatch = deadline_suffix_dispatch(timely, 7, 1000, 1)
        deadline_completion(timely, 1, False, dispatch, ("record", "1", 2, 0), 5)
        for clock in (990, 991, 999):
            invalid = (queue + prefix + arm + yielded + end + suffix).replace(
                "now=991", f"now={clock}"
            )
            with (
                self.subTest(clock=clock),
                self.assertRaisesRegex(
                    AssertionError, "DEADLINE prefix yield followed suffix dispatch"
                ),
            ):
                deadline_suffix_dispatch(invalid, 7, 1000, 1)
        # Equal ms is legal: prefix yield, timer settlement, then a later read.
        expiry = "EA_DEADLINE expiry owner=1 due=1000 now=1000\n"
        complete = "EA_DEADLINE complete id=1 queued=0 due=1000 now=1000 null=1\n"
        for clock in (1000, 1001):
            with (
                self.subTest(clock=clock),
                self.assertRaisesRegex(
                    DeadlineInconclusive, "expiry dispatched before suffix read"
                ),
            ):
                deadline_suffix_dispatch(
                    queue
                    + prefix
                    + arm
                    + yielded
                    + end
                    + expiry
                    + complete
                    + f"EA_DRAIN begin id=8 fd=10 now={clock}\n",
                    7,
                    1000,
                    1,
                )

    def test_deadline_selected_prefix_entry_due_rejects_reader_progress(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        reader = "EA_GET state=read len=1 pos=1 task=0 pending=1 tokens=1 parked=1 timer=1 bytes=24\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        yielded = "EA_DRAIN yield id=7 owner=2 due=1000 now=1001\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1001\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        frame = CoalescedFrame("get", "7", b"$-1\r\n")
        batch = CoalescedBatch([frame], 1)
        base = {"length": 0, "pos": 0, "bytes": ""}
        prefix = states(reader)[0]

        def acquire(log):
            return deadline_acquire_prefix(
                log, len(queue), 2, 1000, batch, base, frame, []
            )

        def verify(log):
            return protocol.deadline_verify_prefix(
                log,
                len(queue),
                base,
                b"",
                frame,
                1,
                [],
                prefix,
                {"id": 7},
                2,
                1000,
                allow_pending=True,
            )

        for check in (acquire, verify):
            for entry in (999, 1000, 1001):
                head = (
                    queue
                    + f"EA_DRAIN begin id=7 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now={entry}\n"
                    + f"EA_DEADLINE arm owner=2 queued=0 due=1000 now={entry} timer={max(1000, entry)}\n"
                    + reader
                )
                for marker in ("", yielded):
                    for tail in ("", expiry, expiry + complete):
                        snapshot = head + marker + end + tail
                        with self.subTest(
                            check=check.__name__, entry=entry, marker=marker, tail=tail
                        ):
                            if entry >= 1000:
                                with self.assertRaisesRegex(
                                    AssertionError,
                                    "DEADLINE prefix reader entered at or after oldest due",
                                ):
                                    check(snapshot)
                            elif tail == expiry + complete:
                                with self.assertRaises(DeadlineInconclusive):
                                    check(snapshot)
                            elif tail == expiry and check is verify:
                                with self.assertRaises(
                                    protocol.DeadlineSettlementPending
                                ):
                                    check(snapshot)
                            else:
                                result = check(snapshot)
                                if check is acquire:
                                    self.assertEqual(result, prefix)
        # At entry the older peer owns due=1000, although it completes before
        # the watched GET prefix and subsequent refresh/yield at due=1001.
        older = "EA_DEADLINE queue id=1 queued=0 due=1000\n"
        younger = queue.replace("queued=0 due=1000", "queued=1 due=1001")
        progress = (
            "EA_DRAIN begin id=7 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=1000\n"
            "EA_DEADLINE complete id=1 queued=0 due=1000 now=999 null=0\n"
            "EA_DEADLINE arm owner=2 queued=1 due=1001 now=1000 timer=1001\n"
            + reader
            + end
        )
        with self.assertRaisesRegex(
            AssertionError, "DEADLINE prefix reader entered at or after oldest due"
        ):
            protocol.deadline_prefix_yield(older + younger + progress, {"id": 7})

    def test_deadline_saved_success_http_completion_contract(self):
        log = (
            "EA_DEADLINE queue id=2 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=2 queued=0 due=1000 now=150 timer=1000\n"
            "EA_DRAIN begin id=7 fd=10 now=150\nEA_DRAIN end id=7 fd=10\n"
            "EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=991\n"
            "EA_DEADLINE complete id=2 queued=0 due=1000 now=991 null=0\n"
            "EA_COALESCE get id=7 kind=4 failures=0\n"
            "EA_GET state=read len=5 pos=5 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=3a310d0a00\n"
            "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        # All outcomes have the same successful Redis callback/drain. Output
        # EAGAIN can leave no access row even after client close and clean stop.
        for http_completed, (name, initial, shutdown, invalid) in itertools.product(
            (False, True),
            (
                ("output-eagain-no-access", [], [], False),
                ("single-initial", ["saved 200"], [], False),
                ("single-shutdown", [], ["saved 200"], False),
                ("duplicate-initial", ["saved 200", "saved 200"], [], True),
                ("duplicate-split", ["saved 200"], ["saved 200"], True),
                ("duplicate-shutdown", [], ["saved 200", "saved 200"], True),
                ("wrong-initial", ["saved 429"], [], True),
                ("wrong-shutdown", [], ["saved 429"], True),
                ("mixed-split", ["saved 200"], ["saved 429"], True),
                (
                    "unstarted-rows",
                    ["saved 200", "unstarted 429"],
                    ["unstarted 429"],
                    False,
                ),
            ),
        ):
            with self.subTest(case=name, http_completed=http_completed):
                error = (
                    AssertionError
                    if invalid or (http_completed and not initial and not shutdown)
                    else DeadlineInconclusive
                )
                saved = CoalescedBatch([CoalescedFrame("get", "saved", b"$-1\r\n")], 1)
                saved.queued.set()
                unstarted = CoalescedBatch(
                    [CoalescedFrame("record", "unstarted", b":1\r\n", status=404)]
                )
                lines = list(initial)
                nginx, peer = mock.Mock(), mock.Mock()
                nginx.stop.side_effect = lambda lines=lines, shutdown=shutdown: (
                    lines.extend(shutdown)
                )
                # This is the caller's HTTP receipt, separate from queue and
                # callback receipts; an unstarted batch never contributes one.
                completed = [saved] if http_completed else []
                message = (
                    "late resumed sample"
                    if error is DeadlineInconclusive
                    else "HTTP completion"
                )
                with self.assertRaisesRegex(error, message) as caught:
                    deadline_teardown(
                        nginx,
                        peer,
                        lambda: log,
                        None,
                        inconclusive="late resumed sample",
                        abandoned=(2, 1000),
                        abandoned_get="7",
                        late_release={
                            "prefix_drain": 7,
                            "release_ms": 990.9,
                            "callback": ("get", "7", 4, 0),
                            "length": 5,
                        },
                        access=lambda lines=lines: lines,
                        batches=[saved, unstarted],
                        completed_batches=completed,
                    )
                self.assertIs(type(caught.exception), error)
                nginx.stop.assert_called_once_with()
                peer.wait_closed.assert_called_once_with()
                peer.stop.assert_called_once_with()
                self.assertEqual(lines, initial + shutdown)
                self.assertTrue(saved.queued.is_set())
                self.assertFalse(unstarted.queued.is_set())

    def test_deadline_saved_success_requires_exact_started_queue(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        log = (
            queue + "EA_DEADLINE arm owner=2 queued=0 due=1000 now=150 timer=1000\n"
            "EA_DRAIN begin id=7 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=150\nEA_DRAIN end id=7 fd=10\n"
            "EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=991\n"
            "EA_DEADLINE complete id=2 queued=0 due=1000 now=991 null=0\n"
            "EA_COALESCE get id=7 kind=4 failures=0\n"
            "EA_GET state=read len=5 pos=5 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=3a310d0a00\n"
            "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        late = {"prefix_drain": 7, "callback": ("get", "7", 4, 0), "length": 5}
        extra_queue = "EA_DEADLINE queue id=3 queued=992 due=1992\n"
        extra_completion = (
            "EA_DEADLINE complete id=3 queued=992 due=1992 now=993 null=0\n"
        )

        def teardown(shutdown):
            current = [log]
            nginx = mock.Mock()
            nginx.stop.side_effect = lambda: current.append(shutdown)
            started = CoalescedBatch([CoalescedFrame("get", "7", b"$-1\r\n")], 1)
            started.queued.set()
            unstarted = CoalescedBatch(
                [CoalescedFrame("record", "unstarted", b":1\r\n")], 1
            )
            deadline_teardown(
                nginx,
                mock.Mock(),
                lambda: "".join(current),
                None,
                inconclusive="late resume",
                abandoned=(2, 1000),
                late_release=late,
                batches=[started, unstarted],
            )

        # The unstarted RECORD batch contributes no required enqueue/completion.
        with self.assertRaisesRegex(DeadlineInconclusive, "late resume"):
            teardown("")
        try:
            teardown(extra_queue + extra_completion)
        except DeadlineInconclusive:
            self.fail(
                "STARTED-QUEUE-LEDGER must reject invented matched queue/completion"
            )
        except AssertionError as error:
            self.assertRegex(str(error), "saved successful queue ledger changed")
        else:
            self.fail(
                "STARTED-QUEUE-LEDGER must reject invented matched queue/completion"
            )
        for extra in (extra_queue, extra_completion):
            with (
                self.subTest(extra=extra),
                self.assertRaises(AssertionError) as caught,
            ):
                teardown(extra)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        duplicate = (extra_queue + extra_completion).replace("id=3", "id=2")
        with self.assertRaises(AssertionError) as caught:
            teardown(duplicate)
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        with self.assertRaisesRegex(AssertionError, "DEADLINE enqueue duration drift"):
            teardown("EA_DEADLINE queue id=3 queued=992 due=1993\n")

    def test_deadline_prefix_arm_precedes_suffix_clock(self):
        def log(arm, dispatch=990, during=""):
            return (
                "EA_DEADLINE queue id=1 queued=0 due=1000\n"
                "EA_DRAIN begin id=7 fd=10 now=150\n"
                f"EA_DEADLINE arm owner=1 queued=0 due=1000 now={arm} timer=1000\n"
                "EA_DRAIN end id=7 fd=10\n"
                f"EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now={dispatch}\n"
                + during
                + "EA_DEADLINE complete id=1 queued=0 due=1000 now=991 null=0\n"
                "EA_COALESCE record id=1 kind=2 failures=0\n"
                "EA_GET state=read len=5 pos=5 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=3a310d0a00\n"
                "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
            )

        for arm in (150, 989, 990):
            snapshot = log(arm)
            protocol.deadline_prefix_refresh(snapshot, 1, {"id": 7})
            dispatch = deadline_suffix_dispatch(snapshot, 7, 1000, 1, 990)
            deadline_completion(snapshot, 1, False, dispatch, ("record", "1", 2, 0), 5)
        # A fresh arm inside the suffix read can be later than its entry clock.
        snapshot = log(
            990,
            during="EA_DEADLINE arm owner=1 queued=0 due=1000 now=991 timer=1000\n",
        )
        dispatch = deadline_suffix_dispatch(snapshot, 7, 1000, 1, 990)
        deadline_completion(snapshot, 1, False, dispatch, ("record", "1", 2, 0), 5)
        invalid = log(991)
        protocol.deadline_prefix_refresh(invalid, 1, {"id": 7})
        with self.assertRaisesRegex(
            AssertionError, "DEADLINE prefix refresh followed suffix dispatch"
        ) as caught:
            deadline_suffix_dispatch(invalid, 7, 1000, 1, 990)
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        # Every preceding arm is checked, even if a later arm has a valid clock.
        with self.assertRaisesRegex(
            AssertionError, "DEADLINE prefix refresh followed suffix dispatch"
        ):
            deadline_suffix_dispatch(
                invalid.replace(
                    "EA_DRAIN end id=7",
                    "EA_DEADLINE arm owner=1 queued=0 due=1000 now=990 timer=1000\n"
                    "EA_DRAIN end id=7",
                ),
                7,
                1000,
                1,
                990,
            )

    def test_deadline_prefix_bare_yield_rejected(self):
        # No reader snapshot: this isolates marker collection from reader checks.
        with self.assertRaisesRegex(DeadlineInconclusive, "before prefix read"):
            self._prefix_yield_acquire(999, "")
        for marker in ("EA_DRAIN yield\n", "EA_DRAIN yieldgarbage\n"):
            with self.subTest(marker=marker):
                with self.assertRaisesRegex(
                    AssertionError, "DEADLINE invalid prefix read-loop due yield"
                ) as caught:
                    self._prefix_yield_acquire(999, marker)
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_reader_prefix_every_present_yield_validated(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        begin = "EA_DRAIN begin id=7 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=150\n"
        arm = "EA_DEADLINE arm owner=2 queued=0 due=1000 now=150 timer=1000\n"
        reader = "EA_GET state=read len=1 pos=1 task=0 pending=1 tokens=1 parked=1 timer=1 bytes=24\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        settlement = (
            "EA_DEADLINE expiry owner=2 due=1000 now=1000\n"
            "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        )
        frame = CoalescedFrame("get", "7", b"$-1\r\n")
        batch = CoalescedBatch([frame], 1)
        base = {"length": 0, "pos": 0, "bytes": ""}
        prefix = states(reader)[0]

        def acquire(log):
            return deadline_acquire_prefix(
                log, len(queue), 2, 1000, batch, base, frame, []
            )

        def verify(log):
            protocol.deadline_verify_prefix(
                log, len(queue), base, b"", frame, 1, [], prefix, {"id": 7}, 2, 1000
            )

        yielded = "EA_DRAIN yield id=7 owner=2 due=1000 now=1000\n"
        for check in (acquire, verify):
            for entry in (150, 999):
                head = queue + begin.replace("now=150", f"now={entry}")
                head += arm.replace("now=150", f"now={entry}") + reader
                with self.subTest(check=check.__name__, entry=entry):
                    # Consumed prefix without a yield remains valid, or inconclusive
                    # once a genuine connection expiry has settled its owner.
                    result = check(head + end)
                    if check is acquire:
                        self.assertEqual(result, prefix)
                    with self.assertRaises(DeadlineInconclusive):
                        check(head + end + settlement)
                    # The handler checks due on every loop iteration: earlier
                    # reader progress is valid before a later due yield.
                    with self.assertRaises(DeadlineInconclusive):
                        check(head + yielded + end + settlement)
                for invalid in (
                    yielded.replace("owner=2", "owner=3"),
                    yielded.replace("due=1000", "due=1001"),
                    yielded.replace("id=7", "id=8"),
                    yielded.replace("now=1000", "now=999"),
                    yielded.replace("now=1000", "now=bad"),
                    yielded.replace(" now=1000", ""),
                    "EA_DRAIN yield\n",
                    yielded + yielded,
                    yielded + yielded.replace("owner=2", "owner=bad"),
                ):
                    with self.subTest(
                        check=check.__name__, entry=entry, yield_row=invalid
                    ):
                        with self.assertRaisesRegex(
                            AssertionError,
                            "DEADLINE invalid prefix read-loop due yield",
                        ) as caught:
                            check(head + invalid + end + settlement)
                        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_reader_yield_preserves_progress_and_pending_settlement(self):
        # read_handler checks due each iteration (src:4550-4593), so an earlier
        # completed RECORD and consumed GET prefix can precede a due yield.
        queues = (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE queue id=2 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=1 queued=0 due=1000 now=150 timer=1000\n"
        )
        head = (
            queues
            + "EA_DRAIN begin id=7 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=150\n"
            "EA_DEADLINE complete id=1 queued=0 due=1000 now=150 null=0\n"
            "EA_COALESCE record id=1 kind=2 failures=0\n"
            "EA_DEADLINE arm owner=2 queued=0 due=1000 now=150 timer=1000\n"
            "EA_GET state=read len=5 pos=5 task=0 pending=1 tokens=1 parked=1 timer=1 bytes=3a310d0a24\n"
        )
        yielded = "EA_DRAIN yield id=7 owner=2 due=1000 now=1000\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1000\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        record = CoalescedFrame("record", "1", b":1\r\n")
        frame = CoalescedFrame("get", "7", b"$-1\r\n")
        batch = CoalescedBatch([record, frame], 1)
        base = {"length": 0, "pos": 0, "bytes": ""}
        callbacks = [("record", "1", 2, 0)]
        prefix = states(head)[0]

        def acquire(log):
            return deadline_acquire_prefix(
                log, len(queues), 2, 1000, batch, base, frame, callbacks
            )

        def verify(log):
            protocol.deadline_verify_prefix(
                log,
                len(queues),
                base,
                record.wire,
                frame,
                1,
                callbacks,
                prefix,
                {"id": 7},
                2,
                1000,
                allow_pending=True,
            )

        for tail in ("", expiry, expiry + complete):
            snapshot = head + yielded + end + tail
            with self.subTest(path="acquire", tail=tail):
                if tail == expiry + complete:
                    with self.assertRaises(DeadlineInconclusive):
                        acquire(snapshot)
                else:
                    self.assertEqual(acquire(snapshot), prefix)
            with self.subTest(path="verify", tail=tail):
                if tail == expiry:
                    with self.assertRaises(protocol.DeadlineSettlementPending):
                        verify(snapshot)
                elif tail:
                    with self.assertRaises(DeadlineInconclusive):
                        verify(snapshot)
                else:
                    verify(snapshot)
        for check in (acquire, verify):
            # Invalid evidence is rejected immediately even before expiry arrives.
            with self.subTest(check=check.__name__):
                with self.assertRaisesRegex(
                    AssertionError, "DEADLINE invalid prefix read-loop due yield"
                ) as caught:
                    check(head + yielded.replace("owner=2", "owner=3") + end)
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
            # No reader iteration or callback can follow the yield's loop break.
            with self.assertRaisesRegex(
                AssertionError, "DEADLINE invalid prefix read-loop due yield"
            ):
                check(head + yielded + head[head.index("EA_GET state=read") :] + end)

    def test_deadline_idle_requires_completion_log_order(self):
        queue = "EA_DEADLINE queue id=41 queued=0 due=1000\n"
        complete = "EA_DEADLINE complete id=41 queued=0 due=1000 now=900 null=0\n"
        idle = "EA_DEADLINE idle owner=0 now=900\n"
        completion = deadline_rows(complete, "complete")[0]
        for now in (900, 901):
            following = idle.replace("now=900", f"now={now}")
            self.assertTrue(
                protocol.deadline_idle(queue + complete + following, completion)
            )
        for log in (
            queue + idle + complete,
            queue + idle.replace("now=900", "now=901") + complete,
            queue + idle + complete.replace("id=41", "id=42"),
            queue + complete + idle.replace("now=900", "now=899"),
            queue + complete + idle.replace("owner=0", "owner=41"),
            queue + complete,
        ):
            with self.subTest(log=log, path="live"):
                self.assertFalse(
                    protocol.deadline_idle(log, completion),
                    "DEADLINE idle witness preceded matching completion",
                )
        # The idle witness can appear during shutdown, but never before settlement.
        for initial, late in ((queue + complete, idle), (queue + complete + idle, "")):
            lines = [initial]
            nginx = mock.Mock()
            nginx.stop.side_effect = lambda lines=lines, late=late: lines.append(late)
            deadline_teardown(
                nginx,
                mock.Mock(),
                lambda lines=lines: "".join(lines),
                [],
                completions=[completion],
                posts=[],
            )
        for initial, late in ((queue + idle + complete, ""), (queue + idle, complete)):
            lines = [initial]
            nginx = mock.Mock()
            nginx.stop.side_effect = lambda lines=lines, late=late: lines.append(late)
            with self.subTest(path="shutdown", initial=initial, late=late):
                with self.assertRaisesRegex(
                    AssertionError, "DEADLINE final deadline owner did not become idle"
                ) as caught:
                    deadline_teardown(
                        nginx,
                        mock.Mock(),
                        lambda lines=lines: "".join(lines),
                        [],
                        completions=[completion],
                        posts=[],
                    )
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_abandoned_timeout_rejects_new_queue(self):
        queues = (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE queue id=2 queued=1 due=1001\n"
            "EA_DEADLINE arm owner=1 queued=0 due=1000 now=150 timer=1000\n"
        )
        expiry = "EA_DEADLINE expiry owner=1 due=1000 now=1000\n"
        complete = (
            "EA_DEADLINE complete id=1 queued=0 due=1000 now=1000 null=1\n"
            "EA_DEADLINE complete id=2 queued=1 due=1001 now=1000 null=1\n"
            "EA_COALESCE get id=7 kind=0 failures=0\n"
        )
        late_queue = "EA_DEADLINE queue id=3 queued=1001 due=2001\n"

        def teardown(initial, late=""):
            lines = [initial]
            nginx = mock.Mock()
            nginx.stop.side_effect = lambda: lines.append(late)
            deadline_teardown(
                nginx,
                mock.Mock(),
                lambda: "".join(lines),
                None,
                inconclusive="fixture expired",
                abandoned=(2, 1001),
                abandoned_get="7",
            )

        # NULL settles only the commands actually queued; later batches need no rows.
        valid = queues + expiry + complete
        with self.assertRaisesRegex(DeadlineInconclusive, "fixture expired"):
            teardown(valid)
        # Read-local timeout has the same connection-abandonment boundary.
        read_local = (
            queues
            + "EA_DRAIN begin id=8 fd=10 now=999\n"
            + complete
            + "EA_DRAIN end id=8 fd=-1\n"
        )
        with self.assertRaisesRegex(DeadlineInconclusive, "fixture expired"):
            teardown(read_local)
        for initial, shutdown in (
            (valid + late_queue, ""),
            (valid, late_queue),
            (queues + expiry + late_queue + complete, ""),
            (read_local, late_queue),
            (valid, late_queue.replace("queued=1001 due=2001", "queued=1000 due=2000")),
        ):
            with self.subTest(initial=initial, shutdown=shutdown):
                with self.assertRaisesRegex(
                    AssertionError, "DEADLINE command queued after connection timeout"
                ) as caught:
                    teardown(initial, shutdown)
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_suffix_malformed_yield_rejected(self):
        log = (
            "EA_DEADLINE queue id=2 queued=0 due=1000\n"
            "EA_DRAIN begin id=8 fd=10 now=990\n"
            "EA_DRAIN yield id=8 owner=bad due=1000 now=1000\n"
            "EA_DEADLINE complete id=2 queued=0 due=1000 now=991 null=0\n"
            "EA_DRAIN end id=8 fd=-1\n"
        )
        with self.assertRaisesRegex(
            AssertionError, "DEADLINE invalid read-loop due yield"
        ) as caught:
            deadline_suffix_dispatch(log, 7, 1000, 2)
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_suffix_every_present_yield_validated(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        for entry in (990, 999, 1000, 1001):
            now = max(entry, 1000)
            begin = f"EA_DRAIN begin id=8 fd=10 now={entry}\n"
            yielded = f"EA_DRAIN yield id=8 owner=2 due=1000 now={now}\n"
            settlement = (
                f"EA_DEADLINE expiry owner=2 due=1000 now={now}\n"
                f"EA_DEADLINE complete id=2 queued=0 due=1000 now={now} null=1\n"
            )
            with (
                self.subTest(entry=entry),
                self.assertRaisesRegex(DeadlineInconclusive, "read loop reached due"),
            ):
                deadline_suffix_dispatch(
                    queue + begin + yielded + end + settlement, 7, 1000, 2
                )
            for invalid in (
                yielded.replace("id=8", "id=9"),
                yielded.replace("owner=2", "owner=3"),
                yielded.replace("due=1000", "due=1001"),
                yielded.replace(f"now={now}", "now=999"),
                yielded.replace(f"now={now}", "now=bad"),
                yielded.replace(f" now={now}", ""),
                "EA_DRAIN yield\n",
                yielded + yielded,
                yielded + yielded.replace("owner=2", "owner=bad"),
            ):
                with self.subTest(entry=entry, invalid=invalid):
                    with self.assertRaisesRegex(
                        AssertionError, "DEADLINE invalid read-loop due yield"
                    ) as caught:
                        deadline_suffix_dispatch(
                            queue + begin + invalid + end + settlement, 7, 1000, 2
                        )
                    self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
            if entry < 1000:
                self.assertEqual(
                    deadline_suffix_dispatch(queue + begin + end, 7, 1000, 2),
                    {"id": 8, "now": entry},
                )
            else:
                with self.assertRaisesRegex(
                    AssertionError, "DEADLINE missing read-loop due yield"
                ):
                    deadline_suffix_dispatch(queue + begin + end, 7, 1000, 2)

    def test_deadline_final_unarmed_queue_rejected(self):
        with self.assertRaisesRegex(
            AssertionError, "DEADLINE shutdown changed queue ledger"
        ) as caught:
            self._final_arm_teardown("EA_DEADLINE queue id=5 queued=901 due=1901\n")
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_final_queue_matches_completed_commands(self):
        for count in (1, 4):
            queues = [
                f"EA_DEADLINE queue id={i + 1} queued={i} due={1000 + i}\n"
                for i in range(count)
            ]
            complete = "".join(
                f"EA_DEADLINE complete id={i + 1} queued={i} due={1000 + i} now={900 + i} null=0\n"
                for i in range(count)
            )
            idle = f"EA_DEADLINE idle owner=0 now={900 + count}\n"

            def teardown(final_queues, late="", complete=complete, idle=idle, **kwargs):
                lines = ["".join(final_queues) + complete + idle]
                nginx = mock.Mock()
                nginx.stop.side_effect = lambda: lines.append(late)
                deadline_teardown(
                    nginx,
                    mock.Mock(),
                    lambda: "".join(lines),
                    [],
                    completions=deadline_rows(complete, "complete"),
                    posts=[],
                    **kwargs,
                )

            with self.subTest(count=count):
                teardown(queues)
                teardown(
                    queues,
                    "EA_DEADLINE arm owner=0 queued=0 due=0 now=950 timer=1950\n"
                    "EA_DEADLINE idle owner=0 now=950\n",
                )
            invalid_queues = (
                queues + ["EA_DEADLINE queue id=5 queued=901 due=1901\n"],
                queues + queues[-1:],
                queues[:-1],
                queues[:-1] + [queues[-1].replace(f"id={count}", "id=9")],
                queues[:-1] + [queues[-1].replace(f"queued={count - 1}", "queued=50")],
                queues[:-1] + [queues[-1].replace(f"due={999 + count}", "due=2000")],
            )
            if count == 4:
                invalid_queues += (list(reversed(queues)),)
            for invalid in invalid_queues:
                with self.subTest(count=count, queues=invalid):
                    with self.assertRaisesRegex(
                        AssertionError, "DEADLINE shutdown changed queue ledger"
                    ) as caught:
                        teardown(invalid)
                    self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
            with self.assertRaisesRegex(DeadlineInconclusive, "explicitly late"):
                teardown(invalid_queues[0], inconclusive="explicitly late")

    def test_deadline_late_sample_null_selected_completion_window(self):
        head = (
            "EA_DEADLINE queue id=2 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=2 queued=0 due=1000 now=150 timer=1000\n"
            "EA_DRAIN begin id=7 fd=10 now=150\nEA_DRAIN end id=7 fd=10\n"
            "EA_DRAIN begin id=8 fd=10 now=991\n"
        )
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        late = {"prefix_drain": 7, "callback": ("get", "7", 4, 0), "length": 5}

        def teardown(log):
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: log,
                None,
                inconclusive="late",
                abandoned=(2, 1000),
                late_release=late,
            )

        with self.assertRaisesRegex(DeadlineInconclusive, "late"):
            teardown(head + complete + end)
        # No expiry masks the selected-read predicate: drain9 is a valid local
        # NULL settlement, but it cannot count as completion in selected drain8.
        later = "EA_DRAIN begin id=9 fd=10 now=999\n" + complete
        later += "EA_DRAIN end id=9 fd=-1\n"
        with self.assertRaisesRegex(
            AssertionError, "DEADLINE timeout completion outside suffix read"
        ) as caught:
            teardown(head + end + later)
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    @staticmethod
    def _prefix_yield_acquire(entry, yielded):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        now = max(entry, 1000)
        middle = f"EA_DRAIN begin id=8 fd=10 now={entry}\n{yielded}"
        middle += "EA_DRAIN end id=8 fd=-1\n"
        settlement = (
            f"EA_DEADLINE expiry owner=2 due=1000 now={now}\n"
            f"EA_DEADLINE complete id=2 queued=0 due=1000 now={now} null=1\n"
        )
        return deadline_acquire_prefix(
            queue + middle + settlement, 0, 2, 1000, None, None, None, []
        )

    def test_deadline_prefix_early_entry_yield_wrong_owner(self):
        with self.assertRaisesRegex(
            AssertionError, "DEADLINE invalid read-loop due yield"
        ) as caught:
            self._prefix_yield_acquire(
                999, "EA_DRAIN yield id=8 owner=3 due=1000 now=1000\n"
            )
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_prefix_every_present_yield_validated(self):
        for entry in (999, 1000, 1001):
            now = max(entry, 1000)
            yielded = f"EA_DRAIN yield id=8 owner=2 due=1000 now={now}\n"
            with (
                self.subTest(entry=entry),
                self.assertRaisesRegex(DeadlineInconclusive, "before prefix read"),
            ):
                self._prefix_yield_acquire(entry, yielded)
            for invalid in (
                yielded.replace("owner=2", "owner=3"),
                yielded.replace("due=1000", "due=1001"),
                yielded.replace("id=8", "id=9"),
                yielded.replace(f"now={now}", "now=999"),
                yielded.replace(f"now={now}", "now=bad"),
                yielded.replace(f" now={now}", ""),
                yielded + yielded,
                yielded + yielded.replace("owner=2", "owner=bad"),
            ):
                with self.subTest(entry=entry, invalid=invalid):
                    with self.assertRaises(AssertionError) as caught:
                        self._prefix_yield_acquire(entry, invalid)
                    self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
            if entry == 999:
                with self.assertRaisesRegex(DeadlineInconclusive, "before prefix read"):
                    self._prefix_yield_acquire(entry, "")
            else:
                with self.assertRaisesRegex(
                    AssertionError, "missing prefix read-loop due yield"
                ):
                    self._prefix_yield_acquire(entry, "")

    @staticmethod
    def _final_arm_teardown(late):
        head = (
            "EA_DEADLINE queue id=2 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=2 queued=0 due=1000 now=150 timer=1000\n"
            "EA_DEADLINE complete id=2 queued=0 due=1000 now=900 null=0\n"
            "EA_DEADLINE idle owner=0 now=900\n"
        )
        lines = [head]
        nginx = mock.Mock()
        nginx.stop.side_effect = lambda: lines.append(late)
        deadline_teardown(
            nginx,
            mock.Mock(),
            lambda: "".join(lines),
            [],
            completions=deadline_rows(head, "complete"),
            posts=[],
        )

    def test_deadline_final_arm_for_completed_owner_rejected(self):
        with self.assertRaisesRegex(
            AssertionError, "DEADLINE activity refresh followed completion"
        ) as caught:
            self._final_arm_teardown(
                "EA_DEADLINE arm owner=2 queued=0 due=1000 now=901 timer=1000\n"
            )
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_final_ownership_windows_preserve_valid_owners(self):
        self._final_arm_teardown("")
        self._final_arm_teardown(
            "EA_DEADLINE arm owner=0 queued=0 due=0 now=901 timer=1901\n"
            "EA_DEADLINE idle owner=0 now=901\n"
        )
        pending = (
            "EA_DEADLINE queue id=2 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=2 queued=0 due=1000 now=150 timer=1000\n"
        )
        deadline_teardown(mock.Mock(), mock.Mock(), lambda: pending, [])

    def test_deadline_prefix_script_completion_clock(self):
        queues = (
            "EA_DEADLINE queue id=41 queued=0 due=1000\n"
            "EA_DEADLINE queue id=42 queued=1 due=1001\n"
            "EA_DEADLINE arm owner=41 queued=0 due=1000 now=1 timer=1000\n"
        )
        begin = "EA_DRAIN begin id=8 fd=10 now=150\n"
        complete = "EA_DEADLINE complete id=41 queued=0 due=1000 now=150 null=0\n"
        tail = (
            "EA_SCRIPT state=callback gen=1 slot=1 kind=1\n"
            "EA_DEADLINE arm owner=42 queued=1 due=1001 now=151 timer=1001\n"
            "EA_GET state=read len=6 pos=6 task=0 pending=1 tokens=0 parked=0 timer=1 bytes=2b4f4b0d0a24\n"
        )
        end = (
            "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1001 reconnect=BB retry=0\n"
        )
        batch = CoalescedBatch(
            [
                CoalescedFrame("script", "0", b"+OK\r\n"),
                CoalescedFrame("script", "1", b"$40\r\n"),
            ],
            1,
        )
        base = {"length": 0, "pos": 0, "bytes": ""}
        callbacks = [("script", "1", 1, 0)]
        prefix = states(tail)[0]

        def acquire(log):
            return deadline_acquire_prefix(
                log, len(queues), 42, 1001, batch, base, batch.frames[-1], callbacks
            )

        def verify(log):
            return protocol.deadline_verify_prefix(
                log,
                len(queues),
                base,
                b"+OK\r\n",
                batch.frames[-1],
                1,
                callbacks,
                prefix,
                {"id": 8},
                42,
                1001,
            )

        for clock in (150, 151):
            valid = (
                queues
                + begin
                + complete.replace("now=150", f"now={clock}")
                + tail
                + end
            )
            self.assertEqual(acquire(valid), prefix)
            verify(valid)
        earlier = begin.replace("id=8", "id=7").replace("now=150", "now=100")
        earlier += end.replace("id=8", "id=7")
        for entry, completion, prior in (
            (begin, complete.replace("now=150", "now=149"), ""),
            (begin, complete.replace("now=150", "now=149"), earlier),
            (begin, complete.replace("now=150", "now=bad"), ""),
            (begin, complete.replace(" now=150", ""), ""),
            (begin.replace("now=150", "now=bad"), complete, ""),
            (begin.replace(" now=150", ""), complete, ""),
            (begin, complete.replace("id=41", "id=40"), ""),
            (begin, "", earlier.replace("EA_DRAIN end", complete + "EA_DRAIN end")),
        ):
            for check in (acquire, verify):
                with self.subTest(
                    entry=entry,
                    completion=completion,
                    prior=prior,
                    check=check.__name__,
                ):
                    with self.assertRaisesRegex(
                        AssertionError, "prefix SCRIPT wrapper order mismatch"
                    ) as caught:
                        check(queues + prior + entry + completion + tail + end)
                    self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_prefix_due_entry_requires_yield(self):
        # Watched command42 is not the oldest owner41: the entry bound is1000.
        queues = (
            "EA_DEADLINE queue id=41 queued=0 due=1000\n"
            "EA_DEADLINE queue id=42 queued=1 due=1001\n"
        )
        end = "EA_DRAIN end id=8 fd=-1\n"
        expiry = "EA_DEADLINE expiry owner=41 due=1000 now=1001\n"
        complete = (
            "EA_DEADLINE complete id=41 queued=0 due=1000 now=1001 null=1\n"
            "EA_DEADLINE complete id=42 queued=1 due=1001 now=1001 null=1\n"
        )

        def acquire(middle, settlement=expiry + complete):
            return deadline_acquire_prefix(
                queues + middle + settlement, 0, 42, 1001, None, None, None, []
            )

        for middle in ("", "EA_DRAIN begin id=8 fd=10 now=999\n" + end):
            with (
                self.subTest(middle=middle),
                self.assertRaisesRegex(DeadlineInconclusive, "before prefix read"),
            ):
                acquire(middle)
        for clock in (1000, 1001):
            begin = f"EA_DRAIN begin id=8 fd=10 now={clock}\n"
            yielded = f"EA_DRAIN yield id=8 owner=41 due=1000 now={clock}\n"
            with self.subTest(clock=clock):
                with self.assertRaisesRegex(DeadlineInconclusive, "before prefix read"):
                    acquire(begin + yielded + end)
                for invalid in (
                    "",
                    yielded.replace("id=8", "id=7"),
                    yielded.replace("owner=41", "owner=42"),
                    yielded.replace("due=1000", "due=1001"),
                    yielded.replace(f"now={clock}", "now=999"),
                    yielded.replace(f"now={clock}", "now=bad"),
                ):
                    with self.subTest(invalid=invalid):
                        with self.assertRaises(AssertionError) as caught:
                            acquire(begin + invalid + end)
                        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
                with self.assertRaisesRegex(
                    AssertionError, "missing prefix read-loop due yield"
                ):
                    acquire(yielded + begin + end)
                with self.assertRaisesRegex(
                    AssertionError, "missing prefix read-loop due yield"
                ):
                    acquire(begin + end + yielded)
                for settlement in (
                    expiry + complete.replace("id=41", "id=43"),
                    expiry + complete.replace("now=1001 null=1", "now=999 null=1"),
                    expiry + complete.replace("null=1", "null=0"),
                ):
                    with self.subTest(settlement=settlement):
                        with self.assertRaises(AssertionError) as caught:
                            acquire(begin + yielded + end, settlement)
                        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        # Earlier read-local completion is separate from timer expiry/yield.
        begin = "EA_DRAIN begin id=8 fd=10 now=999\n"
        with self.assertRaisesRegex(DeadlineInconclusive, "before prefix read"):
            acquire(begin + complete + end, "")
        self.assertIsNone(acquire(begin + complete, ""))
        with self.assertRaisesRegex(
            AssertionError, "read-local timeout entered at or after due"
        ):
            acquire(begin.replace("now=999", "now=1000") + complete + end, "")
        for clock in ("", " now=bad"):
            with self.assertRaisesRegex(
                AssertionError, "missing fresh prefix dispatch clock"
            ):
                acquire(f"EA_DRAIN begin id=8 fd=10{clock}\n" + end)

    def test_deadline_final_owner_rechecked_after_shutdown(self):
        complete = "EA_DEADLINE complete id=41 queued=0 due=1000 now=900 null=0\n"
        head = "EA_DEADLINE queue id=41 queued=0 due=1000\n" + complete
        idle = "EA_DEADLINE idle owner=0 now=900\n"

        def teardown(initial=idle, late="", **kwargs):
            lines = [head + initial]
            nginx = mock.Mock()
            nginx.stop.side_effect = lambda: lines.append(late)
            deadline_teardown(
                nginx,
                mock.Mock(),
                lambda: "".join(lines),
                [],
                completions=deadline_rows(head, "complete"),
                posts=[],
                **kwargs,
            )

        for late in ("", idle, "EA_DEADLINE idle owner=0 now=1000\n"):
            teardown(late=late)
        for initial, late in (
            (idle, "EA_DEADLINE idle owner=4 now=1000\n"),
            (idle, "EA_DEADLINE idle owner=0 now=899\n"),
            ("", "EA_DEADLINE idle owner=0 now=bad\n"),
            ("", "EA_DEADLINE idle owner=bad now=900\n"),
            ("", ""),
            ("", "EA_DEADLINE idle owner=4 now=900\n"),
        ):
            with self.subTest(initial=initial, late=late):
                with self.assertRaisesRegex(
                    AssertionError, "final deadline owner did not become idle"
                ) as caught:
                    teardown(initial, late)
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        # Empty and explicitly inconclusive ledgers keep their existing contract.
        deadline_teardown(mock.Mock(), mock.Mock(), lambda: "", [])
        with self.assertRaisesRegex(DeadlineInconclusive, "explicitly late"):
            teardown(initial="", inconclusive="explicitly late")

    def test_deadline_expiry_fifo_rows_precede_suffix(self):
        queues = (
            "EA_DEADLINE queue id=41 queued=0 due=1000\n"
            "EA_DEADLINE queue id=42 queued=1 due=1001\n"
            "EA_DRAIN end id=7 fd=-1\n"
        )
        expiry = "EA_DEADLINE expiry owner=41 due=1000 now=1000\n"
        first = "EA_DEADLINE complete id=41 queued=0 due=1000 now=1000 null=1\n"
        second = "EA_DEADLINE complete id=42 queued=1 due=1001 now=1000 null=1\n"
        suffix = "EA_DRAIN begin id=8 fd=10 now=1000\n"
        for watched, due in ((41, 1000), (42, 1001)):
            for clock in (1000, 1001):
                begin = suffix.replace("now=1000", f"now={clock}")
                with self.subTest(watched=watched, clock=clock):
                    with self.assertRaisesRegex(
                        DeadlineInconclusive, "expiry dispatched before"
                    ):
                        deadline_suffix_dispatch(
                            queues + expiry + first + second + begin, 7, due, watched
                        )
                    with self.assertRaisesRegex(
                        AssertionError, "invalid expiry before suffix dispatch"
                    ) as caught:
                        deadline_suffix_dispatch(
                            queues + expiry + first + begin + second, 7, due, watched
                        )
                    self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        prior = (
            "EA_DEADLINE queue id=40 queued=0 due=1000\n"
            "EA_DEADLINE complete id=40 queued=0 due=1000 now=999 null=0\n"
        )
        later = "EA_DEADLINE queue id=43 queued=1000 due=2000\n"
        with self.assertRaisesRegex(DeadlineInconclusive, "expiry dispatched before"):
            deadline_suffix_dispatch(
                prior + queues + expiry + first + second + suffix + later, 7, 1000, 41
            )
        for tail in (
            first + suffix,
            second + first + suffix,
            first + second + second + suffix,
        ):
            with self.subTest(tail=tail):
                with self.assertRaises(AssertionError) as caught:
                    deadline_suffix_dispatch(queues + expiry + tail, 7, 1000, 41)
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_completed_attempt_final_active_expiry(self):
        complete = "EA_DEADLINE complete id=41 queued=0 due=1000 now=900 null=0\n"
        clean = (
            "EA_DEADLINE queue id=41 queued=0 due=1000\n"
            + complete
            + "EA_DEADLINE idle owner=0 now=900\n"
            "EA_DRAIN end id=9 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
            "EA_GET state=timeout len=4 pos=4 task=0 pending=0 tokens=0 parked=0 timer=0 bytes= now=1000\n"
            "EA_SCRIPT state=timeout gen=1 slot=0 queued=2 called=2 outstanding=0 ready=1 connected=1 timer=0 disconnecting=0 reconnect=0 cleanup=0 kind=0 length=0 bytes=\n"
        )

        def teardown(late):
            lines = [clean]
            nginx = mock.Mock()
            nginx.stop.side_effect = lambda: lines.append(late)
            deadline_teardown(
                nginx,
                mock.Mock(),
                lambda: "".join(lines),
                [],
                drain_id=9,
                completions=deadline_rows(clean, "complete"),
                posts=[],
            )

        teardown("")
        teardown("EA_DEADLINE expiry owner=0 due=0 now=1000\n")
        teardown("EA_DEADLINE expiry owner=00 due=000 now=01000\n")
        for expiry in (
            "EA_DEADLINE expiry owner=41 due=1000 now=1000\n",
            "EA_DEADLINE expiry owner=0 due=1000 now=1000\n",
        ):
            with self.subTest(expiry=expiry):
                with self.assertRaisesRegex(
                    AssertionError, "active expiry after completed attempt"
                ) as caught:
                    teardown(expiry)
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        for label, expiry in (
            ("owner", "EA_DEADLINE expiry owner=bad due=0 now=1000\n"),
            ("due", "EA_DEADLINE expiry owner=0 due=bad now=1000\n"),
            ("now", "EA_DEADLINE expiry owner=0 due=0 now=bad\n"),
            ("missing-now", "EA_DEADLINE expiry owner=0 due=0\n"),
            ("bare", "EA_DEADLINE expiry\n"),
        ):
            with self.subTest(label=label):
                try:
                    teardown(expiry)
                except AssertionError as error:
                    self.assertEqual(str(error), "DEADLINE malformed expiry marker")
                else:
                    self.fail(
                        f"MALFORMED-EXPIRY shutdown must reject malformed {label} marker"
                    )
        active_ownerless = clean.replace(
            complete, "EA_DEADLINE expiry owner=0 due=0 now=900\n" + complete
        )
        with self.assertRaisesRegex(
            AssertionError, "active expiry after completed attempt"
        ):
            deadline_teardown(mock.Mock(), mock.Mock(), lambda: active_ownerless, [])
        # An explicitly inconclusive attempt retains its separate teardown path.
        with self.assertRaisesRegex(DeadlineInconclusive, "explicitly late"):
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: clean,
                [],
                inconclusive="explicitly late",
                drain_id=9,
            )

    def test_deadline_prefix_script_wrapper_callback_order(self):
        queues = (
            "EA_DEADLINE queue id=41 queued=0 due=1000\n"
            "EA_DEADLINE queue id=42 queued=1 due=1001\n"
            "EA_DEADLINE arm owner=41 queued=0 due=1000 now=1 timer=1000\n"
        )
        begin = "EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=150\n"
        end = (
            "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1001 reconnect=BB retry=0\n"
        )
        complete = "EA_DEADLINE complete id=41 queued=0 due=1000 now=150 null=0\n"
        callback = "EA_SCRIPT state=callback gen=1 slot=1 kind=1\n"
        arm = "EA_DEADLINE arm owner=42 queued=1 due=1001 now=151 timer=1001\n"
        reader = "EA_GET state=read len=6 pos=6 task=0 pending=1 tokens=0 parked=0 timer=1 bytes=2b4f4b0d0a24\n"
        batch = CoalescedBatch(
            [
                CoalescedFrame("script", "0", b"+OK\r\n"),
                CoalescedFrame("script", "1", b"$40\r\n"),
            ],
            1,
        )
        base = {"length": 0, "pos": 0, "bytes": ""}
        prefix = states(reader)[0]
        callbacks = [("script", "1", 1, 0)]

        def acquire(log):
            return deadline_acquire_prefix(
                log, len(queues), 42, 1001, batch, base, batch.frames[-1], callbacks
            )

        def verify(log):
            return protocol.deadline_verify_prefix(
                log,
                len(queues),
                base,
                b"+OK\r\n",
                batch.frames[-1],
                1,
                callbacks,
                prefix,
                {"id": 8},
                42,
                1001,
            )

        for tail in ("", end):
            valid = queues + begin + complete + callback + arm + reader + tail
            self.assertEqual(acquire(valid), prefix)
            if tail:
                verify(valid)
            for middle in (
                callback + complete + arm + reader,
                complete + reader + callback + arm + reader,
                callback + arm + reader + complete,
                callback + arm + reader,
                complete.replace("id=41", "id=40") + callback + arm + reader,
                complete + complete + callback + arm + reader,
            ):
                bad = queues + begin + middle + tail
                for check in (acquire, verify):
                    with self.subTest(tail=tail, middle=middle, check=check.__name__):
                        with self.assertRaisesRegex(
                            AssertionError, "prefix SCRIPT wrapper order mismatch"
                        ) as caught:
                            check(bad)
                        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        # The wrapper cannot be borrowed from an earlier read dispatch.
        previous = (
            begin.replace("id=8", "id=7") + complete + end.replace("id=8", "id=7")
        )
        with self.assertRaisesRegex(
            AssertionError, "prefix SCRIPT wrapper order mismatch"
        ):
            acquire(queues + previous + begin + callback + arm + reader + end)
        settled = (
            queues
            + begin
            + complete
            + callback
            + arm
            + reader
            + end
            + "EA_DEADLINE expiry owner=42 due=1001 now=1001\n"
            "EA_DEADLINE complete id=42 queued=1 due=1001 now=1001 null=1\n"
            "EA_SCRIPT state=callback gen=1 slot=2 kind=0\n"
        )
        for check in (acquire, verify):
            with (
                self.subTest(check=check.__name__),
                self.assertRaises(DeadlineInconclusive),
            ):
                check(settled)

    def test_deadline_prefix_read_entry_precedes_oldest_due(self):
        queues = (
            "EA_DEADLINE queue id=41 queued=0 due=1000\n"
            "EA_DEADLINE queue id=42 queued=1 due=1001\n"
            "EA_DEADLINE arm owner=41 queued=0 due=1000 now=1 timer=1000\n"
        )
        completions = (
            "EA_DEADLINE complete id=41 queued=0 due=1000 now=1001 null=1\n"
            "EA_DEADLINE complete id=42 queued=1 due=1001 now=1001 null=1\n"
        )
        for entry in (999, 1000, 1001):
            for end in ("", "EA_DRAIN end id=8 fd=-1\n"):
                log = (
                    queues
                    + f"EA_DRAIN begin id=8 fd=10 now={entry}\n"
                    + completions
                    + end
                )
                with self.subTest(entry=entry, closed=bool(end)):
                    if entry >= 1000:
                        with self.assertRaisesRegex(
                            AssertionError, "read-local timeout entered at or after due"
                        ) as caught:
                            deadline_acquire_prefix(
                                log, 0, 42, 1001, None, None, None, []
                            )
                        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
                    elif end:
                        with self.assertRaisesRegex(
                            DeadlineInconclusive, "before prefix read"
                        ):
                            deadline_acquire_prefix(
                                log, 0, 42, 1001, None, None, None, []
                            )
                    else:
                        self.assertIsNone(
                            deadline_acquire_prefix(
                                log, 0, 42, 1001, None, None, None, []
                            )
                        )

    def test_deadline_expiry_settlement_clock_precedes_suffix(self):
        head = (
            "EA_DEADLINE queue id=41 queued=0 due=1000\n"
            "EA_DEADLINE queue id=42 queued=1 due=1001\n"
            "EA_DRAIN end id=7 fd=-1\n"
            "EA_DEADLINE expiry owner=41 due=1000 now=1000\n"
            "EA_DEADLINE complete id=41 queued=0 due=1000 now=1001 null=1\n"
            "EA_DEADLINE complete id=42 queued=1 due=1001 now=1002 null=1\n"
        )
        # Compare every abandoned peer, including a watched owner that settled earlier.
        for watched, due in ((41, 1000), (42, 1001)):
            for clock in (1001, 1002, 1003):
                log = head + f"EA_DRAIN begin id=8 fd=10 now={clock}\n"
                with self.subTest(watched=watched, clock=clock):
                    if clock < 1002:
                        with self.assertRaisesRegex(
                            AssertionError, "invalid expiry before"
                        ) as caught:
                            deadline_suffix_dispatch(log, 7, due, watched, 999.9)
                        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
                    else:
                        with self.assertRaisesRegex(
                            DeadlineInconclusive, "expiry dispatched before"
                        ):
                            deadline_suffix_dispatch(log, 7, due, watched, 999.9)

    def test_deadline_plain_suffix_rejects_active_expiry(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        begin = "EA_DRAIN begin id=8 fd=10 now=990\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=991 null=0\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        self.assertEqual(
            deadline_suffix_dispatch(queue + begin + complete + end, 7, 1000, 2),
            {"id": 8, "now": 990},
        )
        for expiry in (
            "EA_DEADLINE expiry owner=0 due=0 now=990\n",
            "EA_DEADLINE expiry owner=2 due=1000 now=1000\n",
        ):
            for position in (
                begin + expiry + complete + end,
                begin + complete + end + expiry,
            ):
                # An owned expiry remains invalid even after apparent success.
                if expiry.startswith(
                    "EA_DEADLINE expiry owner=0"
                ) and position.endswith(expiry):
                    self.assertEqual(
                        deadline_suffix_dispatch(queue + position, 7, 1000, 2),
                        {"id": 8, "now": 990},
                    )
                else:
                    with (
                        self.subTest(log=position),
                        self.assertRaisesRegex(
                            AssertionError, "active expiry after suffix"
                        ) as caught,
                    ):
                        deadline_suffix_dispatch(queue + position, 7, 1000, 2)
                    self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        idle = "EA_DEADLINE expiry owner=0 due=0 now=991\n"
        self.assertEqual(
            deadline_suffix_dispatch(queue + begin + complete + idle + end, 7, 1000, 2),
            {"id": 8, "now": 990},
        )
        parsed_idle = "EA_DEADLINE expiry owner=00 due=000 now=0991\n"
        self.assertEqual(
            deadline_suffix_dispatch(
                queue + begin + complete + parsed_idle + end, 7, 1000, 2
            ),
            {"id": 8, "now": 990},
        )
        for label, expiry in (
            ("owner", "EA_DEADLINE expiry owner=bad due=0 now=991\n"),
            ("due", "EA_DEADLINE expiry owner=0 due=bad now=991\n"),
            ("now", "EA_DEADLINE expiry owner=0 due=0 now=bad\n"),
            ("missing-now", "EA_DEADLINE expiry owner=0 due=0\n"),
            ("bare", "EA_DEADLINE expiry\n"),
        ):
            for position in (
                begin + expiry + complete + end,
                begin + complete + end + expiry,
            ):
                with self.subTest(label=label, position=position):
                    try:
                        deadline_suffix_dispatch(queue + position, 7, 1000, 2)
                    except AssertionError as error:
                        self.assertEqual(str(error), "DEADLINE malformed expiry marker")
                    else:
                        self.fail(
                            "MALFORMED-EXPIRY suffix must reject malformed "
                            f"{label} marker"
                        )

    def test_deadline_abandoned_script_callbacks_final_ledger(self):
        queues = (
            "EA_DEADLINE queue id=41 queued=0 due=1000\n"
            "EA_DEADLINE queue id=42 queued=1 due=1001\n"
        )
        expiry = "EA_DEADLINE expiry owner=41 due=1000 now=1001\n"
        first = "EA_DEADLINE complete id=41 queued=0 due=1000 now=1001 null=1\n"
        second = "EA_DEADLINE complete id=42 queued=1 due=1001 now=1001 null=1\n"
        callback = "EA_SCRIPT state=callback gen=1 slot=1 kind=0\n"
        peer = callback.replace("slot=1", "slot=2")
        valid = queues + expiry + first + callback + second + peer

        def teardown(log, late=""):
            lines = [log]
            nginx = mock.Mock()
            nginx.stop.side_effect = lambda: lines.append(late)
            deadline_teardown(
                nginx,
                mock.Mock(),
                lambda: "".join(lines),
                None,
                inconclusive="owned SCRIPT timeout",
                abandoned=(42, 1001),
                abandoned_scripts=(("1", 41), ("2", 42)),
            )

        with self.assertRaisesRegex(DeadlineInconclusive, "owned SCRIPT timeout"):
            teardown(valid)
        success = first.replace("now=1001 null=1", "now=999 null=0")
        successful_first = (
            queues
            + success
            + callback.replace("kind=0", "kind=1")
            + expiry.replace("owner=41 due=1000", "owner=42 due=1001")
            + second
            + peer
        )
        with self.assertRaisesRegex(DeadlineInconclusive, "owned SCRIPT timeout"):
            teardown(successful_first)
        for invalid in (
            valid.replace(callback, ""),
            valid.replace(peer, ""),
            valid.replace(callback, callback + callback),
            valid + peer,
            valid.replace("slot=1", "slot=41"),
            valid.replace(callback, callback.replace("kind=0", "kind=1")),
            valid.replace(first + callback, callback + first),
            valid.replace(first + callback + second, first + second + callback),
            valid.replace(
                first + callback + second + peer, first + peer + second + callback
            ),
            valid + "EA_COALESCE get id=37 kind=0 failures=1\n",
            successful_first.replace("slot=2 kind=0", "slot=2 kind=1"),
        ):
            with self.subTest(log=invalid), self.assertRaises(AssertionError) as caught:
                teardown(invalid)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        # Teardown must classify the post-stop ledger, including late duplicates.
        for late in (callback, peer, "EA_COALESCE record id=7 kind=0 failures=1\n"):
            with self.subTest(late=late), self.assertRaises(AssertionError) as caught:
                teardown(valid, late)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_script_binding_failure_runs_teardown(self):
        serve = CoalescedPeer.serve
        queues = (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE queue id=2 queued=10 due=1010\n"
        )
        expiry = "EA_DEADLINE expiry owner=1 due=1000 now=1100\n"
        first = (
            "EA_DEADLINE complete id=1 queued=0 due=1000 now=1100 null=1\n"
            "EA_SCRIPT state=callback gen=1 slot=1 kind=0\n"
        )
        second = (
            "EA_DEADLINE complete id=2 queued=10 due=1010 now=1100 null=1\n"
            "EA_SCRIPT state=callback gen=1 slot=2 kind=0\n"
        )
        valid = queues + expiry + first + second
        missing_pair = (
            "EA_DEADLINE queue id=2 queued=10 due=1010\n"
            "EA_DEADLINE expiry owner=2 due=1010 now=1100\n" + second
        )
        missing_queue = valid.replace(queues.splitlines(keepends=True)[0], "")

        class ReleaseBarrier(Exception):
            pass

        for label, text, expected, message in (
            (
                "valid",
                valid,
                DeadlineInconclusive,
                "DEADLINE fixture expired before prefix read; attempt inconclusive",
            ),
            (
                "missing-first-queue-and-completion",
                missing_pair,
                AssertionError,
                "DEADLINE abandoned SCRIPT callback mismatch",
            ),
            (
                "missing-first-queue-only",
                missing_queue,
                AssertionError,
                "DEADLINE invalid abandoned command settlement",
            ),
        ):
            with self.subTest(label=label):
                peer = mock.Mock()
                peer.port = 12345
                nginx = mock.Mock()
                nginx.process.pid = 122
                nginx.output_path = pathlib.Path("unused-nginx-output.log")
                vectors = []

                def factory(
                    check,
                    record,
                    batches,
                    _peer=peer,
                    _vectors=vectors,
                    **_kwargs,
                ):
                    collector = mock.Mock()
                    collector.expected_scripts = [check, record]
                    collector.batches = batches
                    collector.history = []
                    collector.condition = threading.Condition()
                    collector.notify = lambda event: event.set()
                    collector.gate = mock.Mock(side_effect=ReleaseBarrier)

                    def start():
                        stream = io.BytesIO(
                            command(b"SCRIPT", b"LOAD", check)
                            + command(b"SCRIPT", b"LOAD", record)
                        )
                        try:
                            serve(collector, stream)
                        except ReleaseBarrier:
                            pass
                        _vectors.extend(item[:2] for item in collector.history)
                        self.assertTrue(batches[0].queued.is_set())

                    def wait(event, reason):
                        self.assertTrue(event.is_set(), reason)

                    _peer.start.side_effect = start
                    _peer.wait.side_effect = wait
                    return _peer

                def read(path, *_args, _text=text, **_kwargs):
                    return {
                        "children": "123",
                        "tcp": "header\n",
                        "status": "State: T\n",
                        "error.log": _text,
                    }.get(path.name, "")

                observed = None
                with (
                    mock.patch.object(
                        protocol, "scripts", return_value=(b"check", b"record")
                    ),
                    mock.patch.object(protocol, "CoalescedPeer", side_effect=factory),
                    mock.patch.object(protocol, "Nginx", return_value=nginx),
                    mock.patch.object(protocol, "fetch"),
                    mock.patch.object(protocol, "deadline_wait"),
                    mock.patch.object(protocol.time, "monotonic", return_value=1.1),
                    mock.patch.object(protocol.os, "kill"),
                    mock.patch.object(pathlib.Path, "mkdir"),
                    mock.patch.object(pathlib.Path, "write_text"),
                    mock.patch.object(
                        pathlib.Path,
                        "read_text",
                        autospec=True,
                        side_effect=read,
                    ),
                ):
                    try:
                        protocol.test_deadline_baseline(
                            pathlib.Path("nginx"),
                            pathlib.Path("module"),
                            pathlib.Path("unused-deadline-root"),
                            18968,
                            "whole",
                        )
                    except Exception as error:  # noqa: BLE001 - asserted below
                        observed = error
                self.assertEqual(
                    vectors,
                    [[b"SCRIPT", b"LOAD"], [b"SCRIPT", b"LOAD"]],
                )
                self.assertEqual(
                    nginx.stop.call_count,
                    1,
                    "SCRIPT-TEARDOWN-BINDING must stop nginx before reporting "
                    "missing SCRIPT queue bindings",
                )
                self.assertEqual(
                    peer.stop.call_count,
                    1,
                    "SCRIPT-TEARDOWN-BINDING must stop peer before reporting "
                    "missing SCRIPT queue bindings",
                )
                self.assertIsInstance(observed, expected)
                self.assertEqual(str(observed), message)

    def test_deadline_expiry_first_suffix_release_bound(self):
        head = (
            "EA_DEADLINE queue id=2 queued=0 due=1000\n"
            "EA_DRAIN end id=7 fd=10\n"
            "EA_DEADLINE expiry owner=2 due=1000 now=1000\n"
            "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        )
        for release in (1001, 1001.999):
            with self.assertRaisesRegex(DeadlineInconclusive, "expiry dispatched"):
                deadline_suffix_dispatch(
                    head + "EA_DRAIN begin id=8 fd=10 now=1001\n", 7, 1000, 2, release
                )
        for clock in (" now=1000", "", " now=bad", " now=-1"):
            with self.subTest(clock=clock), self.assertRaises(AssertionError) as caught:
                deadline_suffix_dispatch(
                    head + f"EA_DRAIN begin id=8 fd=10{clock}\n", 7, 1000, 2, 1001.9
                )
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        # Timer-only expiry has no suffix read clock to constrain.
        with self.assertRaises(DeadlineInconclusive):
            deadline_suffix_dispatch(head, 7, 1000, 2, 1001.9)

    def test_deadline_late_pending_read_requires_native_yield(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        for now in (1000, 1001):
            begin = f"EA_DRAIN begin id=8 fd=10 now={now}\n"
            expiry = f"EA_DEADLINE expiry owner=2 due=1000 now={now}\n"
            yielded = f"EA_DRAIN yield id=8 owner=2 due=1000 now={now}\n"
            with self.assertRaisesRegex(DeadlineInconclusive, "read loop reached due"):
                deadline_suffix_dispatch(
                    queue + begin + yielded + end + expiry + complete, 7, 1000, 2
                )
            for tail in (complete + end, end + expiry + complete):
                with (
                    self.subTest(now=now, tail=tail),
                    self.assertRaisesRegex(
                        AssertionError, "missing read-loop due yield"
                    ) as caught,
                ):
                    deadline_suffix_dispatch(queue + begin + tail, 7, 1000, 2)
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        # A read entered before due may cross due in hiredis and settle locally.
        crossing = queue + "EA_DRAIN begin id=8 fd=10 now=999\n" + complete + end
        dispatch = deadline_suffix_dispatch(crossing, 7, 1000, 2)
        self.assertEqual(dispatch, {"id": 8, "now": 999})
        protocol.deadline_late_completion(
            crossing, 2, 1000, *protocol.deadline_read_bounds(crossing, 8), 999
        )

    def test_deadline_late_success_callback_unique_through_shutdown(self):
        for kind, reply in (("get", 4), ("record", 2)):
            callback = (kind, "7", reply, 0)
            row = f"EA_COALESCE {kind} id=7 kind={reply} failures=0\n"
            log = (
                "EA_DEADLINE queue id=2 queued=0 due=1000\n"
                "EA_DEADLINE arm owner=2 queued=0 due=1000 now=150 timer=1000\n"
                "EA_DRAIN begin id=7 fd=10 now=150\nEA_DRAIN end id=7 fd=10\n"
                "EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=991\n"
                "EA_DEADLINE complete id=2 queued=0 due=1000 now=991 null=0\n"
                + row
                + "EA_GET state=read len=5 pos=5 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=3a310d0a00\n"
                "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
            )
            late = {
                "prefix_drain": 7,
                "callback": callback,
                "length": 5,
                "release_ms": 990.9,
            }
            # Command id=2 and application id=7 must remain independent.
            with (
                self.subTest(kind=kind),
                self.assertRaisesRegex(DeadlineInconclusive, "late"),
            ):
                deadline_teardown(
                    mock.Mock(),
                    mock.Mock(),
                    lambda log=log: log,
                    None,
                    inconclusive="late",
                    abandoned=(2, 1000),
                    late_release=late,
                )
            for duplicate in (row, row.replace(f"kind={reply}", "kind=0")):
                current = [log]
                nginx = mock.Mock()
                nginx.stop.side_effect = lambda current=current, duplicate=duplicate: (
                    current.append(duplicate)
                )
                with (
                    self.subTest(kind=kind, duplicate=duplicate),
                    self.assertRaisesRegex(
                        AssertionError, "saved successful callback ledger changed"
                    ) as caught,
                ):
                    deadline_teardown(
                        nginx,
                        mock.Mock(),
                        lambda current=current: "".join(current),
                        None,
                        inconclusive="late",
                        abandoned=(2, 1000),
                        late_release=late,
                    )
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_late_sample_null_requires_selected_drain(self):
        head = (
            "EA_DEADLINE queue id=2 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=2 queued=0 due=1000 now=150 timer=1000\n"
            "EA_DRAIN begin id=7 fd=10 now=150\nEA_DRAIN end id=7 fd=10\n"
            "EA_DRAIN begin id=8 fd=10 now=991\n"
        )
        end = "EA_DRAIN end id=8 fd=-1\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1000\n"
        late = {"prefix_drain": 7, "callback": ("get", "7", 4, 0), "length": 5}
        with self.assertRaisesRegex(
            AssertionError, "active expiry after suffix dispatch without yield"
        ) as caught:
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: head + end + expiry + complete,
                None,
                inconclusive="late",
                abandoned=(2, 1000),
                late_release=late,
            )
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        # The same entry may cross due within hiredis and settle in its drain.
        with self.assertRaisesRegex(DeadlineInconclusive, "late"):
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: head + complete + end,
                None,
                inconclusive="late",
                abandoned=(2, 1000),
                late_release=late,
            )
        yielded = "EA_DRAIN yield id=8 owner=2 due=1000 now=1000\n"
        with self.assertRaisesRegex(DeadlineInconclusive, "late"):
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: head + yielded + end + expiry + complete,
                None,
                inconclusive="late",
                abandoned=(2, 1000),
                late_release=late,
            )

    def test_deadline_prefix_acquisition_refresh_before_expiry(self):
        self._prefix_refresh_before_expiry("acquire")

    def test_deadline_prefix_verification_refresh_before_expiry(self):
        self._prefix_refresh_before_expiry("verify")

    def _prefix_refresh_before_expiry(self, mode):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        begin = "EA_DRAIN begin id=7 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=150\n"
        arm = "EA_DEADLINE arm owner=2 queued=0 due=1000 now=150 timer=1000\n"
        reader = "EA_GET state=read len=1 pos=1 task=0 pending=1 tokens=1 parked=1 timer=1 bytes=24\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1000\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        frame = CoalescedFrame("get", "7", b"$-1\r\n")
        batch = CoalescedBatch([frame], 1)
        base = {"length": 0, "pos": 0, "bytes": ""}
        prefix = states(reader)[0]

        def verify(log):
            protocol.deadline_verify_prefix(
                log, len(queue), base, b"", frame, 1, [], prefix, {"id": 7}, 2, 1000
            )

        def acquire(log):
            return deadline_acquire_prefix(
                log, len(queue), 2, 1000, batch, base, frame, []
            )

        for check in (acquire,) if mode == "acquire" else (verify,):
            valid = queue + begin + arm + reader + end
            if check is acquire:
                self.assertEqual(check(valid), prefix)
            else:
                check(valid)
            with (
                self.subTest(check=check.__name__),
                self.assertRaises(DeadlineInconclusive),
            ):
                check(valid + expiry + complete)
            for bad in (
                queue + begin + arm.replace("now=150", "now=149") + reader + end,
                queue + arm + begin + reader + end,
                queue + begin + reader + end + arm,
                valid.replace("timer=1000", "timer=1150"),
            ):
                with (
                    self.subTest(check=check.__name__, log=bad),
                    self.assertRaises(AssertionError) as caught,
                ):
                    check(bad + expiry + complete)
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_suffix_timeout_belongs_to_selected_drain(self):
        queues = (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE queue id=2 queued=1 due=1001\n"
            "EA_DEADLINE arm owner=1 queued=0 due=1000 now=1 timer=1000\n"
        )
        owner = "EA_DEADLINE complete id=1 queued=0 due=1000 now=999 null=0\n"
        younger_arm = "EA_DEADLINE arm owner=2 queued=1 due=1001 now=999 timer=1001\n"
        begin = "EA_DRAIN begin id=8 fd=10 now=999\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        older_null = owner.replace("now=999 null=0", "now=1000 null=1")
        younger_null = "EA_DEADLINE complete id=2 queued=1 due=1001 now=1000 null=1\n"
        # A younger NULL can precede its own due when the older owner expires.
        valid = (
            queues
            + begin
            + older_null
            + younger_arm.replace("now=999", "now=1000")
            + younger_null
            + end
        )
        with self.assertRaises(DeadlineInconclusive):
            deadline_completion(valid, 2, False, {"id": 8, "now": 999})
        wrong_drain = (
            queues
            + begin
            + end
            + begin.replace("id=8", "id=9")
            + older_null
            + younger_arm.replace("now=999", "now=1000")
            + younger_null
            + end.replace("id=8", "id=9")
        )
        # Both entries precede the oldest due: only the selected drain's
        # upper bound can reject this otherwise valid FIFO NULL settlement.
        with self.assertRaisesRegex(
            AssertionError, "timeout completion outside suffix read"
        ) as caught:
            deadline_completion(wrong_drain, 2, False, {"id": 8, "now": 999})
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        for bad, dispatch in (
            (wrong_drain, {"id": 8, "now": 999}),
            (valid, {"id": 8, "now": 1001}),
            (
                queues
                + older_null
                + younger_arm.replace("now=999", "now=1000")
                + younger_null
                + begin
                + end,
                {"id": 8, "now": 999},
            ),
            (valid.replace(end, "EA_DRAIN end id=9 fd=-1\n"), {"id": 8, "now": 999}),
        ):
            with (
                self.subTest(log=bad, dispatch=dispatch),
                self.assertRaises(AssertionError) as caught,
            ):
                deadline_completion(bad, 2, False, dispatch)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        # Name the intended guard: the older and younger FIFO NULL pair is
        # valid, but both settlements precede the selected read's begin.
        early = (
            queues
            + older_null
            + younger_arm.replace("now=999", "now=1000")
            + younger_null
            + begin
            + end
        )
        with self.assertRaisesRegex(
            AssertionError, "timeout completion outside suffix read"
        ):
            deadline_completion(early, 2, False, {"id": 8, "now": 999})
        late = (
            queues
            + owner
            + younger_arm
            + begin
            + younger_null.replace("now=1000", "now=1001")
            + end
        )
        with self.assertRaises(DeadlineInconclusive):
            deadline_completion(late, 2, False, {"id": 8, "now": 999})

    def test_deadline_owned_arm_cannot_precede_enqueue(self):
        queue = "EA_DEADLINE queue id=2 queued=100 due=1100\n"
        arm = "EA_DEADLINE arm owner=2 queued=100 due=1100 now=100 timer=1100\n"
        settled = (
            "EA_DEADLINE expiry owner=2 due=1100 now=1100\n"
            "EA_DEADLINE complete id=2 queued=100 due=1100 now=1100 null=1\n"
        )
        for now in (100, 101):
            deadline_observed_completion(
                queue + arm.replace("now=100", f"now={now}") + settled,
                2,
                1100,
                require_expiry_settlement=True,
            )
        with self.assertRaisesRegex(AssertionError, "invalid abandoned command timer"):
            deadline_observed_completion(
                queue + arm.replace("now=100", "now=99") + settled,
                2,
                1100,
                require_expiry_settlement=True,
            )

    def test_deadline_record_abandonment_callback_through_shutdown(self):
        queue = "EA_DEADLINE queue id=2 queued=100 due=1100\n"
        arm = "EA_DEADLINE arm owner=2 queued=100 due=1100 now=100 timer=1100\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1100 now=1100\n"
        complete = "EA_DEADLINE complete id=2 queued=100 due=1100 now=1100 null=1\n"
        prior = "EA_COALESCE record id=6 kind=2 failures=0\n"
        callback = "EA_COALESCE record id=7 kind=0 failures=1\n"
        base = prior + queue + arm + expiry + complete

        def teardown(initial, shutdown=""):
            lines = [initial]
            nginx = mock.Mock()
            nginx.stop.side_effect = lambda: lines.append(shutdown)
            deadline_teardown(
                nginx,
                mock.Mock(),
                lambda: "".join(lines),
                None,
                inconclusive="owned timeout",
                abandoned=(2, 1100),
                abandoned_record="7",
                completed_callbacks=[("record", "6", 2, 0)],
            )

        for initial, shutdown in ((base + callback, ""), (base, callback)):
            with (
                self.subTest(initial=initial, shutdown=shutdown),
                self.assertRaisesRegex(DeadlineInconclusive, "owned timeout"),
            ):
                teardown(initial, shutdown)
        for initial, shutdown in (
            (base, ""),
            (base + callback.replace("id=7", "id=2"), ""),
            (base + callback.replace("kind=0", "kind=2"), ""),
            (base + callback + callback, ""),
            (prior + queue + arm + callback + expiry + complete, ""),
            (base + callback, callback),
            (base + callback, callback.replace("id=7", "id=6")),
        ):
            with self.subTest(initial=initial, shutdown=shutdown):
                with self.assertRaises(AssertionError) as caught:
                    teardown(initial, shutdown)
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_prefix_arm_inside_selected_read(self):
        queue = "EA_DEADLINE queue id=1 queued=0 due=1000\n"
        arm = "EA_DEADLINE arm owner=1 queued=0 due=1000 now=160 timer=1000\n"
        begin = "EA_DRAIN begin id=7 fd=10 now=160\n"
        end = "EA_DRAIN end id=7 fd=10\n"
        for now in (160, 161):
            protocol.deadline_prefix_refresh(
                queue + begin + arm.replace("now=160", f"now={now}") + end, 1, {"id": 7}
            )
        for log in (
            queue + arm.replace("now=160", "now=150") + begin + end,
            queue + begin + arm.replace("now=160", "now=159") + end,
            queue + begin + end + arm,
            queue + begin + arm.replace("timer=1000", "timer=1160") + end,
            queue + begin.replace(" now=160", "") + arm + end,
        ):
            with self.subTest(log=log), self.assertRaises(AssertionError):
                protocol.deadline_prefix_refresh(log, 1, {"id": 7})
        protocol.deadline_prefix_refresh(
            queue
            + begin.replace("now=160", "now=150")
            + arm.replace("now=160", "now=150")
            + end,
            1,
            {"id": 7},
        )

    def test_deadline_suffix_dispatch_cannot_precede_release(self):
        queue = "EA_DEADLINE queue id=1 queued=0 due=1000\n"
        arm = "EA_DEADLINE arm owner=1 queued=0 due=1000 now=150 timer=1000\n"
        prefix = "EA_DRAIN begin id=7 fd=10 now=150\nEA_DRAIN end id=7 fd=10\n"
        begin = "EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=990\n"
        complete = "EA_DEADLINE complete id=1 queued=0 due=1000 now=990 null=0\n"
        callback = "EA_COALESCE record id=1 kind=2 failures=0\n"
        reader = "EA_GET state=read len=5 pos=5 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=3a310d0a00\n"
        end = (
            "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        valid = queue + arm + prefix + begin + complete + callback + reader + end
        for boundary in (False, True):
            for release in (990, 990.999):
                with self.subTest(boundary=boundary, release=release):
                    self.assertTrue(
                        deadline_release_on_time(release, 991, 1000, boundary)
                    )
                    dispatch = deadline_suffix_dispatch(valid, 7, 1000, 1, release)
                    deadline_completion(
                        valid, 1, boundary, dispatch, ("record", "1", 2, 0), 5
                    )
                    for now in (980, 989):
                        with self.assertRaisesRegex(
                            AssertionError, "suffix dispatch preceded release"
                        ):
                            dispatch = deadline_suffix_dispatch(
                                valid.replace("now=990", f"now={now}"),
                                7,
                                1000,
                                1,
                                release,
                            )
                            deadline_completion(
                                valid.replace("now=990", f"now={now}"),
                                1,
                                boundary,
                                dispatch,
                                ("record", "1", 2, 0),
                                5,
                            )

    def test_deadline_abandon_rejects_all_queue_duration_drift(self):
        valid = self.connection_timeout_log()
        deadline_observed_completion(valid, 2, 1010, require_expiry_settlement=True)
        protocol.deadline_connection_timeout(valid, 2, 1010)
        for bad, identity, due in (
            (
                valid.replace("due=1000", "due=1100").replace(
                    "timer=1000", "timer=1100"
                ),
                2,
                1010,
            ),
            (valid.replace("due=1010", "due=1110"), 2, 1110),
            (
                (
                    "EA_DEADLINE queue id=9 queued=0 due=1100\n"
                    "EA_DEADLINE complete id=9 queued=0 due=1100 now=1 null=0\n"
                )
                + valid,
                2,
                1010,
            ),
            (valid + "EA_DEADLINE queue id=3 queued=1100 due=2200\n", 2, 1010),
            (
                (
                    "EA_DEADLINE queue id=1 queued=0 due=1100\n"
                    "EA_DEADLINE arm owner=1 queued=0 due=1100 now=1 timer=1100\n"
                    "EA_DEADLINE expiry owner=1 due=1100 now=1100\n"
                    "EA_DEADLINE complete id=1 queued=0 due=1100 now=1100 null=1\n"
                ),
                1,
                1100,
            ),
        ):
            with self.subTest(log=bad):
                with self.assertRaisesRegex(AssertionError, "duration drift"):
                    deadline_observed_completion(
                        bad, identity, due, require_expiry_settlement=True
                    )
                with self.assertRaisesRegex(AssertionError, "duration drift"):
                    protocol.deadline_connection_timeout(bad, identity, due)
        handoff = (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=1 queued=0 due=1000 now=1 timer=1000\n"
            "EA_DEADLINE queue id=2 queued=1 due=1001\n"
            "EA_DEADLINE complete id=1 queued=0 due=1000 now=500 null=0\n"
            "EA_DEADLINE arm owner=2 queued=1 due=1001 now=500 timer=1001\n"
            "EA_DEADLINE complete id=2 queued=1 due=1001 now=999 null=0\n"
        )
        deadline_observed_completion(handoff, 2, 1001)

    def test_deadline_predecessor_arm_completion_and_expiry_clock(self):
        valid = self.connection_timeout_log().replace("now=1100", "now=1000")
        for now in (999, 1000):
            log = valid.replace("now=10 timer=1000", f"now={now} timer=1000")
            deadline_observed_completion(log, 2, 1010, require_expiry_settlement=True)
        bad = valid.replace("now=10 timer=1000", "now=1100 timer=1100")
        with self.assertRaisesRegex(
            AssertionError, "invalid abandoned command settlement"
        ):
            deadline_observed_completion(bad, 2, 1010, require_expiry_settlement=True)
        # A forward callback does not rescue an expiry sampled before its arm.
        backwards_expiry = bad.replace("now=1000 null=1", "now=1100 null=1")
        with self.assertRaisesRegex(
            AssertionError, "invalid abandoned command settlement"
        ):
            protocol.deadline_connection_timeout(backwards_expiry, 2, 1010)
        handoff = (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE queue id=2 queued=1 due=1001\n"
            "EA_DEADLINE arm owner=1 queued=0 due=1000 now=500 timer=1000\n"
            "EA_DEADLINE complete id=1 queued=0 due=1000 now=499 null=0\n"
            "EA_DEADLINE arm owner=2 queued=1 due=1001 now=500 timer=1001\n"
            "EA_DEADLINE complete id=2 queued=1 due=1001 now=999 null=0\n"
        )
        with self.assertRaisesRegex(
            AssertionError, "invalid abandoned command settlement"
        ):
            deadline_observed_completion(handoff, 2, 1001)
        deadline_observed_completion(handoff.replace("now=499", "now=500"), 2, 1001)

    def test_deadline_teardown_late_null_validates_saved_suffix(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        prefix = "EA_DRAIN begin id=7 fd=10 now=150\nEA_DRAIN end id=7 fd=10\n"
        begin = "EA_DRAIN begin id=8 fd=10 now=1000\nEA_DRAIN yield id=8 owner=2 due=1000 now=1000\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1001\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        reader = (
            "EA_GET state=read len=1 pos=1 task=0 "
            "pending=0 tokens=0 parked=0 timer=1 bytes=24\n"
        )
        late = {"prefix_drain": 7, "callback": ("get", "3", 4, 0), "length": 5}
        valid = queue + prefix + begin + end + expiry + complete
        for log in (
            valid,
            queue + prefix + expiry + complete,
            queue
            + prefix
            + expiry
            + complete
            + begin.replace("now=1000", "now=1001")
            + end,
        ):
            with self.assertRaises(DeadlineInconclusive):
                deadline_teardown(
                    mock.Mock(),
                    mock.Mock(),
                    lambda log=log: log,
                    None,
                    inconclusive="late",
                    abandoned=(2, 1000),
                    late_release=late,
                )
        for bad in (
            queue + prefix + begin + reader + end + expiry + complete,
            queue
            + prefix
            + begin
            + "EA_COALESCE get id=3 kind=0 failures=0\n"
            + end
            + expiry
            + complete,
            valid.replace("owner=2 due=1000", "owner=3 due=1000"),
            valid.replace("now=1001 null=1", "now=1000 null=0"),
            valid.replace("now=1001", "now=999"),
        ):
            with self.subTest(log=bad), self.assertRaises(AssertionError) as caught:
                deadline_teardown(
                    mock.Mock(),
                    mock.Mock(),
                    lambda bad=bad: bad,
                    None,
                    inconclusive="late",
                    abandoned=(2, 1000),
                    late_release=late,
                )
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_old_enqueue_classifies_without_prefix_write(self):
        settled = self.connection_timeout_log()
        for snapshot, now, valid in (
            (settled, 1.1, True),
            (settled, 1.101, True),
            (settled, 0.0, False),
            (settled.replace("owner=1 due=1000", "owner=2 due=1000"), 1.1, False),
            (settled.replace("null=1", "null=0"), 1.1, False),
            (settled[: settled.index("EA_DEADLINE expiry")], 1.1, False),
            (settled.replace("due=1010", "due=1110"), 1.1, False),
        ):
            peer, nginx = mock.Mock(), mock.Mock()
            peer.port = 12345
            nginx.process.pid = 122
            batches = []
            factory = CoalescedBatch

            def batch(*args, batches=batches, factory=factory, **kwargs):
                item = factory(*args, **kwargs)
                batches.append(item)
                return item

            def read(path, *_args, snapshot=snapshot, **_kwargs):
                return {
                    "children": "123",
                    "tcp": "header\n",
                    "status": "State: T\n",
                    "error.log": snapshot,
                }.get(path.name, "")

            with (
                self.subTest(now=now, log=snapshot),
                mock.patch(
                    "test_runtime_protocol.scripts", return_value=(b"check", b"record")
                ),
                mock.patch("test_runtime_protocol.CoalescedBatch", side_effect=batch),
                mock.patch("test_runtime_protocol.CoalescedPeer", return_value=peer),
                mock.patch("test_runtime_protocol.Nginx", return_value=nginx),
                mock.patch("test_runtime_protocol.fetch"),
                mock.patch("test_runtime_protocol.deadline_wait"),
                mock.patch("test_runtime_protocol.time.monotonic", return_value=now),
                mock.patch("test_runtime_protocol.os.kill"),
                mock.patch("pathlib.Path.mkdir"),
                mock.patch("pathlib.Path.write_text"),
                mock.patch("pathlib.Path.read_text", autospec=True, side_effect=read),
                mock.patch("test_runtime_protocol.coalesced_receive_queue") as receive,
                mock.patch("test_runtime_protocol.deadline_teardown") as teardown,
            ):
                args = (
                    pathlib.Path("nginx"),
                    pathlib.Path("module"),
                    pathlib.Path("/unused"),
                    18968,
                    "whole",
                )
                if valid:
                    protocol.test_deadline_baseline(*args)
                    self.assertIn(
                        "expired before prefix",
                        teardown.call_args.kwargs["inconclusive"],
                    )
                    self.assertTrue(batches[0].abandoned.is_set())
                else:
                    with self.assertRaises(AssertionError):
                        protocol.test_deadline_baseline(*args)
                    self.assertFalse(batches[0].release.is_set())
                self.assertFalse(batches[0].sent.is_set())
                self.assertFalse(batches[1].release.is_set())
                receive.assert_not_called()

    def test_deadline_enqueue_age_boundary_and_pending_settlement(self):
        settled = self.connection_timeout_log()
        for age in (199, 200):
            snapshot = settled[: settled.index("EA_DEADLINE expiry")]
            batch = CoalescedBatch([CoalescedFrame("get", "x", b"$-1\r\n")], 1)
            with (
                self.subTest(age=age),
                mock.patch(
                    "test_runtime_protocol.time.monotonic",
                    return_value=(10 + age) / 1000,
                ),
                mock.patch("test_runtime_protocol.os.kill"),
                mock.patch("pathlib.Path.read_text", return_value="State: T\n"),
                mock.patch(
                    "test_runtime_protocol.coalesced_receive_queue",
                    return_value={"queued": 1},
                ) as receive,
            ):
                args = (
                    pathlib.Path("/proc/123"),
                    "socket:[1]",
                    batch,
                    mock.Mock(),
                    lambda snapshot=snapshot: snapshot,
                    2,
                    1010,
                )
                if age < 200:
                    self.assertEqual(
                        deadline_release_prefix(*args, queue_age=age), {"queued": 1}
                    )
                    receive.assert_called_once()
                else:
                    with self.assertRaisesRegex(
                        AssertionError, "clock mismatch/late setup"
                    ):
                        deadline_release_prefix(*args, queue_age=age)
                    receive.assert_not_called()
                    self.assertFalse(batch.release.is_set())
        for initial in (
            settled[: settled.index("EA_DEADLINE complete")],
            settled[: settled.rindex("EA_DEADLINE complete")],
        ):
            current = [initial]
            batch = CoalescedBatch([CoalescedFrame("get", "x", b"$-1\r\n")], 1)
            signals = []

            def kill(_pid, sig, current=current, signals=signals):
                signals.append(sig)
                if sig == signal.SIGCONT:
                    current[0] = settled

            with (
                self.subTest(initial=initial),
                mock.patch("test_runtime_protocol.time.monotonic", return_value=1.1),
                mock.patch("test_runtime_protocol.os.kill", side_effect=kill),
                mock.patch("pathlib.Path.read_text", return_value="State: T\n"),
                mock.patch("test_runtime_protocol.coalesced_receive_queue") as receive,
                self.assertRaisesRegex(DeadlineInconclusive, "expired before prefix"),
            ):
                deadline_release_prefix(
                    pathlib.Path("/proc/123"),
                    "socket:[1]",
                    batch,
                    mock.Mock(),
                    lambda current=current: current[0],
                    2,
                    1010,
                    queue_age=1090,
                )
            self.assertEqual(signals, [signal.SIGSTOP, signal.SIGCONT])
            receive.assert_not_called()
            self.assertFalse(batch.release.is_set())

    def test_deadline_readable_stop_classifies_before_rejecting(self):
        settled = self.connection_timeout_log()
        for snapshot in (
            settled,
            settled.replace("now=1100", "now=1000"),
            settled.replace("owner=1 due=1000 now=1100", "owner=2 due=1000 now=1100"),
            settled.replace("null=1", "null=0"),
            "",
        ):
            batch = CoalescedBatch([CoalescedFrame("get", "x", b"$-1\r\n")], 1)
            client = mock.Mock()
            calls = []

            def classify(snapshot=snapshot, calls=calls):
                calls.append("classify")
                protocol.deadline_classify_prefix_completion(
                    snapshot, None, None, 2, 1010
                )

            def readable(*_args, calls=calls, client=client):
                calls.append("readable")
                return [client], [], []

            with (
                mock.patch("test_runtime_protocol.os.kill") as kill,
                mock.patch("pathlib.Path.read_text", return_value="State: T\n"),
                mock.patch("test_runtime_protocol.select.select", side_effect=readable),
                mock.patch("test_runtime_protocol.coalesced_receive_queue") as receive,
            ):
                if snapshot in (settled, settled.replace("now=1100", "now=1000")):
                    with self.assertRaisesRegex(
                        DeadlineInconclusive, "expired before prefix"
                    ):
                        coalesced_release(
                            pathlib.Path("/proc/123"),
                            "socket:[1]",
                            batch,
                            mock.Mock(),
                            [(client, None)],
                            before_release=classify,
                        )
                else:
                    with self.assertRaises(AssertionError) as caught:
                        coalesced_release(
                            pathlib.Path("/proc/123"),
                            "socket:[1]",
                            batch,
                            mock.Mock(),
                            [(client, None)],
                            before_release=classify,
                        )
                    self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
                self.assertEqual(
                    calls, ["classify", "readable"] if not snapshot else ["classify"]
                )
                self.assertFalse(batch.release.is_set())
                receive.assert_not_called()
                self.assertEqual(
                    kill.call_args_list,
                    [mock.call(123, signal.SIGSTOP), mock.call(123, signal.SIGCONT)],
                )

    def test_deadline_success_handoff_clock_lower_bound(self):
        queues = (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE queue id=2 queued=1 due=1001\n"
        )
        complete = "EA_DEADLINE complete id=1 queued=0 due=1000 now=500 null=0\n"
        arm = "EA_DEADLINE arm owner=2 queued=1 due=1001 now=500 timer=1001\n"
        for now in (500, 501, 1001, 1002):
            deadline_owner(
                queues
                + complete
                + arm.replace("now=500", f"now={now}").replace(
                    "timer=1001", f"timer={max(1001, now)}"
                ),
                2,
            )
        for bad in (
            arm.replace("now=500", "now=499"),
            arm.replace("owner=2", "owner=1"),
            arm.replace("timer=1001", "timer=1501"),
        ):
            with self.subTest(arm=bad), self.assertRaises(AssertionError):
                deadline_owner(queues + complete + bad, 2)

    def test_deadline_late_dispatch_expiry_clock_lower_bound(self):
        head = "EA_DEADLINE queue id=2 queued=0 due=1000\nEA_DRAIN begin id=8 fd=10 now=1002\nEA_DRAIN yield id=8 owner=2 due=1000 now=1002\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1002\n"
        completion = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1003 null=1\n"
        for now in (1002, 1003):
            with self.assertRaisesRegex(DeadlineInconclusive, "read loop reached due"):
                deadline_suffix_dispatch(
                    head + end + expiry.replace("now=1002", f"now={now}") + completion,
                    7,
                    1000,
                    2,
                )
        for bad in (
            head + end + expiry.replace("now=1002", "now=1001") + completion,
            head + end + expiry.replace("owner=2", "owner=3") + completion,
            head + end + expiry + completion.replace("null=1", "null=0"),
            head
            + "EA_COALESCE get id=3 kind=0 failures=0\n"
            + end
            + expiry
            + completion,
            head
            + "EA_GET state=read len=1 pos=1 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=24\n"
            + end
            + expiry
            + completion,
            head + end,
        ):
            with self.subTest(log=bad), self.assertRaises(AssertionError) as caught:
                deadline_suffix_dispatch(bad, 7, 1000, 2)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_completed_access_survives_later_inconclusive(self):
        completed = CoalescedBatch([CoalescedFrame("get", "done", b"$-1\r\n")])
        unfinished = CoalescedBatch(
            [CoalescedFrame("record", "unfinished", b":1\r\n", status=404)]
        )
        for changed in (
            ["done 200"],
            ["done 200", "unfinished 404"],
            ["done 200", "done 200"],
            ["done 404"],
            [],
        ):
            lines = ["done 200"]
            nginx, peer = mock.Mock(), mock.Mock()
            nginx.stop.side_effect = lambda changed=changed, lines=lines: (
                lines.__setitem__(slice(None), changed)
            )
            with (
                self.subTest(access=changed),
                self.assertRaises(AssertionError) as caught,
            ):
                deadline_teardown(
                    nginx,
                    peer,
                    lambda: "",
                    None,
                    inconclusive="unfinished record",
                    access=lambda lines=lines: lines,
                    batches=[completed, unfinished],
                    completed_batches=[completed],
                )
            if changed in (["done 200"], ["done 200", "unfinished 404"]):
                self.assertIsInstance(caught.exception, DeadlineInconclusive)
            else:
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
                self.assertIn("HTTP completion", str(caught.exception))
        # Unfinished and unstarted batches need no HTTP row.
        with self.assertRaises(DeadlineInconclusive):
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: "",
                None,
                inconclusive="unfinished get",
                access=list,
                completed_batches=[],
            )

    def test_deadline_missing_socket_classifies_before_prefix(self):
        settled = self.connection_timeout_log()
        for snapshot in (
            settled,
            settled.replace("owner=1 due=1000 now=1100", "owner=2 due=1000 now=1100"),
            settled.replace("null=1", "null=0"),
            settled[: settled.index("EA_DEADLINE expiry")],
        ):
            peer, nginx = mock.Mock(), mock.Mock()
            peer.port = 12345
            nginx.process.pid = 122
            batches = []
            factory = CoalescedBatch

            def batch(*args, factory=factory, batches=batches, **kwargs):
                item = factory(*args, **kwargs)
                batches.append(item)
                return item

            def read(path, *_args, snapshot=snapshot, **_kwargs):
                if path.name == "children":
                    return "123"
                if path.name == "tcp":
                    return "header\n"
                if path.name == "status":
                    return "State: T\n"
                if path.name == "error.log":
                    return snapshot
                return ""

            with (
                self.subTest(log=snapshot),
                mock.patch(
                    "test_runtime_protocol.scripts", return_value=(b"check", b"record")
                ),
                mock.patch("test_runtime_protocol.CoalescedBatch", side_effect=batch),
                mock.patch("test_runtime_protocol.CoalescedPeer", return_value=peer),
                mock.patch("test_runtime_protocol.Nginx", return_value=nginx),
                mock.patch("test_runtime_protocol.fetch"),
                mock.patch("test_runtime_protocol.deadline_wait"),
                mock.patch("test_runtime_protocol.time.monotonic", return_value=0.010),
                mock.patch("test_runtime_protocol.os.kill"),
                mock.patch("pathlib.Path.mkdir"),
                mock.patch("pathlib.Path.write_text"),
                mock.patch("pathlib.Path.read_text", autospec=True, side_effect=read),
                mock.patch("test_runtime_protocol.coalesced_receive_queue") as receive,
                mock.patch("test_runtime_protocol.deadline_teardown") as teardown,
                mock.patch(
                    "test_runtime_protocol.deadline_abandon_attempt",
                    wraps=protocol.deadline_abandon_attempt,
                ) as abandon,
            ):
                if snapshot == settled:
                    protocol.test_deadline_baseline(
                        pathlib.Path("nginx"),
                        pathlib.Path("module"),
                        pathlib.Path("/unused"),
                        18968,
                        "whole",
                    )
                    self.assertIn(
                        "expired before prefix",
                        teardown.call_args.kwargs["inconclusive"],
                    )
                    abandon.assert_called_once()
                    self.assertTrue(batches[0].abandoned.is_set())
                    self.assertFalse(batches[0].sent.is_set())
                else:
                    with self.assertRaises(AssertionError) as caught:
                        protocol.test_deadline_baseline(
                            pathlib.Path("nginx"),
                            pathlib.Path("module"),
                            pathlib.Path("/unused"),
                            18968,
                            "whole",
                        )
                    self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
                    abandon.assert_not_called()
                    self.assertFalse(batches[0].release.is_set())
                self.assertFalse(batches[1].queued.is_set())
                self.assertFalse(batches[2].queued.is_set())
                self.assertFalse(batches[1].release.is_set())
                receive.assert_not_called()

    @staticmethod
    def log(now=850):
        return (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=0 queued=0 due=0 now=0 timer=1000\n"
            "EA_DEADLINE arm owner=1 queued=0 due=1000 now=150 timer=1000\n"
            f"EA_DEADLINE complete id=1 queued=0 due=1000 now={now} null=0\n"
            f"EA_DEADLINE idle owner=0 now={now}\n"
        )

    def test_deadline_handoff_clock_monotonic(self):
        queues = (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE queue id=2 queued=1 due=1001\n"
        )
        predecessor = "EA_DEADLINE complete id=1 queued=0 due=1000 now=999 null=0\n"
        arm = "EA_DEADLINE arm owner=2 queued=1 due=1001 now=999 timer=1001\n"
        completion = "EA_DEADLINE complete id=2 queued=1 due=1001 now=1000 null=0\n"
        for now in (999, 1000):  # Equal samples and forward handoff are valid.
            deadline_observed_completion(
                queues
                + predecessor
                + arm.replace("now=999", f"now={now}")
                + completion,
                2,
                1001,
            )
        for now in (0, 900, 998):
            with (
                self.subTest(now=now),
                self.assertRaisesRegex(
                    AssertionError, "invalid abandoned command timer"
                ),
            ):
                deadline_observed_completion(
                    queues
                    + predecessor
                    + arm.replace("now=999", f"now={now}")
                    + completion,
                    2,
                    1001,
                )
        with self.assertRaisesRegex(AssertionError, "invalid abandoned command timer"):
            deadline_observed_completion(
                queues + arm + predecessor + completion, 2, 1001
            )

    def test_deadline_late_timer_rejects_reader_state(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        begin = "EA_DRAIN begin id=8 fd=10 now=1000\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        settlement = (
            "EA_DEADLINE expiry owner=2 due=1000 now=1001\n"
            "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        )
        for now in (1000, 1001):
            entry = (
                begin.replace("now=1000", f"now={now}")
                + f"EA_DRAIN yield id=8 owner=2 due=1000 now={now}\n"
            )
            with self.assertRaisesRegex(DeadlineInconclusive, "read loop reached due"):
                deadline_suffix_dispatch(queue + entry + end + settlement, 7, 1000, 2)
            for pending in (0, 1):
                reader = (
                    "EA_GET state=read len=1 pos=1 task=0 "
                    f"pending={pending} tokens=0 parked=0 timer=1 bytes=24\n"
                )
                with (
                    self.subTest(now=now, pending=pending),
                    self.assertRaises(AssertionError) as caught,
                ):
                    deadline_suffix_dispatch(
                        queue + entry + reader + end + settlement, 7, 1000, 2
                    )
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        with self.assertRaises(AssertionError) as caught:
            deadline_suffix_dispatch(queue + begin + end, 7, 1000, 2)
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        with self.assertRaisesRegex(DeadlineInconclusive, "expiry dispatched before"):
            deadline_suffix_dispatch(
                queue + settlement + begin.replace("now=1000", "now=1001") + end,
                7,
                1000,
                2,
            )

    def test_deadline_script_read_local_prefix(self):
        queues = (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE queue id=2 queued=1 due=1001\n"
            "EA_DEADLINE arm owner=1 queued=0 due=1000 now=1 timer=1000\n"
        )
        begin = "EA_DRAIN begin id=8 fd=10 now=999\n"
        owner = "EA_DEADLINE complete id=1 queued=0 due=1000 now=1000 null=1\n"
        peer = "EA_DEADLINE complete id=2 queued=1 due=1001 now=1000 null=1\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        valid = queues + begin + owner + peer + end

        def acquire(log):
            # None sentinels prove this classification earns no prefix credit.
            return deadline_acquire_prefix(log, 0, 2, 1001, None, None, None, [])

        self.assertIsNone(acquire(queues))
        self.assertIsNone(acquire(queues + begin + owner))  # watched peer still pending
        snapshots = mock.Mock(
            side_effect=[queues, queues + begin + owner, valid[: -len(end)], valid]
        )
        with self.assertRaisesRegex(DeadlineInconclusive, "before prefix read"):
            wait_until(
                lambda: acquire(snapshots()), "prefix still pending", mock.Mock(), 0.5
            )
        self.assertEqual(snapshots.call_count, 4)
        self.assertIsNone(acquire(queues + begin + owner + peer))  # open native read
        with mock.patch("test_runtime_get.time") as clock:
            clock.monotonic.side_effect = [0, 0, 0.5]
            with self.assertRaisesRegex(
                AssertionError, "prefix still pending"
            ) as caught:
                wait_until(
                    lambda: acquire(valid[: -len(end)]),
                    "prefix still pending",
                    mock.Mock(),
                    0.5,
                )
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        for now in (1000, 1001):
            open_read = (queues + begin + owner + peer).replace(
                "now=1000 null", f"now={now} null"
            )
            self.assertIsNone(acquire(open_read))
            with self.assertRaisesRegex(DeadlineInconclusive, "before prefix read"):
                acquire(open_read + end)
        third_queue = "EA_DEADLINE queue id=3 queued=2 due=1002\n"
        third = "EA_DEADLINE complete id=3 queued=2 due=1002 now=1000 null=1\n"
        partial = queues + third_queue + begin + owner + peer
        self.assertIsNone(acquire(partial))
        with self.assertRaises(AssertionError) as caught:
            acquire(partial + end)
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        with self.assertRaisesRegex(DeadlineInconclusive, "before prefix read"):
            acquire(partial + third + end)
        for invalid in (
            valid.replace(owner, ""),
            queues + begin + peer + owner + end,
            valid.replace(end, "EA_DRAIN end id=9 fd=-1\n"),
            valid.replace(end, begin + end),
            queues + begin + begin + owner + peer + end,
            queues + end + begin + owner + peer,
            valid.replace("null=1", "null=2"),
            valid.replace("null=1", "null=0"),
            valid + peer,
            valid.replace("now=1000 null", "now=999 null"),
            valid.replace(peer, peer.replace("now=1000", "now=999")),
            valid.replace("now=1 timer", "now=1001 timer"),
            queues + owner + peer + begin + end,
        ):
            with self.subTest(log=invalid), self.assertRaises(AssertionError) as caught:
                acquire(invalid)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
            if invalid.endswith(end):
                with self.assertRaises(AssertionError) as caught:
                    acquire(invalid[: -len(end)])
                self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_abandoned_get_application_callback(self):
        # Command 2 and HTTP connection 37 deliberately use different IDs.
        queues = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        arm = "EA_DEADLINE arm owner=2 queued=0 due=1000 now=1 timer=1000\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1000\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        callback = "EA_COALESCE get id=37 kind=0 failures=1\n"

        def teardown(log):
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: log,
                None,
                inconclusive="owned timeout",
                abandoned=(2, 1000),
                abandoned_get="37",
            )

        valid = queues + arm + expiry + complete + callback
        with self.assertRaisesRegex(DeadlineInconclusive, "owned timeout"):
            teardown(valid)
        for invalid in (
            valid.replace(callback, ""),
            valid + callback,
            valid.replace("get id=37", "get id=2"),
            valid.replace("get id=37", "record id=37"),
            valid.replace("kind=0", "kind=4"),
            valid.replace("null=1", "null=0"),
            queues + arm + callback + expiry + complete,
        ):
            with self.subTest(log=invalid), self.assertRaises(AssertionError) as caught:
                teardown(invalid)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_before_and_measured_boundary(self):
        self.assertEqual(
            deadline_completion(self.log(), 1, False)["allowance_ms"], -150
        )
        for now in (975, 990, 999):
            self.assertEqual(
                deadline_completion(self.log(now), 1, True)["allowance_ms"], now - 1000
            )
        for now in (974, 1000):
            with self.assertRaisesRegex(AssertionError, "boundary outside"):
                deadline_completion(self.log(now), 1, True)
        with self.assertRaisesRegex(AssertionError, "early completion missed"):
            deadline_completion(self.log(1000), 1, False)

    def test_complete_deadline_path_off(self):
        # This is the oracle also exercised by the named compiled production
        # mutation: disabling deadline clamping restores activity-relative due.
        bad = self.log().replace("now=150 timer=1000", "now=150 timer=1150")
        with self.assertRaisesRegex(AssertionError, "oldest-command due extended"):
            deadline_completion(bad, 1, False)

    def test_owner_and_enqueue_identity(self):
        for old, new in (
            ("arm owner=1", "arm owner=2"),
            ("queue id=1", "queue id=2"),
        ):
            with self.assertRaisesRegex(
                AssertionError, "missing unique queue/timer owner"
            ):
                deadline_owner(self.log().replace(old, new), 1)
        for old, new in (
            ("queued=0 due=1000 now=150", "queued=1 due=1000 now=150"),
            ("queued=0 due=1000 now=150", "queued=0 due=1150 now=150"),
        ):
            with self.assertRaisesRegex(AssertionError, "oldest-command due extended"):
                deadline_owner(self.log().replace(old, new), 1)
        with self.assertRaisesRegex(AssertionError, "enqueue duration"):
            deadline_owner(
                self.log()
                .replace("queue id=1 queued=0", "queue id=1 queued=1")
                .replace(
                    "owner=0 queued=0 due=0 now=0 timer=1000",
                    "owner=0 queued=0 due=0 now=0 timer=999",
                ),
                1,
            )
        self.assertEqual(deadline_rows(self.log(), "idle"), [{"owner": 0, "now": 850}])

    def test_connected_ownerless_arm_rejected(self):
        log = self.log()
        deadline_completion(log, 1, False)
        orphan = "EA_DEADLINE arm owner=0 queued=0 due=0 now=200 timer=1200\n"
        with self.assertRaisesRegex(AssertionError, "lost timer ownership"):
            deadline_completion(
                log.replace("EA_DEADLINE complete", orphan + "EA_DEADLINE complete"),
                1,
                False,
            )

    def test_abandoned_batch_releases_only_current_gate(self):
        check, record = b"check", b"record"
        first = CoalescedBatch([CoalescedFrame("script", "0", b"+OK\r\n")], 1)
        second = CoalescedBatch([CoalescedFrame("script", "1", b"+OK\r\n")])
        peer = CoalescedPeer(check, record, [first, second], ack_timeout=0.01)
        first.release.set()
        original_gate = peer.gate

        def gate(event, label):
            if label == "prefix-consumed":
                deadline_abandon_batch(first)
            original_gate(event, label)

        peer.gate = gate
        request = command(b"SCRIPT", b"LOAD", check)
        stream = io.BytesIO(request)
        peer.serve(stream)
        self.assertTrue(first.ack.is_set())
        self.assertTrue(first.suffix_ready.is_set())
        self.assertFalse(first.suffix_sent.is_set())
        self.assertFalse(second.queued.is_set())
        self.assertFalse(peer.stopping.is_set())
        self.assertEqual(peer.history, [[b"SCRIPT", b"LOAD", check]])
        self.assertEqual(stream.getvalue(), request + b"+")

    def test_deadline_pre_prefix_abandon_unblocks_without_write(self):
        first = CoalescedBatch([CoalescedFrame("script", "0", b"+OK\r\n")], 1)
        second = CoalescedBatch([CoalescedFrame("script", "1", b"+OK\r\n")])
        peer = CoalescedPeer(b"check", b"record", [first, second], ack_timeout=0.01)
        deadline_abandon_batch(first)
        request = command(b"SCRIPT", b"LOAD", b"check")
        stream = io.BytesIO(request)
        peer.serve(stream)
        self.assertTrue(first.release.is_set())
        self.assertTrue(first.ack.is_set())
        self.assertFalse(first.sent.is_set())
        self.assertFalse(first.suffix_sent.is_set())
        self.assertFalse(second.queued.is_set())
        self.assertFalse(peer.stopping.is_set())
        self.assertEqual(peer.history, [[b"SCRIPT", b"LOAD", b"check"]])
        self.assertEqual(stream.getvalue(), request)

    def test_abandoned_completion_follows_latest_owned_arm(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        arm = "EA_DEADLINE arm owner=2 queued=0 due=1000 now=990 timer=1000\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=995 null=0\n"
        deadline_observed_completion(queue + arm + complete, 2, 1000)
        with self.assertRaisesRegex(AssertionError, "invalid abandoned"):
            deadline_observed_completion(
                queue + arm + complete.replace("now=995", "now=989"), 2, 1000
            )

    def test_abandoned_completion_rejects_premature_arm_and_early_expiry(self):
        predecessor = (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE queue id=2 queued=1 due=1001\n"
        )
        arm = "EA_DEADLINE arm owner=2 queued=1 due=1001 now=900 timer=1001\n"
        settled = (
            "EA_DEADLINE complete id=1 queued=0 due=1000 now=1000 null=1\n"
            "EA_DEADLINE complete id=2 queued=1 due=1001 now=1000 null=0\n"
        )
        with self.assertRaisesRegex(AssertionError, "invalid abandoned command timer"):
            deadline_observed_completion(predecessor + arm + settled, 2, 1001)
        deadline_observed_completion(
            predecessor
            + settled[: settled.index("\n") + 1].replace(
                "now=1000 null=1", "now=999 null=0"
            )
            + arm.replace("now=900", "now=999")
            + settled[settled.index("\n") + 1 :],
            2,
            1001,
        )

        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        arm = "EA_DEADLINE arm owner=2 queued=0 due=1000 now=900 timer=1000\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=999\n"
        with self.assertRaisesRegex(
            AssertionError, "invalid abandoned command settlement"
        ):
            deadline_observed_completion(
                queue + arm + expiry + complete,
                2,
                1000,
                require_expiry_settlement=True,
            )
        deadline_observed_completion(
            queue + arm + expiry.replace("now=999", "now=1000") + complete,
            2,
            1000,
            require_expiry_settlement=True,
        )

    @staticmethod
    def connection_timeout_log():
        return (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=0 queued=0 due=0 now=0 timer=1000\n"
            "EA_DEADLINE arm owner=1 queued=0 due=1000 now=1 timer=1000\n"
            "EA_DEADLINE queue id=2 queued=10 due=1010\n"
            "EA_DEADLINE arm owner=1 queued=0 due=1000 now=10 timer=1000\n"
            "EA_DEADLINE expiry owner=1 due=1000 now=1100\n"
            "EA_DEADLINE complete id=1 queued=0 due=1000 now=1100 null=1\n"
            "EA_DEADLINE complete id=2 queued=10 due=1010 now=1100 null=1\n"
        )

    def test_deadline_old_owner_arm_before_younger_enqueue(self):
        log = self.connection_timeout_log()
        deadline_observed_completion(log, 2, 1010, require_expiry_settlement=True)
        for field in ("timer=1000", "due=1000", "queued=0", "owner=1"):
            bad = log.replace(
                "arm owner=1 queued=0 due=1000 now=1 timer=1000",
                "arm owner=1 queued=0 due=1000 now=1 timer=1000".replace(
                    field,
                    {
                        "timer=1000": "timer=1100",
                        "due=1000": "due=1100",
                        "queued=0": "queued=1",
                        "owner=1": "owner=2",
                    }[field],
                ),
            )
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(
                    AssertionError, "invalid abandoned command timer"
                ),
            ):
                deadline_observed_completion(
                    bad, 2, 1010, require_expiry_settlement=True
                )
        # A successful predecessor hands the timer to the younger owner.
        handoff = (
            log[: log.index("EA_DEADLINE expiry")]
            .replace(
                "EA_DEADLINE queue id=2",
                "EA_DEADLINE complete id=1 queued=0 due=1000 now=5 null=0\n"
                "EA_DEADLINE queue id=2",
            )
            .replace("now=10 timer=1000", "now=10 timer=1010")
            .replace(
                "arm owner=1 queued=0 due=1000 now=10",
                "arm owner=2 queued=10 due=1010 now=10",
            )
            + "EA_DEADLINE complete id=2 queued=10 due=1010 now=1009 null=0\n"
        )
        deadline_observed_completion(handoff, 2, 1010)

    def test_deadline_completed_callbacks_survive_later_inconclusive(self):
        callback = "EA_COALESCE get id=3 kind=4 failures=0\n"
        record = "EA_COALESCE record id=1 kind=0 failures=1\n"
        expected = [("get", "3", 4, 0)]
        for extra in ("", callback, callback.replace("kind=4", "kind=0")):
            lines = [callback]
            nginx, peer = mock.Mock(), mock.Mock()
            nginx.stop.side_effect = lambda extra=extra, lines=lines: lines.extend(
                [record, extra]
            )

            def check(nginx=nginx, peer=peer, lines=lines):
                deadline_teardown(
                    nginx,
                    peer,
                    lambda: "".join(lines),
                    None,
                    inconclusive="later record expired",
                    completed_callbacks=expected,
                )

            if extra:
                with self.assertRaisesRegex(
                    AssertionError, "completed callback ledger"
                ):
                    check()
            else:
                with self.assertRaisesRegex(
                    DeadlineInconclusive, "later record expired"
                ):
                    check()

    def test_deadline_prefix_stop_barrier_owned_expiry(self):
        settled = self.connection_timeout_log()
        partial = settled[: settled.index("EA_DEADLINE complete")]
        for initial in (settled, partial):
            batch = CoalescedBatch([CoalescedFrame("get", "3", b"$-1\r\n")], 1)
            current = [initial]
            signals = []

            def kill(pid, sig, signals=signals, current=current):
                self.assertEqual(pid, 123)
                signals.append(sig)
                if sig == signal.SIGCONT:
                    current[0] = settled

            with (
                mock.patch("test_runtime_protocol.os.kill", side_effect=kill),
                mock.patch("pathlib.Path.read_text", return_value="State: T\n"),
                mock.patch("test_runtime_protocol.coalesced_receive_queue") as receive,
                self.assertRaisesRegex(DeadlineInconclusive, "expired before prefix"),
            ):
                deadline_release_prefix(
                    pathlib.Path("/proc/123"),
                    "socket:[1]",
                    batch,
                    mock.Mock(),
                    lambda current=current: current[0],
                    2,
                    1010,
                )
            self.assertEqual(signals, [signal.SIGSTOP, signal.SIGCONT])
            self.assertFalse(batch.release.is_set())
            receive.assert_not_called()

    def test_deadline_prefix_stop_barrier_strict_without_settlement(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        success = queue + "EA_DEADLINE complete id=2 queued=0 due=1000 now=999 null=0\n"
        malformed = self.connection_timeout_log().replace("null=1", "null=0")
        for log in (queue, success, malformed):
            batch = CoalescedBatch([CoalescedFrame("get", "3", b"$-1\r\n")], 1)
            peer = mock.Mock()
            with (
                mock.patch("test_runtime_protocol.os.kill"),
                mock.patch("pathlib.Path.read_text", return_value="State: T\n"),
                mock.patch("test_runtime_protocol.coalesced_receive_queue") as receive,
            ):
                if log == queue:
                    receive.return_value = {"queued": 1}
                    self.assertEqual(
                        deadline_release_prefix(
                            pathlib.Path("/proc/123"),
                            "socket:[1]",
                            batch,
                            peer,
                            lambda log=log: log,
                            2,
                            1000,
                        ),
                        {"queued": 1},
                    )
                    receive.assert_called_once()
                    self.assertTrue(batch.release.is_set())
                    receive.side_effect = AssertionError("missing receive queue")
                    with self.assertRaisesRegex(
                        AssertionError, "missing receive queue"
                    ):
                        deadline_release_prefix(
                            pathlib.Path("/proc/123"),
                            "socket:[1]",
                            batch,
                            peer,
                            lambda log=log: log,
                            2,
                            1000,
                        )
                else:
                    with self.assertRaisesRegex(AssertionError, "invalid abandoned"):
                        deadline_release_prefix(
                            pathlib.Path("/proc/123"),
                            "socket:[1]",
                            batch,
                            peer,
                            lambda log=log: log,
                            2,
                            1010 if log == malformed else 1000,
                        )
                    receive.assert_not_called()
                    self.assertFalse(batch.release.is_set())

    def test_unique_success_and_complete_identity(self):
        complete = "EA_DEADLINE complete id=1 queued=0 due=1000 now=850 null=0\n"
        for log in (
            self.log().replace("null=0", "null=1"),
            self.log().replace(complete, ""),
            self.log() + complete,
        ):
            with self.assertRaisesRegex(AssertionError, "exactly one successful"):
                deadline_completion(log, 1, False)
        with self.assertRaisesRegex(AssertionError, "completion changed ownership"):
            deadline_completion(
                self.log().replace("due=1000 now=850", "due=1001 now=850"), 1, False
            )

    def test_deadline_prefix_type_consumed(self):
        base = {"length": 10, "pos": 10, "bytes": ""}
        reader = "EA_GET state=read len=11 pos=11 task=0 pending=1 tokens=0 parked=0 timer=1 bytes=24\n"
        args = (base, b"", b"$-1\r\n", 1, [], 0)
        self.assertIsNotNone(coalesced_prefix(reader, *args))
        self.assertIsNone(coalesced_prefix(reader.replace("pos=11", "pos=10"), *args))
        self.assertIsNone(coalesced_prefix(reader.replace("task=0", "task=1"), *args))
        self.assertIsNone(
            coalesced_prefix(reader.replace("pending=1", "pending=0"), *args)
        )

    def test_prefix_dispatch_barrier_before_stop(self):
        begin = "EA_DRAIN begin id=7 fd=11 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        reader = "EA_GET state=read len=1 pos=1 task=0 pending=1 tokens=0 parked=0 timer=1 bytes=24\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        prefix = states(reader)[0]
        log = mock.Mock(
            side_effect=[
                begin + reader,
                begin + reader + end.replace("id=7", "id=8"),
                begin + reader.replace("bytes=24", "bytes=2a") + end,
                begin + reader + end,
            ]
        )

        def stopped(pid, sig):
            self.assertEqual((pid, sig), (123, signal.SIGSTOP))
            self.assertEqual(
                log.call_count, 4, "DEADLINE stopped before matching prefix drain end"
            )

        with mock.patch("test_runtime_protocol.os.kill", side_effect=stopped) as kill:
            drain = deadline_stop_after_prefix(
                pathlib.Path("/proc/123"), log, prefix, mock.Mock()
            )
        self.assertEqual(drain["id"], 7)
        kill.assert_called_once()

    def test_activity_witness_and_expired_immediate_timer(self):
        with self.assertRaisesRegex(AssertionError, "no witnessed activity refresh"):
            deadline_completion(self.log().replace("now=150", "now=0"), 1, False)
        log = self.log().replace("now=150 timer=1000", "now=1001 timer=1001")
        with self.assertRaisesRegex(AssertionError, "refresh followed completion"):
            deadline_completion(log, 1, False)

    def test_boundary_release_must_precede_due(self):
        for release in (975, 999):
            deadline_release_on_time(release, release, 1000, True)
        self.assertFalse(deadline_release_on_time(1001, 1001, 1000, False))
        with self.assertRaisesRegex(AssertionError, "attempt inconclusive"):
            deadline_release_on_time(999, 1000, 1000, True)
        for release in (1000, 1001):
            with self.assertRaisesRegex(AssertionError, "attempt inconclusive"):
                deadline_release_on_time(release, release, 1000, True)


def row(where, **changes):
    values = dict.fromkeys(FIELDS, 0)
    values.update(gen=1, queued=2, called=2, ready=1, connected=1)
    values.update(changes)
    payload = values.pop("payload", b"")
    if "length" not in changes:
        values["length"] = len(payload)
    return (
        "EA_SCRIPT state="
        + where
        + " "
        + " ".join(f"{key}={values[key]}" for key in FIELDS)
        + " bytes="
        + payload.hex()
        + "\n"
    )


def whole():
    return (
        row("previous", gen=0, queued=0, called=0)
        + row("queue", slot=1, queued=1, called=0, outstanding=1)
        + row("queue", slot=2, called=0, outstanding=2)
        + "EA_SCRIPT callback_gen=1\n"
        + row("callback", slot=1, called=1, outstanding=1, kind=1, payload=b"a" * 40)
        + row("post", slot=1, called=1, outstanding=1, kind=1, payload=b"a" * 40)
        + "EA_SCRIPT callback_gen=1\n"
        + row("callback", slot=2, kind=1, payload=b"b" * 40)
        + row("post", slot=2, kind=1, payload=b"b" * 40)
    )


EXPECTED = [(1, 1, b"a" * 40), (2, 1, b"b" * 40)]


def record_row(where, **changes):
    values = dict.fromkeys(RECORD_FIELDS, 0)
    values.update(gen=1, ready=1, connected=1, armed=-1)
    values.update(changes)
    return (
        "EA_RECORD state="
        + where
        + " "
        + " ".join(f"{key}={values[key]}" for key in RECORD_FIELDS)
        + "\n"
    )


class Oracles(unittest.TestCase):
    def test_complete_exact_ledger(self):
        assert_ledger(whole(), EXPECTED)
        self.assertEqual(len(script_states(whole())), 7)

    def test_wrong_missing_duplicate_order_generation_and_stale_counts(self):
        baseline = whole()
        mutations = [
            baseline.replace("61" * 40, "63" * 40),
            baseline.replace("slot=1 queued=2", "slot=2 queued=2"),
            baseline.replace("callback_gen=1", "callback_gen=2", 1),
            baseline.replace("gen=1", "gen=2", 1),
            baseline.replace("outstanding=1", "outstanding=0", 1),
            baseline.replace("called=1", "called=2", 1),
            baseline.replace("queued=1", "queued=2", 1),
            baseline.replace("length=40", "length=41", 1),
            baseline.replace("state=queue", "state=missing", 1),
            baseline.replace("state=callback", "state=missing", 1),
            baseline.replace("state=post", "state=missing", 1),
            baseline + row("callback", slot=2, kind=1, payload=b"b" * 40),
            baseline + row("post", slot=2, kind=1, payload=b"b" * 40),
            baseline + row("read", outstanding=1),
        ]
        for mutated in mutations:
            with self.subTest(mutated=mutated), self.assertRaises(AssertionError):
                assert_ledger(mutated, EXPECTED)

    def test_error_post_branch_is_causal(self):
        valid = row("post", slot=1, kind=6, ready=0, disconnecting=1)
        self.assertEqual(assert_error_post(valid, 1)["ready"], 0)
        for altered, message in (
            (valid.replace("ready=0", "ready=1"), "SCRIPT error callback left ready"),
            (
                valid.replace("disconnecting=1", "disconnecting=0"),
                "did not enter disconnect",
            ),
            (valid.replace("slot=1", "slot=2"), "missing SCRIPT"),
            (valid.replace("kind=6", "kind=1"), "missing SCRIPT"),
            (valid + valid, "missing SCRIPT"),
            ("", "missing SCRIPT"),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(AssertionError, message),
            ):
                assert_error_post(altered, 1)

    def test_resources_and_fd_drift_reject(self):
        connected = script_states(row("timeout"))[0]
        assert_resources(connected, True)
        disconnected = {**connected, "connected": 0, "cleanup": 1}
        assert_resources(disconnected, False)
        for key, value in (
            ("outstanding", 1),
            ("timer", 1),
            ("cleanup", 1),
            ("connected", 0),
        ):
            with self.subTest(key=key), self.assertRaises(AssertionError):
                assert_resources({**connected, key: value}, True)
        with self.assertRaises(AssertionError):
            assert_resources({**disconnected, "cleanup": 2}, False)
        baseline = {"0": "/dev/null", "4": "socket:[123]"}
        assert_fds(dict(baseline), baseline)
        for actual in (
            None,
            {},
            {**baseline, "5": "socket:[456]"},
            {**baseline, "4": "socket:[124]"},
        ):
            with (
                self.subTest(actual=actual),
                self.assertRaisesRegex(AssertionError, "fd drift"),
            ):
                assert_fds(actual, baseline)

    def test_narrow_error_logs(self):
        handshake = "[error] error_abuse: Redis handshake (AUTH/SELECT) failed (type=6, detail_len=18); disconnecting\n"
        check = '[warn] error_abuse: Redis check failed (consecutive=1), client: 127.0.0.1, server: , request: "GET /get.gif?client=script-sentinel HTTP/1.0", host: "localhost"\n'
        clean_logs(handshake + check, True)
        clean_logs("[notice] healthy\n", False)
        for log in (
            handshake,
            check,
            handshake + check + handshake,
            handshake + check + "[error] unknown",
            handshake + check + "AddressSanitizer",
            handshake + check.replace("consecutive=1", "consecutive=2"),
            handshake + check + "runtime error:",
        ):
            with self.subTest(log=log), self.assertRaises(AssertionError):
                clean_logs(log, True)
        with self.assertRaises(AssertionError):
            clean_logs(handshake + check, False)


class ErrorCapture(unittest.TestCase):
    def setUp(self):
        script_pair = scripts(
            pathlib.Path(__file__).resolve().parents[2]
            / "src/ngx_http_error_abuse_module.c"
        )
        self.context = ErrorContext(
            10.0,
            0,
            "script-sentinel",
            script_pair,
            (("0", "/dev/null"),),
            1,
            "worker-fixture",
        )
        self.live = {
            "log": (
                row("previous", gen=0, queued=0, called=0)
                + row("queue", slot=1, queued=1, called=0, outstanding=1)
                + row("queue", slot=2, called=0, outstanding=2)
                + "EA_GET park id=3\nEA_SCRIPT callback_gen=1\n"
                + row(
                    "callback",
                    slot=1,
                    called=1,
                    outstanding=1,
                    kind=6,
                    payload=ERROR[1:-2],
                )
                + row(
                    "post",
                    slot=1,
                    called=1,
                    outstanding=1,
                    kind=6,
                    payload=ERROR[1:-2],
                    ready=0,
                    disconnecting=1,
                )
                + "[error] error_abuse: Redis handshake (AUTH/SELECT) failed (type=6, detail_len=18); disconnecting\n"
                + row(
                    "cleanup", called=1, outstanding=1, ready=0, connected=0, cleanup=1
                )
                + "EA_SCRIPT callback_gen=1\n"
                + row("callback", slot=2, ready=0, connected=0, cleanup=1)
                + "EA_SCRIPT get_kind=0\nEA_GET callback id=3\n"
                + '[warn] error_abuse: Redis check failed (consecutive=1), client: 127.0.0.1, server: , request: "GET /get.gif?client=script-sentinel HTTP/1.0", host: "localhost"\n'
                + "EA_GET release id=3\nEA_GET resume id=3\n"
                + "error_abuse test reconnect delay=22500 next=30000\n"
                + "EA_SCRIPT settled tokens=0 parked=0\n"
                + row("drained", ready=0, connected=0, cleanup=1, reconnect=1)
            ),
            "output": "",
            "access": ["script-sentinel 200"],
            "response": bytearray(b"HTTP/1.0 200 OK\r\n\r\nbody"),
            "sessions": 1,
            "vectors": [[b"SCRIPT", b"LOAD", script] for script in script_pair]
            + [
                [b"EVALSHA", digest(script_pair[0]), b"1", block_key("script-sentinel")]
            ],
            "peer_error": None,
            "fds": {"0": "/dev/null"},
        }

    def capture(self, at=10.5):
        return capture_error_snapshot(self.context, lambda: self.live, clock=lambda: at)

    def test_deadline_boundary_after_all_live_reads(self):
        read = mock.Mock(return_value=self.live)
        clock = mock.Mock(return_value=math.nextafter(11.0, -math.inf))
        order = mock.Mock()
        order.attach_mock(read, "read")
        order.attach_mock(clock, "clock")
        snapshot = capture_error_snapshot(self.context, read, clock)
        self.assertEqual([call[0] for call in order.mock_calls], ["read", "clock"])
        self.assertLess(error_snapshot_evidence(snapshot)["capture_monotonic"], 11.0)
        for at in (11.0, math.nextafter(11.0, math.inf), 12.0):
            with (
                self.subTest(at=at),
                self.assertRaisesRegex(AssertionError, "waited for command timeout"),
            ):
                self.capture(at)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            snapshot.sessions = 2

    def test_delay_window_missing_and_uncapped_witness_reject(self):
        original = self.live["log"]
        for delay in (1001, 22500, 37500):
            self.live["log"] = original.replace("delay=22500", f"delay={delay}")
            self.assertEqual(
                error_snapshot_evidence(self.capture())["reconnect_delay_ms"], delay
            )
        for delay in (0, 999, 1000):
            self.live["log"] = original.replace("delay=22500", f"delay={delay}")
            with (
                self.subTest(delay=delay),
                self.assertRaisesRegex(AssertionError, "overlaps error-capture"),
            ):
                error_snapshot_evidence(self.capture())
        for altered in (
            original.replace("error_abuse test reconnect delay=22500 next=30000\n", ""),
            original.replace("next=30000", "next=2000"),
            original + "error_abuse test reconnect delay=22500 next=30000\n",
        ):
            self.live["log"] = altered
            with self.assertRaisesRegex(AssertionError, "missing capped reconnect"):
                error_snapshot_evidence(self.capture())

    def test_late_scheduler_mutation_cannot_change_frozen_generation(self):
        # Exercise the very capture/validation pair used by the live runner.
        read = mock.Mock(return_value=self.live)
        clock = mock.Mock(return_value=10.9)
        snapshot = capture_error_snapshot(self.context, read, clock)
        accepted = error_snapshot_evidence(snapshot)
        self.live["log"] += row("previous", gen=2) + row("queue", gen=2, slot=1)
        self.live["sessions"] = 2
        self.live["vectors"].append([b"SCRIPT", b"LOAD", b"later-script"])
        self.live["vectors"][0][2] = b"later-generation"
        self.live["peer_error"] = "later reconnect is forbidden by this peer"
        self.live["fds"]["4"] = "socket:[later]"
        self.live["access"].append("script-sentinel 500")
        self.live["response"][:] = b"HTTP/1.0 500 Later\r\n\r\n"
        self.live["output"] = "later worker output"
        # Validation deliberately happens after a simulated long deschedule.
        clock.return_value = 100.0
        self.assertEqual(error_snapshot_evidence(snapshot), accepted)
        read.assert_called_once_with()
        clock.assert_called_once_with()
        # The same new-generation state, when captured before the deadline,
        # is a defect in the capture and must still be rejected.
        with self.assertRaisesRegex(AssertionError, "exact queue identity/order/count"):
            error_snapshot_evidence(self.capture(at=10.9))

    def test_stale_evidence_captured_before_boundary_rejects(self):
        baseline = copy.deepcopy(self.live)
        alterations = (
            (
                "log",
                baseline["log"].replace("gen=1", "gen=2", 1),
                "connection generation",
            ),
            ("sessions", 2, "session/command history"),
            ("fds", {"0": "/dev/null", "4": "socket:[old-redis]"}, "fd drift"),
            ("access", [], "HTTP completion"),
            ("response", b"HTTP/1.0 500 Bad\r\n\r\n", "HTTP 200"),
            ("peer_error", "early peer exception", "captured peer failure"),
            (
                "log",
                baseline["log"].replace("tokens=0 parked=0", "tokens=1 parked=0"),
                "token/park",
            ),
            (
                "log",
                baseline["log"].replace("tokens=0 parked=0", "tokens=0 parked=1"),
                "token/park",
            ),
            (
                "log",
                baseline["log"].replace("cleanup=1", "cleanup=2"),
                "cleanup/connection count",
            ),
            (
                "log",
                baseline["log"].replace("state=drained", "state=notdrained"),
                "missing final drain",
            ),
            ("log", baseline["log"].replace("timer=0", "timer=1"), "command timer"),
            (
                "log",
                baseline["log"].replace("reconnect=1", "reconnect=0"),
                "lost scheduled reconnect",
            ),
            (
                "log",
                baseline["log"].replace(
                    "called=2 outstanding=0", "called=1 outstanding=1"
                ),
                "outstanding count",
            ),
        )
        for key, value, message in alterations:
            self.live = {**copy.deepcopy(baseline), key: value}
            with (
                self.subTest(key=key, message=message),
                self.assertRaisesRegex(AssertionError, message),
            ):
                error_snapshot_evidence(self.capture(at=10.99))
        self.live = copy.deepcopy(baseline)
        self.live["vectors"][2][-1] = b"stale-key"
        with self.assertRaisesRegex(AssertionError, "session/command history"):
            error_snapshot_evidence(self.capture(at=10.99))


class Fixture(unittest.TestCase):
    def setUp(self):
        self.scripts = scripts(
            pathlib.Path(__file__).resolve().parents[2]
            / "src/ngx_http_error_abuse_module.c"
        )
        self.peer = ScriptPeer(*self.scripts, "whole", ack_timeout=0.01)
        self.reply = Reply("script-sentinel", b"$-1\r\n")
        self.peer.prepare(self.reply)

    def test_exact_vectors_and_script_extraction(self):
        self.assertEqual(len(self.scripts), 2)
        self.assertNotEqual(*self.scripts)
        self.assertNotEqual(*(digest(s) for s in self.scripts))
        for slot, script in enumerate(self.scripts):
            self.peer.script_vector([b"SCRIPT", b"LOAD", script], slot)
        for command_values in (
            None,
            [b"SCRIPT", b"LOAD", b"wrong"],
            [b"SCRIPT", b"LOAD", self.scripts[1]],
            [b"SCRIPT", b"LOAD"],
            [b"AUTH", b"LOAD", self.scripts[0]],
        ):
            with (
                self.subTest(command=command_values),
                self.assertRaisesRegex(AssertionError, "wrong SCRIPT"),
            ):
                self.peer.script_vector(command_values, 0)
        valid = [b"EVALSHA", digest(self.scripts[0]), b"1", b"key"]
        for command_values in (
            valid,
            [*valid[:1], b"wrong", *valid[2:]],
            [*valid[:2], b"2", *valid[3:]],
            [*valid[:3]],
            None,
        ):
            with (
                self.subTest(command=command_values),
                self.assertRaisesRegex(AssertionError, "SHA/key/vector"),
            ):
                self.peer.get_vector(command_values, self.reply)

    def test_missing_release_callback_ack_and_peer_exception(self):
        with self.assertRaisesRegex(AssertionError, "missing SCRIPT release"):
            self.peer.gate(threading.Event(), "SCRIPT release")
        event = threading.Event()
        event.set()
        self.peer.gate(event, "release")
        self.peer.error = ValueError("peer exception control")
        with self.assertRaisesRegex(AssertionError, "GET peer failed"):
            self.peer.wait(threading.Event(), "callback", 0.01)
        self.peer.error = None
        self.peer.send[0].set()
        with (
            mock.patch(
                "test_runtime_protocol.read_command",
                side_effect=[[b"SCRIPT", b"LOAD", script] for script in self.scripts]
                + [[b"bad"]],
            ),
            self.assertRaisesRegex(AssertionError, "SHA/key/vector"),
        ):
            self.peer.serve(io.BytesIO())
        from test_runtime_get import block_key

        wire = b"".join(
            command(b"SCRIPT", b"LOAD", script) for script in self.scripts
        ) + command(
            b"EVALSHA", digest(self.scripts[0]), b"1", block_key(self.reply.identity)
        )
        with self.assertRaisesRegex(
            AssertionError, "missing SCRIPT callback acknowledgement"
        ):
            self.peer.serve(io.BytesIO(wire))

    def test_malformed_truncated_commands_and_missing_prefix_ack(self):
        for wire in (
            b"*0\r\n",
            b"*3\r\n$6\r\nSCRIPT\r\n$4\r\nLOAD\r\n$5\r\na",
            b"*3\r\n$+6\r\nSCRIPT\r\n",
        ):
            with self.subTest(wire=wire), self.assertRaises(ValueError):
                self.peer.serve(io.BytesIO(wire))
        self.peer.case = "error-split"
        self.peer.send[0].set()
        from test_runtime_get import block_key

        commands = [[b"SCRIPT", b"LOAD", script] for script in self.scripts] + [
            [b"EVALSHA", digest(self.scripts[0]), b"1", block_key(self.reply.identity)]
        ]
        with (
            mock.patch("test_runtime_protocol.read_command", side_effect=commands),
            self.assertRaisesRegex(
                AssertionError, "missing error-prefix-consumed acknowledgement"
            ),
        ):
            self.peer.serve(io.BytesIO())


class RecordOracles(unittest.TestCase):
    def setUp(self):
        self.reply = RecordReply(
            "armed", integer_reply(1, 1, 2_000_000_000, 1), 0, 1, 4, armed=1
        )
        self.valid = record_row(
            "queue", id=1, queued=1, called=0, outstanding=1, local=0
        ) + record_row(
            "callback",
            id=1,
            queued=1,
            called=1,
            local=0,
            type=2,
            elements=4,
            armed=1,
            bans=1,
            delta=1,
        )

    def test_armed_now_ban_counter_control_is_named_and_causal(self):
        self.assertEqual(assert_record_callback(self.valid, self.reply, 1)["delta"], 1)
        with self.assertRaisesRegex(
            AssertionError, "RECORD armed_now ban-counter effect"
        ):
            assert_record_callback(
                self.valid.replace("delta=1", "delta=0"), self.reply, 1
            )

    def test_record_ledger_rejects_identity_generation_wrapper_and_shape(self):
        alterations = (
            self.valid.replace("state=queue", "state=missing", 1),
            self.valid.replace("state=callback", "state=missing", 1),
            self.valid + self.valid.splitlines(keepends=True)[1],
            self.valid.replace("gen=1", "gen=2", 1),
            self.valid.replace("outstanding=1", "outstanding=0", 1),
            self.valid.replace("called=1", "called=0", 1),
            self.valid.replace("local=0", "local=1", 1),
            self.valid.replace("type=2", "type=6", 1),
            self.valid.replace("elements=4", "elements=3", 1),
            self.valid.replace("armed=1", "armed=0", 1),
        )
        for altered in alterations:
            with self.subTest(altered=altered), self.assertRaises(AssertionError):
                assert_record_callback(altered, self.reply, 1)
        self.assertEqual(len(record_states(self.valid)), 2)

    def test_record_scenarios_cover_current_legacy_error_noscript_and_null(self):
        threshold, whole_replies, unexpected, noscript = record_scenario("whole")
        self.assertEqual((threshold, unexpected, noscript), (2, 0, 0))
        self.assertEqual(
            [reply.elements for reply in whole_replies], [4, 4, 4, 4, 2, 2, 3, 3]
        )
        self.assertEqual({reply.local for reply in whole_replies}, {0, 1})
        self.assertEqual({reply.armed for reply in whole_replies[:4]}, {0, 1})
        threshold, errors, unexpected, _ = record_scenario("errors")
        self.assertEqual(threshold, 1)
        self.assertEqual(sum(reply.unexpected for reply in errors), unexpected)
        self.assertGreater(unexpected, 0)
        _, noscript_replies, _, noscript = record_scenario("noscript")
        self.assertEqual(noscript, 1)
        self.assertTrue(noscript_replies[0].reload)
        self.assertIsNone(record_scenario("null")[1][0].wire)


def reader_row(where, **changes):
    values = {
        "length": 94,
        "pos": 94,
        "task": 0,
        "pending": 1,
        "tokens": 0,
        "parked": 0,
        "timer": 1,
        "bytes": "",
    }
    values.update(changes)
    return (
        f"EA_GET state={where} len={values['length']} pos={values['pos']} "
        + " ".join(
            f"{key}={values[key]}"
            for key in ("task", "pending", "tokens", "parked", "timer", "bytes")
        )
        + "\n"
    )


class RecordPrefixes(unittest.TestCase):
    def setUp(self):
        self.reply = RecordReply(
            "prefix",
            integer_reply(1, 9223372036854775807, 9223372036854775807, 1),
            0,
            1,
            4,
            armed=1,
            split=35,
        )
        self.queue = record_row("queue", id=2, queued=2, called=1, outstanding=1)
        self.base = reader_row("record_queue")

    def prefix(self, reply):
        position, task = record_reader_position(reply.wire, reply.split)
        return reader_row(
            "read",
            length=94 + reply.split,
            pos=94 + position,
            task=task,
            bytes=reply.wire[: reply.split][-32:].hex(),
        )

    def test_frozen_frames_every_internal_position_and_tail(self):
        frames = record_split_frames()
        self.assertEqual({frame.elements for frame in frames}, {2, 3, 4})
        self.assertEqual(
            {(frame.local, frame.armed) for frame in frames if frame.elements == 4},
            {(0, 0), (0, 1), (1, 0), (1, 1)},
        )
        for frame in frames:
            for split in range(1, len(frame.wire)):
                frame.split = split
                accepted = record_prefix_state(
                    self.queue + self.base + self.prefix(frame), frame, 2
                )
                self.assertEqual(accepted["split"], split)
                self.assertEqual(accepted["wire_hex"], frame.wire.hex())
        wire = integer_reply(0, 1)
        for split, expected in (
            (1, (1, 0)),
            (3, (1, 0)),
            (4, (4, 1)),
            (5, (5, 1)),
            (7, (5, 1)),
            (8, (8, 1)),
            (9, (9, 1)),
            (11, (9, 1)),
        ):
            self.assertEqual(record_reader_position(wire, split), expected)
        for split in (-1, 0, len(wire), len(wire) + 1):
            with self.assertRaisesRegex(AssertionError, "invalid RECORD"):
                record_reader_position(wire, split)
        for wire in (b"*2\r\n:0\r\n", b"*1\r\n:0\r\n", b"*2\r\n+x\r\n:1\r\n"):
            with self.assertRaisesRegex(AssertionError, "invalid RECORD"):
                record_reader_position(wire, 1)

    def test_aggregate_tail_without_exact_epoch_and_reader_state_rejects(self):
        prefix = self.prefix(self.reply)
        for key, value in (
            ("length", 35),
            ("length", 130),
            ("pos", 94),
            ("task", -1),
            ("pending", 0),
            ("timer", 0),
            ("tokens", 1),
            ("parked", 1),
            ("bytes", "00"),
        ):
            # Change only the named field of the genuine live-reader-shaped row.
            field = "len" if key == "length" else key
            altered = re.sub(rf"{field}=[^ \n]*", f"{field}={value}", prefix)
            with self.subTest(key=key, value=value):
                self.assertIsNone(
                    record_prefix_state(self.queue + self.base + altered, self.reply, 2)
                )
        self.assertIsNone(record_prefix_state(self.queue + self.base, self.reply, 2))
        for base in (
            "",
            self.base + self.base,
            self.base.replace("pos=94", "pos=93"),
            self.base.replace("task=0", "task=1"),
            self.base.replace("pending=1", "pending=0"),
            self.base.replace("tokens=0", "tokens=1"),
            self.base.replace("parked=0", "parked=1"),
        ):
            with self.subTest(base=base), self.assertRaises(AssertionError):
                record_prefix_state(self.queue + base + prefix, self.reply, 2)

    def test_pending_owner_generation_callback_and_lifecycle_controls(self):
        prefix = self.base + self.prefix(self.reply)
        for queue in (
            self.queue.replace("id=2", "id=1"),
            self.queue.replace("gen=1", "gen=2"),
            self.queue.replace("called=1", "called=2"),
            self.queue.replace("outstanding=1", "outstanding=0"),
            self.queue.replace("nulls=0", "nulls=1"),
            self.queue + record_row("callback"),
            self.queue + self.queue,
        ):
            with (
                self.subTest(queue=queue),
                self.assertRaisesRegex(AssertionError, "pending callback"),
            ):
                record_prefix_state(queue + prefix, self.reply, 2)
        with self.assertRaisesRegex(AssertionError, "request lifecycle"):
            record_prefix_state(
                self.queue + prefix + "EA_GET resume id=1\n", self.reply, 2
            )


class RecordBaseline(unittest.TestCase):
    def test_stale_then_settled_baseline(self):
        settled = {"4": "socket:[redis]", "6": "socket:[listener]"}
        stale = {**settled, "3": "socket:[closed-http]"}
        with mock.patch(
            "test_runtime_protocol.worker_fds",
            side_effect=[stale, settled, settled, settled],
        ) as snapshots:
            self.assertIsNone(
                record_fd_baseline(pathlib.Path("/worker"), 1234),
                "RECORD phantom HTTP fd became baseline",
            )
            self.assertEqual(record_fd_baseline(pathlib.Path("/worker"), 1234), settled)
        self.assertEqual(snapshots.call_count, 4)

    def test_incomplete_or_never_settled_baseline_rejects(self):
        settled = {"4": "socket:[redis]"}
        stale = {**settled, "3": "socket:[closed-http]"}
        for observations in (
            [None],
            [settled, None],
            [stale, settled],
            [settled, stale],
        ):
            with (
                self.subTest(observations=observations),
                mock.patch(
                    "test_runtime_protocol.worker_fds", side_effect=observations
                ),
            ):
                self.assertIsNone(
                    record_fd_baseline(pathlib.Path("/worker"), 1234),
                    "RECORD unstable fd baseline accepted",
                )


class ProtocolSelectors(unittest.TestCase):
    def test_deadline_only_cases_rejected_before_fixture(self):
        for family in ("script", "record", "coalesced"):
            for case in (
                "boundary",
                "drip-script",
                "drip-get",
                "drip-record",
                "mixed",
                "mixed-boundary",
                "mixed-error",
            ):
                with (
                    self.subTest(family=family, case=case),
                    mock.patch.object(
                        sys,
                        "argv",
                        [
                            "protocol",
                            "--nginx-binary",
                            "/binary",
                            "--module",
                            "/module",
                            "--root",
                            "/case",
                            "--family",
                            family,
                            "--case",
                            case,
                        ],
                    ),
                    mock.patch.object(protocol, "test_script") as script,
                    mock.patch.object(protocol, "test_record") as record,
                    mock.patch.object(protocol, "test_coalesced") as coalesced,
                    mock.patch.object(protocol, "test_record_splits") as splits,
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    with self.assertRaises(SystemExit) as error:
                        protocol_main()
                    self.assertEqual(error.exception.code, 2)
                    script.assert_not_called()
                    record.assert_not_called()
                    coalesced.assert_not_called()
                    splits.assert_not_called()

    def test_family_case_dispatch(self):
        for family, case, selected in (
            ("record", "splits", "test_record_splits"),
            ("record", "whole", "test_record"),
            ("script", "whole", "test_script"),
        ):
            with (
                self.subTest(family=family, case=case),
                mock.patch.object(
                    sys,
                    "argv",
                    [
                        "protocol",
                        "--nginx-binary",
                        "/binary",
                        "--module",
                        "/module",
                        "--root",
                        "/case",
                        "--family",
                        family,
                        "--case",
                        case,
                    ],
                ),
                mock.patch("test_runtime_protocol.test_record") as record,
                mock.patch("test_runtime_protocol.test_record_splits") as splits,
                mock.patch("test_runtime_protocol.test_script") as script,
            ):
                protocol_main()
                methods = {
                    "test_record": record,
                    "test_record_splits": splits,
                    "test_script": script,
                }
                methods.pop(selected).assert_called_once()
                for other in methods.values():
                    other.assert_not_called()
                self.assertEqual(
                    (
                        record
                        if family == "record" and case == "whole"
                        else splits
                        if case == "splits"
                        else script
                    ).call_args.args[:4],
                    (
                        pathlib.Path("/binary"),
                        pathlib.Path("/module"),
                        pathlib.Path("/case"),
                        18968,
                    ),
                )

    def test_record_splits_are_not_script_credit(self):
        with (
            mock.patch.object(
                sys,
                "argv",
                [
                    "protocol",
                    "--nginx-binary",
                    "/binary",
                    "--module",
                    "/module",
                    "--root",
                    "/case",
                    "--family",
                    "script",
                    "--case",
                    "splits",
                ],
            ),
            mock.patch("sys.stderr", new_callable=io.StringIO),
            self.assertRaises(SystemExit) as stopped,
        ):
            protocol_main()
        self.assertEqual(stopped.exception.code, 2)


class RecordFixture(unittest.TestCase):
    def setUp(self):
        self.scripts = scripts(
            pathlib.Path(__file__).resolve().parents[2]
            / "src/ngx_http_error_abuse_module.c"
        )
        self.peer = RecordPeer(*self.scripts, threshold=2, ack_timeout=0.01)
        self.reply = RecordReply(
            "record-vector", integer_reply(0, 1, 0, 0), 0, 0, 4, armed=0
        )
        event_key, blocked_key = record_keys(self.reply.identity)
        self.vector = [
            b"EVALSHA",
            digest(self.scripts[1]),
            b"2",
            event_key,
            blocked_key,
            b"60000",
            b"2",
            b"60000",
            b"120000",
            b"123:1",
        ]

    def test_bounded_ten_element_decoder(self):
        wire = command(*self.vector)
        self.assertEqual(read_record_command(io.BytesIO(wire)), self.vector)
        for malformed in (
            command(*self.vector[:-1]),
            b"*10\r\n$1\r\na\r\n",
            b"*10\r\n$+1\r\na\r\n",
            b"*10\r\n$5000\r\n" + b"a" * 5000 + b"\r\n",
            wire[:-1],
        ):
            with self.subTest(malformed=malformed[:80]), self.assertRaises(ValueError):
                read_record_command(io.BytesIO(malformed))

    def test_exact_record_vector_and_nonce_controls(self):
        self.peer.record_vector(self.vector, self.reply)
        for index in range(9):
            mutated = list(self.vector)
            mutated[index] = b"wrong"
            with self.subTest(index=index), self.assertRaises(AssertionError):
                self.peer.record_vector(mutated, self.reply)
        for nonce in (b"bad", b"124:1", b"123:2", b"123:0"):
            mutated = [*self.vector[:9], nonce]
            with self.subTest(nonce=nonce), self.assertRaises(AssertionError):
                self.peer.record_vector(mutated, self.reply)

    def test_record_peer_requires_callback_release(self):
        self.peer.current = self.reply
        with (
            mock.patch(
                "test_runtime_protocol.read_command",
                side_effect=[[b"SCRIPT", b"LOAD", script] for script in self.scripts],
            ),
            mock.patch(
                "test_runtime_protocol.read_record_command", return_value=self.vector
            ),
            self.assertRaisesRegex(AssertionError, "missing RECORD callback release"),
        ):
            self.peer.serve(io.BytesIO())

    def test_record_peer_requires_consumption_before_suffix(self):
        self.reply.split = 1
        self.reply.release.set()
        self.peer.current = self.reply
        with (
            mock.patch(
                "test_runtime_protocol.read_command",
                side_effect=[[b"SCRIPT", b"LOAD", script] for script in self.scripts],
            ),
            mock.patch(
                "test_runtime_protocol.read_record_command", return_value=self.vector
            ),
            self.assertRaisesRegex(AssertionError, "prefix-consumed acknowledgement"),
        ):
            self.peer.serve(io.BytesIO())
        self.assertTrue(self.reply.sent.is_set())
        self.assertFalse(self.reply.finished.is_set())


class CoalescedControls(unittest.TestCase):
    def test_exact_baseline_descriptor_identity(self):
        baseline = {"1": "pipe:[1]", "10": "socket:[42]"}
        self.assertTrue(coalesced_fds(baseline, baseline, 0))
        self.assertTrue(coalesced_fds({**baseline, "11": "socket:[43]"}, baseline, 1))
        for actual, pending in (
            (None, 0),
            ({"1": "pipe:[1]", "10": "socket:[43]"}, 0),
            ({**baseline, "11": "pipe:[2]"}, 1),
            ({**baseline, "11": "socket:[43]"}, 0),
            (baseline, 1),
        ):
            self.assertFalse(coalesced_fds(actual, baseline, pending))

    def test_callback_fifo_types_failures_and_single_drain(self):
        body = (
            "EA_COALESCE get id=3 kind=4 failures=0\n"
            "EA_COALESCE record id=1 kind=6 failures=1\n"
            + reader_row("read", pending=0, tokens=0, parked=0)
        )
        begin = "EA_DRAIN begin id=7 fd=11 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        )
        expected = [("get", "3", 4, 0), ("record", "1", 6, 1)]
        valid = begin + body + end
        self.assertEqual(coalesced_callbacks(valid), expected)
        drain = coalesced_drain(valid, expected)
        self.assertEqual(drain["id"], 7)
        self.assertEqual(
            (drain["begin_timer"], drain["begin_due"], drain["timer"], drain["due"]),
            (1, 100, 1, 100),
        )
        for bad in (
            valid.replace("get id=3", "get id=4"),
            valid.replace("kind=6", "kind=4"),
            valid.replace("failures=1", "failures=0"),
            valid.replace(end, ""),
            begin + body + body + end,
            begin
            + body.splitlines()[0]
            + "\n"
            + end
            + begin
            + "\n".join(body.splitlines()[1:])
            + end,
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(coalesced_drain(bad, expected))
        for bad in (
            valid.replace(
                "command=AA timer=1 due=100 reconnect=BB retry=0\n",
                "command=CC timer=1 due=100 reconnect=BB retry=0\n",
                1,
            ),
            valid.replace("timer=1", "timer=0", 1),
            valid.replace("due=100", "due=999", 1),
            valid.replace("retry=0", "retry=1"),
        ):
            with self.assertRaisesRegex(
                AssertionError, "drain timer/due transition drift"
            ):
                coalesced_drain(bad, expected)

    def test_frame_relative_prefix_and_exact_pending_owner(self):
        first = b"$-1\r\n"
        last = integer_reply(1, 10, 1234567890, 1)
        split = len(last) - 1
        pos, task = 27, 1
        self.assertEqual(coalesced_position(last, split), (pos, task))
        base = {"length": 94, "pos": 94, "bytes": (b"b" * 32).hex()}
        prefix = first + last[:split]
        callback = "EA_COALESCE get id=3 kind=4 failures=0\n"
        expected = [("get", "3", 4, 0)]
        reader = reader_row(
            "read",
            length=94 + len(prefix),
            pos=94 + len(first) + pos,
            task=task,
            pending=1,
            tokens=0,
            parked=0,
            timer=1,
            bytes=(b"b" * 32 + prefix)[-32:].hex(),
        )
        self.assertIsNotNone(
            coalesced_prefix(callback + reader, base, first, last, split, expected, 0)
        )
        self.assertIsNone(
            coalesced_prefix(
                callback + reader_row("read") + reader,
                base,
                first,
                last,
                split,
                expected,
                0,
            )
        )
        for bad in (
            reader.replace("pending=1", "pending=0"),
            reader.replace("timer=1", "timer=0"),
            reader.replace("tokens=0", "tokens=1"),
            reader.replace("pos=" + str(94 + len(first) + pos), "pos=" + str(94 + pos)),
            reader.replace("task=1", "task=0"),
            reader.replace("len=" + str(94 + len(prefix)), "len=" + str(len(prefix))),
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(
                    coalesced_prefix(
                        callback + bad, base, first, last, split, expected, 0
                    )
                )
        for bad in (
            callback + callback + reader,
            reader,
            callback.replace("id=3", "id=4") + reader,
        ):
            with self.assertRaisesRegex(AssertionError, "ownership/count"):
                coalesced_prefix(bad, base, first, last, split, expected, 0)
        for split in (0, len(last)):
            with self.assertRaisesRegex(AssertionError, "internal prefix"):
                coalesced_position(last, split)
        self.assertEqual(
            coalesced_position(b"$40\r\n" + b"x" * 40 + b"\r\n", 46), (1, 0)
        )

    def test_final_idle_must_follow_final_drain(self):
        get = reader_row("timeout", pending=0, tokens=0, parked=0, timer=0).replace(
            "\n", " now=100\n"
        )
        script = (
            "EA_SCRIPT state=timeout gen=1 slot=0 queued=2 called=2 "
            "outstanding=0 ready=1 connected=1 timer=0 disconnecting=0 "
            "reconnect=0 cleanup=0 kind=0 length=0 bytes=\n"
        )
        end = (
            "EA_DRAIN end id=9 fd=-1 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        )
        self.assertIsNone(coalesced_final_idle(get + script + end, 9))
        final = coalesced_final_idle(end + get + script, 9)
        self.assertEqual(final["get"]["where"], "timeout")
        self.assertEqual(final["script"]["where"], "timeout")
        self.assertIsNone(
            coalesced_final_idle(
                end + get + script.replace("reconnect=0", "reconnect=1"), 9
            )
        )
        self.assertIsNone(
            coalesced_final_idle(end + get + script.replace("ready=1", "ready=0"), 9)
        )
        self.assertIsNone(
            coalesced_final_idle(
                end + get + script.replace("disconnecting=0", "disconnecting=1"), 9
            )
        )

    def test_final_idle_rejects_early_native_wakeup(self):
        end = (
            "EA_DRAIN end id=9 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        get = reader_row("timeout", pending=0, tokens=0, parked=0, timer=0)
        script = row("timeout", timer=0)
        for now in (1000, 1001):
            with self.subTest(now=now):
                final = coalesced_final_idle(
                    end + get.replace("\n", f" now={now}\n") + script, 9
                )
                self.assertEqual(final["get"]["now"], now)
        for stamp in ("", " now=950", " now=999"):
            with self.subTest(stamp=stamp):
                bad = get.replace("\n", stamp + "\n") + script
                self.assertIsNone(coalesced_final_idle(end + bad, 9))
                # The latest early/missing clock cannot borrow an earlier clean pair.
                clean = get.replace("\n", " now=1000\n") + script
                self.assertIsNone(coalesced_final_idle(end + clean + bad, 9))
                self.assertIsNone(coalesced_final_idle(end + bad + clean, 9))

    def test_callback_group_terminal_reader_settles_before_later_reads(self):
        begin = "EA_DRAIN begin id=7 fd=11 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        )
        first = "EA_COALESCE get id=1 kind=1 failures=0\n"
        second = "EA_COALESCE get id=2 kind=4 failures=0\n"
        complete = reader_row("read", pending=0, tokens=0, parked=0)
        partial = reader_row("read", length=16384, pos=1, tokens=2, parked=2)
        expected = [("get", "1", 1, 0), ("get", "2", 4, 0)]
        for case, prefix, callbacks, selected, kwargs in (
            ("whole", "", first + second, expected, {"require_first": True}),
            ("suffix", "", second, expected[-1:], {}),
            ("oversized", partial, first + second, expected, {"require_partial": True}),
        ):
            with self.subTest(case=case):
                drain = coalesced_drain(
                    begin + prefix + callbacks + complete + complete + end,
                    selected,
                    require_settled=True,
                    **kwargs,
                )
                self.assertEqual(drain["terminal_reader"], drain["readers"][-2])
                self.assertIs(drain["terminal_reader"], drain["readers"][-2])
                for key, value in (
                    ("parked", 1),
                    ("tokens", 1),
                    ("pending", 1),
                    ("task", 1),
                    ("pos", 93),
                ):
                    with self.subTest(key=key):
                        stale = complete.replace(
                            f"{key}={94 if key == 'pos' else 0}", f"{key}={value}"
                        )
                        log = begin + prefix + callbacks + stale + complete + end
                        # A later clean read cannot repair the callback group's witness.
                        self.assertIsNone(
                            coalesced_drain(
                                log,
                                selected,
                                require_settled=True,
                                **kwargs,
                            )
                        )
                        self.assertIsNone(
                            coalesced_drain(
                                begin
                                + prefix
                                + callbacks
                                + complete
                                + stale
                                + complete
                                + end,
                                selected,
                                require_settled=True,
                                **kwargs,
                            )
                        )
                        observed = coalesced_drain(log, selected, **kwargs)
                        self.assertEqual(observed["terminal_reader"][key], value)

    def test_native_read_boundary_and_oversized_partial_handler(self):
        begin = "EA_DRAIN begin id=7 fd=11 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        )
        first = "EA_COALESCE get id=1 kind=1 failures=0\n"
        second = "EA_COALESCE get id=2 kind=4 failures=0\n"
        complete = reader_row("read", pending=0, tokens=0, parked=0)
        partial = reader_row("read", length=16384, pos=1, pending=1, tokens=2, parked=2)
        expected = [("get", "1", 1, 0), ("get", "2", 4, 0)]
        whole = begin + first + second + complete + end
        self.assertIsNotNone(coalesced_drain(whole, expected, require_first=True))
        self.assertIsNone(
            coalesced_drain(
                whole.replace(end, complete.replace("timer=1", "timer=0") + end),
                expected,
                require_first=True,
            )
        )
        self.assertIsNone(
            coalesced_drain(
                begin + first + second + complete.replace("timer=1", "timer=0") + end,
                expected,
                require_first=True,
            )
        )
        self.assertIsNone(
            coalesced_drain(
                begin + partial + first + second + complete + end,
                expected,
                require_first=True,
            )
        )
        self.assertIsNone(
            coalesced_drain(begin + first + partial + second + complete + end, expected)
        )
        large = begin + partial + first + second + complete + end
        self.assertIsNotNone(coalesced_drain(large, expected, require_partial=True))
        shifted = large.replace(
            partial,
            reader_row("read", length=16484, pos=101, pending=1, tokens=2, parked=2),
        )
        self.assertIsNotNone(
            coalesced_drain(shifted, expected, require_partial=True, base_length=100)
        )
        self.assertIsNone(
            coalesced_drain(shifted, expected, require_partial=True, base_length=99)
        )
        self.assertIsNone(
            coalesced_drain(
                begin + second + complete.replace("timer=1", "timer=0") + end,
                expected[-1:],
            )
        )
        for bad in (
            begin
            + partial
            + first
            + second
            + complete.replace("timer=1", "timer=0")
            + end,
            begin
            + partial.replace("timer=1", "timer=0")
            + first
            + second
            + complete
            + end,
            begin
            + partial.replace("tokens=2", "tokens=1")
            + first
            + second
            + complete
            + end,
            begin
            + partial.replace("parked=2", "parked=1")
            + first
            + second
            + complete
            + end,
            begin + partial.replace("pos=1", "pos=0") + first + second + complete + end,
            begin + partial.replace("pos=1", "pos=2") + first + second + complete + end,
            begin
            + partial.replace("task=0", "task=1")
            + first
            + second
            + complete
            + end,
            whole,
            begin + partial + end + whole,
            begin + first + partial + second + complete + end,
            begin + partial + first + partial + second + complete + end,
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(coalesced_drain(bad, expected, require_partial=True))

    def test_latest_timeout_pair_cannot_borrow_clean_get(self):
        get = reader_row("timeout", pending=0, tokens=0, parked=0, timer=0).replace(
            "\n", " now=100\n"
        )
        script = row("timeout", timer=0)
        end = (
            "EA_DRAIN end id=9 fd=-1 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        )
        for bad in (
            get.replace("len=94", "len=95"),
            get.replace("task=0", "task=1"),
        ):
            self.assertIsNone(coalesced_final_idle(end + bad + script, 9))
        for key in ("pending", "tokens", "parked", "timer"):
            stale = get.replace(f"{key}=0", f"{key}=1")
            with self.subTest(key=key):
                self.assertIsNone(
                    coalesced_final_idle(end + get + script + stale + script, 9)
                )
        self.assertIsNone(coalesced_final_idle(end + get + script + get, 9))
        latest = coalesced_final_idle(
            end + get + script + get + script.replace("gen=1", "gen=2"), 9
        )
        self.assertEqual(latest["script"]["gen"], 2)
        self.assertIsNone(coalesced_final_idle(end + script, 9))

    def test_one_complete_http_response_only(self):
        frame = CoalescedFrame("get", "x", b"$-1\r\n")
        valid = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ngif"
        for response in (
            valid,
            valid.replace(b"HTTP/1.1", b"HTTP/1.0"),
            valid.replace(b"Content-Length: 3", b"Content-Length:\t3 "),
        ):
            client = mock.Mock()
            client.recv.side_effect = [response[:17], response[17:], b""]
            coalesced_http(client, frame)
            client.close.assert_called_once()
        for response in (
            valid + valid,
            valid + b"H",
            valid[:-1],
            valid.replace(b"200", b"429"),
            valid.replace(b"Content-Length: 3", b"Content-Length: bad"),
            valid.replace(b"Content-Length: 3", b"Content-Length: \x0b3"),
            valid.replace(b"Content-Length: 3", b"Content-Length: 3\x0c"),
            valid.replace(
                b"Content-Length: 3", b"Content-Length: 3\r\nContent-Length: 3"
            ),
            valid.replace(b"Content-Length: 3", b"Transfer-Encoding: chunked"),
            valid.replace(
                b"Content-Length: 3",
                b"Content-Length: 3\r\nTransfer-Encoding : chunked",
            ),
            b"HTTP/1.1 200 OK\r\n",
            b"",
        ):
            client = mock.Mock()
            client.recv.side_effect = [response, b""]
            with (
                self.subTest(response=response),
                self.assertRaisesRegex(AssertionError, "HTTP outcome/framing"),
            ):
                coalesced_http(client, frame)
            client.close.assert_called_once()

    def test_drain_ids_increase_across_batches_and_split_suffix(self):
        previous = None
        for current in (7, 9, 20, 21):
            previous = coalesced_drain_order(previous, current)
            self.assertEqual(previous, current)
        for previous, current in ((7, 7), (9, 7), (20, 20), (21, 20)):
            with (
                self.subTest(previous=previous, current=current),
                self.assertRaisesRegex(AssertionError, "increase strictly"),
            ):
                coalesced_drain_order(previous, current)

    def test_full_receive_queue_uses_exact_inode_and_length(self):
        with tempfile.TemporaryDirectory() as directory:
            proc = pathlib.Path(directory)
            (proc / "net").mkdir()
            tcp = proc / "net/tcp"
            for inode, state, queued, accepted in (
                ("42", "01", 20, True),
                ("43", "01", 20, False),
                ("42", "01", 19, False),
                ("42", "01", 0, False),
                ("42", "08", 20, False),
            ):
                tcp.write_text(
                    f"header\n0: local remote {state} 00000000:{queued:08X} 0 0 0 0 {inode}\n"
                )
                self.assertEqual(
                    bool(coalesced_receive_queue(proc, "socket:[42]", 20)), accepted
                )
            tcp.write_text("header\n0: local remote 01 00000000:00000015 0 0 0 0 42\n")
            with self.assertRaisesRegex(AssertionError, "unexpected receive queue"):
                coalesced_receive_queue(proc, "socket:[42]", 20)
            tcp.write_text("header\n")
            self.assertIsNone(coalesced_receive_queue(proc, "socket:[42]", 20))

    def test_receive_gate_waits_for_delivery_and_resumes_on_error(self):
        peer = mock.Mock()
        receipt = {"inode": "socket:[42]", "queued": 5}

        for split, observations, success in (
            (0, [None, receipt], True),
            (0, [None, None], False),
            (1, [None, receipt], True),
            (1, [None, None], False),
        ):
            frames = [CoalescedFrame("get", "x", b"$-1\r\n")]
            if split:
                frames.append(CoalescedFrame("get", "y", b"$-1\r\n"))
                receipt = {"inode": "socket:[42]", "queued": 6}
                observations = [receipt if item else None for item in observations]
            batch = CoalescedBatch(frames, split)
            events = []
            replies = iter(observations)

            def wait(predicate, *args, events=events):
                result = predicate()
                if not result:
                    result = predicate()
                if not result:
                    events.append("wait-failed")
                    raise AssertionError("COALESCE full receive queue missing")
                return result

            def poll(
                proc, inode, expected, split=split, replies=replies, events=events
            ):
                self.assertEqual(
                    (proc, inode, expected),
                    (pathlib.Path("/proc/123"), "socket:[42]", 6 if split else 5),
                )
                result = next(replies)
                events.append("full" if result else "partial")
                return result

            def status(batch=batch, events=events):
                self.assertFalse(batch.release.is_set())
                events.append("status")
                return (
                    "State:\tR (running)\n"
                    if events.count("status") == 1
                    else "State:\tT (stopped)\n"
                )

            def peer_wait(event, label, batch=batch, events=events):
                self.assertIs(event, batch.sent)
                self.assertTrue(batch.release.is_set())
                events.append("sent")

            peer.wait.side_effect = peer_wait
            with (
                self.subTest(split=split, success=success),
                mock.patch(
                    "test_runtime_protocol.os.kill",
                    side_effect=lambda pid, sig, events=events: events.append(sig),
                ),
                mock.patch("pathlib.Path.read_text", side_effect=status),
                mock.patch("test_runtime_protocol.wait_until", side_effect=wait),
                mock.patch(
                    "test_runtime_protocol.coalesced_receive_queue", side_effect=poll
                ),
            ):
                if success:
                    self.assertEqual(
                        coalesced_release(
                            pathlib.Path("/proc/123"), "socket:[42]", batch, peer
                        ),
                        receipt,
                    )
                else:
                    with self.assertRaisesRegex(
                        AssertionError, "full receive queue missing"
                    ):
                        coalesced_release(
                            pathlib.Path("/proc/123"), "socket:[42]", batch, peer
                        )
                self.assertTrue(batch.release.is_set())
                self.assertEqual(
                    events,
                    [
                        signal.SIGSTOP,
                        "status",
                        "status",
                        "sent",
                        "partial",
                        "full" if success else "partial",
                        *([] if success else ["wait-failed"]),
                        signal.SIGCONT,
                    ],
                )

    def test_receive_gate_worker_exit_precedence(self):
        batch = CoalescedBatch([CoalescedFrame("get", "x", b"$-1\r\n")], 0)
        for gate_fails in (False, True):
            calls = []

            def kill(pid, sig, calls=calls):
                calls.append(sig)
                if sig == signal.SIGCONT:
                    raise ProcessLookupError()

            with (
                self.subTest(gate_fails=gate_fails),
                mock.patch("test_runtime_protocol.os.kill", side_effect=kill),
                mock.patch(
                    "pathlib.Path.read_text", return_value="State:\tT (stopped)\n"
                ),
                mock.patch(
                    "test_runtime_protocol.wait_until",
                    side_effect=[
                        True,
                        AssertionError("gate failed") if gate_fails else {"queued": 5},
                    ],
                ),
                self.assertRaisesRegex(
                    AssertionError, "gate failed" if gate_fails else "worker exited"
                ),
            ):
                coalesced_release(
                    pathlib.Path("/proc/123"), "socket:[42]", batch, mock.Mock()
                )
            self.assertEqual(calls, [signal.SIGSTOP, signal.SIGCONT])

    def test_teardown_reports_late_peer_failure_and_preserves_prior(self):
        nginx, peer = mock.Mock(), mock.Mock()
        peer.wait_closed.side_effect = AssertionError("late extra command")
        with self.assertRaisesRegex(AssertionError, "late extra command"):
            coalesced_teardown(nginx, peer)
        peer.stop.assert_called_once()
        peer.reset_mock()
        peer.stop.side_effect = RuntimeError("cleanup error")
        with self.assertRaisesRegex(ValueError, "earlier error"):
            try:
                raise ValueError("earlier error")
            finally:
                coalesced_teardown(nginx, peer)
        peer.wait_closed.assert_not_called()
        peer.stop.assert_called_once()

    def test_wait_closed_reports_handler_error_and_timeout(self):
        peer = CoalescedPeer(b"check", b"record", [])
        peer.server = mock.Mock()
        peer.thread = mock.Mock()
        with mock.patch("test_runtime_get.select.select", return_value=([], [], [])):
            self._check_wait_closed(peer)

    def _check_wait_closed(self, peer):
        peer.wait_closed()
        peer.connections.add(object())
        with self.assertRaisesRegex(AssertionError, "handler did not finish"):
            peer.wait_closed(timeout=0)
        peer.connections.clear()
        peer.error = AssertionError("unexpected COALESCE extra command")
        with self.assertRaisesRegex(AssertionError, "GET peer failed") as caught:
            peer.wait_closed()
        self.assertEqual(
            str(caught.exception.__cause__), "unexpected COALESCE extra command"
        )

    def test_wait_closed_counts_accepted_and_drains_backlog(self):
        class FakeServer:
            timeout = None

            def __init__(self, address, handler):
                self.request = object()

            def serve_forever(self):
                pass

            def shutdown(self):
                pass

            def handle_request(self):
                self.reconnect_accepted = self.verify_request(object(), None)

        peer = CoalescedPeer(b"check", b"record", [])
        with (
            mock.patch("test_runtime_get.socketserver.ThreadingTCPServer", FakeServer),
            mock.patch("test_runtime_get.threading.Thread"),
        ):
            peer.start()
        first = peer.server.request
        self.assertTrue(peer.server.verify_request(first, None))
        with (
            mock.patch("test_runtime_get.select.select", return_value=([], [], [])),
            self.assertRaisesRegex(AssertionError, "handler did not finish"),
        ):
            peer.wait_closed(timeout=0)
        self.assertEqual(peer.server.timeout, 0)
        peer.connections.remove(first)
        with (
            mock.patch(
                "test_runtime_get.select.select",
                side_effect=[([peer.server], [], []), ([], [], [])],
            ),
            self.assertRaisesRegex(AssertionError, "GET peer failed") as caught,
        ):
            peer.wait_closed()
        self.assertEqual(str(caught.exception.__cause__), "unexpected Redis reconnect")
        self.assertIs(peer.server.reconnect_accepted, False)

    def test_stop_closes_connections_admitted_during_shutdown(self):
        for closed in (False, True):
            with self.subTest(already_closed=closed):
                peer = CoalescedPeer(b"check", b"record", [])
                peer.server = mock.Mock()
                peer.thread = mock.Mock()
                peer.thread.is_alive.return_value = False
                connection = mock.Mock()
                if closed:
                    connection.shutdown.side_effect = OSError("already closed")
                peer.server.shutdown.side_effect = (
                    lambda peer=peer, connection=connection: peer.connections.add(
                        connection
                    )
                )

                def server_close(connection=connection):
                    connection.shutdown.assert_called_once_with(socket.SHUT_RDWR)

                peer.server.server_close.side_effect = server_close
                peer.stop()
                peer.server.shutdown.assert_called_once()
                peer.server.server_close.assert_called_once()
                peer.thread.join.assert_called_once_with(timeout=3)

    def test_setup_failure_releases_accepted_socket_and_surfaces_error(self):
        class FakeServer:
            def __init__(self, address, handler):
                self.handler = handler

            def serve_forever(self):
                pass

            def process_request_thread(self, request, address):
                try:
                    self.handler(request, address, self)
                except OSError:
                    self.handle_error(request, address)

        peer = CoalescedPeer(b"check", b"record", [])
        with (
            mock.patch("test_runtime_get.socketserver.ThreadingTCPServer", FakeServer),
            mock.patch("test_runtime_get.threading.Thread"),
        ):
            peer.start()
        request = mock.Mock()
        request.makefile.side_effect = OSError("setup failed")
        self.assertTrue(peer.server.verify_request(request, None))
        peer.server.process_request_thread(request, None)
        self.assertNotIn(request, peer.connections)
        with self.assertRaisesRegex(AssertionError, "GET peer failed") as caught:
            peer.check()
        self.assertEqual(str(caught.exception.__cause__), "setup failed")

    def test_boundary_controls_are_discovered(self):
        suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
        names = {case.id().rsplit(".", 1)[-1] for group in suite for case in group}
        self.assertTrue(
            {
                "test_timer_boundaries",
                "test_prefix_follows_callback",
                "test_response_deadline_and_close",
            }
            <= names
        )

    def test_coalesced_sanitizer_streams(self):
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / "output"
            error = pathlib.Path(directory) / "error"
            for path in (output, error):
                path.write_text("[warn] Redis check returned unexpected reply\n")
            coalesced_check_sanitizers(output, error)
            for path in (output, error):
                path.write_text("recoverable runtime error: injected\n")
                with self.assertRaisesRegex(AssertionError, "sanitizer log"):
                    coalesced_check_sanitizers(output, error)
                path.write_text("")

    def test_receive_gate_rejects_invalid_pid_without_signal(self):
        for pid in ("0", "1", "-1", "2147483648"):
            with (
                self.subTest(pid=pid),
                mock.patch("test_runtime_protocol.os.kill") as kill,
                self.assertRaisesRegex(AssertionError, "invalid owned worker PID"),
            ):
                coalesced_release(
                    pathlib.Path("/proc") / pid, "socket:[42]", None, None
                )
            kill.assert_not_called()

    def test_peer_requires_each_ack_and_exact_vectors(self):
        scripts_ = (b"check", b"record")
        for missing in ("release", "suffix", "suffix_permit", "ack", None):
            batch = CoalescedBatch(
                [
                    CoalescedFrame("script", "0", b"$1\r\nx\r\n"),
                    CoalescedFrame("script", "1", b"$1\r\ny\r\n"),
                ],
                1,
            )
            peer = CoalescedPeer(*scripts_, [batch], ack_timeout=0.001)
            for name in ("release", "suffix", "suffix_permit", "ack"):
                if name != missing:
                    getattr(batch, name).set()
            stream = io.BytesIO()
            with mock.patch(
                "test_runtime_protocol.read_command",
                side_effect=[[b"SCRIPT", b"LOAD", s] for s in scripts_],
            ):
                if missing:
                    label = {
                        "ack": "settlement",
                        "suffix": "prefix-consumed",
                        "suffix_permit": "suffix-write permission",
                    }.get(missing, missing)
                    with self.assertRaisesRegex(
                        AssertionError, f"missing COALESCE {label} acknowledgement"
                    ):
                        peer.serve(stream)
                else:
                    peer.serve(stream)
                    self.assertTrue(batch.queued.is_set())
                    self.assertTrue(batch.sent.is_set())
                    self.assertTrue(batch.suffix_ready.is_set())
                    self.assertTrue(batch.suffix_sent.is_set())
            wire = b"".join(frame.wire for frame in batch.frames)
            cut = len(wire) - len(batch.frames[-1].wire) + batch.split
            self.assertEqual(
                stream.getvalue(),
                b""
                if missing == "release"
                else wire[:cut]
                if missing in ("suffix", "suffix_permit")
                else wire,
            )
        for malformed, error, message in (
            (b"*10\r\n", ValueError, "malformed RESP command array"),
            (
                b"*3\r\n$6\r\nSCRIPT\r\n$4\r\nLOAD\r\n$5\r\ncut",
                ValueError,
                "truncated RESP command",
            ),
            (
                command(b"SCRIPT", b"LOAD", b"wrong"),
                AssertionError,
                "wrong COALESCE exact vector/FIFO",
            ),
        ):
            batch = CoalescedBatch([CoalescedFrame("script", "0", b"+OK\r\n")])
            peer = CoalescedPeer(*scripts_, [batch], ack_timeout=0.001)
            with (
                self.subTest(malformed=malformed),
                self.assertRaisesRegex(error, message),
            ):
                peer.serve(io.BytesIO(malformed))
        batch = CoalescedBatch([CoalescedFrame("record", "x", b"+OK\r\n")])
        with self.assertRaisesRegex(ValueError, "truncated record"):
            CoalescedPeer(*scripts_, [batch]).serve(io.BytesIO(b"*10\r\n$5\r\ncut"))


class TruncateEofControls(unittest.TestCase):
    def test_reuse_shutdown_rejects_late_old_callback(self):
        old = row("callback", gen=1, slot=1, kind=0)
        new = row("callback", gen=2, slot=1, kind=1, payload=b"a" * 40)
        completion = "EA_DEADLINE complete id=1 queued=1 due=100 now=2 null=0\n"
        captured = old + new + completion
        protocol.truncate_reuse_shutdown(captured, captured)
        for late in (old, completion):
            with self.subTest(late=late), self.assertRaises(AssertionError):
                protocol.truncate_reuse_shutdown(captured + late, captured)

    def test_warm_fd_baseline_retries_transient_closed_socket(self):
        class BaselineReached(Exception):
            pass

        stable = {"4": "socket:[redis]", "6": "socket:[listener]"}
        transient = {**stable, "3": "socket:[closed-http]"}
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            worker = pathlib.Path("/proc/1357")
            children = pathlib.Path("/proc/2468/task/2468/children")
            peer = mock.Mock(port=12345, history=[[], []])
            nginx = mock.Mock()
            nginx.process.pid = 2468
            original_read = pathlib.Path.read_text

            def read_text(path, *args, **kwargs):
                if path == children:
                    return "1357\n"
                return original_read(path, *args, **kwargs)

            with (
                mock.patch.object(protocol, "scripts", return_value=(b"a", b"b")),
                mock.patch.object(protocol, "TruncatePeer", return_value=peer),
                mock.patch.object(protocol, "Nginx", return_value=nginx),
                mock.patch.object(protocol, "fetch"),
                mock.patch.object(
                    protocol,
                    "worker_fds",
                    side_effect=[transient, stable, stable, stable],
                ) as snapshots,
                mock.patch.object(
                    protocol, "deadline_redis_socket", side_effect=BaselineReached
                ) as reached,
                mock.patch.object(
                    pathlib.Path, "read_text", autospec=True, side_effect=read_text
                ),
                self.assertRaises(BaselineReached),
            ):
                protocol.test_truncate_eof(
                    root / "nginx", root / "module.so", root, 18080, "script-1", 1
                )
            self.assertEqual(snapshots.call_count, 4)
            reached.assert_called_once_with(worker, peer.port)

    def test_reuse_new_commands_require_callback_results_and_fifo_settlement(self):
        old = row("callback", gen=1, slot=1, kind=0)
        queue = lambda identity: f"EA_DEADLINE queue id={identity} queued=10 due=100\n"
        complete = lambda identity: (
            f"EA_DEADLINE complete id={identity} queued=10 due=100 now=20 null=0\n"
        )
        script_one = row("callback", gen=2, slot=1, kind=1, payload=b"a" * 40)
        script_two = row("callback", gen=2, slot=2, kind=1, payload=b"b" * 40)
        get = (
            "EA_GET park id=5\nEA_COALESCE get id=5 kind=4 failures=0\n"
            "EA_GET callback id=5\nEA_GET release id=5\nEA_GET resume id=5\n"
        )
        record = "EA_COALESCE record id=1 kind=2 failures=0\n" + record_row(
            "callback",
            gen=2,
            id=1,
            queued=1,
            called=1,
            nulls=0,
            type=2,
            elements=4,
            armed=0,
        )
        suffix = (
            queue(1)
            + complete(1)
            + script_one
            + queue(2)
            + complete(2)
            + script_two
            + queue(3)
            + complete(3)
            + get
            + queue(4)
            + complete(4)
            + record
        )
        protocol.truncate_reuse_commands(old + suffix, old)
        altered = (
            suffix.replace(script_two, script_two.replace("kind=1", "kind=0")),
            suffix.replace("get id=5 kind=4 failures=0", "get id=5 kind=0 failures=1"),
            suffix.replace(
                "record id=1 kind=2 failures=0", "record id=1 kind=1 failures=0"
            ),
            suffix.replace("type=2 elements=4", "type=1 elements=4"),
            suffix + script_one,
            suffix.replace(complete(4), ""),
            suffix.replace(queue(4), ""),
            suffix.replace(complete(4), complete(4) + complete(4)),
            suffix.replace(complete(3), complete(3).replace("null=0", "null=1")),
            suffix.replace(complete(4), complete(4).replace("due=100", "due=101")),
            suffix.replace(
                queue(3) + complete(3) + get + queue(4) + complete(4),
                queue(3) + queue(4) + complete(4) + complete(3) + get,
            ),
        )
        for index, variant in enumerate(altered):
            with self.subTest(index=index), self.assertRaises(AssertionError):
                protocol.truncate_reuse_commands(old + variant, old)

    def test_reset_matrix_kind_dispatch_rejects_empty_selection(self):
        for kind, expected in (("get-bulk", 0), ("get-nil", 3)):
            stderr = io.StringIO()
            with (
                self.subTest(kind=kind),
                mock.patch.object(
                    sys,
                    "argv",
                    [
                        "protocol",
                        "--nginx-binary",
                        "/binary",
                        "--module",
                        "/module",
                        "--root",
                        "/case",
                        "--family",
                        "truncate",
                        "--case",
                        "rst-matrix",
                        "--kind",
                        kind,
                    ],
                ),
                mock.patch.object(protocol, "test_truncate_eof") as fixture,
                contextlib.redirect_stderr(stderr),
            ):
                if expected:
                    protocol_main()
                    self.assertEqual(fixture.call_count, expected)
                else:
                    with self.assertRaises(SystemExit) as stopped:
                        protocol_main()
                    self.assertEqual(stopped.exception.code, 2)
                    self.assertIn(
                        "RESET matrix kind has no selected cases", stderr.getvalue()
                    )
                    fixture.assert_not_called()

    def test_reset_cases_cover_each_complete_boundary_and_prefix(self):
        frames = dict(truncate_frames())
        self.assertEqual(len(reset_cases()), 12)
        self.assertEqual(len(set(reset_cases())), 12)
        for kind, split in reset_cases():
            with self.subTest(kind=kind, split=split):
                self.assertIn(split, (0, 1, len(frames[kind])))

    def test_script_two_baseline_requires_slot_one_callback_and_reader(self):
        check, _ = scripts(
            pathlib.Path(__file__).resolve().parents[2]
            / "src/ngx_http_error_abuse_module.c"
        )
        digest_bytes = digest(check)
        frame = b"$40\r\n" + digest_bytes + b"\r\n"
        callback = row(
            "callback",
            slot=1,
            called=1,
            outstanding=1,
            timer=1,
            kind=1,
            payload=digest_bytes,
        )
        post = row(
            "post",
            slot=1,
            called=1,
            outstanding=1,
            timer=1,
            kind=1,
            payload=digest_bytes,
        )
        reader = reader_row(
            "read", length=len(frame), pos=len(frame), bytes=frame[-32:].hex()
        )
        valid = callback + post + reader
        self.assertEqual(
            protocol.truncate_script_two_baseline(valid, check), states(reader)[0]
        )
        for label, altered in (
            ("callback absent", post + reader),
            (
                "wrong callback source",
                callback.replace("slot=1", "slot=2") + post + reader,
            ),
            (
                "callback not successful",
                callback.replace("kind=1", "kind=0") + post + reader,
            ),
            ("post absent", callback + reader),
            ("reader absent", callback + post),
            ("reader incomplete", callback + post + reader.replace("pos=47", "pos=46")),
        ):
            with self.subTest(label=label):
                self.assertIsNone(
                    protocol.truncate_script_two_baseline(altered, check), label
                )

    def test_matrix_has_empty_and_every_internal_position(self):
        frames = truncate_frames()
        self.assertEqual(len(frames), 13)
        self.assertEqual(len({name for name, _ in frames}), len(frames))
        self.assertEqual(sum(len(wire) for _, wire in frames), 500)
        for name, wire in frames:
            with self.subTest(name=name):
                self.assertGreater(len(wire), 1)

    def test_consumed_prefix_rejects_all_reader_drift(self):
        base = {"length": 94, "pos": 94, "bytes": ""}
        for kind, wire in truncate_frames():
            for split in range(1, len(wire)):
                with self.subTest(kind=kind, split=split):
                    pos, task = coalesced_position(wire, split)
                    get = int(kind.startswith("get-"))
                    valid = reader_row(
                        "read",
                        length=94 + split,
                        pos=94 + pos,
                        task=task,
                        pending=1,
                        tokens=get,
                        parked=get,
                        timer=1,
                        bytes=wire[:split][-32:].hex(),
                    )
                    self.assertIsNotNone(
                        truncate_prefix(valid, base, wire, split, kind)
                    )
                    for field, altered in (
                        ("length", valid.replace(f"len={94 + split}", "len=1")),
                        ("position", valid.replace(f"pos={94 + pos}", "pos=1")),
                        ("task", valid.replace(f"task={task}", f"task={task + 1}")),
                        ("pending", valid.replace("pending=1", "pending=0")),
                        ("tokens", valid.replace(f"tokens={get}", f"tokens={1 - get}")),
                        ("parked", valid.replace(f"parked={get}", f"parked={1 - get}")),
                        ("timer", valid.replace("timer=1", "timer=0")),
                        ("bytes", valid.replace("bytes=", "bytes=ff")),
                    ):
                        with self.subTest(field=field):
                            self.assertIsNone(
                                truncate_prefix(altered, base, wire, split, kind)
                            )
                    self.assertIsNone(truncate_prefix(valid, base, wire, 0, kind))

    def test_reset_complete_requires_callback_and_reader(self):
        wire = dict(truncate_frames())["script-1"]
        callback = row("callback", slot=1, kind=1)
        reader = reader_row(
            "read", length=len(wire), pos=len(wire), bytes=wire[-32:].hex()
        )
        base = {"length": 0, "pos": 0, "bytes": ""}
        self.assertEqual(
            truncate_complete(callback + reader, base, wire, "script-1"),
            states(reader)[0],
        )
        for altered in (
            reader,
            callback,
            callback.replace("kind=1", "kind=0") + reader,
            callback + reader.replace(f"pos={len(wire)}", "pos=1"),
        ):
            with self.subTest(altered=altered):
                self.assertIsNone(truncate_complete(altered, base, wire, "script-1"))

    def test_old_generation_callback_fd_reference_and_timer_controls(self):
        callback = row("callback", slot=1, kind=0, called=1, outstanding=1) + row(
            "callback", slot=2, kind=0, called=2, outstanding=0
        )
        completions = (
            "EA_DEADLINE complete id=1 queued=1 due=1001 now=5 null=1\n"
            "EA_DEADLINE complete id=2 queued=1 due=1001 now=5 null=1\n"
        )
        queues = (
            "EA_DEADLINE queue id=1 queued=1 due=1001\n"
            "EA_DEADLINE queue id=2 queued=1 due=1001\n"
        )
        cleanup = row(
            "cleanup",
            ready=0,
            connected=0,
            timer=0,
            outstanding=2,
            reconnect=0,
            cleanup=1,
        )
        drained = row(
            "drained",
            ready=0,
            connected=0,
            timer=0,
            outstanding=0,
            reconnect=1,
            cleanup=1,
        )
        log = (
            queues
            + callback
            + completions
            + cleanup
            + "EA_BREAK disconnect status=-1 error=3 text=Server closed the connection\n"
            + "event timer add: 0: 1000:2000\n"
            + "EA_SCRIPT settled tokens=0 parked=0\n"
            + drained
        )
        before = {"0": "/dev/null", "5": "socket:[old]"}
        after = {"0": "/dev/null"}
        self.assertEqual(
            truncate_settlement(log, "script-1", "socket:[old]", before, after, 1)[
                "callbacks"
            ],
            [("script", "1", 0, 0), ("script", "2", 0, 0)],
        )
        variants = (
            (log.replace("error=3", "error=1"), before, after, "RST is not EOF"),
            (log.replace("error=3", "error=6"), before, after, "timeout is not EOF"),
            (
                log.replace("Server closed the connection", "Broken pipe"),
                before,
                after,
                "EOF text",
            ),
            (
                log.replace("EA_BREAK disconnect", "EA_BREAK absent"),
                before,
                after,
                "cause missing",
            ),
            (log + row("callback", slot=2, kind=0), before, after, "FIFO"),
            (log.replace("null=1", "null=0", 1), before, after, "completion"),
            (log.replace("queue id=2", "queue id=1"), before, after, "queue identity"),
            (
                log.replace("due=1001 now=5", "due=1002 now=5", 1),
                before,
                after,
                "completion due",
            ),
            (log.replace("now=5", "now=1001", 1), before, after, "late completion"),
            (
                log + "EA_DEADLINE expiry owner=1 due=1001 now=1001\n",
                before,
                after,
                "timeout",
            ),
            (log.replace("connected=0", "connected=1", 1), before, after, "cleanup"),
            (
                log.replace(cleanup, cleanup.replace("timer=0", "timer=1")),
                before,
                after,
                "cleanup timer",
            ),
            (log.replace("tokens=0", "tokens=1"), before, after, "reference"),
            (log.replace("parked=0", "parked=1"), before, after, "reference"),
            (log.replace("reconnect=1", "reconnect=0"), before, after, "reconnect"),
            (
                log.replace("event timer add: 0: 1000:2000\n", ""),
                before,
                after,
                "timer add",
            ),
            (log + "event timer del: 0: 2000\n", before, after, "timer fired"),
            (log, before, {**after, "5": "socket:[old]"}, "fd"),
            (log, before, {**after, "6": "socket:[new]"}, "fd"),
        )
        for altered, old, new, label in variants:
            with self.subTest(label=label), self.assertRaises(AssertionError):
                truncate_settlement(altered, "script-1", "socket:[old]", old, new, 1)

        reset = log.replace("error=3", "error=1").replace(
            "Server closed the connection", "Connection reset by peer"
        )
        truncate_settlement(reset, "script-1", "socket:[old]", before, after, 1, "rst")
        for altered in (
            log,
            reset.replace("error=1", "error=6"),
            reset.replace("Connection reset by peer", "Broken pipe"),
            reset + "EA_BREAK disconnect status=-1 error=1 text=duplicate\n",
        ):
            with (
                self.subTest(reset=altered),
                self.assertRaisesRegex(AssertionError, "disconnect cause"),
            ):
                truncate_settlement(
                    altered, "script-1", "socket:[old]", before, after, 1, "rst"
                )

        saved = truncate_settlement(log, "script-1", "socket:[old]", before, after, 1)
        shutdown = log + "event timer del: 0: 2000\n"
        truncate_shutdown(shutdown, saved)
        for altered in (
            log,
            shutdown + row("callback", slot=2, kind=0),
            shutdown + completions,
            shutdown + row("previous", gen=1),
            shutdown.replace("event timer del: 0: 2000", "event timer del: 0: 2001"),
            shutdown + "event timer del: 0: 2000\n",
        ):
            with self.subTest(shutdown=altered), self.assertRaises(AssertionError):
                truncate_shutdown(altered, saved)


if __name__ == "__main__":
    unittest.main()
