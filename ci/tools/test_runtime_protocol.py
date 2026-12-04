#!/usr/bin/env python3
"""Live initial SCRIPT and record protocol controls.

Only the existing GET helpers decode commands and witness request ownership.
SCRIPT replies are released one at a time after the previous live callback is
acknowledged. Error cases close the peer only after the post-branch witness,
settling the remaining callbacks via hiredis's actual NULL-failure drain.
Record commands use a separate bounded ten-element decoder and hold their
callbacks until the counted HTTP response has completed. Build the coalesced
fixture with TEST_GET_TRACE=1 ci/tools/ci-build.sh nginx (version) debug.
"""

import argparse
import dataclasses
import io
import itertools
import json
import math
import os
import pathlib
import re
import select
import signal
import socket
import struct
import sys
import threading
import time
import unittest
from unittest import mock

from test_runtime import Nginx, fetch, http_call
from test_runtime_get import (
    TIMEOUT,
    GetPeer,
    Reply,
    assert_completion,
    assert_one_completion,
    block_key,
    digest,
    events,
    read_command,
    scripts,
    states,
    wait_until,
    worker_fds,
)

ERROR = b"-ERR script fixture\r\n"
FIELDS = (
    "gen",
    "slot",
    "queued",
    "called",
    "outstanding",
    "ready",
    "connected",
    "timer",
    "disconnecting",
    "reconnect",
    "cleanup",
    "kind",
    "length",
)
SCRIPT_STATE = re.compile(
    r"EA_SCRIPT state=(\w+) "
    + " ".join(rf"{name}=(\d+)" for name in FIELDS)
    + r" bytes=([0-9a-f]*)"
)


def script_states(log: str) -> list[dict]:
    return [
        {
            "where": m[1],
            **dict(zip(FIELDS, map(int, m.groups()[1:-1]), strict=True)),
            "bytes": m.groups()[-1],
        }
        for m in SCRIPT_STATE.finditer(log)
    ]


def assert_ledger(log: str, expected: list[tuple[int, int, bytes]]) -> None:
    rows = script_states(log)
    queues = [r for r in rows if r["where"] == "queue"]
    if [(r["slot"], r["queued"], r["called"], r["outstanding"]) for r in queues] != [
        (1, 1, 0, 1),
        (2, 2, 0, 2),
    ]:
        raise AssertionError("SCRIPT exact queue identity/order/count")
    callbacks = [r for r in rows if r["where"] == "callback"]
    if [
        (r["slot"], r["kind"], bytes.fromhex(r["bytes"])) for r in callbacks
    ] != expected:
        raise AssertionError("SCRIPT unique FIFO callbacks/reply values")
    if [r["length"] for r in callbacks] != [len(e[2]) for e in expected]:
        raise AssertionError("SCRIPT exact callback reply length")
    if [(r["called"], r["outstanding"]) for r in callbacks] != [(1, 1), (2, 0)]:
        raise AssertionError("SCRIPT callback outstanding count")
    if re.findall(r"EA_SCRIPT callback_gen=(\d+)", log) != ["1", "1"]:
        raise AssertionError("SCRIPT callback token generation")
    if any(r["gen"] != 1 for r in rows if r["where"] != "previous"):
        raise AssertionError("SCRIPT connection generation")
    posts = [r for r in rows if r["where"] == "post"]
    if [(r["slot"], r["kind"], bytes.fromhex(r["bytes"])) for r in posts] != [
        e for e in expected if e[1] != 0
    ]:
        raise AssertionError("SCRIPT post callback identity/order")
    if any(
        not 0 <= r["called"] <= r["queued"] <= 2
        or r["outstanding"] != r["queued"] - r["called"]
        for r in rows
    ):
        raise AssertionError("SCRIPT stale snapshot count")
    previous = [r for r in rows if r["where"] == "previous"]
    if len(previous) != 1 or previous[0]["outstanding"] != 0:
        raise AssertionError("SCRIPT stale previous generation")


def assert_error_post(log: str, slot: int) -> dict:
    rows = [r for r in script_states(log) if r["where"] == "post" and r["slot"] == slot]
    if len(rows) != 1 or rows[0]["kind"] != 6:
        raise AssertionError("missing SCRIPT error post-branch witness")
    row = rows[0]
    if row["ready"] != 0:
        raise AssertionError("SCRIPT error callback left ready")
    if row["disconnecting"] != 1:
        raise AssertionError("SCRIPT error callback did not enter disconnect")
    return row


def assert_resources(row: dict, connected: bool) -> None:
    if any(row[k] for k in ("outstanding", "timer")):
        raise AssertionError("SCRIPT stale outstanding/command timer")
    if row["connected"] != int(connected) or row["cleanup"] != int(not connected):
        raise AssertionError("SCRIPT adapter cleanup/connection count")


def assert_fds(actual: dict | None, expected: dict) -> None:
    if actual != expected:
        raise AssertionError("SCRIPT worker fd drift")


@dataclasses.dataclass(frozen=True)
class ErrorContext:
    begun: float
    offset: int
    identity: str
    scripts: tuple[bytes, bytes]
    disconnected_fds: tuple[tuple[str, str], ...]
    slot: int
    worker: str


@dataclasses.dataclass(frozen=True)
class ErrorSnapshot:
    context: ErrorContext
    log: str
    output: str
    access: tuple[str, ...]
    response: bytes
    sessions: int
    vectors: tuple[tuple[bytes, ...], ...]
    peer_error: str | None
    fds: tuple[tuple[str, str], ...] | None
    captured_at: float


def capture_error_snapshot(context, read_live, clock=time.monotonic):
    """Freeze every live witness before checking the original capture deadline."""
    live = read_live()
    snapshot = ErrorSnapshot(
        context=context,
        log=live["log"],
        output=live["output"],
        access=tuple(live["access"]),
        response=bytes(live["response"]),
        sessions=live["sessions"],
        vectors=tuple(
            tuple(bytes(value) for value in vector) for vector in live["vectors"]
        ),
        peer_error=live["peer_error"],
        fds=None if live["fds"] is None else tuple(sorted(live["fds"].items())),
        captured_at=clock(),
    )
    if snapshot.captured_at >= context.begun + TIMEOUT:
        raise AssertionError("SCRIPT failure cleanup waited for command timeout")
    return snapshot


def error_snapshot_evidence(snapshot):
    """Validate only frozen old-generation data, even if validation runs late."""
    context = snapshot.context
    check, record = context.scripts
    expected = (
        [(1, 6, ERROR[1:-2]), (2, 0, b"")]
        if context.slot == 1
        else [(1, 1, digest(check)), (2, 6, ERROR[1:-2])]
    )
    assert_error_post(snapshot.log, context.slot)
    assert_ledger(snapshot.log, expected)
    rows = script_states(snapshot.log)
    if rows[-1]["where"] != "drained":
        raise AssertionError("SCRIPT error snapshot missing final drain")
    final = rows[-1]
    assert_resources(final, False)
    if final["ready"] != 0 or final["reconnect"] != 1:
        raise AssertionError("SCRIPT error snapshot lost scheduled reconnect")
    delays = re.findall(
        r"error_abuse test reconnect delay=(\d+) next=(\d+)", snapshot.log
    )
    if len(delays) != 1 or int(delays[0][1]) != 30000:
        raise AssertionError("SCRIPT missing capped reconnect delay witness")
    delay = int(delays[0][0])
    if delay <= TIMEOUT * 1000:
        raise AssertionError("SCRIPT reconnect delay overlaps error-capture window")
    if re.findall(r"EA_SCRIPT settled tokens=(\d+) parked=(\d+)", snapshot.log) != [
        ("0", "0")
    ]:
        raise AssertionError("SCRIPT failure left GET token/park reference")
    if re.findall(r"EA_SCRIPT get_kind=(\d+)", snapshot.log) != ["0"]:
        raise AssertionError("SCRIPT sentinel missing NULL failure callback")
    assert_completion(snapshot.log[context.offset :])
    if (
        snapshot.response.split(b" ", 2)[1:2] != [b"200"]
        or snapshot.response.count(b"HTTP/1.") != 1
    ):
        raise AssertionError("SCRIPT GET exactly-once HTTP 200")
    assert_one_completion(list(snapshot.access), context.identity, "200")
    if snapshot.fds != context.disconnected_fds:
        raise AssertionError("SCRIPT worker fd drift")
    expected_vectors = (
        (b"SCRIPT", b"LOAD", check),
        (b"SCRIPT", b"LOAD", record),
        (b"EVALSHA", digest(check), b"1", block_key(context.identity)),
    )
    if snapshot.sessions != 1 or snapshot.vectors != expected_vectors:
        raise AssertionError("SCRIPT unexpected session/command history")
    if snapshot.peer_error is not None:
        raise AssertionError("SCRIPT captured peer failure: " + snapshot.peer_error)
    clean_logs(snapshot.log + snapshot.output, True)
    return {
        "sessions": snapshot.sessions,
        "worker": context.worker,
        "vectors_hex": [[v.hex() for v in vector] for vector in snapshot.vectors],
        "scripts_sha1": [digest(script).decode() for script in context.scripts],
        "script_states": rows,
        "get_states": states(snapshot.log),
        "get_cases": [
            {
                "identity": context.identity,
                "events": events(snapshot.log[context.offset :]),
                "response_hex": snapshot.response.hex(),
            }
        ],
        "fd_disconnected": dict(context.disconnected_fds),
        "elapsed": snapshot.captured_at - context.begun,
        "capture_monotonic": snapshot.captured_at,
        "capture_deadline_monotonic": context.begun + TIMEOUT,
        "reconnect_delay_ms": delay,
        "captured_access": list(snapshot.access),
        "captured_output": snapshot.output,
        "captured_log": snapshot.log,
        "captured_peer_error": snapshot.peer_error,
        "captured_fds": dict(snapshot.fds),
    }


class ScriptPeer(GetPeer):
    """One exact session with runner-acknowledged SCRIPT callback boundaries."""

    def __init__(
        self, check: bytes, record: bytes, case: str, ack_timeout: float = 2.0
    ):
        super().__init__(check, record, ack_timeout)
        self.case = case
        self.queued = threading.Event()
        self.send = [threading.Event(), threading.Event()]
        self.sent = [threading.Event(), threading.Event()]
        self.ack = [threading.Event(), threading.Event()]
        self.suffix = threading.Event()
        self.close = threading.Event()

    def gate(self, event: threading.Event, label: str) -> None:
        if not event.wait(self.ack_timeout):
            raise AssertionError(f"missing {label}")

    def script_vector(self, command: list[bytes] | None, slot: int) -> None:
        if command != [b"SCRIPT", b"LOAD", self.expected_scripts[slot]]:
            raise AssertionError("wrong SCRIPT vector/order/script")

    def get_vector(self, command: list[bytes] | None, reply: Reply) -> None:
        if command != [
            b"EVALSHA",
            digest(self.expected_scripts[0]),
            b"1",
            block_key(reply.identity),
        ]:
            raise AssertionError("wrong SCRIPT sentinel SHA/key/vector")

    def serve(self, stream) -> None:
        for slot in range(2):
            command = read_command(stream)
            self.script_vector(command, slot)
            self.history.append(command)
        self.notify(self.queued)
        reply = self.current
        if reply is None:
            raise AssertionError("missing prepared SCRIPT sentinel")
        command = read_command(stream)
        self.get_vector(command, reply)
        self.history.append(command)
        self.notify(reply.received)
        for slot, script in enumerate(self.expected_scripts):
            self.gate(self.send[slot], "SCRIPT release")
            if self.stopping.is_set():
                return
            is_error = (
                self.case in ("error-check", "error-split")
                and slot == 0
                or self.case == "error-record"
                and slot == 1
            )
            wire = ERROR if is_error else b"$40\r\n" + digest(script) + b"\r\n"
            if not is_error and len(wire) != 47:
                raise AssertionError("SCRIPT frozen whole frame length changed")
            if self.case == "error-split" and is_error:
                stream.write(wire[:-1])
                stream.flush()
                self.notify(self.sent[slot])
                self.gate(self.suffix, "error-prefix-consumed acknowledgement")
                if self.stopping.is_set():
                    return
                wire = wire[-1:]
            stream.write(wire)
            stream.flush()
            self.notify(self.sent[slot])
            self.gate(self.ack[slot], "SCRIPT callback acknowledgement")
            if is_error:
                self.gate(self.close, "SCRIPT disconnect acknowledgement")
                return
        stream.write(reply.wire)
        stream.flush()
        self.notify(reply.finished)
        super().serve(stream)

    def stop(self) -> None:
        self.stopping.set()
        for event in (*self.send, *self.ack, self.suffix, self.close):
            event.set()
        super().stop()


RECORD_FIELDS = (
    "gen",
    "id",
    "queued",
    "called",
    "outstanding",
    "nulls",
    "local",
    "type",
    "elements",
    "armed",
    "bans",
    "delta",
    "ready",
    "connected",
    "timer",
)
RECORD_STATE = re.compile(
    r"EA_RECORD state=(\w+) "
    + " ".join(
        rf"{name}=(-?\d+)" if name == "armed" else rf"{name}=(\d+)"
        for name in RECORD_FIELDS
    )
)


def record_states(log: str) -> list[dict]:
    return [
        {
            "where": match[1],
            **dict(zip(RECORD_FIELDS, map(int, match.groups()[1:]), strict=True)),
        }
        for match in RECORD_STATE.finditer(log)
    ]


def read_record_command(stream: io.BufferedIOBase) -> list[bytes] | None:
    """Decode exactly one bounded ten-element record EVALSHA command."""
    line = stream.readline(32)
    if not line:
        return None
    if line != b"*10\r\n":
        raise ValueError("malformed record RESP command array")
    command = []
    total = 0
    for _ in range(10):
        line = stream.readline(32)
        if not re.fullmatch(rb"\$(0|[1-9][0-9]{0,3})\r\n", line):
            raise ValueError("malformed record RESP command length")
        length = int(line[1:-2])
        total += length
        if length > 4096 or total > 16384:
            raise ValueError("record RESP command element too large")
        value = stream.read(length)
        if len(value) != length or stream.read(2) != b"\r\n":
            raise ValueError("truncated record RESP command")
        command.append(value)
    return command


def record_keys(identity: str) -> tuple[bytes, bytes]:
    block = block_key(identity)
    return block.rsplit(b":", 1)[0] + b":events", block


def integer_reply(*values: int) -> bytes:
    return f"*{len(values)}\r\n".encode() + b"".join(
        f":{value}\r\n".encode() for value in values
    )


@dataclasses.dataclass
class RecordReply:
    identity: str
    wire: bytes | None
    local: int
    delta: int
    elements: int
    request_id: str = ""
    split: int = 0
    after_idle: bool = False
    suffix: threading.Event = dataclasses.field(default_factory=threading.Event)
    armed: int = -1
    reply_type: int = 2
    reload: bool = False
    unexpected: bool = False
    received: threading.Event = dataclasses.field(default_factory=threading.Event)
    release: threading.Event = dataclasses.field(default_factory=threading.Event)
    sent: threading.Event = dataclasses.field(default_factory=threading.Event)
    reloaded: threading.Event = dataclasses.field(default_factory=threading.Event)
    finished: threading.Event = dataclasses.field(default_factory=threading.Event)


class RecordPeer(GetPeer):
    """One connection with strict record vectors and held callbacks."""

    def __init__(
        self, check: bytes, record: bytes, threshold: int, ack_timeout: float = 2.0
    ):
        super().__init__(check, record, ack_timeout)
        self.threshold = threshold
        self.primed = threading.Event()
        self.record_vectors: list[list[bytes]] = []
        self.nonce_prefix: bytes | None = None

    def record_vector(self, command: list[bytes] | None, reply: RecordReply) -> None:
        event_key, blocked_key = record_keys(reply.identity)
        if command is None or len(command) != 10:
            raise AssertionError("wrong RECORD vector arity")
        expected = [
            b"EVALSHA",
            digest(self.expected_scripts[1]),
            b"2",
            event_key,
            blocked_key,
            b"60000",
            str(self.threshold).encode(),
            b"60000",
            b"120000",
        ]
        if command[:9] != expected:
            raise AssertionError("wrong RECORD SHA/keys/units/vector")
        match = re.fullmatch(rb"([0-9]+):([1-9][0-9]*)", command[9])
        if match is None:
            raise AssertionError("wrong RECORD nonce format")
        if self.nonce_prefix is None:
            self.nonce_prefix = match[1]
        if match[1] != self.nonce_prefix:
            raise AssertionError("RECORD nonce worker prefix changed")
        if int(match[2]) != len(self.record_vectors) + 1:
            raise AssertionError("RECORD nonce unique ordered sequence")
        tag = b"{get:" + blocked_key.split(b"{get:", 1)[1].split(b"}", 1)[0] + b"}"
        if tag not in event_key or tag not in blocked_key:
            raise AssertionError("RECORD keys do not share exact hash tag")

    def serve(self, stream) -> None:
        for script in self.expected_scripts:
            command = read_command(stream)
            if command != [b"SCRIPT", b"LOAD", script]:
                raise AssertionError("wrong RECORD initial SCRIPT vector")
            self.history.append(command)
            stream.write(b"$40\r\n" + digest(script) + b"\r\n")
            stream.flush()
        self.notify(self.primed)

        while not self.stopping.is_set():
            command = read_record_command(stream)
            if command is None:
                if not self.stopping.is_set():
                    raise AssertionError("unexpected RECORD Redis EOF")
                return
            with self.condition:
                reply = self.current
            if not isinstance(reply, RecordReply) or reply.finished.is_set():
                raise AssertionError("unexpected RECORD without prepared reply")
            self.record_vector(command, reply)
            self.record_vectors.append(command)
            self.history.append(command)
            self.notify(reply.received)
            if not reply.release.wait(self.ack_timeout):
                raise AssertionError("missing RECORD callback release")
            if self.stopping.is_set():
                return
            if reply.wire is None:
                self.notify(reply.sent)
                self.notify(reply.finished)
                return
            if reply.split:
                record_reader_position(reply.wire, reply.split)
                stream.write(reply.wire[: reply.split])
                stream.flush()
                self.notify(reply.sent)
                if not reply.suffix.wait(self.ack_timeout):
                    raise AssertionError(
                        "missing RECORD prefix-consumed acknowledgement"
                    )
                if self.stopping.is_set():
                    return
                stream.write(reply.wire[reply.split :])
            else:
                stream.write(reply.wire)
            stream.flush()
            self.notify(reply.sent)
            if reply.reload:
                command = read_command(stream)
                expected = [b"SCRIPT", b"LOAD", self.expected_scripts[1]]
                if command != expected:
                    raise AssertionError("NOSCRIPT loaded other than record script")
                self.history.append(command)
                stream.write(b"$40\r\n" + digest(self.expected_scripts[1]) + b"\r\n")
                stream.flush()
                self.notify(reply.reloaded)
            self.notify(reply.finished)

    def stop(self) -> None:
        self.stopping.set()
        if isinstance(self.current, RecordReply):
            self.current.suffix.set()
        super().stop()


def record_reader_position(wire: bytes, split: int) -> tuple[int, int]:
    """Pinned hiredis integer-array decoder: type byte, then CRLF line.

    Do not derive consumed position from the observed reader. At an incomplete
    line hiredis has consumed its type byte, and leaves the line unconsumed.
    The array header uses task 0; integer children use task 1.
    """
    if not 0 < split < len(wire) or not re.fullmatch(
        rb"\*[234]\r\n(?::[0-9]+\r\n){2,4}", wire
    ):
        raise AssertionError("invalid RECORD frame/internal split")
    if int(wire[1:2]) != wire.count(b":"):
        raise AssertionError("invalid RECORD integer-array arity")
    offset = 0
    task = 0
    while offset < split:
        end = wire.index(b"\r\n", offset) + 2
        if end > split:
            return offset + 1, task
        offset = end
        task = 1
    return offset, task


def record_prefix_state(log: str, reply: RecordReply, identity: int) -> dict | None:
    """Require a fresh record-owned decoder epoch and exact consumed prefix."""
    if reply.wire is None:
        raise AssertionError("RECORD NULL has no prefix")
    position, task = record_reader_position(reply.wire, reply.split)
    readers = states(log)
    bases = [state for state in readers if state["where"] == "record_queue"]
    if len(bases) != 1:
        raise AssertionError("RECORD unique frame reader baseline")
    base = bases[0]
    if (
        base["length"] != base["pos"]
        or base["task"] != 0
        or base["pending"] != 1
        or base["tokens"] != 0
        or base["parked"] != 0
    ):
        raise AssertionError("RECORD previous frame not acknowledged complete")
    rows = record_states(log)
    if len(rows) != 1 or (
        rows[0]["where"],
        rows[0]["gen"],
        rows[0]["id"],
        rows[0]["queued"],
        rows[0]["called"],
        rows[0]["outstanding"],
        rows[0]["nulls"],
    ) != ("queue", 1, identity, identity, identity - 1, 1, 0):
        raise AssertionError("RECORD prefix must retain one pending callback")
    if events(log):
        raise AssertionError("RECORD prefix acquired request lifecycle")
    prefix = reply.wire[: reply.split]
    for state in readers:
        if (
            state["where"] == "read"
            and state["length"] - base["length"] == len(prefix)
            and state["pos"] - base["pos"] == position
            and state["task"] == task
            and state["pending"] == state["timer"] == 1
            and state["tokens"] == state["parked"] == 0
            and state["bytes"].endswith(prefix[-32:].hex())
        ):
            return {
                "base": base,
                "prefix": state,
                "frame_pos": position,
                "split": reply.split,
                "wire_hex": reply.wire.hex(),
            }
    return None


def record_split_frames() -> list[RecordReply]:
    """Frozen two/three/four-integer boundary frames and accounting owners."""
    maximum = 9_223_372_036_854_775_807
    return [
        RecordReply("two-unarmed", integer_reply(0, maximum), 0, 0, 2),
        RecordReply("two-local", integer_reply(1, maximum), 1, 1, 2),
        RecordReply("three-unarmed", integer_reply(0, maximum, maximum), 0, 0, 3),
        RecordReply("three-local", integer_reply(1, maximum, maximum), 1, 1, 3),
        RecordReply("four-unarmed", integer_reply(0, maximum, 0, 0), 0, 0, 4, armed=0),
        RecordReply(
            "four-remote", integer_reply(1, maximum, maximum, 1), 0, 1, 4, armed=1
        ),
        RecordReply(
            "four-local-zero", integer_reply(1, maximum, maximum, 0), 1, 0, 4, armed=0
        ),
        RecordReply(
            "four-local-one", integer_reply(1, maximum, maximum, 1), 1, 1, 4, armed=1
        ),
    ]


def test_record_splits(binary, module, root, port):
    root.mkdir(parents=True)
    census = []
    for frame in record_split_frames():
        assert frame.wire is not None
        for split in range(1, len(frame.wire)):
            selected = RecordReply(
                frame.identity,
                frame.wire,
                frame.local,
                frame.delta,
                frame.elements,
                armed=frame.armed,
                split=split,
            )
            case_root = root / f"{frame.identity}-{split}"
            test_record(binary, module, case_root, port, "splits", selected)
            census.append(
                {
                    "frame": frame.identity,
                    "split": split,
                    "wire_hex": frame.wire.hex(),
                    "root": str(case_root),
                }
            )
    (root / "split-census.json").write_text(json.dumps(census, indent=2) + "\n")
    print(f"OK: RECORD every internal split ({len(census)} cases)", flush=True)


def assert_record_callback(log: str, reply: RecordReply, identity: int) -> dict:
    rows = record_states(log)
    queues = [row for row in rows if row["where"] == "queue" and row["id"] == identity]
    callbacks = [
        row for row in rows if row["where"] == "callback" and row["id"] == identity
    ]
    if len(queues) != 1 or len(callbacks) != 1:
        raise AssertionError("RECORD unique queue/callback identity")
    queue = queues[0]
    callback = callbacks[0]
    if (
        queue["gen"] != 1
        or callback["gen"] != 1
        or (queue["queued"], queue["called"], queue["outstanding"])
        != (identity, identity - 1, 1)
        or (callback["queued"], callback["called"], callback["outstanding"])
        != (identity, identity, 0)
    ):
        raise AssertionError("RECORD FIFO generation/settlement")
    if queue["local"] != reply.local or callback["local"] != reply.local:
        raise AssertionError("RECORD local-armed callback wrapper")
    if callback["delta"] != reply.delta:
        if reply.armed == 1:
            raise AssertionError("RECORD armed_now ban-counter effect")
        raise AssertionError("RECORD exact ban-counter effect")
    expected_nulls = 1 if reply.wire is None else 0
    if callback["nulls"] != expected_nulls:
        raise AssertionError("RECORD NULL callback settlement")
    if (
        callback["type"] != reply.reply_type
        or callback["elements"] != reply.elements
        or callback["armed"] != reply.armed
    ):
        raise AssertionError("RECORD reply shape observer")
    return callback


def clean_logs(log: str, error: bool) -> None:
    expected = [
        r"error_abuse: Redis handshake \(AUTH/SELECT\) failed \(type=6, detail_len=18\); disconnecting$",
        r'error_abuse: Redis check failed \(consecutive=1\), client: 127\.0\.0\.1, server: , request: "GET /get\.gif\?client=script-sentinel HTTP/1\.0", host: "localhost"$',
    ]
    matched = [0, 0]
    for line in log.splitlines():
        if re.search(
            r"AddressSanitizer|runtime error:|LeakSanitizer|\[(?:emerg|alert|crit|error|warn)\]",
            line,
        ):
            for index, pattern in enumerate(expected):
                if error and re.search(pattern, line):
                    matched[index] += 1
                    break
            else:
                raise AssertionError(f"unexpected SCRIPT error log: {line}")
    if error and matched != [1, 1]:
        raise AssertionError(f"SCRIPT expected error log counts: {matched}")


def test_script(
    binary: pathlib.Path, module: pathlib.Path, root: pathlib.Path, port: int, case: str
) -> None:
    check, record = scripts(
        pathlib.Path(__file__).resolve().parents[2]
        / "src/ngx_http_error_abuse_module.c"
    )
    peer = ScriptPeer(check, record, case)
    sentinel = Reply("script-sentinel", b"$-1\r\n")
    peer.prepare(sentinel)
    peer.start()
    nginx = Nginx(binary, module, root, port, "", False, peer.port)
    client = None
    error_case = case != "whole"
    error_slot = 2 if case == "error-record" else 1
    records = []
    try:
        (root / "conf").mkdir(parents=True)
        (root / "logs").mkdir()
        (root / "conf/nginx.conf").write_text(
            f"""load_module {module};
worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log debug;
events {{ worker_connections 64; }}
http {{
    log_format protocol '$arg_client $status';
    access_log {root}/access.log protocol;
    error_abuse_redis host=127.0.0.1 port={peer.port} prefix=ea02-get: timeout=1s;
    error_abuse_zone zone=get:1m key=$arg_client statuses=404 interval=60s threshold=10 block=60s redis=on;
    server {{
        listen 127.0.0.1:{port};
        location = /get.gif {{ error_abuse zone=get; empty_gif; }}
        location = /health.gif {{ empty_gif; }}
    }}
}}
""",
            encoding="ascii",
        )
        error_path = root / "logs/error.log"
        access_path = root / "access.log"

        def log():
            return error_path.read_text(encoding="ascii", errors="replace")

        begun = time.monotonic()
        with mock.patch.object(nginx, "write_config"):
            nginx.start()
        peer.wait(peer.queued, "two SCRIPT commands")
        fetch(port, "/health.gif")
        assert nginx.process is not None
        children = (
            pathlib.Path(f"/proc/{nginx.process.pid}/task/{nginx.process.pid}/children")
            .read_text()
            .split()
        )
        if len(children) != 1:
            raise AssertionError("SCRIPT fixture requires exactly one normal worker")
        proc = pathlib.Path(f"/proc/{children[0]}")
        baseline = wait_until(
            lambda: worker_fds(proc, port), "SCRIPT warmup socket did not close", peer
        )
        redis_inodes = set()
        for line in (proc / "net/tcp").read_text().splitlines()[1:]:
            fields = line.split()
            if int(fields[2].split(":")[1], 16) == peer.port:
                redis_inodes.add(f"socket:[{fields[9]}]")
        redis_fds = [fd for fd, value in baseline.items() if value in redis_inodes]
        if len(redis_fds) != 1:
            raise AssertionError("SCRIPT connected Redis fd identity")
        disconnected = {
            fd: value for fd, value in baseline.items() if fd not in redis_fds
        }

        def request(reply):
            connection = socket.create_connection(("127.0.0.1", port), timeout=2)
            connection.sendall(
                f"GET /get.gif?client={reply.identity} HTTP/1.0\r\nHost: localhost\r\n\r\n".encode(
                    "ascii"
                )
            )
            peer.wait(reply.received, "sentinel GET command")
            return connection

        def complete(connection, reply, offset, expected_fds, capture_only=False):
            response = b""
            while chunk := connection.recv(65536):
                response += chunk
            connection.close()
            if capture_only:
                return response
            assert_completion(log()[offset:])
            if (
                response.split(b" ", 2)[1:2] != [b"200"]
                or response.count(b"HTTP/1.") != 1
            ):
                raise AssertionError("SCRIPT GET exactly-once HTTP 200")
            wait_until(
                lambda reply=reply: (
                    access_path.exists()
                    and f"{reply.identity} 200\n" in access_path.read_text()
                ),
                "SCRIPT GET access completion",
                peer,
            )
            assert_one_completion(
                access_path.read_text().splitlines(), reply.identity, "200"
            )
            wait_until(
                lambda: worker_fds(proc, port) == expected_fds,
                "SCRIPT worker fd drift",
                peer,
            )
            records.append(
                {
                    "identity": reply.identity,
                    "events": events(log()[offset:]),
                    "response_hex": response.hex(),
                }
            )
            return None

        offset = len(log())
        client = request(sentinel)
        if [kind for kind, _ in events(log()[offset:])] != ["park"] or select.select(
            [client], [], [], 0
        )[0]:
            raise AssertionError("SCRIPT pending sentinel completed early")
        parked = states(log())[-1]
        if (parked["pending"], parked["tokens"], parked["parked"]) != (1, 1, 1):
            raise AssertionError("SCRIPT sentinel pending token/park state")
        initial = script_states(log())[-1]
        if (initial["queued"], initial["called"], initial["outstanding"]) != (2, 0, 2):
            raise AssertionError("SCRIPT sentinel not behind both commands")
        for slot in range(2):
            peer.send[slot].set()
            peer.wait(peer.sent[slot], "SCRIPT reply write")
            if case == "error-split" and slot == 0:
                wait_until(
                    lambda: any(
                        s["where"] == "read"
                        and s["task"] >= 0
                        and s["pending"] == s["tokens"] == s["parked"] == 1
                        and s["bytes"] == ERROR[:-1].hex()
                        for s in states(log())
                    ),
                    "SCRIPT error delimiter prefix not consumed",
                    peer,
                    TIMEOUT * 0.6,
                )
                if (
                    any(r["where"] == "callback" for r in script_states(log()))
                    or select.select([client], [], [], 0)[0]
                ):
                    raise AssertionError(
                        "SCRIPT error delimiter prefix completed callback/HTTP"
                    )
                peer.suffix.set()
            wait_until(
                lambda slot=slot: any(
                    r["where"] == "post" and r["slot"] == slot + 1
                    for r in script_states(log())
                ),
                "SCRIPT callback post witness missing",
                peer,
                TIMEOUT * 0.6,
            )
            if error_case and slot + 1 == error_slot:
                assert_error_post(log(), error_slot)
                if time.monotonic() >= begun + TIMEOUT:
                    raise AssertionError("SCRIPT error branch missed command deadline")
                peer.ack[slot].set()
                peer.close.set()
                break
            peer.ack[slot].set()
        response = complete(client, sentinel, offset, baseline, capture_only=error_case)
        client = None
        if error_case:
            wait_until(
                lambda: any(r["where"] == "drained" for r in script_states(log())),
                "SCRIPT adapter cleanup missing",
                peer,
            )
            wait_until(
                lambda: worker_fds(proc, port) == disconnected,
                "SCRIPT worker fd drift",
                peer,
            )
            wait_until(
                lambda: (
                    access_path.exists()
                    and f"{sentinel.identity} 200\n" in access_path.read_text()
                ),
                "SCRIPT GET access completion",
                peer,
            )

            def read_error_live():
                captured_log = log()
                captured_output = nginx.output_path.read_text()
                captured_access = access_path.read_text().splitlines()
                with peer.condition:
                    sessions = peer.sessions
                    vectors = tuple(tuple(vector) for vector in peer.history)
                    peer_error = None if peer.error is None else repr(peer.error)
                return {
                    "log": captured_log,
                    "output": captured_output,
                    "access": captured_access,
                    "response": response,
                    "sessions": sessions,
                    "vectors": vectors,
                    "peer_error": peer_error,
                    "fds": worker_fds(proc, port),
                }

            context = ErrorContext(
                begun,
                offset,
                sentinel.identity,
                (check, record),
                tuple(sorted(disconnected.items())),
                error_slot,
                children[0],
            )
            snapshot = capture_error_snapshot(context, read_error_live)
            evidence = error_snapshot_evidence(snapshot)
            evidence["fd_connected"] = baseline
        else:

            def reuse(identity):
                reply = Reply(identity, b"$-1\r\n")
                peer.prepare(reply)
                mark = len(log())
                connection = request(reply)
                complete(connection, reply, mark, baseline)

            reuse("script-before")
            if time.monotonic() >= begun + TIMEOUT:
                raise AssertionError("SCRIPT reuse missed original deadline")

            def idle():
                rows = script_states(log())
                get = states(log())
                return (
                    rows
                    and get
                    and rows[-1]["where"] == "timeout"
                    and not any(
                        get[-1][k] for k in ("pending", "tokens", "parked", "timer")
                    )
                    and rows[-1]
                )

            final = wait_until(idle, "SCRIPT adapter idle timer did not settle", peer)
            if time.monotonic() < begun + TIMEOUT:
                raise AssertionError("SCRIPT idle timer preceded original deadline")
            assert_resources(final, True)
            reuse("script-after")
            wait_until(idle, "SCRIPT reuse timer did not settle", peer)
            assert_resources(script_states(log())[-1], True)
            expected = [(1, 1, digest(check)), (2, 1, digest(record))]
            if re.findall(r"EA_SCRIPT get_kind=(\d+)", log()) != ["4", "4", "4"]:
                raise AssertionError("SCRIPT GET reuse missing exact NIL callbacks")
            if len({row["events"][0][1] for row in records}) != 3:
                raise AssertionError("SCRIPT GET reused request identity")
            assert_ledger(log(), expected)
            if peer.sessions != 1 or len(peer.history) != 5:
                raise AssertionError("SCRIPT unexpected session/command history")
            peer.check()
            clean_logs(log() + nginx.output_path.read_text(), False)
            evidence = {
                "sessions": peer.sessions,
                "worker": children[0],
                "vectors_hex": [[v.hex() for v in c] for c in peer.history],
                "scripts_sha1": [digest(check).decode(), digest(record).decode()],
                "script_states": script_states(log()),
                "get_states": states(log()),
                "get_cases": records,
                "fd_connected": baseline,
                "fd_disconnected": disconnected,
                "elapsed": time.monotonic() - begun,
            }
        evidence["case"] = case
        (root / "script-evidence.json").write_text(
            json.dumps(evidence, indent=2) + "\n"
        )
    finally:
        if client is not None:
            client.close()
        try:
            nginx.stop()
        finally:
            peer.stop()
    if not error_case:
        clean_logs(log() + nginx.output_path.read_text(), False)
    print(f"OK: SCRIPT {case}", flush=True)


def raw_reply(*atoms: bytes) -> bytes:
    return f"*{len(atoms)}\r\n".encode() + b"".join(atoms)


def record_scenario(case: str) -> tuple[int, list[RecordReply], int, int]:
    deadline = 2_000_000_000
    if case == "whole":
        replies = [
            RecordReply("whole-a", integer_reply(0, 1, 0, 0), 0, 0, 4, armed=0),
            RecordReply("whole-b", integer_reply(1, 1, deadline, 1), 0, 1, 4, armed=1),
            RecordReply("whole-a", integer_reply(1, 2, deadline, 0), 1, 0, 4, armed=0),
            RecordReply("whole-b", integer_reply(1, 2, deadline, 1), 1, 1, 4, armed=1),
            RecordReply("legacy-two", integer_reply(0, 1), 0, 0, 2),
            RecordReply("legacy-two", integer_reply(1, 2), 1, 1, 2),
            RecordReply("legacy-three", integer_reply(0, 1, 0), 0, 0, 3),
            RecordReply("legacy-three", integer_reply(1, 2, deadline), 1, 1, 3),
        ]
        return 2, replies, 0, 0
    if case == "noscript":
        return (
            1,
            [
                RecordReply(
                    "noscript-lost",
                    b"-NOSCRIPT record fixture\r\n",
                    1,
                    1,
                    0,
                    reply_type=6,
                    reload=True,
                ),
                RecordReply(
                    "noscript-recovered",
                    integer_reply(1, 1, deadline, 1),
                    1,
                    1,
                    4,
                    armed=1,
                ),
            ],
            0,
            1,
        )
    if case == "null":
        return (
            1,
            [RecordReply("null-settlement", None, 1, 1, 0, reply_type=0)],
            0,
            0,
        )
    if case != "errors":
        raise AssertionError(f"unknown RECORD case: {case}")

    def integer(value: int) -> bytes:
        return f":{value}\r\n".encode()

    malformed = [
        (raw_reply(integer(0)), 1, -1),
        (raw_reply(*(integer(value) for value in (0, 1, 0, 0, 0))), 5, -1),
        (raw_reply(b"$1\r\nx\r\n", integer(1), integer(0), integer(0)), 4, 0),
        (raw_reply(integer(0), b"$1\r\nx\r\n", integer(0), integer(0)), 4, 0),
        (integer_reply(-1, 1, 0, 0), 4, 0),
        (integer_reply(0, -1, 0, 0), 4, 0),
        (integer_reply(0, 1, -1, 0), 4, 0),
        (integer_reply(1, 1, 0, -1), 4, -1),
        (integer_reply(1, 1, 0, 2), 4, 2),
        (integer_reply(0, 1, 0, 1), 4, 1),
    ]
    replies = []
    for index, (wire, elements, armed) in enumerate(malformed, 1):
        replies.append(
            RecordReply(
                f"malformed-{index}",
                wire,
                1,
                1,
                elements,
                armed=armed,
                unexpected=True,
            )
        )
        replies.append(
            RecordReply(
                f"error-reset-{index}",
                integer_reply(0, 1, 0, 0),
                1,
                0,
                4,
                armed=0,
            )
        )
    return 1, replies, len(malformed), 0


def record_fd_baseline(proc: pathlib.Path, port: int) -> dict[str, str] | None:
    """Reject an HTTP fd closed between descriptor and TCP-table snapshots."""
    first = worker_fds(proc, port)
    if first is not None and first == worker_fds(proc, port):
        return first
    return None


def record_stats(port: int) -> dict[str, int]:
    status, _, body = http_call(port, "/stats")
    if status != 200:
        raise AssertionError(f"RECORD stats endpoint returned {status}")
    return json.loads(body)


def clean_record_logs(log: str, unexpected: int, noscript: int) -> None:
    counts = {"unexpected": 0, "noscript": 0}
    for line in log.splitlines():
        if re.search(r"AddressSanitizer|runtime error:|LeakSanitizer", line):
            raise AssertionError(f"unexpected RECORD sanitizer log: {line}")
        if not re.search(r"\[(?:emerg|alert|crit|error|warn)\]", line):
            continue
        if "Redis EVAL returned unexpected reply" in line:
            counts["unexpected"] += 1
        elif "Redis script cache miss (NOSCRIPT); reloading record script" in line:
            counts["noscript"] += 1
        else:
            raise AssertionError(f"unexpected RECORD error log: {line}")
    if counts != {"unexpected": unexpected, "noscript": noscript}:
        raise AssertionError(f"RECORD expected error log counts: {counts}")


def test_record(
    binary: pathlib.Path,
    module: pathlib.Path,
    root: pathlib.Path,
    port: int,
    case: str,
    selected: RecordReply | None = None,
) -> None:
    check, record = scripts(
        pathlib.Path(__file__).resolve().parents[2]
        / "src/ngx_http_error_abuse_module.c"
    )
    if selected is None:
        threshold, replies, unexpected_logs, noscript_logs = record_scenario(case)
    else:
        threshold, unexpected_logs, noscript_logs = 2, 0, 0
        replies = []
        if selected.local:
            replies.append(
                RecordReply(
                    selected.identity, integer_reply(0, 1, 0, 0), 0, 0, 4, armed=0
                )
            )
        replies.extend(
            [
                selected,
                RecordReply(
                    "reuse-before", integer_reply(0, 1, 0, 0), 0, 0, 4, armed=0
                ),
                RecordReply(
                    "reuse-after",
                    integer_reply(0, 1, 0, 0),
                    0,
                    0,
                    4,
                    armed=0,
                    after_idle=True,
                ),
            ]
        )
    for identity, reply in enumerate(replies, 1):
        reply.request_id = f"record-{identity}"
    peer = RecordPeer(check, record, threshold)
    peer.start()
    nginx = Nginx(binary, module, root, port, "", False, peer.port)
    try:
        (root / "conf").mkdir(parents=True)
        (root / "logs").mkdir()
        (root / "conf/nginx.conf").write_text(
            f"""load_module {module};
worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log debug;
events {{ worker_connections 64; }}
http {{
    log_format protocol '$arg_request $status';
    access_log {root}/access.log protocol;
    error_abuse_redis host=127.0.0.1 port={peer.port} prefix=ea02-get: timeout=1s;
    error_abuse_zone zone=get:1m key=$arg_client statuses=404 interval=60s
        threshold={threshold} block=60s inactive=120s redis=on;
    server {{
        listen 127.0.0.1:{port};
        location = /record.gif {{ error_abuse zone=get; return 404; }}
        location = /health.gif {{ empty_gif; }}
        location = /stats {{ error_abuse_stats get; }}
    }}
}}
""",
            encoding="ascii",
        )
        error_path = root / "logs/error.log"
        access_path = root / "access.log"

        def log():
            return error_path.read_text(encoding="ascii", errors="replace")

        with mock.patch.object(nginx, "write_config"):
            nginx.start()
        peer.wait(peer.primed, "initial RECORD SCRIPT LOAD pair")
        fetch(port, "/health.gif")
        wait_until(
            lambda: any(
                row["where"] == "post" and row["slot"] == 2
                for row in script_states(log())
            ),
            "RECORD initial SCRIPT callbacks not acknowledged",
            peer,
        )
        assert nginx.process is not None
        children = (
            pathlib.Path(f"/proc/{nginx.process.pid}/task/{nginx.process.pid}/children")
            .read_text(encoding="ascii")
            .split()
        )
        if len(children) != 1:
            raise AssertionError("RECORD fixture requires exactly one normal worker")
        proc = pathlib.Path(f"/proc/{children[0]}")
        baseline = wait_until(
            lambda: record_fd_baseline(proc, port),
            "RECORD warmup socket did not close",
            peer,
        )
        redis_inodes = set()
        for line in (proc / "net/tcp").read_text().splitlines()[1:]:
            fields = line.split()
            if int(fields[2].split(":")[1], 16) == peer.port:
                redis_inodes.add(f"socket:[{fields[9]}]")
        redis_fds = [fd for fd, value in baseline.items() if value in redis_inodes]
        if len(redis_fds) != 1:
            raise AssertionError("RECORD connected Redis fd identity")
        disconnected = {
            fd: value for fd, value in baseline.items() if fd not in redis_fds
        }

        def idle():
            script = script_states(log())
            get = states(log())
            return (
                script
                and get
                and script[-1]["where"] == "timeout"
                and not any(
                    get[-1][key] for key in ("pending", "tokens", "parked", "timer")
                )
                and script[-1]
            )

        evidence_rows = []
        for identity, reply in enumerate(replies, 1):
            if reply.after_idle:
                final = wait_until(
                    idle, "RECORD pre-reuse idle timer did not settle", peer
                )
                assert_resources(final, True)
                assert_fds(worker_fds(proc, port), baseline)
            peer.prepare(reply)
            before = record_stats(port)
            offset = len(log())
            status, _ = fetch(
                port,
                f"/record.gif?client={reply.identity}&request={reply.request_id}",
            )
            if status != 404:
                raise AssertionError(f"RECORD counted response status: {status}")
            peer.wait(reply.received, "ten-element RECORD EVALSHA")
            wait_until(
                lambda reply=reply: (
                    access_path.exists()
                    and f"{reply.request_id} 404\n" in access_path.read_text()
                ),
                "RECORD HTTP completion before callback",
                peer,
            )
            assert_one_completion(
                access_path.read_text().splitlines(), reply.request_id, "404"
            )
            wait_until(
                lambda: worker_fds(proc, port) == baseline,
                "RECORD worker fd drift before callback",
                peer,
            )
            rows = record_states(log())
            if not any(
                row["where"] == "queue" and row["id"] == identity for row in rows
            ):
                raise AssertionError("RECORD queue observer missing")
            if any(
                row["where"] == "callback" and row["id"] == identity for row in rows
            ):
                raise AssertionError("RECORD callback preceded HTTP completion")
            if events(log()[offset:]):
                raise AssertionError("RECORD callback acquired request lifecycle")

            reply.release.set()
            peer.wait(reply.sent, "RECORD reply release")
            prefix = None
            if reply.split:
                prefix = wait_until(
                    lambda offset=offset, reply=reply, identity=identity: (
                        record_prefix_state(log()[offset:], reply, identity)
                    ),
                    "RECORD exact frame-relative prefix not consumed",
                    peer,
                    TIMEOUT * 0.6,
                )
                assert_fds(worker_fds(proc, port), baseline)
                if record_stats(port)["bans"] != before["bans"]:
                    raise AssertionError("RECORD prefix changed ban counter")
                assert_one_completion(
                    access_path.read_text().splitlines(), reply.request_id, "404"
                )
                reply.suffix.set()
            wait_until(
                lambda identity=identity: any(
                    row["where"] == "callback" and row["id"] == identity
                    for row in record_states(log())
                ),
                "RECORD callback observer missing",
                peer,
            )
            callback = assert_record_callback(log(), reply, identity)
            if prefix is not None:

                def consumed_frame(prefix=prefix, offset=offset, reply=reply):
                    base = prefix["base"]
                    return next(
                        (
                            state
                            for state in states(log()[offset:])
                            if state["where"] == "read"
                            and state["length"] - base["length"] == len(reply.wire)
                            and state["pos"] == state["length"]
                            and state["task"] == 0
                            and state["pending"] == 0
                            and state["tokens"] == state["parked"] == 0
                        ),
                        None,
                    )

                prefix["complete"] = wait_until(
                    consumed_frame, "RECORD suffix not consumed", peer
                )
            if events(log()[offset:]):
                raise AssertionError("RECORD callback resumed or finalized request")
            peer.wait(reply.finished, "RECORD callback/reload settlement")
            if reply.reload:
                peer.wait(reply.reloaded, "record-only NOSCRIPT reload")
            assert_one_completion(
                access_path.read_text().splitlines(), reply.request_id, "404"
            )
            wait_until(
                lambda reply=reply: (
                    worker_fds(proc, port) == baseline
                    if reply.wire is not None
                    else worker_fds(proc, port) == disconnected
                ),
                "RECORD worker fd drift after callback",
                peer,
            )
            after = record_stats(port)
            if after["bans"] - before["bans"] != reply.delta:
                if reply.armed == 1:
                    raise AssertionError("RECORD armed_now ban-counter effect")
                raise AssertionError("RECORD exact ban-counter effect")
            evidence_rows.append(
                {
                    "identity": reply.identity,
                    "request": reply.request_id,
                    "local": reply.local,
                    "delta": reply.delta,
                    "callback": callback,
                    "prefix": prefix,
                    "after_idle": reply.after_idle,
                    "vector_hex": [value.hex() for value in peer.record_vectors[-1]],
                }
            )

        if case == "null":
            wait_until(
                lambda: worker_fds(proc, port) == disconnected,
                "RECORD NULL fd settlement",
                peer,
            )
            final = wait_until(
                lambda: next(
                    (
                        row
                        for row in reversed(script_states(log()))
                        if row["where"] == "drained"
                    ),
                    None,
                ),
                "RECORD NULL adapter drain",
                peer,
            )
            assert_resources(final, False)
        else:
            final = wait_until(idle, "RECORD idle timer did not settle", peer)
            assert_resources(final, True)
            wait_until(
                lambda: worker_fds(proc, port) == baseline,
                "RECORD final worker fd drift",
                peer,
            )
        if peer.sessions != 1:
            raise AssertionError("RECORD same-session reuse")
        if len(peer.record_vectors) != len(replies):
            raise AssertionError("RECORD exact FIFO command count")
        expected_history = 2 + len(replies) + sum(reply.reload for reply in replies)
        if len(peer.history) != expected_history:
            raise AssertionError("RECORD lost-event no-replay history")
        peer.check()
        combined_log = log() + nginx.output_path.read_text()
        clean_record_logs(combined_log, unexpected_logs, noscript_logs)
        evidence = {
            "case": case,
            "sessions": peer.sessions,
            "worker": children[0],
            "history_hex": [[value.hex() for value in row] for row in peer.history],
            "record_states": record_states(log()),
            "get_states": states(log()),
            "rows": evidence_rows,
            "fd_connected": baseline,
            "fd_disconnected": disconnected,
        }
        (root / "record-evidence.json").write_text(
            json.dumps(evidence, indent=2) + "\n"
        )
    finally:
        try:
            nginx.stop()
        finally:
            peer.stop()
    clean_record_logs(
        log() + nginx.output_path.read_text(), unexpected_logs, noscript_logs
    )
    print(f"OK: RECORD {case}", flush=True)


@dataclasses.dataclass
class CoalescedFrame:
    kind: str
    identity: str
    wire: bytes
    status: int = 200
    delta: int = 0


@dataclasses.dataclass
class CoalescedBatch:
    frames: list[CoalescedFrame]
    split: int = 0
    queued: threading.Event = dataclasses.field(default_factory=threading.Event)
    release: threading.Event = dataclasses.field(default_factory=threading.Event)
    sent: threading.Event = dataclasses.field(default_factory=threading.Event)
    suffix: threading.Event = dataclasses.field(default_factory=threading.Event)
    suffix_ready: threading.Event = dataclasses.field(default_factory=threading.Event)
    suffix_permit: threading.Event = dataclasses.field(default_factory=threading.Event)
    suffix_sent: threading.Event = dataclasses.field(default_factory=threading.Event)
    ack: threading.Event = dataclasses.field(default_factory=threading.Event)
    abandoned: threading.Event = dataclasses.field(default_factory=threading.Event)


class CoalescedPeer(RecordPeer):
    """Read every exact vector before one write, then require live settlement ack."""

    def __init__(self, check, record, batches, ack_timeout=2.0):
        super().__init__(check, record, 10, ack_timeout)
        self.batches = batches

    def gate(self, event, label):
        if not event.wait(self.ack_timeout):
            raise AssertionError(f"missing COALESCE {label} acknowledgement")

    def serve(self, stream):
        abandoned = False
        for batch in self.batches:
            if (
                not batch.frames
                or batch.split
                and not 0 < batch.split < len(batch.frames[-1].wire)
            ):
                raise AssertionError("invalid COALESCE batch/split")
            for frame in batch.frames:
                if frame.kind == "record":
                    command = read_record_command(stream)
                    reply = RecordReply(frame.identity, frame.wire, 0, frame.delta, 4)
                    self.record_vector(command, reply)
                    self.record_vectors.append(command)
                else:
                    command = read_command(stream)
                    if frame.kind == "script":
                        expected = [
                            b"SCRIPT",
                            b"LOAD",
                            self.expected_scripts[int(frame.identity)],
                        ]
                    else:
                        expected = [
                            b"EVALSHA",
                            digest(self.expected_scripts[0]),
                            b"1",
                            block_key(frame.identity),
                        ]
                    if command != expected:
                        raise AssertionError("wrong COALESCE exact vector/FIFO")
                self.history.append(command)
                with self.condition:
                    self.condition.notify_all()
            self.notify(batch.queued)
            self.gate(batch.release, "release")
            if self.stopping.is_set():
                return
            if batch.abandoned.is_set():
                abandoned = True
                break
            wire = b"".join(frame.wire for frame in batch.frames)
            if batch.split:
                cut = len(wire) - len(batch.frames[-1].wire) + batch.split
                stream.write(wire[:cut])
                stream.flush()
                self.notify(batch.sent)
                self.gate(batch.suffix, "prefix-consumed")
                if self.stopping.is_set():
                    return
                self.notify(batch.suffix_ready)
                self.gate(batch.suffix_permit, "suffix-write permission")
                if self.stopping.is_set():
                    return
                if not batch.abandoned.is_set():
                    stream.write(wire[cut:])
                    stream.flush()
                    self.notify(batch.suffix_sent)
            else:
                stream.write(wire)
                stream.flush()
                self.notify(batch.sent)
            self.gate(batch.ack, "settlement")
            if self.stopping.is_set():
                return
            if batch.abandoned.is_set():
                abandoned = True
                break
        # Check buffered extra commands even on abandonment. A timed-out
        # worker can reset its socket with unread reply bytes during cleanup.
        try:
            extra = stream.read(1)
        except ConnectionResetError:
            if not abandoned:
                raise
            extra = b""
        if extra and not self.stopping.is_set():
            raise AssertionError("unexpected COALESCE extra command")

    def stop(self):
        self.stopping.set()
        for batch in self.batches:
            for event in (batch.release, batch.suffix, batch.suffix_permit, batch.ack):
                event.set()
        super().stop()


COALESCED_CALLBACK = re.compile(
    r"EA_SCRIPT state=callback gen=\d+ slot=(\d+).*? kind=(\d+)"
    r"|EA_COALESCE (get|record) id=(\d+) kind=(\d+) failures=(\d+)"
)


def coalesced_callback_rows(log):
    """Return callback matches with their normalized ledger rows."""
    rows = []
    for match in COALESCED_CALLBACK.finditer(log):
        if match[1] is not None:
            row = ("script", match[1], int(match[2]), 0)
        else:
            row = (match[3], match[4], int(match[5]), int(match[6]))
        rows.append((match, row))
    return rows


def coalesced_callbacks(log):
    """One unified ordered ledger, including native reply type and failure state."""
    return [row for _, row in coalesced_callback_rows(log)]


def coalesced_check_callbacks(log, expected):
    if coalesced_callbacks(log) != expected:
        raise AssertionError("COALESCE duplicate or wrong FIFO callback")


def coalesced_drain(
    log,
    expected,
    require_partial=False,
    require_first=False,
    base_length=0,
    require_settled=False,
    prefix_remaining=None,
):
    """Require the complete ordered callbacks inside one actual read handler."""
    for match in re.finditer(
        r"EA_DRAIN begin id=(\d+) fd=(\d+) command=(\S+) timer=([01]) due=(\d+) reconnect=(\S+) retry=([01])",
        log,
    ):
        end = re.search(
            rf"EA_DRAIN end id={match[1]} fd=-1 command=(\S+) timer=([01]) due=(\d+) reconnect=(\S+) retry=([01])",
            log[match.end() :],
        )
        if end is None:
            continue
        body = log[match.end() : match.end() + end.start()]
        if "EA_DRAIN begin" in body or coalesced_callbacks(body) != expected:
            continue
        begin_timer, begin_due = int(match[4]), int(match[5])
        end_timer, end_due = int(end[2]), int(end[3])
        if (
            (match[3], match[6]) != (end[1], end[4])
            or begin_timer != 1
            or end_timer != 1
            or begin_due > end_due
            or match[7] != end[5]
            or end[5] != "0"
        ):
            raise AssertionError("COALESCE drain timer/due transition drift")
        readers = [row for row in states(body) if row["where"] == "read"]
        if not readers:
            raise AssertionError("COALESCE missing post-hiredis drain witness")
        if prefix_remaining is not None and any(
            (row["pending"], row["tokens"], row["parked"], row["timer"])
            != (1, prefix_remaining, prefix_remaining, 1)
            for row in readers
        ):
            continue
        if readers[-1]["timer"] != 1:
            continue
        # Each post-hiredis snapshot ends one redisAsyncHandleRead/recv call.
        # A callback-only handler witness cannot prove a native read boundary.
        iterations = []
        start = 0
        for reader in re.finditer(r"EA_GET state=read[^\n]*", body):
            iterations.append(coalesced_callbacks(body[start : reader.start()]))
            start = reader.end()
        if coalesced_callbacks(body[start:]):
            continue
        if require_partial:
            gets = sum(row[0] == "get" for row in expected)
            first_callback = next(
                (i for i, callbacks in enumerate(iterations) if callbacks), len(readers)
            )
            if (
                len(readers) < 2
                or iterations[0]
                or readers[0]["pos"] != base_length + 1
                or readers[0]["task"] != 0
                or readers[0]["length"] <= readers[0]["pos"]
                or readers[0]["pending"] != 1
                or readers[0]["timer"] != 1
                or readers[0]["tokens"] != sum(row[0] == "get" for row in expected)
                or readers[0]["parked"] != sum(row[0] == "get" for row in expected)
                or any(
                    reader["tokens"] != gets
                    or reader["parked"] != gets
                    or reader["timer"] != 1
                    or reader["pending"] != 1
                    or reader["task"] != 0
                    or reader["pos"] != base_length + 1
                    or reader["length"] <= reader["pos"]
                    for reader in readers[:first_callback]
                )
                or any(
                    later["length"] < earlier["length"]
                    for earlier, later in itertools.pairwise(readers[:first_callback])
                )
                or not any(
                    callbacks == expected and reader["timer"] == 1
                    for callbacks, reader in zip(
                        iterations[1:], readers[1:], strict=True
                    )
                )
            ):
                continue
        elif (require_first and iterations[0] != expected) or not any(
            callbacks == expected and reader["timer"] == 1
            for callbacks, reader in zip(iterations, readers, strict=True)
        ):
            continue
        terminal = next(
            reader
            for callbacks, reader in zip(iterations, readers, strict=True)
            if callbacks == expected and reader["timer"] == 1
        )
        terminal_index = next(
            i for i, reader in enumerate(readers) if reader is terminal
        )
        if require_settled and any(
            reader["length"] != reader["pos"]
            or reader["timer"] != 1
            or any(reader[key] for key in ("pending", "tokens", "parked", "task"))
            for reader in readers[terminal_index:]
        ):
            continue
        return {
            "id": int(match[1]),
            "fd": int(match[2]),
            "command": match[3],
            "begin_timer": begin_timer,
            "begin_due": begin_due,
            "timer": end_timer,
            "due": end_due,
            "reconnect": match[6],
            "readers": readers,
            "terminal_reader": terminal,
            "readers_after_callbacks": states_after_callbacks(body),
        }
    return None


def coalesced_prefix_drain(log, expected, remaining):
    return coalesced_drain(
        log, expected, require_first=True, prefix_remaining=remaining
    )


def coalesced_final_idle(log, drain_id):
    """Return paired GET/SCRIPT timeout state after the final drain only."""
    marker = re.search(
        rf"EA_DRAIN end id={drain_id} fd=-1 command=\S+ timer=1 due=(\d+) .*", log
    )
    if marker is None:
        return None
    tail = log[marker.end() :]
    # Snapshot emits GET then SCRIPT in the same timeout callback. Pair before
    # filtering, so a stale latest GET cannot borrow an earlier clean state.
    latest = None
    pending = None
    for line in tail.splitlines():
        if "EA_GET state=timeout " in line:
            if pending is not None:
                return None
            pending = states(line)[0]
            clock = re.search(r" now=(\d+)(?:\s|$)", line)
            pending["now"] = int(clock[1]) if clock is not None else None
        elif "EA_SCRIPT state=timeout " in line:
            if pending is None:
                return None
            script = script_states(line)[0]
            if (
                pending["now"] is None
                or pending["now"] < int(marker[1])
                or script["ready"] != 1
                or any(
                    script[key]
                    for key in (
                        "reconnect",
                        "disconnecting",
                        "outstanding",
                        "timer",
                        "cleanup",
                    )
                )
                or script["connected"] != 1
                or pending["length"] != pending["pos"]
                or pending["task"] != 0
                or any(pending[key] for key in ("pending", "tokens", "parked", "timer"))
            ):
                return None
            latest = {"get": pending, "script": script}
            pending = None
    if latest is None or pending is not None:
        return None
    return latest


def coalesced_drain_order(previous, current):
    if previous is not None and current <= previous:
        raise AssertionError("COALESCE drain IDs must increase strictly")
    return current


def coalesced_receive_queue(proc, inode, expected):
    """Observe the full batch on the exact worker-owned Redis socket."""
    for line in (proc / "net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if f"socket:[{fields[9]}]" == inode and fields[3] == "01":
            queued = int(fields[4].split(":")[1], 16)
            if queued > expected:
                raise AssertionError("COALESCE unexpected receive queue bytes")
            if queued == expected:
                return {"inode": inode, "queued": queued}
    return None


def coalesced_release(proc, inode, batch, peer, sockets=(), *, before_release=None):
    """Hold the owned worker until TCP has delivered the complete sent prefix."""
    pid = int(proc.name)
    if not 1 < pid <= 2147483647:
        raise AssertionError("COALESCE invalid owned worker PID")
    expected = sum(len(frame.wire) for frame in batch.frames)
    if batch.split:
        expected -= len(batch.frames[-1].wire) - batch.split
    os.kill(pid, signal.SIGSTOP)
    try:
        wait_until(
            lambda: re.search(
                r"^State:\s+T", (proc / "status").read_text(), re.MULTILINE
            ),
            "COALESCE worker did not stop",
            peer,
            0.6,
        )
        if before_release is not None:
            before_release()
        if select.select([client for client, _ in sockets], [], [], 0)[0]:
            raise AssertionError("COALESCE parked GET readable before release")
        batch.release.set()
        peer.wait(batch.sent, "COALESCE one write")
        return wait_until(
            lambda: coalesced_receive_queue(proc, inode, expected),
            "COALESCE full receive queue missing",
            peer,
            0.6,
        )
    finally:
        prior_failure = sys.exc_info()[0] is not None
        try:
            os.kill(pid, signal.SIGCONT)
        except ProcessLookupError as exc:
            if not prior_failure:
                raise AssertionError("COALESCE worker exited before resume") from exc


def coalesced_fds(actual, baseline, pending):
    if actual is None or any(actual.get(fd) != value for fd, value in baseline.items()):
        return False
    extra = {fd: value for fd, value in actual.items() if fd not in baseline}
    return len(extra) == pending and all(
        value.startswith("socket:[") for value in extra.values()
    )


def coalesced_position(wire, split):
    if not 0 < split < len(wire):
        raise AssertionError("invalid COALESCE internal prefix")
    if wire.startswith(b"*"):
        return record_reader_position(wire, split)
    if wire.startswith(b"$"):
        # hiredis processBulkItem commits its line only with the entire payload.
        return 1, 0
    if wire.startswith(b"-"):
        return 1, 0
    raise AssertionError("unsupported COALESCE prefix frame")


def states_after_callbacks(log):
    lines = log.splitlines(keepends=True)
    callback_end = max(
        (i + 1 for i, line in enumerate(lines) if coalesced_callbacks(line)),
        default=0,
    )
    return states("".join(lines[callback_end:]))


def coalesced_prefix(log, base, first, last, split, expected, remaining_gets):
    if coalesced_callbacks(log) != expected:
        raise AssertionError("COALESCE prefix callback ownership/count")
    position, task = coalesced_position(last, split)
    prefix = first + last[:split]
    readers = [row for row in states_after_callbacks(log) if row["where"] == "read"]
    if not readers:
        return None
    for row in readers:
        if (
            row["length"] - base["length"],
            row["pos"] - base["pos"],
            row["task"],
            row["pending"],
            row["tokens"],
            row["parked"],
            row["timer"],
            row["bytes"],
        ) != (
            len(prefix),
            len(first) + position,
            task,
            1,
            remaining_gets,
            remaining_gets,
            1,
            (bytes.fromhex(base["bytes"]) + prefix)[-32:].hex(),
        ):
            return None
    return readers[0]


def coalesced_release_suffix(batch, sockets):
    if sockets and select.select([client for client, _ in sockets], [], [], 0)[0]:
        raise AssertionError("COALESCE partial next GET completed early")
    batch.suffix.set()


def coalesced_wait_suffix_sent(batch, sockets, peer, check_prefix=None):
    peer.wait(batch.suffix_ready, "COALESCE suffix writer ready", 0.6)
    clients = [client for client, _ in sockets]
    if clients and select.select(clients, [], [], 0)[0]:
        raise AssertionError("COALESCE GET readable before suffix write")
    if check_prefix is not None and check_prefix() is None:
        raise AssertionError("COALESCE prefix reader changed before suffix write")
    batch.suffix_permit.set()
    peer.wait(batch.suffix_sent, "COALESCE suffix write completed", 0.6)


def coalesced_require_final_idle(log, drain_id):
    if coalesced_final_idle(log, drain_id) is None:
        raise AssertionError("COALESCE final idle resources did not settle")


def coalesced_scenarios(check, record, case, split=0):
    script = CoalescedBatch(
        [
            CoalescedFrame("script", str(i), b"$40\r\n" + digest(s) + b"\r\n")
            for i, s in enumerate((check, record))
        ],
        split,
    )
    nil = b"$-1\r\n"
    deadline = str(int(time.time()) + 45).encode()
    blocked = b"$" + str(len(deadline)).encode() + b"\r\n" + deadline + b"\r\n"

    def get(name, wire=nil):
        return CoalescedFrame(
            "get", name, wire, 429 if wire == blocked or len(wire) > 16384 else 200
        )

    def rec(name, armed=0, error=False):
        return CoalescedFrame(
            "record",
            name,
            ERROR
            if error
            else integer_reply(
                1 if armed else 0,
                10 if armed else 1,
                int(deadline) if armed else 0,
                armed,
            ),
            404,
            armed,
        )

    if case == "drain":
        large = b"$20000\r\n" + b"9" * 20000 + b"\r\n"
        return [
            CoalescedBatch(script.frames),
            CoalescedBatch([get("large", large), get("after-large")]),
        ]
    if case == "errors":
        return [
            script,
            CoalescedBatch(
                [get("good-a"), get("error-b", ERROR), get("blocked-c", blocked)]
            ),
            CoalescedBatch(
                [rec("record-a"), rec("record-error", error=True), rec("record-c", 1)]
            ),
            CoalescedBatch(
                [
                    get("mixed-a"),
                    rec("mixed-error", error=True),
                    get("mixed-c", blocked),
                ]
            ),
            CoalescedBatch(
                [rec("reverse-a"), get("reverse-error", ERROR), rec("reverse-c", 1)]
            ),
        ]
    return [
        script,
        CoalescedBatch([get("allow"), get("blocked", blocked)], split),
        CoalescedBatch([rec("normal"), rec("armed", 1)], split),
        CoalescedBatch([get("mixed"), rec("mixed-record", 1)], split),
        CoalescedBatch([rec("reverse"), get("reverse-get", blocked)], split),
    ]


def coalesced_http(client, frame):
    deadline = time.monotonic() + 0.6
    response = b""
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError("COALESCE GET response deadline expired")
            client.settimeout(remaining)
            try:
                chunk = client.recv(4096)
            except TimeoutError as error:
                raise AssertionError(
                    "COALESCE GET response deadline expired"
                ) from error
            if not chunk:
                break
            response += chunk
        header, body = response.split(b"\r\n\r\n", 1)
        lines = header.split(b"\r\n")
        status = lines[0].split(b" ", 2)
        if any(
            not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", line.split(b":", 1)[0])
            or b":" not in line
            for line in lines[1:]
        ):
            raise ValueError("invalid header field name")
        lengths = [
            line.split(b":", 1)[1].strip(b" \t")
            for line in lines[1:]
            if line.lower().startswith(b"content-length:")
        ]
        if (
            len(status) != 3
            or status[0] not in (b"HTTP/1.0", b"HTTP/1.1")
            or status[1] != str(frame.status).encode()
            or len(lengths) != 1
            or not lengths[0].isdigit()
            or len(body) != int(lengths[0])
            or any(line.lower().startswith(b"transfer-encoding:") for line in lines[1:])
        ):
            raise ValueError("invalid response framing/status")
    except ValueError as error:
        raise AssertionError("COALESCE GET FIFO HTTP outcome/framing") from error
    finally:
        client.close()


def coalesced_check_sanitizers(*paths):
    for path in paths:
        if path.exists():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if re.search(r"AddressSanitizer|runtime error:|LeakSanitizer", line):
                    raise AssertionError(f"unexpected COALESCE sanitizer log: {line}")


def coalesced_teardown(nginx, peer, *paths, check_log=None):
    """Drain the peer after nginx closes its socket, preserving earlier errors."""
    prior_failure = sys.exc_info()[0] is not None
    try:
        try:
            nginx.stop()
            if not prior_failure:
                peer.wait_closed()
        finally:
            cleanup_failure = sys.exc_info()[0] is not None or prior_failure
            try:
                peer.stop()
                coalesced_check_sanitizers(*paths)
                if check_log is not None:
                    check_log()
            except Exception:
                if not cleanup_failure:
                    raise
    except Exception:
        if not prior_failure:
            raise


def coalesced_check_log(log, failures):
    warning = re.compile(
        r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} \[warn\] \d+#\d+: "
        r"(?:\*\d+ )?error_abuse: Redis "
        r"(?:check|EVAL) returned unexpected reply "
        r"\(type=\d+, detail_len=\d+\)(?:, .*)?$"
    )
    count = 0
    for line in log.splitlines():
        if warning.search(line):
            count += 1
        elif re.search(r"\[(?:emerg|alert|crit|error|warn)\]", line):
            raise AssertionError(f"unexpected COALESCE error log: {line}")
    if count != failures:
        raise AssertionError("COALESCE real error-owner failure path")


def coalesced_check_access(lines, batches):
    for batch in batches:
        for frame in batch.frames:
            if frame.kind != "script":
                assert_one_completion(lines, frame.identity, str(frame.status))


def test_coalesced(binary, module, root, port, case, split=0):
    if case == "splits":
        # Type-only and final-delimiter boundaries for every pair family.
        # -1 is converted per frame rather than imposing a common length.
        for boundary in (1, -1):
            test_coalesced(
                binary, module, root / f"prefix-{boundary}", port, "partial", boundary
            )
        return
    check, record = scripts(
        pathlib.Path(__file__).resolve().parents[2]
        / "src/ngx_http_error_abuse_module.c"
    )
    batches = coalesced_scenarios(check, record, case)
    if split:
        for batch in batches:
            batch.split = split if split > 0 else len(batch.frames[-1].wire) - 1
    peer = CoalescedPeer(check, record, batches)
    peer.start()
    nginx = Nginx(binary, module, root, port, "", False, peer.port)
    clients = []
    evidence = []
    try:
        (root / "conf").mkdir(parents=True)
        (root / "logs").mkdir()
        (root / "conf/nginx.conf").write_text(
            f"""load_module {module};
worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log debug;
events {{ worker_connections 64; }}
http {{
 log_format protocol '$arg_client $status';
 access_log {root}/access.log protocol;
 error_abuse_redis host=127.0.0.1 port={peer.port} prefix=ea02-get: timeout=1s;
 error_abuse_zone zone=get:1m key=$arg_client statuses=404 interval=60s threshold=10 block=60s inactive=120s redis=on;
 server {{ listen 127.0.0.1:{port};
 location = /get.gif {{ error_abuse zone=get; empty_gif; }}
 location = /record.gif {{ error_abuse zone=get; return 404; }}
 location = /health.gif {{ empty_gif; }}
 location = /stats {{ error_abuse_stats get; }}
 }}
}}
""",
            encoding="ascii",
        )
        log_path = root / "logs/error.log"
        access = root / "access.log"

        def log():
            return log_path.read_text(encoding="ascii", errors="replace")

        with mock.patch.object(nginx, "write_config"):
            nginx.start()
        fetch(port, "/health.gif")
        assert nginx.process is not None
        children = (
            pathlib.Path(f"/proc/{nginx.process.pid}/task/{nginx.process.pid}/children")
            .read_text()
            .split()
        )
        if len(children) != 1:
            raise AssertionError("COALESCE requires one normal worker")
        proc = pathlib.Path(f"/proc/{children[0]}")
        peer.wait(batches[0].queued, "COALESCE initial SCRIPT vectors")
        baseline = wait_until(
            lambda: record_fd_baseline(proc, port), "COALESCE initial fd baseline", peer
        )
        redis_inodes = {
            f"socket:[{fields[9]}]"
            for row in (proc / "net/tcp").read_text().splitlines()[1:]
            if (fields := row.split()) and int(fields[2].split(":")[1], 16) == peer.port
        }
        redis_fds = [int(fd) for fd, value in baseline.items() if value in redis_inodes]
        if len(redis_fds) != 1:
            raise AssertionError("COALESCE connected Redis inode identity")
        record_id = 0
        all_expected = []
        connection_identity = None
        timer_identity = None
        previous_drain = None
        get_ids = []
        for batch in batches:
            offset = len(log())
            sockets = []
            expected = []
            before = record_stats(port)["bans"]
            for frame in batch.frames:
                if frame.kind == "script":
                    expected.append(("script", str(int(frame.identity) + 1), 1, 0))
                    continue
                if frame.kind == "record":
                    record_id += 1
                    expected.append(
                        (
                            "record",
                            str(record_id),
                            6 if frame.wire == ERROR else 2,
                            1 if frame.wire == ERROR else 0,
                        )
                    )
                    status, _, _ = http_call(
                        port, f"/record.gif?client={frame.identity}"
                    )
                    if status != 404:
                        raise AssertionError("COALESCE record HTTP status")
                else:
                    client = socket.create_connection(("127.0.0.1", port))
                    clients.append(client)
                    client.sendall(
                        f"GET /get.gif?client={frame.identity} HTTP/1.0\r\nHost: localhost\r\n\r\n".encode()
                    )
                    sockets.append((client, frame))
                    count = len(get_ids) + 1
                    wait_until(
                        lambda count=count: (
                            len([e for e in events(log()) if e[0] == "park"]) >= count
                        ),
                        "COALESCE GET did not park",
                        peer,
                    )
                    identity = [e[1] for e in events(log()) if e[0] == "park"][-1]
                    get_ids.append(identity)
                    expected.append(
                        (
                            "get",
                            identity,
                            6
                            if frame.wire == ERROR
                            else 1
                            if frame.status == 429
                            else 4,
                            1 if frame.wire == ERROR else 0,
                        )
                    )
            peer.wait(batch.queued, "COALESCE full queued vectors")
            segment = log()[offset:]
            if coalesced_callbacks(segment):
                raise AssertionError("COALESCE callback before release")
            base = (
                states(log())[-1]
                if states(log())
                else {"length": 0, "pos": 0, "bytes": ""}
            )
            if base["length"] != base["pos"]:
                raise AssertionError("COALESCE prior reader not at frame boundary")
            receive = coalesced_release(
                proc, baseline[str(redis_fds[0])], batch, peer, sockets
            )
            prefix = None
            drains = []
            if batch.split:
                prior = expected[:-1]
                first = b"".join(f.wire for f in batch.frames[:-1])
                remaining = int(batch.frames[-1].kind == "get")

                def prefix_witness(
                    offset=offset,
                    base=base,
                    first=first,
                    batch=batch,
                    prior=prior,
                    remaining=remaining,
                ):
                    return coalesced_prefix(
                        log()[offset:],
                        base,
                        first,
                        batch.frames[-1].wire,
                        batch.split,
                        prior,
                        remaining,
                    )

                # The first frame callback must arrive before testing the exact prefix ledger.
                wait_until(
                    lambda offset=offset, prior=prior: (
                        len(coalesced_callbacks(log()[offset:])) >= len(prior)
                    ),
                    "COALESCE first callback missing",
                    peer,
                    0.6,
                )
                prefix = wait_until(
                    prefix_witness,
                    "COALESCE exact frame-relative prefix not consumed",
                    peer,
                    0.6,
                )
                prefix_drain = wait_until(
                    lambda offset=offset, prior=prior, remaining=remaining: (
                        coalesced_prefix_drain(log()[offset:], prior, remaining)
                    ),
                    "COALESCE prefix outside single readable drain",
                    peer,
                    0.6,
                )
                if prefix not in prefix_drain["readers_after_callbacks"]:
                    raise AssertionError(
                        "COALESCE prefix reader outside callback drain"
                    )
                drains.append(prefix_drain)
                # Settle every complete GET before permitting the next frame suffix.
                complete_sockets = sockets if not remaining else sockets[:-1]
                for client, frame in complete_sockets:
                    coalesced_http(client, frame)
                    assert_one_completion(
                        access.read_text().splitlines(),
                        frame.identity,
                        str(frame.status),
                    )
                sockets = sockets[-1:] if remaining else []
                if remaining and select.select([sockets[0][0]], [], [], 0)[0]:
                    raise AssertionError("COALESCE partial next GET completed early")
                prefix_delta = sum(f.delta for f in batch.frames[:-1])
                if record_stats(port)["bans"] - before != prefix_delta:
                    raise AssertionError("COALESCE partial next record changed bans")
                wait_until(
                    lambda remaining=remaining: coalesced_fds(
                        record_fd_baseline(proc, 0), baseline, remaining
                    ),
                    "COALESCE prefix fd identity baseline drift",
                    peer,
                )
                coalesced_release_suffix(batch, sockets)
                coalesced_wait_suffix_sent(batch, sockets, peer, prefix_witness)
                # Remaining frame must have its own observed readable drain.
                wait_until(
                    lambda offset=offset, expected=expected: (
                        len(coalesced_callbacks(log()[offset:])) == len(expected)
                    ),
                    "COALESCE suffix callback missing",
                    peer,
                    0.6,
                )
                drain = wait_until(
                    lambda offset=offset, expected=expected: coalesced_drain(
                        log()[offset:], expected[-1:], require_settled=True
                    ),
                    "COALESCE suffix drain witness missing",
                    peer,
                    0.6,
                )
            else:
                drain = wait_until(
                    lambda offset=offset, expected=expected, base=base: coalesced_drain(
                        log()[offset:],
                        expected,
                        require_partial=case == "drain" and len(evidence) == 1,
                        require_first=not (case == "drain" and len(evidence) == 1),
                        base_length=base["length"],
                        require_settled=True,
                    ),
                    "COALESCE single-drain FIFO progress missing",
                    peer,
                    0.6,
                )
            if drain is None:
                raise AssertionError("COALESCE suffix drain witness missing")
            drains.append(drain)
            for observed in drains:
                previous_drain = coalesced_drain_order(previous_drain, observed["id"])
                identity = (
                    observed["fd"],
                    observed["command"],
                    observed["reconnect"],
                )
                if connection_identity is None:
                    connection_identity = identity
                if identity != connection_identity or observed["fd"] != redis_fds[0]:
                    raise AssertionError("COALESCE fd/command/reconnect identity drift")
                begin_identity = (observed["begin_timer"], observed["begin_due"])
                if timer_identity is not None and (
                    begin_identity[0] != timer_identity[0]
                    or begin_identity[1] < timer_identity[1]
                ):
                    raise AssertionError("COALESCE command timer/due continuity drift")
                timer_identity = (observed["timer"], observed["due"])
            completed = drain["readers"][-1]
            if completed["length"] != completed["pos"] or any(
                completed[k] for k in ("pending", "tokens", "parked", "task")
            ):
                raise AssertionError("COALESCE completed batch retained reader/owner")
            if batch.split and completed["length"] - base["length"] != sum(
                len(f.wire) for f in batch.frames
            ):
                raise AssertionError("COALESCE suffix frame-relative completion drift")
            for client, frame in sockets:
                coalesced_http(client, frame)
            for frame in batch.frames:
                if frame.kind != "script":
                    wait_until(
                        lambda frame=frame: (
                            f"{frame.identity} {frame.status}"
                            in access.read_text().splitlines()
                        ),
                        "COALESCE HTTP completion missing",
                        peer,
                    )
                    assert_one_completion(
                        access.read_text().splitlines(),
                        frame.identity,
                        str(frame.status),
                    )
            all_expected.extend(expected)
            expected_records = [
                f
                for b in batches[: len(evidence) + 1]
                for f in b.frames
                if f.kind == "record"
            ]
            callbacks = [r for r in record_states(log()) if r["where"] == "callback"]
            if [
                (r["id"], r["gen"], r["local"], r["nulls"], r["delta"])
                for r in callbacks
            ] != [(i, 1, 0, 0, f.delta) for i, f in enumerate(expected_records, 1)]:
                raise AssertionError("COALESCE record callback FIFO ban ownership")
            if len(events(log())) != 4 * len(get_ids) or {
                i for _, i in events(log())
            } != set(get_ids):
                raise AssertionError("COALESCE non-GET callback acquired lifecycle")
            if coalesced_callbacks(log()) != all_expected:
                raise AssertionError("COALESCE duplicate or wrong FIFO callback")
            for identity in get_ids:
                assert_completion(
                    "\n".join(
                        f"EA_GET {kind} id={i}"
                        for kind, i in events(log())
                        if i == identity
                    )
                )
            if record_stats(port)["bans"] - before != sum(
                f.delta for f in batch.frames
            ):
                raise AssertionError("COALESCE record FIFO ban effect")
            wait_until(
                lambda: worker_fds(proc, port) == baseline,
                "COALESCE fd baseline drift",
                peer,
            )
            evidence.append(
                {
                    "expected": expected,
                    "drain": drain,
                    "prefix": prefix,
                    "receive": receive,
                    "split": batch.split,
                }
            )
            batch.ack.set()
        final = wait_until(
            lambda drain_id=drain["id"]: coalesced_final_idle(log(), drain_id),
            "COALESCE idle resources did not settle",
            peer,
        )
        assert_resources(final["script"], True)
        assert_fds(worker_fds(proc, port), baseline)
        if coalesced_callbacks(log()) != all_expected or peer.sessions != 1:
            raise AssertionError("COALESCE duplicate settlement/reconnect")
        # Error neighbours must traverse the real native failure branch exactly once.
        failures = sum(
            frame.wire == ERROR for batch in batches for frame in batch.frames
        )
        coalesced_check_log(log(), failures)
        assert_ledger(
            log(),
            [(i, 1, digest(script)) for i, script in enumerate((check, record), 1)],
        )
        peer.check()
        (root / "coalesced-evidence.json").write_text(
            json.dumps(
                {
                    "case": case,
                    "worker": children[0],
                    "rows": evidence,
                    "final": final,
                    "fd_baseline": baseline,
                    "history_hex": [[v.hex() for v in c] for c in peer.history],
                },
                indent=2,
            )
            + "\n"
        )
    finally:
        for client in clients:
            client.close()

        def check_shutdown():
            final_log = log()
            coalesced_check_log(final_log, failures)
            coalesced_check_access(access.read_text().splitlines(), batches)
            coalesced_require_final_idle(final_log, drain["id"])
            coalesced_check_callbacks(final_log, all_expected)

        coalesced_teardown(
            nginx,
            peer,
            nginx.output_path,
            root / "logs/error.log",
            check_log=check_shutdown,
        )
    print(f"OK: COALESCE {case} split={split}", flush=True)


class CoalescedBoundaryControls(unittest.TestCase):
    def test_peer_error_precedes_close_timeout(self):
        peer = GetPeer(b"check", b"record")
        peer.server, peer.thread = mock.Mock(), mock.Mock()
        peer.connections.add(object())
        peer.error = ValueError("handler error")
        with (
            mock.patch.object(select, "select", return_value=([], [], [])),
            self.assertRaisesRegex(AssertionError, "GET peer failed") as caught,
        ):
            peer.wait_closed(timeout=0)
        self.assertIs(caught.exception.__cause__, peer.error)

    def test_final_callback_ledger(self):
        callback = "EA_COALESCE get id=3 kind=4 failures=0\n"
        expected = [("get", "3", 4, 0)]
        coalesced_check_callbacks(callback, expected)
        with self.assertRaisesRegex(AssertionError, "wrong FIFO callback"):
            coalesced_check_callbacks(callback + callback, expected)

    def test_deadline_owner_from_first_connected_arm(self):
        setup = (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE queue id=2 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=0 queued=0 due=0 now=0 timer=1000\n"
            "EA_DEADLINE arm owner=1 queued=0 due=1000 now=150 timer=1000\n"
            "EA_DEADLINE complete id=1 queued=0 due=1000 now=500 null=0\n"
        )
        second = (
            "EA_DEADLINE arm owner=2 queued=0 due=1000 now=500 timer=1000\n"
            "EA_DEADLINE complete id=2 queued=0 due=1000 now=850 null=0\n"
        )
        get = (
            "EA_DEADLINE queue id=3 queued=900 due=1900\n"
            "EA_DEADLINE arm owner=3 queued=900 due=1900 now=1050 timer=1900\n"
            "EA_DEADLINE complete id=3 queued=900 due=1900 now=1750 null=0\n"
        )
        deadline_completion(setup + second + get, 2, False)
        deadline_completion(setup + second + get, 3, False)
        for identity, log, marker in (
            (2, setup + second, second),
            (3, setup + second + get, "EA_DEADLINE arm owner=3"),
        ):
            bad = "EA_DEADLINE arm owner=0 queued=0 due=0 now=500 timer=2000\n"
            with self.assertRaisesRegex(AssertionError, "lost timer ownership"):
                deadline_completion(log.replace(marker, bad + marker), identity, False)

        with self.assertRaisesRegex(AssertionError, "lost timer ownership"):
            deadline_completion(
                (setup + second).replace(
                    "owner=0 queued=0 due=0 now=0 timer=1000",
                    "owner=0 queued=0 due=0 now=0 timer=1100",
                ),
                1,
                False,
            )

    def test_deadline_rejects_malformed_arm_markers(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        setup = "EA_DEADLINE arm owner=0 queued=0 due=0 now=0 timer=1000\n"
        refresh = "EA_DEADLINE arm owner=2 queued=0 due=1000 now=150 timer=1000\n"
        completion = "EA_DEADLINE complete id=2 queued=0 due=1000 now=900 null=0\n"
        callback = "EA_COALESCE get id=7 kind=4 failures=0\n"
        idle = "EA_DEADLINE idle owner=0 now=900\n"
        completions = deadline_rows(completion, "complete")

        def final(log):
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: log,
                [("get", "7", 4, 0)],
                completions=completions,
                posts=[],
            )

        for name, connection in (("owned", ""), ("owner-zero", setup)):
            with self.subTest(control=name):
                good = queue + connection + refresh + completion + callback + idle
                deadline_owner(good, 2)
                deadline_completion(good, 2, False)
                final(good)
                bare = good.replace(completion, "EA_DEADLINE arm\n" + completion)
                for path, check in (
                    ("owner", lambda bare=bare: deadline_owner(bare, 2)),
                    (
                        "completion",
                        lambda bare=bare: deadline_completion(bare, 2, False),
                    ),
                    ("teardown", lambda bare=bare: final(bare)),
                ):
                    with (
                        self.subTest(control=name, path=path),
                        self.assertRaisesRegex(AssertionError, "malformed arm marker"),
                    ):
                        check()

        good = queue + setup + refresh + completion + callback + idle
        malformed_setup = good.replace(setup, "EA_DEADLINE arm owner=0\n")
        for path, check in (
            ("owner", lambda: deadline_owner(malformed_setup, 2)),
            ("teardown", lambda: final(malformed_setup)),
        ):
            with (
                self.subTest(control="malformed-owner-zero", path=path),
                self.assertRaisesRegex(AssertionError, "malformed arm marker"),
            ):
                check()

        extended = good.replace(refresh, refresh.replace("timer=1000", "timer=1001"))
        with self.assertRaisesRegex(AssertionError, "due extended"):
            deadline_owner(extended, 2)
        with self.assertRaisesRegex(AssertionError, "due extended"):
            final(extended)
        with self.assertRaisesRegex(AssertionError, "malformed expiry marker"):
            deadline_expiries(good + "EA_DEADLINE expiry\n")

        spaced = good.replace(refresh, refresh.rstrip("\n") + " \n").replace(
            completion, completion.rstrip("\n") + " \n"
        )
        unrelated = spaced + "EA_DEADLINE expiry owner=0 due=0 now=901\n"
        deadline_completion(unrelated, 2, False)
        final(unrelated)

    def test_deadline_activity_requires_log_order(self):
        queue = "EA_DEADLINE queue id=1 queued=0 due=1000\n"
        arm = "EA_DEADLINE arm owner=1 queued=0 due=1000 now=850 timer=1000\n"
        complete = "EA_DEADLINE complete id=1 queued=0 due=1000 now=850 null=0\n"
        deadline_completion(queue + arm + complete, 1, False)
        with self.assertRaisesRegex(AssertionError, "refresh followed completion"):
            deadline_completion(queue + complete + arm, 1, False)

    def test_deadline_shutdown_diagnostics(self):
        for severity in ("warn", "error", "alert"):
            lines = []
            nginx, peer = mock.Mock(), mock.Mock()
            deadline_teardown(nginx, peer, lambda lines=lines: "".join(lines), [])
            nginx.stop.side_effect = lambda lines=lines, severity=severity: (
                lines.append(f"[{severity}] shutdown fault\n")
            )
            with self.assertRaisesRegex(
                AssertionError, "unexpected COALESCE error log"
            ):
                deadline_teardown(nginx, peer, lambda lines=lines: "".join(lines), [])

    def test_deadline_shutdown_idle_resources(self):
        end = (
            "EA_DRAIN end id=9 fd=-1 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        )
        get = "EA_GET state=timeout len=4 pos=4 task=0 pending=0 tokens=0 parked=0 timer=0 bytes= now=100\n"
        script = "EA_SCRIPT state=timeout gen=1 slot=0 queued=2 called=2 outstanding=0 ready=1 connected=1 timer=0 disconnecting=0 reconnect=0 cleanup=0 kind=0 length=0 bytes=\n"
        for old, new in (("parked=0", "parked=1"), ("timer=0", "timer=1")):
            lines = [end, get, script]
            nginx, peer = mock.Mock(), mock.Mock()
            deadline_teardown(
                nginx, peer, lambda lines=lines: "".join(lines), [], drain_id=9
            )
            nginx.stop.side_effect = lambda lines=lines, old=old, new=new: lines.extend(
                [get.replace(old, new), script]
            )
            with self.assertRaisesRegex(AssertionError, "final idle resources"):
                deadline_teardown(
                    nginx, peer, lambda lines=lines: "".join(lines), [], drain_id=9
                )

    def test_deadline_suffix_dispatch_clock(self):
        def log(now):
            return f"EA_DRAIN begin id=8 fd=10 timer=1 now={now}\n"

        self.assertEqual(
            deadline_suffix_dispatch(log(999), 7, 1000), {"id": 8, "now": 999}
        )
        for now in (1000, 1001):
            with self.assertRaisesRegex(AssertionError, "missing read-loop due yield"):
                deadline_suffix_dispatch(
                    "EA_DEADLINE queue id=2 queued=0 due=1000\n"
                    + log(now)
                    + f"EA_DEADLINE complete id=2 queued=0 due=1000 now={now} null=1\n"
                    + "EA_DRAIN end id=8 fd=-1\n",
                    7,
                    1000,
                    2,
                )
        for segment in ("", "EA_DRAIN begin id=8 fd=10\n" + log(999)):
            with self.assertRaisesRegex(AssertionError, "missing .*dispatch"):
                deadline_suffix_dispatch(segment, 7, 1000)
        # Timely dispatch retains the strict completion oracle.
        timely = "EA_DEADLINE queue id=1 queued=0 due=1000\nEA_DEADLINE arm owner=1 queued=0 due=1000 now=850 timer=1000\nEA_DEADLINE complete id=1 queued=0 due=1000 now=1000 null=0\n"
        deadline_suffix_dispatch(log(999), 7, 1000)
        with self.assertRaisesRegex(AssertionError, "early completion missed"):
            deadline_completion(timely, 1, False)

    def test_deadline_read_entry_straddles_due_yield(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        begin = "EA_DRAIN begin id=8 fd=10 now=999\n"
        yielded = "EA_DRAIN yield id=8 owner=2 due=1000 now=1000\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1000\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        valid = queue + begin + yielded + end + expiry + complete
        for now in (1000, 1001):
            snapshot = valid.replace("now=1000", f"now={now}")
            with self.assertRaisesRegex(DeadlineInconclusive, "read loop reached due"):
                deadline_suffix_dispatch(snapshot, 7, 1000, 2)
        # A genuinely timely dispatch still uses the strict in-drain oracle.
        self.assertEqual(
            deadline_suffix_dispatch(queue + begin + end, 7, 1000, 2),
            {"id": 8, "now": 999},
        )
        for invalid in (
            valid.replace("yield id=8", "yield id=9"),
            valid.replace("yield id=8 owner=2", "yield id=8 owner=3"),
            valid.replace("yield id=8 owner=2 due=1000", "yield id=8 owner=2 due=1001"),
            valid.replace(yielded, yielded.replace("now=1000", "now=999")),
            valid.replace(complete, ""),
            valid.replace("null=1", "null=0"),
            valid.replace(yielded, yielded + yielded),
            valid.replace(end + expiry, expiry + end),
            valid.replace(
                yielded,
                "EA_GET state=read len=0 pos=0 task=-1 pending=1 tokens=0 parked=0 timer=1 bytes=\n"
                + yielded,
            ),
        ):
            with self.subTest(log=invalid), self.assertRaises(AssertionError) as caught:
                dispatch = deadline_suffix_dispatch(invalid, 7, 1000, 2)
                deadline_completion(invalid, 2, False, dispatch)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        # A timer after an unexplained empty timely read cannot earn a yield.
        unexplained = valid.replace(yielded, "")
        with self.assertRaisesRegex(
            AssertionError, "active expiry after suffix"
        ) as caught:
            deadline_suffix_dispatch(unexplained, 7, 1000, 2)
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_due_read_yields_to_timer(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        begin = "EA_DRAIN begin id=8 fd=10 now=1000\nEA_DRAIN yield id=8 owner=2 due=1000 now=1000\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1000\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        valid = queue + begin + end + expiry + complete
        with self.assertRaisesRegex(DeadlineInconclusive, "read loop reached due"):
            deadline_suffix_dispatch(valid, 7, 1000, 2)
        for invalid in (
            valid.replace(complete, ""),
            valid.replace("null=1", "null=0"),
            queue + begin + expiry + end + complete,
            queue
            + begin
            + "EA_COALESCE get id=1 kind=4 failures=0\n"
            + end
            + expiry
            + complete,
        ):
            with self.subTest(log=invalid), self.assertRaises(AssertionError) as caught:
                deadline_suffix_dispatch(invalid, 7, 1000, 2)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_expiry_precedes_suffix_dispatch(self):
        prefix = "EA_DEADLINE queue id=2 queued=0 due=1000\nEA_DRAIN end id=7 fd=-1\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        for now in (1000, 1001):
            expiry = f"EA_DEADLINE expiry owner=2 due=1000 now={now}\n"
            with self.assertRaisesRegex(
                DeadlineInconclusive, "expiry dispatched before suffix"
            ):
                deadline_suffix_dispatch(prefix + expiry + complete, 7, 1000, 2)
        for tail in (
            "EA_DEADLINE expiry owner=2 due=1000 now=999\n" + complete,
            "EA_DEADLINE expiry owner=2 due=1000 now=1002\n" + complete,
            "EA_DEADLINE expiry owner=2 due=1000 now=1001\n"
            + complete.replace("null=1", "null=0"),
            "EA_DEADLINE expiry owner=2 due=1000 now=1001\n"
            + complete.replace("id=2", "id=3"),
        ):
            with self.assertRaisesRegex(AssertionError, "invalid expiry"):
                deadline_suffix_dispatch(prefix + tail, 7, 1000, 2)
        # An old timer trace cannot classify a new missing dispatch.
        with self.assertRaisesRegex(AssertionError, "missing suffix dispatch"):
            deadline_suffix_dispatch(
                "EA_DEADLINE expiry owner=2 due=1000 now=1001\n" + prefix + complete,
                7,
                1000,
                2,
            )

    def test_abandoned_peer_probes_extra_commands(self):
        for abandoned in (False, True):
            for tail in (b"", b"x", None):
                batch = CoalescedBatch([CoalescedFrame("script", "0", b"+OK\r\n")])
                batch.release.set()
                batch.ack.set()
                if abandoned:
                    deadline_abandon_batch(batch)
                reader = io.BytesIO(
                    b"*3\r\n$6\r\nSCRIPT\r\n$4\r\nLOAD\r\n$5\r\ncheck\r\n"
                    + (tail or b"")
                )

                def read(size, reader=reader, tail=tail):
                    data = reader.read(size)
                    if not data and tail is None:
                        raise ConnectionResetError("peer reset")
                    return data

                stream = mock.Mock()
                stream.read.side_effect = read
                stream.readline.side_effect = reader.readline
                peer = CoalescedPeer(b"check", b"record", [batch])
                if tail == b"x":
                    with self.assertRaisesRegex(AssertionError, "extra command"):
                        peer.serve(stream)
                elif tail is None and not abandoned:
                    with self.assertRaises(ConnectionResetError):
                        peer.serve(stream)
                else:
                    peer.serve(stream)

    def test_deadline_saved_prefix_yield_precedes_final_expiry(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        begin = "EA_DRAIN begin id=7 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=990\n"
        arm = "EA_DEADLINE arm owner=2 queued=0 due=1000 now=990 timer=1000\n"
        reader = "EA_GET state=read len=1 pos=1 task=0 pending=1 tokens=1 parked=1 timer=1 bytes=24\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        frame = CoalescedFrame("get", "deadline-get", b"$-1\r\n")
        prefix = states(reader)[0]

        def verify(snapshot):
            deadline_verify_prefix(
                snapshot,
                len(queue),
                {"length": 0, "pos": 0, "bytes": ""},
                b"",
                frame,
                1,
                [],
                prefix,
                {"id": 7},
                2,
                1000,
            )

        def teardown(snapshot, tail=""):
            logs = [snapshot]
            nginx = mock.Mock()
            nginx.stop.side_effect = lambda: logs.append(tail)
            deadline_teardown(
                nginx,
                mock.Mock(),
                lambda: "".join(logs),
                None,
                inconclusive="late release",
                abandoned=(2, 1000),
                abandoned_get="7",
                late_release={
                    "prefix_drain": 7,
                    "release_ms": 1003.1,
                    "callback": ("get", "7", 4, 0),
                    "length": 5,
                },
            )

        for name, yielded, expired in (
            ("backward", 1002, 1001),
            ("equal", 1001, 1001),
            ("forward", 1001, 1002),
            ("no-prefix-yield", None, 1001),
        ):
            yield_row = (
                ""
                if yielded is None
                else f"EA_DRAIN yield id=7 owner=2 due=1000 now={yielded}\n"
            )
            snapshot = queue + begin + arm + reader + yield_row + end
            # Both stopped-worker barriers precede the timer-only settlement.
            verify(snapshot)
            verify(snapshot)
            tail = (
                f"EA_DEADLINE expiry owner=2 due=1000 now={expired}\n"
                f"EA_DEADLINE complete id=2 queued=0 due=1000 now={expired} null=1\n"
                "EA_COALESCE get id=7 kind=0 failures=1\n"
            )
            final = snapshot + tail
            for path, check in (
                (
                    "suffix",
                    lambda final=final: deadline_suffix_dispatch(
                        final, 7, 1000, 2, 1003.1
                    ),
                ),
                (
                    "teardown",
                    lambda snapshot=snapshot, tail=tail: teardown(snapshot, tail),
                ),
            ):
                with self.subTest(case=name, path=path):
                    if name == "backward":
                        with self.assertRaisesRegex(
                            AssertionError, "invalid prefix read-loop due yield"
                        ) as caught:
                            check()
                        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
                    else:
                        with self.assertRaises(DeadlineInconclusive):
                            check()

        valid = (
            queue
            + begin
            + arm
            + reader
            + "EA_DRAIN yield id=7 owner=2 due=1000 now=1001\n"
            + end
            + "EA_DEADLINE expiry owner=2 due=1000 now=1001\n"
            + "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
            + "EA_COALESCE get id=7 kind=0 failures=1\n"
        )
        for invalid in (
            valid.replace("yield id=7 owner=2", "yield id=7 owner=99"),
            valid.replace("yield id=7 owner=2 due=1000", "yield id=7 owner=2 due=1002"),
            valid.replace("yield id=7 owner=2 due=1000 now=1001", "yield"),
            valid.replace("expiry owner=2", "expiry owner=99"),
            valid.replace("expiry owner=2 due=1000", "expiry owner=2 due=1002"),
            valid.replace("null=1", "null=0"),
            valid.replace(
                "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n", ""
            ),
        ):
            with self.subTest(log=invalid), self.assertRaises(AssertionError) as caught:
                teardown(invalid)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_expiry_settles_before_read(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        prefix = "EA_DRAIN end id=7 fd=-1\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1001\n"
        suffix = "EA_DRAIN begin id=8 fd=10 now=1001\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        with self.assertRaisesRegex(DeadlineInconclusive, "expiry dispatched"):
            deadline_suffix_dispatch(
                queue + prefix + expiry + complete + suffix, 7, 1000, 2
            )
        with self.assertRaisesRegex(AssertionError, "invalid expiry"):
            deadline_suffix_dispatch(
                queue + prefix + expiry + suffix + complete, 7, 1000, 2
            )

    def test_deadline_late_read_requires_null_settlement(self):
        def check(log, prefix_drain, due, identity):
            dispatch = deadline_suffix_dispatch(log, prefix_drain, due, identity)
            deadline_late_completion(
                log,
                identity,
                due,
                *deadline_read_bounds(log, dispatch["id"]),
                dispatch["now"],
            )
            return dispatch

        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        suffix = "EA_DRAIN begin id=8 fd=10 now=999\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        self.assertEqual(
            check(queue + suffix + complete + "EA_DRAIN end id=8 fd=-1\n", 7, 1000, 2),
            {"id": 8, "now": 999},
        )
        for invalid in (
            complete.replace("null=1", "null=0"),
            complete.replace("queued=0", "queued=1"),
            complete.replace("due=1000", "due=1002"),
            complete.replace("id=2", "id=3"),
            complete + complete,
        ):
            with self.assertRaisesRegex(AssertionError, "invalid late timeout"):
                check(
                    queue + suffix + invalid + "EA_DRAIN end id=8 fd=-1\n", 7, 1000, 2
                )
        with self.assertRaisesRegex(AssertionError, "invalid late timeout"):
            check(
                queue
                + "EA_DRAIN begin id=8 fd=10 now=999\n"
                + complete.replace("now=1001", "now=998")
                + "EA_DRAIN end id=8 fd=-1\n",
                7,
                1000,
                2,
            )

    def test_deadline_inconclusive_checks_diagnostics(self):
        warning = "2026/11/30 05:00:00 [warn] 1#1: *2 error_abuse: Redis check failed (consecutive=1)\n"
        with self.assertRaisesRegex(DeadlineInconclusive, "late"):
            deadline_teardown(
                mock.Mock(), mock.Mock(), lambda: warning, None, inconclusive="late"
            )
        for severity in ("emerg", "alert", "crit", "error", "warn"):
            with self.assertRaisesRegex(
                AssertionError, "unexpected DEADLINE error log"
            ):
                deadline_teardown(
                    mock.Mock(),
                    mock.Mock(),
                    lambda severity=severity: (
                        warning + f"[{severity}] unrelated shutdown defect\n"
                    ),
                    None,
                    inconclusive="late",
                )

    def test_deadline_idle_requires_zero_owner(self):
        completed = "EA_DEADLINE complete id=1 queued=0 due=1000 now=900 null=0\n"
        completion = deadline_rows(completed, "complete")[0]
        self.assertTrue(
            deadline_idle(completed + "EA_DEADLINE idle owner=0 now=900\n", completion)
        )
        self.assertFalse(
            deadline_idle(completed + "EA_DEADLINE idle owner=4 now=900\n", completion)
        )
        self.assertFalse(
            deadline_idle(completed + "EA_DEADLINE idle owner=0 now=899\n", completion)
        )
        self.assertFalse(deadline_idle(completed, completion))

    def test_deadline_rejects_first_foreign_arm(self):
        queues = "EA_DEADLINE queue id=1 queued=0 due=1000\nEA_DEADLINE queue id=2 queued=10 due=1010\n"
        foreign = "EA_DEADLINE arm owner=2 queued=10 due=1010 now=20 timer=1010\n"
        correct = "EA_DEADLINE arm owner=1 queued=0 due=1000 now=150 timer=1000\nEA_DEADLINE complete id=1 queued=0 due=1000 now=500 null=0\nEA_DEADLINE arm owner=2 queued=10 due=1010 now=500 timer=1010\nEA_DEADLINE complete id=2 queued=10 due=1010 now=900 null=0\n"
        setup = "EA_DEADLINE arm owner=0 queued=0 due=0 now=10 timer=1010\n"
        for identity in (1, 2):
            deadline_completion(queues + setup + correct, identity, False)
        with self.assertRaisesRegex(AssertionError, "lost timer ownership"):
            deadline_completion(queues + foreign + correct, 1, False)
        with self.assertRaisesRegex(AssertionError, "before becoming oldest"):
            deadline_completion(queues + foreign + correct, 2, False)

    def test_deadline_late_read_settlement_stays_in_drain(self):
        def check(log, prefix_drain, due, identity):
            dispatch = deadline_suffix_dispatch(log, prefix_drain, due, identity)
            deadline_late_completion(
                log,
                identity,
                due,
                *deadline_read_bounds(log, dispatch["id"]),
                dispatch["now"],
            )
            return dispatch

        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        begin = "EA_DRAIN begin id=8 fd=10 now=999\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        completion = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1002 null=1\n"
        self.assertEqual(
            check(queue + begin + completion + end, 7, 1000, 2),
            {"id": 8, "now": 999},
        )
        with self.assertRaisesRegex(AssertionError, "invalid late timeout"):
            check(queue + begin + end + completion, 7, 1000, 2)
        with self.assertRaisesRegex(AssertionError, "read did not finish"):
            check(queue + begin + completion, 7, 1000, 2)
        self.assertFalse(deadline_attempt_settled(queue + begin + completion, 7, 2))
        self.assertTrue(
            deadline_attempt_settled(queue + begin + completion + end, 7, 2)
        )

    def test_deadline_abandon_checks_observed_settlements(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        for tail in (
            "",
            complete,
            complete.replace("now=1001 null=1", "now=999 null=0"),
        ):
            batch = CoalescedBatch([])
            self.assertEqual(
                deadline_abandon_attempt(
                    batch, lambda tail=tail: queue + tail, 2, 1000
                ),
                (2, 1000),
            )
            self.assertTrue(batch.ack.is_set())
            self.assertTrue(batch.suffix.is_set())
            self.assertTrue(batch.suffix_permit.is_set())
        for tail in (
            complete.replace("null=1", "null=0"),
            complete.replace("now=1001", "now=999"),
            complete + complete,
            complete.replace("queued=0", "queued=1"),
            complete.replace("id=2", "id=3"),
        ):
            batch = CoalescedBatch([])
            with self.assertRaisesRegex(AssertionError, "invalid abandoned"):
                deadline_abandon_attempt(batch, lambda tail=tail: queue + tail, 2, 1000)
            self.assertFalse(batch.ack.is_set())
            self.assertFalse(batch.suffix_permit.is_set())

    def test_deadline_abandon_checks_observed_timer_arms(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        arm = "EA_DEADLINE arm owner=2 queued=0 due=1000 now=850 timer=1000\n"
        foreign = arm.replace("owner=2", "owner=3")
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        for invalid in (
            queue + foreign,
            queue + arm + foreign,
            queue + arm + arm.replace("timer=1000", "timer=1100"),
            queue + arm + complete + arm,
        ):
            batch = CoalescedBatch([])
            with self.assertRaisesRegex(AssertionError, "invalid abandoned"):
                deadline_abandon_attempt(
                    batch,
                    lambda invalid=invalid: invalid,
                    2,
                    1000,
                )
            self.assertFalse(batch.ack.is_set())

    def test_deadline_abandon_checks_shutdown_settlements(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1000\n"
        for null in (0, 1):
            lines = [queue]
            nginx, peer = mock.Mock(), mock.Mock()
            nginx.stop.side_effect = lambda lines=lines, null=null: lines.append(
                expiry
                + f"EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null={null}\n"
            )
            error, message = (
                (DeadlineInconclusive, "late release")
                if null
                else (AssertionError, "invalid abandoned")
            )
            with self.assertRaisesRegex(error, message):
                deadline_teardown(
                    nginx,
                    peer,
                    lambda lines=lines: "".join(lines),
                    None,
                    inconclusive="late release",
                    abandoned=(2, 1000),
                )

    def test_deadline_abandon_requires_expiry_settlement_at_shutdown(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1000\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"

        for tail in (
            "",
            expiry,
            complete + expiry,
            expiry + expiry + complete,
            expiry.replace("now=1000", "now=1002") + complete,
        ):
            lines = [queue]
            nginx, peer = mock.Mock(), mock.Mock()
            nginx.stop.side_effect = lambda lines=lines, tail=tail: lines.append(tail)
            with self.assertRaisesRegex(AssertionError, "invalid abandoned"):
                deadline_teardown(
                    nginx,
                    peer,
                    lambda lines=lines: "".join(lines),
                    None,
                    inconclusive="late release",
                    abandoned=(2, 1000),
                )

        lines = [queue]
        nginx, peer = mock.Mock(), mock.Mock()
        nginx.stop.side_effect = lambda: lines.append(expiry + complete)
        with self.assertRaisesRegex(DeadlineInconclusive, "late release"):
            deadline_teardown(
                nginx,
                peer,
                lambda: "".join(lines),
                None,
                inconclusive="late release",
                abandoned=(2, 1000),
            )

    def test_deadline_timeout_requires_exact_started_queue(self):
        queues = (
            "EA_DEADLINE queue id=41 queued=0 due=1000\n"
            "EA_DEADLINE queue id=42 queued=1 due=1001\n"
        )
        arm = "EA_DEADLINE arm owner=41 queued=0 due=1000 now=150 timer=1000\n"
        expiry = "EA_DEADLINE expiry owner=41 due=1000 now=1001\n"
        first = (
            "EA_DEADLINE complete id=41 queued=0 due=1000 now=1001 null=1\n"
            "EA_SCRIPT state=callback gen=1 slot=1 kind=0\n"
        )
        second = (
            "EA_DEADLINE complete id=42 queued=1 due=1001 now=1001 null=1\n"
            "EA_SCRIPT state=callback gen=1 slot=2 kind=0\n"
        )
        extra_queue = "EA_DEADLINE queue id=43 queued=2 due=1002\n"
        extra_null = "EA_DEADLINE complete id=43 queued=2 due=1002 now=1001 null=1\n"
        values = (b"check", b"record")
        scripts = CoalescedBatch(
            [
                CoalescedFrame("script", str(i), b"$40\r\n" + digest(value) + b"\r\n")
                for i, value in enumerate(values)
            ]
        )
        batches = [
            scripts,
            CoalescedBatch([CoalescedFrame("get", "deadline-get", b"$-1\r\n")]),
            CoalescedBatch(
                [CoalescedFrame("record", "deadline-record", b":1\r\n", status=404)]
            ),
        ]
        wire = b"".join(
            b"*3\r\n$6\r\nSCRIPT\r\n$4\r\nLOAD\r\n$"
            + str(len(value)).encode()
            + b"\r\n"
            + value
            + b"\r\n"
            for value in values
        )
        deadline_abandon_batch(scripts)
        peer = CoalescedPeer(*values, batches, ack_timeout=0.01)
        stream = io.BytesIO(wire)
        peer.serve(stream)
        self.assertEqual(
            peer.history, [[b"SCRIPT", b"LOAD", value] for value in values]
        )
        self.assertEqual(stream.tell(), len(wire))
        self.assertTrue(scripts.queued.is_set())
        self.assertTrue(all(not batch.queued.is_set() for batch in batches[1:]))
        with self.assertRaisesRegex(
            AssertionError, "unexpected COALESCE extra command"
        ):
            CoalescedPeer(*values, batches, ack_timeout=0.01).serve(
                io.BytesIO(wire + b"*1\r\n$3\r\nGET\r\n")
            )

        def final(log, shutdown=""):
            lines = [log]
            nginx, final_peer = mock.Mock(), mock.Mock()
            nginx.stop.side_effect = lambda: lines.append(shutdown)
            try:
                deadline_teardown(
                    nginx,
                    final_peer,
                    lambda: "".join(lines),
                    None,
                    inconclusive="first SCRIPT timeout",
                    abandoned=(42, 1001),
                    abandoned_scripts=(("1", 41), ("2", 42)),
                    batches=batches,
                    access=list,
                )
            finally:
                nginx.stop.assert_called_once()
                final_peer.wait_closed.assert_called_once()
                final_peer.stop.assert_called_once()

        # Only the two decoded SCRIPT commands started; GET/record need no
        # queue, completion, callback or HTTP row on this timeout path.
        for timeout in (
            expiry + first + second,
            "EA_DRAIN begin id=8 fd=10 now=999\n"
            + first
            + second
            + "EA_DRAIN end id=8 fd=-1\n",
            first.replace("now=1001 null=1", "now=999 null=0").replace(
                "kind=0", "kind=1"
            )
            + expiry.replace("owner=41 due=1000", "owner=42 due=1001")
            + second,
        ):
            good = queues + arm + timeout
            with self.subTest(timeout=timeout):
                with self.assertRaisesRegex(
                    DeadlineInconclusive, "first SCRIPT timeout"
                ):
                    final(good)
                for shutdown in (
                    (False, True) if timeout.startswith(expiry) else (False,)
                ):
                    with (
                        self.subTest(shutdown=shutdown),
                        self.assertRaisesRegex(
                            AssertionError, "DEADLINE timeout queue ledger changed"
                        ) as caught,
                    ):
                        final(
                            queues
                            + arm
                            + extra_queue
                            + timeout.replace(
                                second, second + ("" if shutdown else extra_null)
                            ),
                            extra_null if shutdown else "",
                        )
                    self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

        for invalid in (
            queues + arm + extra_queue + expiry + first + second,
            queues + arm + expiry + first + second + extra_null,
            queues + arm + extra_queue + expiry + first + extra_null + second,
            queues + arm + expiry + first + second + extra_queue + extra_null,
            queues
            + arm
            + expiry
            + first
            + second.replace("slot=2 kind=0", "slot=2 kind=1"),
        ):
            with (
                self.subTest(invalid=invalid),
                self.assertRaises(AssertionError) as caught,
            ):
                final(invalid)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_boundary_preemption_null(self):
        queue = "EA_DEADLINE queue id=1 queued=0 due=1000\n"
        arm = "EA_DEADLINE arm owner=1 queued=0 due=1000 now=850 timer=1000\n"
        begin = "EA_DRAIN begin id=8 fd=10 now=999\n"
        complete = "EA_DEADLINE complete id=1 queued=0 due=1000 now=1000 null=1\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        log = queue + arm + begin + complete + end
        dispatch = {"id": 8, "now": 999}
        with self.assertRaisesRegex(DeadlineInconclusive, "completion crossed due"):
            deadline_completion(log, 1, True, dispatch)
        with self.assertRaisesRegex(DeadlineInconclusive, "completion crossed due"):
            deadline_completion(log, 1, False, dispatch)
        good = (
            queue
            + arm
            + "EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=999\n"
            + complete.replace("now=1000 null=1", "now=999 null=0")
            + "EA_COALESCE get id=3 kind=4 failures=0\n"
            + "EA_GET state=read len=5 pos=5 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=242d310d0a now=999\n"
            + "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        self.assertEqual(
            deadline_completion(good, 1, True, dispatch, ("get", "3", 4, 0), 5)[
                "allowance_ms"
            ],
            -1,
        )
        for invalid in (
            log.replace("null=1", "null=0"),
            log.replace(complete, complete + complete),
            log.replace(complete, complete.replace("queued=0", "queued=1")),
            log.replace(
                complete,
                "EA_DEADLINE arm owner=0 queued=0 due=0 now=999 timer=2000\n"
                + complete,
            ),
            log.replace("now=1000 null=1", "now=999 null=1"),
            log.replace("now=850", "now=0"),
            log.replace(complete + end, end + complete),
        ):
            with self.assertRaises(AssertionError) as caught:
                deadline_completion(invalid, 1, True, dispatch)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_successful_completion_stays_in_suffix_drain(self):
        queue = "EA_DEADLINE queue id=1 queued=0 due=1000\n"
        arm = "EA_DEADLINE arm owner=1 queued=0 due=1000 now=850 timer=1000\n"
        complete = "EA_DEADLINE complete id=1 queued=0 due=1000 now=980 null=0\n"
        begin = "EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=990\n"
        callback = "EA_COALESCE get id=3 kind=4 failures=0\n"
        reader = "EA_GET state=read len=5 pos=5 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=242d310d0a now=990\n"
        end = (
            "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        dispatch = {"id": 8, "now": 990}
        expected = ("get", "3", 4, 0)
        with self.assertRaisesRegex(AssertionError, "outside suffix read"):
            deadline_completion(queue + arm + complete + begin + end, 1, True, dispatch)
        with self.assertRaisesRegex(AssertionError, "outside suffix read"):
            deadline_completion(queue + arm + begin + complete + end, 1, True, dispatch)
        result = deadline_completion(
            queue
            + arm
            + begin
            + complete.replace("now=980", "now=990")
            + callback
            + reader
            + end,
            1,
            True,
            dispatch,
            expected,
            5,
        )
        self.assertEqual(result["allowance_ms"], -10)
        for invalid in (
            reader.replace("parked=0", "parked=1"),
            reader.replace("pending=0", "pending=1"),
            reader.replace("task=0", "task=1"),
        ):
            with self.assertRaisesRegex(AssertionError, "reader did not settle"):
                deadline_completion(
                    queue
                    + arm
                    + begin
                    + complete.replace("now=980", "now=990")
                    + callback
                    + invalid
                    + end,
                    1,
                    True,
                    dispatch,
                    expected,
                    5,
                )
        for invalid in (
            callback + complete.replace("now=980", "now=990") + reader,
            complete.replace("now=980", "now=990") + reader + callback + reader,
        ):
            with self.assertRaisesRegex(AssertionError, "completion/callback order"):
                deadline_completion(
                    queue + arm + begin + invalid + end,
                    1,
                    True,
                    dispatch,
                    expected,
                    5,
                )

    def test_deadline_idle_expiries_preserve_active_timeout(self):
        idle = "EA_DEADLINE expiry owner=0 due=0 now=900\n"
        queue = "EA_DEADLINE queue id=1 queued=0 due=1000\n"
        expiry = "EA_DEADLINE expiry owner=1 due=1000 now=1000\n"
        complete = "EA_DEADLINE complete id=1 queued=0 due=1000 now=1000 null=1\n"
        begin = "EA_DRAIN begin id=8 fd=10 now=999\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        deadline_connection_timeout(idle + queue + expiry + complete, 1, 1000)
        deadline_connection_timeout(
            idle + queue + begin + complete + end, 1, 1000, True
        )
        for tail in (expiry + complete, begin + complete + end):
            log = idle + queue + tail
            with self.assertRaisesRegex(DeadlineInconclusive, "idle wakeup"):
                deadline_teardown(
                    mock.Mock(),
                    mock.Mock(),
                    lambda log=log: log,
                    None,
                    inconclusive="idle wakeup",
                    abandoned=(1, 1000),
                )
        for invalid in (
            queue + idle + expiry + complete,
            queue + idle + begin + complete + end,
            idle.replace("due=0", "due=1") + queue + expiry + complete,
        ):
            with (
                self.subTest(log=invalid),
                self.assertRaisesRegex(
                    AssertionError, "invalid abandoned command settlement"
                ),
            ):
                deadline_connection_timeout(invalid, 1, 1000, "EA_DRAIN" in invalid)

    def test_deadline_prefix_checks_every_snapshot_before_expiry(self):
        base = {"length": 0, "pos": 0, "bytes": ""}
        frame = CoalescedFrame("get", "g", b"$-1\r\n")
        reader = "EA_GET state=read len=1 pos=1 task=0 pending=1 tokens=1 parked=1 timer=1 bytes=24\n"
        prefix = states(reader)[0]
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        begin = "EA_DRAIN begin id=7 fd=10 now=990\nEA_DEADLINE arm owner=2 queued=0 due=1000 now=990 timer=1000\n"
        end = "EA_DRAIN end id=7 fd=-1\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1000\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"

        def check(segment):
            deadline_verify_prefix(
                queue + segment,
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
            )

        for repeated in (reader, reader + reader):
            with self.assertRaisesRegex(DeadlineInconclusive, "expired at prefix"):
                check(begin + repeated + end + expiry + complete)
        for key, value in (
            ("task=0", "task=1"),
            ("pending=1", "pending=0"),
            ("tokens=1", "tokens=0"),
            ("bytes=24", "bytes=2a"),
        ):
            with (
                self.subTest(key=key),
                self.assertRaisesRegex(
                    AssertionError, "withheld prefix state changed"
                ) as caught,
            ):
                check(
                    begin
                    + reader
                    + reader.replace(key, value)
                    + end
                    + expiry
                    + complete
                )
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        with self.assertRaisesRegex(AssertionError, "withheld prefix state changed"):
            check(begin + end + expiry + complete)

    def test_deadline_straddled_release_verified_on_time_suffix(self):
        queue = "EA_DEADLINE queue id=1 queued=0 due=1000\n"
        arm = "EA_DEADLINE arm owner=1 queued=0 due=1000 now=850 timer=1000\n"
        prefix = "EA_DRAIN begin id=7 fd=10 now=850\nEA_DRAIN end id=7 fd=-1\n"
        begin = "EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=990\n"
        complete = "EA_DEADLINE complete id=1 queued=0 due=1000 now=991 null=0\n"
        callback = "EA_COALESCE get id=3 kind=4 failures=0\n"
        reader = "EA_GET state=read len=5 pos=5 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=242d310d0a now=991\n"
        end = (
            "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        witness = {"prefix_drain": 7, "callback": ("get", "3", 4, 0), "length": 5}
        valid = queue + arm + prefix + begin + complete + callback + reader + end
        self.assertFalse(deadline_release_on_time(990, 1001, 1000, False))
        for now in (991, 999):
            log = valid.replace("now=991", f"now={now}")
            with self.assertRaisesRegex(DeadlineInconclusive, "late release"):
                deadline_teardown(
                    mock.Mock(),
                    mock.Mock(),
                    lambda log=log: log,
                    None,
                    inconclusive="late release",
                    abandoned=(1, 1000),
                    abandoned_get="3",
                    late_release=witness,
                )
        for invalid in (
            valid.replace("now=991", "now=1000"),
            valid.replace(complete, ""),
            valid.replace(reader, reader.replace("pos=5", "pos=4")),
            valid.replace(begin, begin.replace("now=990", "now=992")),
            valid.replace(complete, complete + complete),
            valid.replace(
                complete, "EA_DEADLINE expiry owner=1 due=1000 now=1000\n" + complete
            ),
            valid.replace(complete, "EA_DEADLINE expiry owner=1 due=1000 now=1000\n"),
        ):
            with self.subTest(log=invalid), self.assertRaises(AssertionError) as caught:
                deadline_teardown(
                    mock.Mock(),
                    mock.Mock(),
                    lambda invalid=invalid: invalid,
                    None,
                    inconclusive="late release",
                    abandoned=(1, 1000),
                    abandoned_get="3",
                    late_release=witness,
                )
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_null_predecessor_rejects_younger_success(self):
        queues = "EA_DEADLINE queue id=1 queued=0 due=1000\nEA_DEADLINE queue id=2 queued=1000 due=2000\n"
        owner = "EA_DEADLINE complete id=1 queued=0 due=1000 now=1000 null=1\n"
        arm = "EA_DEADLINE arm owner=2 queued=1000 due=2000 now=1100 timer=2000\n"
        prefix = "EA_DRAIN begin id=7 fd=10 now=1100\nEA_DRAIN end id=7 fd=-1\n"
        begin = "EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=2000 reconnect=BB retry=0 now=1500\n"
        peer = "EA_DEADLINE complete id=2 queued=1000 due=2000 now=1500 null=0\n"
        callback = "EA_COALESCE get id=3 kind=4 failures=0\n"
        reader = "EA_GET state=read len=5 pos=5 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=242d310d0a now=1500\n"
        end = (
            "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=2000 reconnect=BB retry=0\n"
        )
        witness = {"prefix_drain": 7, "callback": ("get", "3", 4, 0), "length": 5}
        # Waiting for the younger NULL is a partial observation, not success.
        deadline_observed_completion(queues + owner, 2, 2000)
        valid = (
            queues
            + owner.replace("now=1000 null=1", "now=999 null=0")
            + arm
            + prefix
            + begin
            + peer
            + callback
            + reader
            + end
        )
        deadline_observed_completion(valid, 2, 2000)
        with self.assertRaisesRegex(DeadlineInconclusive, "late release"):
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: valid,
                None,
                inconclusive="late release",
                abandoned=(2, 2000),
                late_release=witness,
            )
        invalid = queues + owner + arm + prefix + begin + peer + callback + reader + end
        with self.assertRaisesRegex(
            AssertionError, "success after connection abandonment"
        ):
            deadline_observed_completion(invalid, 2, 2000)
        with self.assertRaisesRegex(
            AssertionError, "success after connection abandonment"
        ):
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: invalid,
                None,
                inconclusive="late release",
                abandoned=(2, 2000),
                late_release=witness,
            )

    def test_deadline_prefix_snapshot_race(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        begin = "EA_DRAIN begin id=7 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=990\nEA_DEADLINE arm owner=2 queued=0 due=1000 now=990 timer=1000\n"
        reader = "EA_GET state=read len=1 pos=1 task=0 pending=1 tokens=1 parked=1 timer=1 bytes=24\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1000\nEA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        clean = queue + begin + reader + end
        invalid = clean + reader.replace("task=0", "task=1") + expiry
        prefix = states(reader)[0]
        batch, peer = CoalescedBatch([]), mock.Mock()
        log = mock.Mock(side_effect=[clean, invalid])

        def verify(snapshot, drain=None):
            deadline_verify_prefix(
                snapshot,
                len(queue),
                {"length": 0, "pos": 0, "bytes": ""},
                b"",
                CoalescedFrame("get", "g", b"$-1\r\n"),
                1,
                [],
                prefix,
                drain or {"id": 7},
                2,
                1000,
            )

        with mock.patch.object(os, "kill"):
            deadline_stop_after_prefix(
                pathlib.Path("/proc/123"), log, prefix, peer, verify, offset=len(queue)
            )
        self.assertEqual(log.call_count, 1)
        with self.assertRaisesRegex(
            AssertionError, "withheld prefix state changed"
        ) as caught:
            deadline_permit_suffix(batch, peer, verify, log)
        self.assertNotIsInstance(caught.exception, DeadlineInconclusive)
        self.assertEqual(log.call_count, 2)
        self.assertFalse(batch.suffix_permit.is_set())
        # The same immutable snapshot accepts repeated unchanged observations.
        for snapshot in (clean, clean + reader, clean + reader + expiry):
            if expiry in snapshot:
                with self.assertRaisesRegex(DeadlineInconclusive, "expired at prefix"):
                    verify(snapshot)
            else:
                verify(snapshot)

    def test_deadline_prefix_callbacks_come_from_complete_frames(self):
        frames = [
            CoalescedFrame("script", "1", b"+OK\r\n"),
            CoalescedFrame("get", "g", b"$-1\r\n"),
            CoalescedFrame("record", "r", b":1\r\n"),
        ]
        self.assertEqual(
            deadline_prefix_callbacks(frames),
            [("script", "2", 1, 0), ("get", "g", 4, 0), ("record", "r", 2, 0)],
        )

    def test_deadline_prefix_barrier_accepts_only_valid_expiry_settlement(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        drain = "EA_DRAIN begin id=7 fd=10 now=990\nEA_DEADLINE arm owner=2 queued=0 due=1000 now=990 timer=1000\nEA_DRAIN end id=7 fd=-1\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1001\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        self.assertTrue(
            deadline_prefix_expired(queue + drain + expiry + complete, 7, 2, 1000)
        )
        with self.assertRaisesRegex(DeadlineInconclusive, "expired at prefix"):
            deadline_verify_prefix(
                queue
                + drain.replace(
                    "EA_DRAIN end",
                    "EA_GET state=read len=1 pos=1 task=0 pending=1 tokens=1 parked=1 timer=1 bytes=24\nEA_DRAIN end",
                )
                + expiry
                + complete,
                len(queue),
                {"length": 0, "pos": 0, "bytes": ""},
                b"",
                CoalescedFrame("get", "g", b"$-1\r\n"),
                1,
                [],
                states(
                    "EA_GET state=read len=1 pos=1 task=0 pending=1 tokens=1 parked=1 timer=1 bytes=24\n"
                )[0],
                {"id": 7},
                2,
                1000,
            )
        self.assertFalse(deadline_prefix_expired(queue + drain, 7, 2, 1000))
        with self.assertRaisesRegex(DeadlineSettlementPending, "settlement pending"):
            deadline_prefix_expired(
                queue + drain + expiry, 7, 2, 1000, allow_pending=True
            )
        for invalid in (
            expiry.replace("now=1001", "now=999") + complete,
            expiry + complete.replace("now=1001", "now=1000"),
            complete + expiry,
        ):
            with self.assertRaises(AssertionError):
                deadline_prefix_expired(queue + drain + invalid, 7, 2, 1000)

    def test_deadline_pending_prefix_expiry_waits_for_owned_settlement(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        drain = "EA_DRAIN begin id=7 fd=10 now=990\nEA_DRAIN end id=7 fd=-1\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1001\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        settled = queue + drain + expiry + complete
        snapshots = iter([queue + drain + expiry, settled, settled])
        peer = mock.Mock()
        with self.assertRaisesRegex(DeadlineInconclusive, "expired at prefix"):
            deadline_wait_prefix_settlement(lambda: next(snapshots), peer, 7, 2, 1000)
        self.assertGreaterEqual(peer.check.call_count, 1)
        invalid = queue + drain + expiry + complete.replace("null=1", "null=0")
        with self.assertRaisesRegex(AssertionError, "invalid late timeout"):
            deadline_wait_prefix_settlement(lambda: invalid, peer, 7, 2, 1000)

    def test_deadline_prefix_acquisition_classifies_expiry_settlement(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        drain_log = "EA_DRAIN begin id=7 fd=10 now=990\nEA_DRAIN end id=7 fd=-1\n"
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1001\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"
        prefix = {"tokens": 1}
        drain = {"id": 7, "readers": [prefix]}
        self.assertEqual(
            deadline_prefix_before_completion(drain_log + expiry + complete, 2, 1000),
            drain_log,
        )
        self.assertEqual(
            deadline_prefix_before_completion(drain_log + complete + expiry, 2, 1000),
            drain_log,
        )
        self.assertEqual(
            deadline_prefix_before_completion(drain_log + expiry, 2, 1000),
            drain_log + expiry,
        )
        deadline_classify_prefix_completion(queue + drain_log, drain, prefix, 2, 1000)
        with self.assertRaisesRegex(DeadlineInconclusive, "prefix acquisition"):
            deadline_classify_prefix_completion(
                queue + drain_log + expiry + complete, drain, prefix, 2, 1000
            )
        with self.assertRaisesRegex(AssertionError, "callback before complete"):
            deadline_classify_prefix_completion(
                queue + drain_log + complete, drain, prefix, 2, 1000
            )

    def test_deadline_pre_prefix_owned_expiry(self):
        queue = (
            "EA_DEADLINE queue id=2 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=2 queued=0 due=1000 now=0 timer=1000\n"
        )
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1001\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1001 null=1\n"

        def consume(log):
            return deadline_acquire_prefix(log, 0, 2, 1000, None, None, None, [])

        self.assertIsNone(consume(queue))  # on-time acquisition still waits
        self.assertIsNone(consume(queue + expiry))  # settlement is not logged yet
        for now in (1000, 1001):
            settled = queue + (expiry + complete).replace("now=1001", f"now={now}")
            with self.assertRaisesRegex(DeadlineInconclusive, "before prefix read"):
                consume(settled)
        for invalid in (
            queue + complete,  # no expiry owner
            queue + complete + expiry,  # settlement precedes expiry
            queue + expiry + complete.replace("null=1", "null=0"),
            queue + expiry + complete.replace("due=1000", "due=1002"),
            queue + expiry + complete.replace("queued=0", "queued=1"),
            queue + expiry + complete + complete,  # duplicate settlement
            queue + (expiry + complete).replace("now=1001", "now=999"),
            queue + expiry.replace("owner=2", "owner=3") + complete,
            queue + expiry.replace("due=1000", "due=1002") + complete,
        ):
            with self.subTest(log=invalid), self.assertRaises(AssertionError) as caught:
                consume(invalid)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_suffix_exact_frame_length(self):
        queue = "EA_DEADLINE queue id=1 queued=0 due=1000\n"
        arm = "EA_DEADLINE arm owner=1 queued=0 due=1000 now=850 timer=1000\n"
        begin = "EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=990\n"
        complete = "EA_DEADLINE complete id=1 queued=0 due=1000 now=990 null=0\n"
        callback = "EA_COALESCE get id=3 kind=4 failures=0\n"
        reader = "EA_GET state=read len=133 pos=133 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=242d310d0a now=990\n"
        end = (
            "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )

        def check(readers):
            return deadline_completion(
                queue + arm + begin + complete + callback + readers + end,
                1,
                True,
                {"id": 8, "now": 990},
                ("get", "3", 4, 0),
                128 + len(b"$-1\r\n"),
            )

        self.assertEqual(check(reader)["allowance_ms"], -10)
        for invalid in (
            reader.replace("len=133 pos=133", "len=132 pos=132"),
            reader.replace("len=133 pos=133", "len=134 pos=134"),
            reader.replace("pos=133", "pos=132"),
            reader.replace("pending=0", "pending=1"),
        ):
            for tail in ("", reader):
                with (
                    self.subTest(reader=invalid, tail=tail),
                    self.assertRaisesRegex(AssertionError, "reader did not settle"),
                ):
                    check(invalid + tail)

    def test_deadline_older_owner_expires_watched_command(self):
        queues = "EA_DEADLINE queue id=1 queued=0 due=1000\nEA_DEADLINE queue id=2 queued=1 due=1001\n"
        arm = "EA_DEADLINE arm owner=1 queued=0 due=1000 now=150 timer=1000\n"
        expiry = "EA_DEADLINE expiry owner=1 due=1000 now=1000\n"
        owner = "EA_DEADLINE complete id=1 queued=0 due=1000 now=1000 null=1\n"
        watched = "EA_DEADLINE complete id=2 queued=1 due=1001 now=1000 null=1\n"
        drain = "EA_DRAIN begin id=7 fd=10 now=990\nEA_DRAIN end id=7 fd=-1\n"

        def check(tail):
            snapshot = queues + arm + tail
            deadline_observed_completion(
                snapshot, 2, 1001, require_expiry_settlement=True
            )
            with self.assertRaisesRegex(DeadlineInconclusive, "before prefix read"):
                deadline_acquire_prefix(snapshot, 0, 2, 1001, None, None, None, [])

        check(expiry + owner + watched)
        log = queues + arm + drain + expiry + owner + watched
        self.assertTrue(deadline_prefix_expired(log, 7, 2, 1001))
        with self.assertRaisesRegex(DeadlineInconclusive, "expiry dispatched"):
            deadline_suffix_dispatch(log, 7, 1001, 2)
        for tail in (
            owner + watched,
            expiry.replace("owner=1", "owner=2") + owner + watched,
            expiry.replace("due=1000", "due=1001") + owner + watched,
            expiry.replace("now=1000", "now=999") + owner + watched,
            expiry + watched + owner,
            watched + expiry + owner,
            expiry + owner + watched + watched,
            expiry + owner + watched.replace("queued=1", "queued=0"),
            expiry + owner + watched.replace("null=1", "null=0"),
            expiry + owner + watched.replace("now=1000", "now=999"),
        ):
            with self.subTest(tail=tail), self.assertRaises(AssertionError) as caught:
                check(tail)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_read_local_abandon_teardown(self):
        queue = "EA_DEADLINE queue id=2 queued=0 due=1000\n"
        begin = "EA_DRAIN begin id=8 fd=10 now=999\n"
        complete = "EA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\n"
        end = "EA_DRAIN end id=8 fd=-1\n"
        log = queue + begin + complete + end
        with self.assertRaisesRegex(DeadlineInconclusive, "read-local timeout"):
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: log,
                None,
                inconclusive="read-local timeout",
                abandoned=(2, 1000),
            )
        for invalid in (
            log.replace("now=1000", "now=999"),
            log.replace("null=1", "null=0"),
            queue + complete + begin + end,
            queue + begin + end + complete,
            log + complete,
        ):
            with self.subTest(log=invalid), self.assertRaises(AssertionError) as caught:
                deadline_teardown(
                    mock.Mock(),
                    mock.Mock(),
                    lambda invalid=invalid: invalid,
                    None,
                    inconclusive="read-local timeout",
                    abandoned=(2, 1000),
                )
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_read_local_younger_peer_drain(self):
        queues = "EA_DEADLINE queue id=1 queued=0 due=1000\nEA_DEADLINE queue id=2 queued=1 due=1001\n"
        begin = "EA_DRAIN begin id=8 fd=10 now=999\n"
        owner = "EA_DEADLINE complete id=1 queued=0 due=1000 now=1000 null=1\n"
        arm = "EA_DEADLINE arm owner=2 queued=1 due=1001 now=1000 timer=1001\n"
        peer = "EA_DEADLINE complete id=2 queued=1 due=1001 now=1000 null=1\n"
        end = "EA_DRAIN end id=8 fd=-1\n"

        def check(log):
            deadline_observed_completion(log, 2, 1001)
            for identity, due in ((1, 1000), (2, 1001)):
                with self.assertRaisesRegex(DeadlineInconclusive, "read-local timeout"):
                    deadline_teardown(
                        mock.Mock(),
                        mock.Mock(),
                        lambda log=log: log,
                        None,
                        inconclusive="read-local timeout",
                        abandoned=(identity, due),
                    )

        valid = queues + begin + owner + arm + peer + end
        check(valid)
        # The first command owns the expired connection even while the next
        # command's timer is moved to its future due during the NULL drain.
        with self.assertRaisesRegex(DeadlineInconclusive, "completion crossed due"):
            deadline_completion(valid, 2, True, {"id": 8, "now": 999})
        for invalid in (
            queues + begin + peer + owner + end,
            queues + owner + begin + peer + end,
            queues + begin + owner + end + peer,
            valid + peer,
            valid.replace("now=1000 null=1", "now=999 null=1"),
            valid.replace(
                "id=1 queued=0 due=1000 now=1000", "id=3 queued=0 due=1000 now=1000"
            ),
            valid.replace(
                "id=2 queued=1 due=1001 now=1000 null=1",
                "id=2 queued=1 due=1001 now=1000 null=0",
            ),
        ):
            with self.subTest(log=invalid), self.assertRaises(AssertionError) as caught:
                check(invalid)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

    def test_deadline_setup_absolute_key(self):
        queue = "EA_DEADLINE queue id=1 queued=0 due=1000\n"
        setup = "EA_DEADLINE arm owner=0 queued=0 due=0 now=10 timer=1010\n"
        arm = "EA_DEADLINE arm owner=1 queued=0 due=1000 now=150 timer=1000\n"
        complete = "EA_DEADLINE complete id=1 queued=0 due=1000 now=850 null=0\n"
        for check in (
            lambda log: deadline_owner(log, 1),
            lambda log: deadline_observed_completion(log, 1, 1000),
        ):
            check(queue + setup + arm + complete)
            for invalid in (1000, 1009, 1011):
                with self.subTest(timer=invalid), self.assertRaises(AssertionError):
                    check(
                        queue
                        + setup.replace("timer=1010", f"timer={invalid}")
                        + arm
                        + complete
                    )

    def test_deadline_prefix_barrier_with_post_drain_null(self):
        begin = "EA_DRAIN begin id=7 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=990\n"
        callback = "EA_SCRIPT state=callback gen=1 slot=1 kind=1\n"
        reader = "EA_GET state=read len=6 pos=6 task=0 pending=1 tokens=1 parked=1 timer=1 bytes=24\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )
        expiry = "EA_DEADLINE expiry owner=2 due=1000 now=1000\nEA_DEADLINE complete id=2 queued=0 due=1000 now=1000 null=1\nEA_COALESCE get id=1 kind=0 failures=1\n"
        segment = begin + callback + reader + end + expiry
        prefix = states(reader)[0]
        expected = coalesced_callbacks(callback)
        verify = mock.Mock(
            side_effect=DeadlineInconclusive("expired at prefix barrier")
        )
        with mock.patch.object(os, "kill") as kill:
            with self.assertRaisesRegex(
                DeadlineInconclusive, "expired at prefix barrier"
            ):
                deadline_stop_after_prefix(
                    pathlib.Path("/proc/123"),
                    lambda: segment,
                    prefix,
                    mock.Mock(),
                    verify,
                    expected,
                )
            kill.assert_not_called()
        self.assertEqual(verify.call_args.args[0], segment)
        self.assertEqual(verify.call_args.args[1]["id"], 7)

    def test_deadline_rejects_foreign_timer_owner(self):
        log = (
            "EA_DEADLINE queue id=1 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=0 queued=0 due=0 now=0 timer=1000\n"
            "EA_DEADLINE arm owner=1 queued=0 due=1000 now=150 timer=1000\n"
            "EA_DEADLINE complete id=1 queued=0 due=1000 now=850 null=0\n"
        )
        deadline_completion(log, 1, False)
        for owner in (0, 2):
            arm = (
                f"EA_DEADLINE arm owner={owner} queued=0 due=1000 now=200 timer=1000\n"
            )
            with self.assertRaisesRegex(AssertionError, "lost timer ownership"):
                deadline_completion(
                    log.replace("EA_DEADLINE complete", arm + "EA_DEADLINE complete"),
                    1,
                    False,
                )
            deadline_completion(log + arm, 1, False)

    def test_deadline_shutdown_access_ledger(self):
        batches = [
            CoalescedBatch(
                [
                    CoalescedFrame("get", "deadline-get", b""),
                    CoalescedFrame("record", "deadline-record", b"", status=404),
                ]
            )
        ]
        for extra in (
            None,
            "deadline-get 200",
            "deadline-get 429",
            "deadline-record 404",
        ):
            lines = ["deadline-get 200", "deadline-record 404"]
            nginx, peer = mock.Mock(), mock.Mock()
            if extra is not None:
                nginx.stop.side_effect = lambda extra=extra, lines=lines: lines.append(
                    extra
                )
            check = lambda nginx=nginx, peer=peer, lines=lines: deadline_teardown(
                nginx, peer, lambda: "", [], access=lambda: lines, batches=batches
            )
            if extra is None:
                check()
            else:
                with self.assertRaisesRegex(AssertionError, "repeated HTTP completion"):
                    check()
        with self.assertRaises(AssertionError):
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: "",
                [],
                access=lambda: ["deadline-get 429", "deadline-record 404"],
                batches=batches,
            )

        saved = CoalescedBatch(
            [CoalescedFrame("get", "deadline-get", b"$-1\r\n")], split=1
        )
        saved.queued.set()
        unstarted = CoalescedBatch(
            [CoalescedFrame("record", "deadline-record", b":1\r\n", status=404)],
            split=1,
        )
        saved_log = (
            "EA_DEADLINE queue id=2 queued=0 due=1000\n"
            "EA_DEADLINE arm owner=2 queued=0 due=1000 now=150 timer=1000\n"
            "EA_DRAIN begin id=7 fd=10 now=150\nEA_DRAIN end id=7 fd=10\n"
            "EA_DRAIN begin id=8 fd=10 command=AA timer=1 due=1000 reconnect=BB retry=0 now=991\n"
            "EA_DEADLINE complete id=2 queued=0 due=1000 now=991 null=0\n"
            "EA_COALESCE get id=7 kind=4 failures=0\n"
            "EA_GET state=read len=5 pos=5 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=3a310d0a00\n"
            "EA_DRAIN end id=8 fd=-1 command=AA timer=1 due=1000 reconnect=BB retry=0\n"
        )

        def saved_check(initial, shutdown=()):
            lines = list(initial)
            nginx = mock.Mock()
            nginx.stop.side_effect = lambda: lines.extend(shutdown)
            deadline_teardown(
                nginx,
                mock.Mock(),
                lambda: saved_log,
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
                access=lambda: lines,
                batches=[saved, unstarted],
                completed_batches=[saved],
            )

        with self.assertRaisesRegex(DeadlineInconclusive, "late resumed sample"):
            saved_check(["deadline-get 200"])
        for initial, shutdown in (
            ([], ()),
            (["deadline-get 200"], ("deadline-get 200",)),
            (["deadline-get 200"], ("deadline-get 429",)),
            ([], ("deadline-get 429",)),
        ):
            with (
                self.subTest(initial=initial, shutdown=shutdown),
                self.assertRaisesRegex(
                    AssertionError, "repeated HTTP completion"
                ) as caught,
            ):
                saved_check(initial, shutdown)
            self.assertNotIsInstance(caught.exception, DeadlineInconclusive)

        # A batch with no successful completion still has no required HTTP row.
        with self.assertRaisesRegex(DeadlineInconclusive, "unstarted"):
            deadline_teardown(
                mock.Mock(),
                mock.Mock(),
                lambda: "",
                None,
                inconclusive="unstarted",
                access=list,
                batches=[unstarted],
            )

    def test_deadline_shutdown_callback_ledger(self):
        callback = "EA_COALESCE get id=3 kind=4 failures=0\n"
        expected = [("get", "3", 4, 0)]
        lines = [callback]
        nginx, peer = mock.Mock(), mock.Mock()
        deadline_teardown(nginx, peer, lambda: "".join(lines), expected)
        nginx.stop.side_effect = lambda: lines.append(callback)
        with self.assertRaisesRegex(AssertionError, "wrong FIFO callback"):
            deadline_teardown(nginx, peer, lambda: "".join(lines), expected)

    def test_deadline_shutdown_completion_ledger(self):
        callback = "EA_COALESCE get id=3 kind=4 failures=0\n"
        completion = "EA_DEADLINE complete id=3 queued=0 due=1000 now=900 null=0\n"
        lines = [
            "EA_DEADLINE queue id=3 queued=0 due=1000\n",
            callback,
            completion,
            "EA_DEADLINE idle owner=0 now=900\n",
        ]
        expected = [("get", "3", 4, 0)]
        completions = deadline_rows("".join(lines), "complete")
        nginx, peer = mock.Mock(), mock.Mock()
        deadline_teardown(
            nginx, peer, lambda: "".join(lines), expected, completions=completions
        )
        nginx.stop.side_effect = lambda: lines.append(completion)
        with self.assertRaisesRegex(
            AssertionError, "shutdown changed completion ledger"
        ):
            deadline_teardown(
                nginx, peer, lambda: "".join(lines), expected, completions=completions
            )

    def test_deadline_shutdown_script_post_ledger(self):
        post = (
            "EA_SCRIPT state=post "
            + " ".join(f"{key}=1" for key in FIELDS)
            + " bytes=61\n"
        )
        lines = [post]
        posts = script_states(post)
        nginx, peer = mock.Mock(), mock.Mock()
        deadline_teardown(nginx, peer, lambda: "".join(lines), [], posts=posts)
        nginx.stop.side_effect = lambda: lines.append(post)
        with self.assertRaisesRegex(
            AssertionError, "shutdown changed SCRIPT post ledger"
        ):
            deadline_teardown(nginx, peer, lambda: "".join(lines), [], posts=posts)

    def test_deadline_inconclusive_preserves_teardown_failure(self):
        nginx, peer = mock.Mock(), mock.Mock()
        with self.assertRaisesRegex(DeadlineInconclusive, "late"):
            deadline_teardown(nginx, peer, lambda: "", None, inconclusive="late")
        for target in (nginx.stop, peer.wait_closed, peer.stop):
            target.side_effect = ValueError("cleanup failure")
            with self.assertRaisesRegex(ValueError, "cleanup failure"):
                deadline_teardown(nginx, peer, lambda: "", None, inconclusive="late")
            target.side_effect = None
        with (
            mock.patch.dict(
                deadline_teardown.__globals__,
                coalesced_check_sanitizers=mock.Mock(
                    side_effect=ValueError("sanitizer failure")
                ),
            ),
            self.assertRaisesRegex(ValueError, "sanitizer failure"),
        ):
            deadline_teardown(nginx, peer, lambda: "", None, inconclusive="late")

    def test_deadline_prefix_revalidation(self):
        base = {"length": 10, "pos": 10, "bytes": ""}
        frame = CoalescedFrame("get", "x", b"$-1\r\n")
        reader = "EA_GET state=read len=11 pos=11 task=0 pending=1 tokens=1 parked=1 timer=1 bytes=24\n"
        check = lambda segment: deadline_check_prefix(segment, base, b"", frame, 1, [])
        self.assertEqual(check(reader), check(reader + reader))
        for old, new in (
            ("tokens=1", "tokens=0"),
            ("parked=1", "parked=0"),
            ("task=0", "task=1"),
            ("bytes=24", "bytes=2a"),
        ):
            with self.assertRaisesRegex(
                AssertionError, "withheld prefix state changed"
            ):
                check(reader + reader.replace(old, new))
        for kind in ("script", "record"):
            frame.kind = kind
            self.assertIsNotNone(
                check(reader.replace("tokens=1 parked=1", "tokens=0 parked=0"))
            )
            with self.assertRaisesRegex(
                AssertionError, "withheld prefix state changed"
            ):
                check(reader)

    def test_deadline_prefix_checks_at_barriers(self):
        batch, peer = CoalescedBatch([]), mock.Mock()
        verify = mock.Mock(side_effect=AssertionError("bad prefix"))
        with self.assertRaisesRegex(AssertionError, "bad prefix"):
            deadline_permit_suffix(batch, peer, verify, lambda: "fresh")
        self.assertFalse(batch.suffix_permit.is_set())
        verify.assert_called_once_with("fresh")
        verify.reset_mock()
        verify.side_effect = DeadlineSettlementPending("expiry settlement pending")
        with self.assertRaisesRegex(DeadlineSettlementPending, "settlement pending"):
            deadline_permit_suffix(batch, peer, verify, lambda: "fresh")
        self.assertFalse(batch.suffix_permit.is_set())
        verify.reset_mock(side_effect=True)
        deadline_permit_suffix(batch, peer, verify, lambda: "fresh")
        self.assertTrue(batch.suffix_permit.is_set())
        prefix = {"tokens": 1}
        drain = {"readers": [prefix]}
        with (
            mock.patch.dict(
                deadline_stop_after_prefix.__globals__,
                coalesced_prefix_drain=mock.Mock(return_value=drain),
                wait_until=lambda predicate, *_: predicate(),
            ),
            mock.patch.object(os, "kill") as kill,
        ):
            verify.side_effect = AssertionError("bad drain prefix")
            with self.assertRaisesRegex(AssertionError, "bad drain prefix"):
                deadline_stop_after_prefix(
                    pathlib.Path("/proc/123"), lambda: "fresh", prefix, peer, verify
                )
            kill.assert_not_called()
            verify.side_effect = None
            self.assertEqual(
                deadline_stop_after_prefix(
                    pathlib.Path("/proc/123"), lambda: "fresh", prefix, peer, verify
                ),
                drain,
            )
            kill.assert_called_once_with(123, signal.SIGSTOP)

    def test_deadline_release_classification(self):
        for boundary in (False, True):
            self.assertTrue(deadline_release_on_time(999, 999, 1000, boundary))
        for release, resumed in ((1000, 999), (999, 1000), (1001, 1001)):
            self.assertFalse(deadline_release_on_time(release, resumed, 1000, False))
            with self.assertRaisesRegex(
                DeadlineInconclusive, "boundary release was late"
            ):
                deadline_release_on_time(release, resumed, 1000, True)

    def test_deadline_inconclusive_entrypoint(self):
        args = [
            "test_runtime_protocol.py",
            "--nginx-binary",
            "/nginx",
            "--module",
            "/module",
            "--root",
            "/run",
            "--family",
            "deadline",
            "--case",
            "whole",
        ]
        baseline = mock.Mock(side_effect=DeadlineInconclusive("late"))
        with (
            mock.patch.object(sys, "argv", args),
            mock.patch.dict(main.__globals__, test_deadline_baseline=baseline),
            mock.patch("builtins.print") as output,
        ):
            main()
            output.assert_called_once_with("INCONCLUSIVE: late", flush=True)
            baseline.side_effect = AssertionError("real failure")
            with self.assertRaisesRegex(AssertionError, "real failure"):
                main()

    def test_suffix_write_before_response(self):
        batch, peer, client = CoalescedBatch([]), mock.Mock(), object()

        def wait(event, label, timeout):
            if event is batch.suffix_ready:
                self.assertFalse(batch.suffix_permit.is_set())
                batch.suffix_ready.set()
            else:
                self.assertIs(event, batch.suffix_sent)
                self.assertTrue(batch.suffix_permit.is_set())
                batch.suffix_sent.set()

        peer.wait.side_effect = wait
        with (
            mock.patch.object(select, "select", return_value=([client], [], [])),
            self.assertRaisesRegex(AssertionError, "readable before suffix write"),
        ):
            coalesced_wait_suffix_sent(batch, [(client, None)], peer)
        self.assertFalse(batch.suffix_permit.is_set())
        peer.reset_mock()
        with mock.patch.object(select, "select", return_value=([], [], [])):
            coalesced_wait_suffix_sent(batch, [(client, None)], peer)
        self.assertTrue(batch.suffix_sent.is_set())
        self.assertEqual(peer.wait.call_count, 2)

    def test_suffix_completion_required(self):
        batch, peer = CoalescedBatch([]), mock.Mock()
        peer.wait.side_effect = [None, AssertionError("suffix write incomplete")]
        with self.assertRaisesRegex(AssertionError, "suffix write incomplete"):
            coalesced_wait_suffix_sent(batch, [], peer)
        self.assertTrue(batch.suffix_permit.is_set())

    def test_suffix_rechecks_prefix_before_permission(self):
        batch, peer = CoalescedBatch([]), mock.Mock()
        with self.assertRaisesRegex(AssertionError, "prefix reader changed"):
            coalesced_wait_suffix_sent(batch, [], peer, lambda: None)
        self.assertFalse(batch.suffix_permit.is_set())

    def test_final_idle_rechecked_after_shutdown(self):
        end = (
            "EA_DRAIN end id=9 fd=-1 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        )
        get = "EA_GET state=timeout len=4 pos=4 task=0 pending=0 tokens=0 parked=0 timer=0 bytes= now=100\n"
        script = "EA_SCRIPT state=timeout gen=1 slot=0 queued=2 called=2 outstanding=0 ready=1 connected=1 timer=0 disconnecting=0 reconnect=0 cleanup=0 kind=0 length=0 bytes=\n"
        clean = end + get + script
        coalesced_require_final_idle(clean, 9)
        with self.assertRaisesRegex(AssertionError, "final idle resources"):
            coalesced_require_final_idle(
                clean + get.replace("parked=0", "parked=1") + script, 9
            )

    def test_timeout_pair_order(self):
        end = (
            "EA_DRAIN end id=9 fd=-1 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        )
        get = "EA_GET state=timeout len=4 pos=4 task=0 pending=0 tokens=0 parked=0 timer=0 bytes= now=100\n"
        script = "EA_SCRIPT state=timeout gen=1 slot=0 queued=2 called=2 outstanding=0 ready=1 connected=1 timer=0 disconnecting=0 reconnect=0 cleanup=0 kind=0 length=0 bytes=\n"
        self.assertIsNotNone(coalesced_final_idle(end + get + script, 9))
        for tail in (
            get + get + script,
            script + get + script,
            get + script + get,
            get + script + script,
        ):
            self.assertIsNone(coalesced_final_idle(end + tail, 9))

    def test_prefix_drain_first_read_and_all_owners(self):
        begin = "EA_DRAIN begin id=7 fd=11 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        )
        reader = "EA_GET state=read len=4 pos=1 task=0 pending=1 tokens=1 parked=1 timer=1 bytes=\n"
        callback = "EA_COALESCE get id=3 kind=4 failures=0\n"
        expected = [("get", "3", 4, 0)]
        self.assertIsNotNone(
            coalesced_prefix_drain(
                begin + callback + reader + reader + end, expected, 1
            )
        )
        self.assertIsNone(
            coalesced_prefix_drain(
                begin + reader + callback + reader + end, expected, 1
            )
        )
        for key in ("pending", "tokens", "parked", "timer"):
            bad = reader.replace(f"{key}=1", f"{key}=0")
            self.assertIsNone(
                coalesced_prefix_drain(
                    begin + callback + reader + bad + reader + end, expected, 1
                )
            )

    def test_suffix_release_rechecks_socket(self):
        batch = CoalescedBatch([])
        client = object()
        with (
            mock.patch.object(
                select, "select", return_value=([client], [], [])
            ) as poll,
            self.assertRaisesRegex(AssertionError, "completed early"),
        ):
            coalesced_release_suffix(batch, [(client, None)])
        poll.assert_called_once_with([client], [], [], 0)
        self.assertFalse(batch.suffix.is_set())
        with mock.patch.object(select, "select", return_value=([], [], [])):
            coalesced_release_suffix(batch, [(client, None)])
        self.assertTrue(batch.suffix.is_set())

    def test_all_timeout_pairs_must_be_idle(self):
        end = (
            "EA_DRAIN end id=9 fd=-1 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        )
        get = "EA_GET state=timeout len=4 pos=4 task=0 pending=0 tokens=0 parked=0 timer=0 bytes= now=100\n"
        script = "EA_SCRIPT state=timeout gen=1 slot=0 queued=2 called=2 outstanding=0 ready=1 connected=1 timer=0 disconnecting=0 reconnect=0 cleanup=0 kind=0 length=0 bytes=\n"
        clean = get + script
        self.assertIsNotNone(coalesced_final_idle(end + clean + clean, 9))
        for old, new in (
            ("task=0", "task=1"),
            ("tokens=0", "tokens=1"),
            ("timer=0", "timer=1"),
            ("pos=4", "pos=3"),
        ):
            self.assertIsNone(
                coalesced_final_idle(end + get.replace(old, new) + script + clean, 9)
            )
        for old, new in (
            ("ready=1", "ready=0"),
            ("reconnect=0", "reconnect=1"),
            ("disconnecting=0", "disconnecting=1"),
            ("timer=0", "timer=1"),
            ("outstanding=0", "outstanding=1"),
        ):
            self.assertIsNone(
                coalesced_final_idle(end + get + script.replace(old, new) + clean, 9)
            )

    def test_final_access_after_shutdown(self):
        frames = [
            CoalescedFrame("get", "allow", b""),
            CoalescedFrame("record", "record", b"", status=404),
            CoalescedFrame("script", "ignored", b""),
        ]
        batches = [CoalescedBatch(frames)]
        lines = ["allow 200", "record 404"]
        nginx, peer = mock.Mock(), mock.Mock()
        coalesced_teardown(
            nginx, peer, check_log=lambda: coalesced_check_access(lines, batches)
        )
        nginx.stop.assert_called_once()
        for duplicate in ("allow 200", "allow 429", "record 404"):
            with self.assertRaisesRegex(AssertionError, "repeated HTTP completion"):
                coalesced_teardown(
                    nginx,
                    peer,
                    check_log=lambda duplicate=duplicate: coalesced_check_access(
                        lines + [duplicate], batches
                    ),
                )

    def test_intermediate_read_ownership_and_timer(self):
        begin = "EA_DRAIN begin id=7 fd=11 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        )
        partial = "EA_GET state=read len=4 pos=1 task=0 pending=1 tokens=2 parked=2 timer=1 bytes=\n"
        settled = "EA_GET state=read len=4 pos=4 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=\n"
        callbacks = "EA_COALESCE get id=3 kind=4 failures=0\nEA_COALESCE get id=4 kind=4 failures=0\n"
        expected = [("get", "3", 4, 0), ("get", "4", 4, 0)]

        def witness(middle, after):
            return coalesced_drain(
                begin + partial + middle + callbacks + settled + after + settled + end,
                expected,
                require_partial=True,
                require_settled=True,
            )

        self.assertIsNotNone(witness(partial, settled))
        for key in ("tokens", "parked"):
            self.assertIsNone(witness(partial.replace(f"{key}=2", f"{key}=1"), settled))
        for key in ("timer", "pending"):
            self.assertIsNone(witness(partial.replace(f"{key}=1", f"{key}=0"), settled))
        self.assertIsNone(witness(partial.replace("task=0", "task=1"), settled))
        self.assertIsNotNone(witness(partial.replace("len=4", "len=5"), settled))
        self.assertIsNone(witness(partial.replace("pos=1", "pos=2"), settled))
        self.assertIsNone(witness(partial.replace("len=4", "len=3"), settled))
        self.assertIsNone(witness(partial.replace("len=4", "len=1"), settled))
        self.assertIsNone(witness(partial, settled.replace("timer=1", "timer=0")))

    def test_parked_sockets_checked_before_release(self):
        batch = CoalescedBatch([])
        proc = pathlib.Path("/proc/123")
        peer = mock.Mock()
        clients = [object(), object()]
        with (
            mock.patch.object(os, "kill"),
            mock.patch.object(pathlib.Path, "read_text", return_value="State: T"),
            mock.patch.object(
                select, "select", return_value=([clients[1]], [], [])
            ) as poll,
            self.assertRaisesRegex(AssertionError, "parked GET readable"),
        ):
            coalesced_release(proc, "inode", batch, peer, [(c, None) for c in clients])
        poll.assert_called_once_with(clients, [], [], 0)
        self.assertFalse(batch.release.is_set())

    def test_shutdown_log_and_prior_failure(self):
        nginx, peer = mock.Mock(), mock.Mock()
        warning = "2026/11/29 03:07:58 [warn] 123#123: *7 error_abuse: Redis check returned unexpected reply (type=6, detail_len=18), client: 127.0.0.1"
        eval_warning = "2026/11/29 03:07:58 [warn] 123#123: error_abuse: Redis EVAL returned unexpected reply (type=6, detail_len=18)"
        coalesced_check_log(warning + "\n" + eval_warning, 2)
        with self.assertRaisesRegex(AssertionError, "failure path"):
            coalesced_check_log(warning, 0)
        for bad in (
            warning.replace("[warn]", "[alert]"),
            warning.replace("Redis check", "Redis other"),
            warning.replace("error_abuse:", "other:"),
            "[error] unrelated returned unexpected reply",
        ):
            with self.assertRaisesRegex(
                AssertionError, "unexpected COALESCE error log"
            ):
                coalesced_check_log(bad, 1)

        def check():
            coalesced_check_log(warning + "\n[alert] shutdown", 1)

        with self.assertRaisesRegex(AssertionError, "unexpected COALESCE error log"):
            coalesced_teardown(nginx, peer, check_log=check)
        with self.assertRaisesRegex(ValueError, "original"):
            try:
                raise ValueError("original")
            finally:
                coalesced_teardown(nginx, peer, check_log=check)

    def test_timer_boundaries(self):
        begin = "EA_DRAIN begin id=7 fd=11 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        end = (
            "EA_DRAIN end id=7 fd=-1 command=AA timer=1 due=100 reconnect=BB retry=0\n"
        )
        body = "EA_COALESCE get id=3 kind=4 failures=0\nEA_GET state=read len=1 pos=1 task=0 pending=0 tokens=0 parked=0 timer=1 bytes=\n"
        expected = [("get", "3", 4, 0)]
        self.assertIsNotNone(coalesced_drain(begin + body + end, expected))
        for bad_begin, bad_end in (
            (begin.replace("timer=1", "timer=0"), end),
            (begin, end.replace("timer=1", "timer=0")),
            (begin.replace("timer=1", "timer=0"), end.replace("timer=1", "timer=0")),
        ):
            with (
                self.subTest(begin=bad_begin, end=bad_end),
                self.assertRaisesRegex(AssertionError, "timer/due transition"),
            ):
                coalesced_drain(bad_begin + body + bad_end, expected)

    def test_prefix_follows_callback(self):
        first = b"$-1\r\n"
        last = integer_reply(1, 10, 1234567890, 1)
        split = len(last) - 1
        base = {"length": 94, "pos": 94, "bytes": (b"b" * 32).hex()}
        prefix = first + last[:split]
        callback = "EA_COALESCE get id=3 kind=4 failures=0\n"
        reader = f"EA_GET state=read len={94 + len(prefix)} pos={94 + len(first) + 27} task=1 pending=1 tokens=0 parked=0 timer=1 bytes={(b'b' * 32 + prefix)[-32:].hex()}\n"
        args = (base, first, last, split, [("get", "3", 4, 0)], 0)
        self.assertIsNotNone(coalesced_prefix(callback + reader, *args))
        self.assertIsNotNone(coalesced_prefix(callback + reader + reader, *args))
        self.assertIsNone(
            coalesced_prefix(
                callback + reader + reader.replace("task=1", "task=0"), *args
            )
        )
        self.assertIsNone(coalesced_prefix(reader + callback, *args))

    def test_response_deadline_and_close(self):
        frame = CoalescedFrame("get", "x", b"$-1\r\n")
        client = mock.Mock()
        client.recv.side_effect = [b"x", b""]
        with (
            mock.patch.object(time, "monotonic", side_effect=[0.0, 0.1, 0.6]),
            self.assertRaisesRegex(AssertionError, "response deadline expired"),
        ):
            coalesced_http(client, frame)
        client.close.assert_called_once()
        client = mock.Mock()
        client.recv.side_effect = TimeoutError("late")
        with self.assertRaisesRegex(AssertionError, "response deadline expired"):
            coalesced_http(client, frame)
        client.close.assert_called_once()
        client = mock.Mock()
        client.recv.side_effect = OSError("broken")
        with self.assertRaisesRegex(OSError, "broken"):
            coalesced_http(client, frame)
        client.close.assert_called_once()


DEADLINE_ROW = re.compile(
    r"EA_DEADLINE (queue|arm|complete|idle) ((?:[a-z]+=[0-9]+ ?)+)"
)
DEADLINE_ARM = re.compile(
    r"EA_DEADLINE arm owner=[0-9]+ queued=[0-9]+ due=[0-9]+ "
    r"now=[0-9]+ timer=[0-9]+ ?"
)


def deadline_rows(log, kind):
    if kind == "arm":
        for marker in re.finditer(r"EA_DEADLINE arm(?= |\n|$)[^\n]*", log):
            if DEADLINE_ARM.fullmatch(marker[0]) is None:
                raise AssertionError("DEADLINE malformed arm marker")
    return [
        {key: int(value) for key, value in re.findall(r"([a-z]+)=([0-9]+)", m[2])}
        for m in DEADLINE_ROW.finditer(log)
        if m[1] == kind
    ]


def deadline_owner(log, identity):
    """Production timer keys must equal the original live owner's due time."""
    queues = [r for r in deadline_rows(log, "queue") if r["id"] == identity]
    arms = [r for r in deadline_rows(log, "arm") if r["owner"] == identity]
    if len(queues) != 1 or not arms:
        raise AssertionError("DEADLINE missing unique queue/timer owner")
    queued_match = re.search(rf"EA_DEADLINE queue id={identity} ", log)
    owned = list(re.finditer(rf"EA_DEADLINE arm owner={identity} ", log))
    settled = re.search(rf"EA_DEADLINE complete id={identity} ", log)
    if settled is not None and any(arm.start() > settled.start() for arm in owned):
        raise AssertionError("DEADLINE activity refresh followed completion")
    # Only the initial command may use a connection-establishment timer.
    # Later commands own their timer from enqueue, or from the previous
    # queued command's completion if both were queued during setup.
    previous = list(
        re.finditer(r"EA_DEADLINE queue id=(\d+) ", log[: queued_match.start()])
    )
    start = queued_match.end()
    oldest_ms = queues[0]["queued"]
    if previous:
        completed = list(
            re.finditer(rf"EA_DEADLINE complete id={previous[-1][1]} ", log)
        )
        if len(completed) != 1:
            raise AssertionError("DEADLINE previous command did not settle uniquely")
        start = max(queued_match.end(), completed[0].end())
        predecessor = deadline_rows(log[completed[0].start() :], "complete")[0]
        oldest_ms = max(oldest_ms, predecessor["now"])
    if any(arm.start() < start for arm in owned):
        raise AssertionError("DEADLINE command armed before becoming oldest")
    stop = settled.start() if settled is not None else len(log)
    for match in DEADLINE_ROW.finditer(log, start, stop):
        if match[1] != "arm":
            continue
        row = deadline_rows(match[0], "arm")[0]
        if row["owner"] != identity:
            if (
                not previous
                and row["owner"] == 0
                and match.start() < owned[0].start()
                and row["timer"] == row["now"] + queues[0]["due"] - queues[0]["queued"]
            ):
                continue
            raise AssertionError("DEADLINE connected command lost timer ownership")
    arms = deadline_rows(log[start:stop], "arm")
    arms = [row for row in arms if row["owner"] == identity]
    queued = queues[0]
    if queued["due"] - queued["queued"] != 1000:
        raise AssertionError("DEADLINE enqueue duration drift")
    for arm in arms:
        if arm["now"] < oldest_ms:
            raise AssertionError("DEADLINE command armed before becoming oldest")
        if (arm["queued"], arm["due"], arm["timer"]) != (
            queued["queued"],
            queued["due"],
            max(queued["due"], arm["now"]),
        ):
            raise AssertionError("DEADLINE oldest-command due extended by activity")
    return queued, arms


def deadline_completion(
    log, identity, boundary, dispatch=None, callback=None, expected_length=None
):
    queued, arms = deadline_owner(log, identity)
    complete = [r for r in deadline_rows(log, "complete") if r["id"] == identity]
    if len(complete) != 1:
        raise AssertionError("DEADLINE missing exactly one successful completion")
    row = complete[0]
    if (row["queued"], row["due"]) != (queued["queued"], queued["due"]):
        raise AssertionError("DEADLINE completion changed ownership")
    if not any(arm["now"] > queued["queued"] for arm in arms):
        raise AssertionError("DEADLINE no witnessed activity refresh")
    if any(arm["now"] > row["now"] for arm in arms):
        raise AssertionError("DEADLINE activity refresh followed completion")
    if complete[0]["null"]:
        if dispatch is not None and dispatch["now"] < queued["due"]:
            after, before = deadline_read_bounds(log, dispatch["id"])
            settlement = re.search(rf"EA_DEADLINE complete id={identity} [^\n]*", log)
            if (
                settlement is None
                or settlement.start() < after
                or settlement.end() > before
                or row["now"] < dispatch["now"]
            ):
                raise AssertionError("DEADLINE timeout completion outside suffix read")
            if row["now"] < queued["due"]:
                deadline_connection_timeout(
                    log, identity, queued["due"], read_local=True
                )
            else:
                deadline_late_completion(
                    log,
                    identity,
                    queued["due"],
                    after,
                    before,
                    dispatch["now"],
                )
            raise DeadlineInconclusive(
                "DEADLINE boundary completion crossed due; attempt inconclusive"
            )
        raise AssertionError("DEADLINE missing exactly one successful completion")
    if dispatch is not None:
        after, before = deadline_read_bounds(log, dispatch["id"])
        match = re.search(rf"EA_DEADLINE complete id={identity} [^\n]*", log)
        if (
            match is None
            or match.start() < after
            or match.end() > before
            or row["now"] < dispatch["now"]
        ):
            raise AssertionError("DEADLINE successful completion outside suffix read")
        if callback is None:
            raise AssertionError("DEADLINE missing expected suffix callback")
        suffix = coalesced_drain(log, [callback], require_settled=True)
        if (
            suffix is None
            or suffix["id"] != dispatch["id"]
            or expected_length is None
            or suffix["terminal_reader"]["length"] != expected_length
        ):
            raise AssertionError("DEADLINE suffix callback reader did not settle")
        body = log[after:before]
        completion = re.search(rf"EA_DEADLINE complete id={identity} [^\n]*", body)
        callbacks = [
            callback_match
            for callback_match, callback_row in coalesced_callback_rows(body)
            if callback_row == callback
        ]
        if completion is None or len(callbacks) != 1:
            raise AssertionError("DEADLINE suffix completion/callback order drift")
        callback_match = callbacks[0]
        reader = re.search(r"EA_GET state=read[^\n]*", body[callback_match.end() :])
        if (
            completion.end() > callback_match.start()
            or re.search(
                r"EA_GET state=read[^\n]*",
                body[completion.end() : callback_match.start()],
            )
            is not None
            or reader is None
        ):
            raise AssertionError("DEADLINE suffix completion/callback order drift")
    allowance = row["now"] - row["due"]
    if boundary:
        # Resume 10 ms before due; only the actual traced completion proves
        # the measured pre-deadline scheduling allowance (never a late reply).
        if not -25 <= allowance < 0:
            raise AssertionError("DEADLINE boundary outside measured allowance")
    elif allowance >= 0:
        raise AssertionError(
            "DEADLINE expected early completion missed; reached oldest due time"
        )
    return {"queue": queued, "arms": arms, "complete": row, "allowance_ms": allowance}


def deadline_late_completion(log, identity, due, after=0, before=None, dispatched=0):
    rows = [row for row in deadline_rows(log, "complete") if row["id"] == identity]
    queues = [row for row in deadline_rows(log, "queue") if row["id"] == identity]
    matches = list(re.finditer(rf"EA_DEADLINE complete id={identity} [^\n]*", log))
    limit = len(log) if before is None else before
    if (
        len(rows) != 1
        or len(queues) != 1
        or len(matches) != 1
        or (rows[0]["queued"], rows[0]["due"]) != (queues[0]["queued"], due)
        or queues[0]["due"] != due
        or rows[0]["null"] != 1
        or rows[0]["now"] < max(due, dispatched)
        or matches[0].start() < after
        or matches[0].end() > limit
    ):
        raise AssertionError("DEADLINE invalid late timeout settlement")
    return rows[0]


def deadline_read_bounds(log, drain_id):
    begin = re.search(rf"EA_DRAIN begin id={drain_id} [^\n]*", log)
    end = (
        re.search(rf"EA_DRAIN end id={drain_id} [^\n]*", log[begin.end() :])
        if begin
        else None
    )
    if begin is None or end is None:
        raise AssertionError("DEADLINE suffix read did not finish")
    limit = begin.end() + end.start()
    if "EA_DRAIN begin" in log[begin.end() : limit]:
        raise AssertionError("DEADLINE nested suffix read")
    return begin.end(), limit


def deadline_attempt_settled(log, prefix_drain, identity):
    if not any(row["id"] == identity for row in deadline_rows(log, "complete")):
        return False
    reads = [
        int(value)
        for value in re.findall(r"EA_DRAIN begin id=(\d+) ", log)
        if int(value) > prefix_drain
    ]
    return not reads or re.search(rf"EA_DRAIN end id={reads[0]} ", log) is not None


def deadline_expiries(log):
    """Ignore only ownerless idle wakeups with a proved empty command queue."""
    result = []
    expiry = re.compile(r"EA_DEADLINE expiry owner=(\d+) due=(\d+) now=(\d+)")
    for marker in re.finditer(r"EA_DEADLINE expiry[^\n]*", log):
        match = expiry.match(log, marker.start(), marker.end())
        if match is None or match.end() != marker.end():
            raise AssertionError("DEADLINE malformed expiry marker")
        owner, due, _ = map(int, match.groups())
        before = log[: match.start()]
        settled = {row["id"] for row in deadline_rows(before, "complete")}
        pending = [
            row for row in deadline_rows(before, "queue") if row["id"] not in settled
        ]
        if owner == 0 and due == 0 and not pending:
            continue
        result.append(match)
    return result


def deadline_connection_timeout(
    log, identity, due, read_local=False, allow_pending=False
):
    """Validate the oldest owner's timer/read timeout and its FIFO NULL drain."""
    queues = deadline_rows(log, "queue")
    if any(row["due"] - row["queued"] != 1000 for row in queues):
        raise AssertionError("DEADLINE enqueue duration drift")
    expiries = deadline_expiries(log)
    limit = len(log)
    unfinished = False
    if read_local:
        if expiries:
            raise AssertionError("DEADLINE invalid abandoned command settlement")
        completions = list(re.finditer(r"EA_DEADLINE complete [^\n]*", log))
        anchor = next(
            (
                match
                for match in completions
                if (row := deadline_rows(match[0], "complete")[0])["null"] == 1
                and row["now"] >= row["due"]
            ),
            None,
        )
        if anchor is None:
            raise AssertionError("DEADLINE invalid abandoned command settlement")
        row = deadline_rows(anchor[0], "complete")[0]
        owner, owner_due, now = row["id"], row["due"], row["now"]
        begins = list(
            re.finditer(
                r"EA_DRAIN begin id=(\d+) [^\n]*now=(\d+)", log[: anchor.start()]
            )
        )
        if not begins:
            raise AssertionError("DEADLINE invalid abandoned command settlement")
        begin = begins[-1]
        if int(begin[2]) >= owner_due:
            raise AssertionError("DEADLINE read-local timeout entered at or after due")
        prior_drains = list(re.finditer(r"EA_DRAIN (begin|end) ", log[: begin.start()]))
        if (
            prior_drains
            and prior_drains[-1][1] == "begin"
            or re.search(rf"EA_DRAIN end id={begin[1]} ", log[: begin.start()])
        ):
            raise AssertionError("DEADLINE invalid abandoned command settlement")
        if allow_pending and not re.search(
            rf"EA_DRAIN end id={begin[1]} ", log[begin.end() :]
        ):
            # Only the final open read can still append its settlement. A new
            # drain or mismatched end already makes this snapshot invalid.
            if re.search(r"EA_DRAIN (?:begin|end) ", log[begin.end() :]):
                raise AssertionError("DEADLINE invalid abandoned command settlement")
            after = begin.end()
            unfinished = True
        else:
            after, limit = deadline_read_bounds(log, int(begin[1]))
        # A due yield breaks the native loop before another hiredis call.
        # Even an open snapshot cannot settle NULL from that same read.
        if re.search(r"EA_DRAIN yield[^\n]*", log[after : anchor.start()]):
            raise AssertionError("DEADLINE read-local settlement after due yield")
        deadline_late_completion(log, owner, owner_due, after, limit, int(begin[2]))
        start = anchor.start()
        if any(match.end() > limit for match in completions if match.start() >= start):
            raise AssertionError("DEADLINE invalid abandoned command settlement")
    else:
        if len(expiries) != 1:
            raise AssertionError("DEADLINE invalid abandoned command settlement")
        anchor = expiries[0]
        owner, owner_due, now = map(int, anchor.groups())
        start = anchor.end()
    before = log[: anchor.start()]
    owner_arms = [row for row in deadline_rows(before, "arm") if row["owner"] == owner]
    if owner_arms and now < max(owner_arms[-1]["now"], owner_arms[-1]["timer"]):
        raise AssertionError("DEADLINE invalid abandoned command settlement")
    settled = {row["id"] for row in deadline_rows(before, "complete")}
    pending = [
        row for row in deadline_rows(before, "queue") if row["id"] not in settled
    ]
    rows = deadline_rows(log[start:], "complete")
    if (
        not pending
        or (pending[0]["id"], pending[0]["due"]) != (owner, owner_due)
        or now < owner_due
        or not any(row["id"] == identity and row["due"] == due for row in pending)
        or len(rows) > len(pending)
        or [row["id"] for row in rows]
        != [row["id"] for row in (pending[: len(rows)] if unfinished else pending)]
        or any(
            (row["queued"], row["due"], row["null"])
            != (queue["queued"], queue["due"], 1)
            or row["now"] < now
            for queue, row in zip(pending[: len(rows)], rows, strict=True)
        )
        or any(right["now"] < left["now"] for left, right in itertools.pairwise(rows))
    ):
        raise AssertionError("DEADLINE invalid abandoned command settlement")
    return None if unfinished else anchor


def deadline_observed_completion(
    log, identity, due, require_expiry_settlement=False, allow_pending=False
):
    queues = deadline_rows(log, "queue")
    rows = deadline_rows(log, "complete")
    active = [row for row in queues if row["id"] == identity]
    if any(row["due"] - row["queued"] != 1000 for row in queues):
        raise AssertionError("DEADLINE enqueue duration drift")
    if len(active) != 1 or active[0]["due"] != due:
        raise AssertionError("DEADLINE invalid abandoned command settlement")
    queued_match = re.search(r"EA_DEADLINE queue id=\d+ ", log)
    for match in DEADLINE_ROW.finditer(log, queued_match.end()):
        if match[1] != "arm":
            continue
        row = deadline_rows(match[0], "arm")[0]
        before = log[: match.start()]
        prior_completions = deadline_rows(before, "complete")
        completed = {item["id"] for item in prior_completions}
        if any(item["now"] > row["now"] for item in prior_completions):
            raise AssertionError("DEADLINE invalid abandoned command timer")
        pending = [
            item
            for item in deadline_rows(before, "queue")
            if item["id"] not in completed
        ]
        if row["owner"] == 0:
            if (
                not completed
                and not any(item["owner"] for item in deadline_rows(before, "arm"))
                and row["timer"] == row["now"] + active[0]["due"] - active[0]["queued"]
            ):
                continue
            raise AssertionError("DEADLINE invalid abandoned command timer")
        if (
            not pending
            or row["now"] < pending[0]["queued"]
            or (row["owner"], row["queued"], row["due"], row["timer"])
            != (
                pending[0]["id"],
                pending[0]["queued"],
                pending[0]["due"],
                max(pending[0]["due"], row["now"]),
            )
        ):
            raise AssertionError("DEADLINE invalid abandoned command timer")
        owned_completions = [item for item in rows if item["id"] == row["owner"]]
        if any(row["now"] > complete["now"] for complete in owned_completions):
            raise AssertionError("DEADLINE invalid abandoned command settlement")
    # This fixture has one connection: its first NULL abandons every queued
    # peer. A partial log may still be waiting for those peers' NULL callbacks.
    null_seen = False
    for row in rows:
        if null_seen and not row["null"]:
            raise AssertionError("DEADLINE success after connection abandonment")
        null_seen = null_seen or bool(row["null"])
    early_null = any(row["null"] and row["now"] < row["due"] for row in rows)
    if require_expiry_settlement or early_null:
        deadline_connection_timeout(
            log,
            identity,
            due,
            read_local=not require_expiry_settlement and not deadline_expiries(log),
            allow_pending=allow_pending,
        )
    seen = set()
    for row in rows:
        owned = [queue for queue in queues if queue["id"] == row["id"]]
        if (
            len(owned) != 1
            or row["id"] in seen
            or (row["queued"], row["due"]) != (owned[0]["queued"], owned[0]["due"])
            or row["null"] not in (0, 1)
            or row["now"] < owned[0]["queued"]
            or (not row["null"] and row["now"] >= row["due"])
        ):
            raise AssertionError("DEADLINE invalid abandoned command settlement")
        seen.add(row["id"])


def deadline_read_local_timeout(log, identity, due, allow_pending=False):
    """Classify a native read timeout; None means its validated drain is open."""
    if not re.search(rf"EA_DEADLINE complete id={identity} ", log):
        return False
    if not re.search(r"EA_DRAIN begin id=\d+ [^\n]*now=\d+", log):
        return False
    settlement = deadline_connection_timeout(
        log, identity, due, read_local=True, allow_pending=allow_pending
    )
    return None if settlement is None else True


def deadline_abandon_attempt(batch, log, identity, due):
    deadline_observed_completion(log(), identity, due)
    deadline_abandon_batch(batch)
    return identity, due


def deadline_suffix_dispatch(log, prefix_drain, due, identity=None, release_ms=None):
    """Require the first new read dispatch, using its fresh native clock."""
    begins = list(re.finditer(r"EA_DRAIN begin id=(\d+) [^\n]*", log))
    suffix = next((row for row in begins if int(row[1]) > prefix_drain), None)
    prefix_end = re.search(rf"EA_DRAIN end id={prefix_drain} ", log)
    offset = prefix_end.end() if prefix_end is not None else 0
    expiry = next(
        (row for row in deadline_expiries(log) if row.start() >= offset), None
    )
    if suffix is not None:
        clock = re.search(r" now=(\d+)(?:\s|$)", suffix[0])
        if clock is None:
            raise AssertionError("DEADLINE missing fresh suffix dispatch clock")
        dispatch = {"id": int(suffix[1]), "now": int(clock[1])}
        if any(
            arm["owner"] == identity and arm["now"] > dispatch["now"]
            for arm in deadline_rows(log[: suffix.start()], "arm")
        ):
            raise AssertionError("DEADLINE prefix refresh followed suffix dispatch")
        prefix_begin = re.search(rf"EA_DRAIN begin id={prefix_drain} [^\n]*", log)
        if prefix_begin is not None and prefix_end is not None:
            prefix_yields = re.finditer(
                rf"EA_DRAIN yield id={prefix_drain} owner=\d+ due=\d+ now=(\d+)",
                log[prefix_begin.end() : prefix_end.start()],
            )
            if any(int(row[1]) > dispatch["now"] for row in prefix_yields):
                raise AssertionError("DEADLINE prefix yield followed suffix dispatch")
        # Native CLOCK_MONOTONIC samples truncate nanoseconds to whole ms.
        if release_ms is not None and dispatch["now"] < math.floor(release_ms):
            raise AssertionError("DEADLINE suffix dispatch preceded release")
    if expiry is not None and (suffix is None or expiry.start() < suffix.start()):
        if prefix_end is not None and re.search(
            rf"EA_DRAIN begin id={prefix_drain} ", log
        ):
            # Recheck the saved prefix against the final timer settlement.
            deadline_prefix_yield(log, {"id": prefix_drain})
        try:
            deadline_observed_completion(
                log, identity, due, require_expiry_settlement=True
            )
            settlements = list(
                re.finditer(r"EA_DEADLINE complete [^\n]*", log[expiry.end() :])
            )
            if suffix is not None and (
                any(expiry.end() + row.end() > suffix.start() for row in settlements)
                or any(
                    deadline_rows(row[0], "complete")[0]["now"] > dispatch["now"]
                    for row in settlements
                )
            ):
                raise AssertionError("DEADLINE expiry settled after suffix dispatch")
        except AssertionError as error:
            raise AssertionError(
                "DEADLINE invalid expiry before suffix dispatch"
            ) from error
        raise DeadlineInconclusive(
            "DEADLINE expiry dispatched before suffix read; attempt inconclusive"
        )
    if suffix is None:
        raise AssertionError("DEADLINE missing suffix dispatch witness")
    after, before = (
        deadline_read_bounds(log, dispatch["id"])
        if re.search(rf"EA_DRAIN end id={dispatch['id']} ", log)
        else (None, None)
    )
    yields = list(re.finditer(r"EA_DRAIN yield[^\n]*", log[suffix.end() : before]))
    if yields:
        if after is None or len(yields) != 1:
            raise AssertionError("DEADLINE invalid read-loop due yield")
        yield_row = re.fullmatch(
            rf"EA_DRAIN yield id={dispatch['id']} owner=(\d+) due=(\d+) now=(\d+)",
            yields[0][0],
        )
        if yield_row is None:
            raise AssertionError("DEADLINE invalid read-loop due yield")
        owner, owner_due, yielded = map(int, yield_row.groups())
        yield_start = suffix.end() + yields[0].start()
        settled = {row["id"] for row in deadline_rows(log[:yield_start], "complete")}
        pending = [
            row
            for row in deadline_rows(log[:yield_start], "queue")
            if row["id"] not in settled
        ]
        if (
            not pending
            or (owner, owner_due) != (pending[0]["id"], pending[0]["due"])
            or yielded < owner_due
            or yielded < dispatch["now"]
            or coalesced_callbacks(log[after:before])
            or states(log[after:before])
        ):
            raise AssertionError("DEADLINE invalid read-loop due yield")
        expiry = next(iter(deadline_expiries(log)), None)
        if expiry is None or expiry.start() < before or int(expiry[3]) < yielded:
            raise AssertionError("DEADLINE invalid yielded suffix expiry")
        deadline_connection_timeout(log, identity, due)
        raise DeadlineInconclusive(
            "DEADLINE read loop reached due before hiredis; attempt inconclusive"
        )
    if dispatch["now"] >= due:
        raise AssertionError("DEADLINE missing read-loop due yield")
    if expiry is not None:
        raise AssertionError(
            "DEADLINE active expiry after suffix dispatch without yield"
        )
    return dispatch


def deadline_wait(target_ms):
    """Wait for a specified monotonic deadline, then measure actual release."""
    while (remaining := target_ms / 1000 - time.monotonic()) > 0:
        select.select([], [], [], remaining)
    return time.monotonic_ns() / 1_000_000


class DeadlineInconclusive(AssertionError):
    """The runner released an attempt too late to measure the deadline."""


class DeadlineSettlementPending(AssertionError):
    """A valid expiry is waiting for its owned NULL completion row."""


def deadline_release_on_time(release_ms, resumed_ms, due_ms, boundary):
    """Classify late whole attempts; retain the strict boundary requirement."""
    if release_ms >= due_ms or resumed_ms >= due_ms:
        if boundary:
            raise DeadlineInconclusive(
                "DEADLINE boundary release was late; attempt inconclusive"
            )
        return False
    return True


def deadline_check_prefix(segment, base, first, frame, split, expected):
    remaining_gets = 1 if frame.kind == "get" else 0
    prefix = coalesced_prefix(
        segment, base, first, frame.wire, split, expected, remaining_gets
    )
    if prefix is None:
        raise AssertionError("DEADLINE withheld prefix state changed")
    return prefix


def deadline_prefix_callbacks(frames):
    """Derive the callbacks completed by the fully received prefix frames."""
    reply_kinds = {"script": 1, "get": 4, "record": 2}
    return [
        (
            frame.kind,
            str(int(frame.identity) + 1) if frame.kind == "script" else frame.identity,
            reply_kinds[frame.kind],
            0,
        )
        for frame in frames
    ]


def deadline_prefix_script_order(log, offset, identity, callbacks, prefix):
    """Bind complete SCRIPT prefix frames to their own read-local wrappers."""
    scripts = [row for row in callbacks if row[0] == "script"]
    if not scripts:
        return
    queues = deadline_rows(log, "queue")
    watched = [i for i, row in enumerate(queues) if row["id"] == identity]
    if len(watched) != 1 or watched[0] < len(scripts):
        raise AssertionError("DEADLINE prefix SCRIPT wrapper order mismatch")
    watched = watched[0]
    segment = log[offset:]
    callback_end = max(
        (match.end() for match, _ in coalesced_callback_rows(segment)), default=0
    )
    reader = next(
        (
            match
            for match in re.finditer(r"EA_GET state=read [^\n]*", segment)
            if match.start() >= callback_end and states(match[0])[0] == prefix
        ),
        None,
    )
    if reader is None:
        raise AssertionError("DEADLINE prefix SCRIPT wrapper order mismatch")
    begin = list(re.finditer(r"EA_DRAIN begin [^\n]*", segment[: reader.start()]))
    if not begin:
        raise AssertionError("DEADLINE prefix SCRIPT wrapper order mismatch")
    previous = list(re.finditer(r"EA_GET state=read [^\n]*", segment[: reader.start()]))
    clock = re.search(r" now=(\d+)(?:\s|$)", begin[-1][0])
    if clock is None:
        raise AssertionError("DEADLINE prefix SCRIPT wrapper order mismatch")
    start = max(begin[-1].end(), previous[-1].end() if previous else 0)
    iteration = segment[start : reader.start()]
    for queue, callback in zip(
        queues[watched - len(scripts) : watched], scripts, strict=True
    ):
        completions = list(
            re.finditer(rf"EA_DEADLINE complete id={queue['id']} [^\n]*", iteration)
        )
        application = [
            match
            for match, row in coalesced_callback_rows(iteration)
            if row == callback
        ]
        if (
            len(completions) != 1
            or len(application) != 1
            or completions[0].end() > application[0].start()
            or deadline_rows(completions[0][0], "complete")[0].get("now", -1)
            < int(clock[1])
        ):
            raise AssertionError("DEADLINE prefix SCRIPT wrapper order mismatch")


def deadline_prefix_expired(log, prefix_drain, identity, due, allow_pending=False):
    """Recognize a valid timeout settlement after the witnessed prefix read."""
    end = re.search(rf"EA_DRAIN end id={prefix_drain} [^\n]*", log)
    if end is None:
        raise AssertionError("DEADLINE prefix drain did not finish")
    tail = log[end.end() :]
    expiry = next(
        (row for row in deadline_expiries(log) if row.start() >= end.end()), None
    )
    if expiry is None:
        return False
    expiry_offset = expiry.end() - end.end()
    now = int(expiry[3])
    if now < int(expiry[2]):
        raise AssertionError("DEADLINE invalid expiry at prefix barrier")
    suffix = re.search(r"EA_DRAIN begin id=\d+ [^\n]*", tail)
    limit = len(tail) if suffix is None else suffix.start()
    if (
        re.search(
            rf"EA_DEADLINE complete id={identity} [^\n]*",
            tail[expiry_offset:limit],
        )
        is None
        and allow_pending
    ):
        raise DeadlineSettlementPending(
            "DEADLINE expiry settlement pending at prefix barrier"
        )
    try:
        deadline_observed_completion(log, identity, due, require_expiry_settlement=True)
    except AssertionError as error:
        raise AssertionError("DEADLINE invalid late timeout settlement") from error
    completion = re.search(rf"EA_DEADLINE complete id={identity} ", tail)
    if completion is None or not expiry_offset <= completion.start() < limit:
        raise AssertionError("DEADLINE invalid late timeout settlement")
    return True


def deadline_wait_prefix_settlement(log, peer, prefix_drain, identity, due):
    """Wait after worker resume, then validate and classify its owned expiry."""
    wait_until(
        lambda: any(row["id"] == identity for row in deadline_rows(log(), "complete")),
        "DEADLINE expiry settlement missing after worker resume",
        peer,
        0.5,
    )
    if not deadline_prefix_expired(log(), prefix_drain, identity, due):
        raise AssertionError("DEADLINE pending prefix expiry disappeared")
    raise DeadlineInconclusive(
        "DEADLINE fixture expired at prefix barrier; attempt inconclusive"
    )


def deadline_release_prefix(
    proc, inode, batch, peer, log, identity, due, *, queue_age=None
):
    """Classify an expired connection at the stop barrier before writing bytes."""

    def before_release():
        snapshot = log()
        if queue_age is not None and queue_age < 0:
            raise AssertionError("DEADLINE monotonic queue clock mismatch/late setup")
        if deadline_expiries(snapshot) and not any(
            row["id"] == identity for row in deadline_rows(snapshot, "complete")
        ):
            raise DeadlineSettlementPending(
                "DEADLINE expiry settlement pending before prefix write"
            )
        deadline_classify_prefix_completion(snapshot, None, None, identity, due)
        if queue_age is not None and queue_age >= 200:
            raise AssertionError("DEADLINE monotonic queue clock mismatch/late setup")
        if inode is None:
            raise AssertionError(
                "DEADLINE missing established Redis socket before prefix write"
            )

    try:
        return coalesced_release(
            proc, inode, batch, peer, before_release=before_release
        )
    except DeadlineSettlementPending as error:
        # The stop may interrupt the timer handler before its NULL callbacks.
        # coalesced_release resumes the worker even when the barrier raises.
        wait_until(
            lambda: any(
                row["id"] == identity for row in deadline_rows(log(), "complete")
            ),
            "DEADLINE expiry settlement missing before prefix write",
            peer,
            0.5,
        )
        deadline_classify_prefix_completion(log(), None, None, identity, due)
        raise AssertionError(
            "DEADLINE missing pre-prefix timeout settlement"
        ) from error


def deadline_classify_prefix_completion(log, drain, prefix, identity, due):
    """Classify settlement observed while acquiring a complete prefix witness."""
    if not any(row["id"] == identity for row in deadline_rows(log, "complete")):
        return
    if drain is None and prefix is None:
        expiries = deadline_expiries(log)
        if expiries:
            for begin in re.finditer(
                r"EA_DRAIN begin id=(\d+) [^\n]*", log[: expiries[0].start()]
            ):
                before = log[: begin.start()]
                settled = {row["id"] for row in deadline_rows(before, "complete")}
                pending = [
                    row
                    for row in deadline_rows(before, "queue")
                    if row["id"] not in settled
                ]
                clock = re.search(r" now=(\d+)(?:\s|$)", begin[0])
                if clock is None:
                    raise AssertionError("DEADLINE missing fresh prefix dispatch clock")
                after, limit = deadline_read_bounds(log, int(begin[1]))
                yields = re.findall(r"EA_DRAIN yield[^\n]*", log[after:limit])
                if not yields:
                    if pending and int(clock[1]) >= pending[0]["due"]:
                        raise AssertionError(
                            "DEADLINE missing prefix read-loop due yield"
                        )
                    continue
                if len(yields) != 1 or not re.fullmatch(
                    rf"EA_DRAIN yield id={begin[1]} owner=\d+ due=\d+ now=\d+",
                    yields[0],
                ):
                    raise AssertionError("DEADLINE invalid prefix read-loop due yield")
                try:
                    deadline_suffix_dispatch(log, int(begin[1]) - 1, due, identity)
                except DeadlineInconclusive:
                    # A validated due yield proves this read never entered hiredis.
                    pass
        read_local = not expiries and deadline_read_local_timeout(
            log, identity, due, allow_pending=True
        )
        deadline_observed_completion(
            log,
            identity,
            due,
            require_expiry_settlement=read_local is False,
            allow_pending=read_local is None,
        )
        if read_local is None:
            return
        raise DeadlineInconclusive(
            "DEADLINE fixture expired before prefix read; attempt inconclusive"
        )
    if (
        drain is not None
        and prefix in drain["readers"]
        and deadline_prefix_expired(log, drain["id"], identity, due)
    ):
        raise DeadlineInconclusive(
            "DEADLINE fixture expired during prefix acquisition; attempt inconclusive"
        )
    raise AssertionError("DEADLINE callback before complete frame")


def deadline_acquire_prefix(
    snapshot, offset, identity, due, batch, base, frame, prefix_callbacks
):
    """Acquire a read prefix or classify an owned expiry without coverage credit."""
    segment = snapshot[offset:]
    prefix_segment = deadline_prefix_before_completion(segment, identity, due)
    readers = [r for r in states(prefix_segment) if r["where"] == "read"]
    if not readers:
        deadline_classify_prefix_completion(snapshot, None, None, identity, due)
        return None
    if readers[-1]["pending"] != 1:
        return None
    first = b"".join(item.wire for item in batch.frames[:-1])
    prefix = coalesced_prefix(
        prefix_segment,
        base,
        first,
        frame.wire,
        batch.split,
        prefix_callbacks,
        1 if frame.kind == "get" else 0,
    )
    if prefix is None:
        return None
    deadline_prefix_script_order(
        snapshot[: offset + len(prefix_segment)],
        offset,
        identity,
        prefix_callbacks,
        prefix,
    )
    drain = coalesced_prefix_drain(
        prefix_segment,
        coalesced_callbacks(prefix_segment),
        prefix["tokens"],
    )
    if drain is not None:
        deadline_prefix_refresh(snapshot, identity, drain)
        deadline_prefix_yield(snapshot, drain)
    deadline_classify_prefix_completion(snapshot, drain, prefix, identity, due)
    return prefix


def deadline_prefix_before_completion(segment, identity, due):
    """Return the prefix-read portion before expiry settlement changes callbacks."""
    complete = re.search(rf"EA_DEADLINE complete id={identity} ", segment)
    if complete is None:
        return segment
    limit = complete.start()
    expiry = re.search(
        rf"EA_DEADLINE expiry owner={identity} due={due} now=\d+", segment
    )
    if expiry is not None:
        limit = min(limit, expiry.start())
    return segment[:limit]


def deadline_prefix_yield(log, drain):
    """Check a yield after any consumed prefix, without requiring settlement yet."""
    after, before = deadline_read_bounds(log, drain["id"])
    begin = re.search(rf"EA_DRAIN begin id={drain['id']} [^\n]*", log)
    clock = re.search(r" now=(\d+)(?:\s|$)", begin[0])
    entered = log[: begin.start()]
    completed_at_entry = {row["id"] for row in deadline_rows(entered, "complete")}
    pending_at_entry = [
        row
        for row in deadline_rows(entered, "queue")
        if row["id"] not in completed_at_entry
    ]
    if (
        clock is not None
        and pending_at_entry
        and int(clock[1]) >= pending_at_entry[0]["due"]
        and (states(log[after:before]) or coalesced_callbacks(log[after:before]))
    ):
        raise AssertionError("DEADLINE prefix reader entered at or after oldest due")
    yields = list(re.finditer(r"EA_DRAIN yield[^\n]*", log[after:before]))
    if not yields:
        return
    row = re.fullmatch(
        rf"EA_DRAIN yield id={drain['id']} owner=(\d+) due=(\d+) now=(\d+)",
        yields[0][0],
    )
    if len(yields) != 1 or row is None or clock is None:
        raise AssertionError("DEADLINE invalid prefix read-loop due yield")
    owner, due, now = map(int, row.groups())
    prior = log[: after + yields[0].start()]
    completed = {item["id"] for item in deadline_rows(prior, "complete")}
    pending = [
        item for item in deadline_rows(prior, "queue") if item["id"] not in completed
    ]
    tail = log[after + yields[0].end() : before]
    expiry = next(
        (item for item in deadline_expiries(log) if item.start() >= before), None
    )
    if (
        not pending
        or (owner, due) != (pending[0]["id"], pending[0]["due"])
        or now < max(due, int(clock[1]))
        or any(
            item["now"] > now
            for kind in ("arm", "complete")
            for item in deadline_rows(prior, kind)
        )
        or coalesced_callbacks(tail)
        or states(tail)
        or deadline_rows(tail, "arm")
        or deadline_rows(tail, "complete")
        or deadline_expiries(log[after:before])
        or (expiry is not None and int(expiry[3]) < now)
    ):
        raise AssertionError("DEADLINE invalid prefix read-loop due yield")


def deadline_prefix_refresh(log, identity, drain):
    """Attribute the watched owner's refresh to the selected prefix read."""
    queued, _ = deadline_owner(log, identity)
    after, before = deadline_read_bounds(log, drain["id"])
    begin = re.search(rf"EA_DRAIN begin id={drain['id']} [^\n]*now=(\d+)", log)
    arms = [
        row
        for row in deadline_rows(log[after:before], "arm")
        if row["owner"] == identity
    ]
    if (
        begin is None
        or not arms
        or any(arm["now"] < max(queued["queued"] + 150, int(begin[1])) for arm in arms)
    ):
        raise AssertionError("DEADLINE prefix refresh not attributable")


def deadline_verify_prefix(
    full_log,
    offset,
    base,
    first,
    frame,
    split,
    callbacks,
    prefix,
    drain,
    identity,
    due,
    allow_pending=False,
):
    """Check every withheld-prefix reader and expiry from one immutable log."""
    segment = full_log[offset:]
    expiry = next(iter(deadline_expiries(segment)), None)
    before_expiry = segment if expiry is None else segment[: expiry.start()]
    current = deadline_check_prefix(before_expiry, base, first, frame, split, callbacks)
    if current != prefix:
        raise AssertionError("DEADLINE withheld prefix identity changed")
    deadline_prefix_script_order(
        full_log[: offset + len(before_expiry)], offset, identity, callbacks, current
    )
    if drain is not None:
        deadline_prefix_refresh(full_log, identity, drain)
        deadline_prefix_yield(full_log, drain)
    if drain is not None and deadline_prefix_expired(
        full_log, drain["id"], identity, due, allow_pending
    ):
        raise DeadlineInconclusive(
            "DEADLINE fixture expired at prefix barrier; attempt inconclusive"
        )


def deadline_permit_suffix(batch, peer, verify, log):
    batch.suffix.set()
    peer.wait(batch.suffix_ready, "DEADLINE suffix gate")
    verify(log())
    batch.suffix_permit.set()


def deadline_stop_after_prefix(
    proc, log, prefix, peer, verify=None, prefix_callbacks=(), offset=0
):
    """Finish the witnessed read dispatch before stopping the owned worker.

    The read snapshot precedes the handler's return. Stopping at that snapshot
    can let the same dispatch consume the suffix with its old cached clock.
    """

    def finished():
        snapshot = log()
        drain = coalesced_prefix_drain(
            snapshot[offset:], list(prefix_callbacks), prefix["tokens"]
        )
        if drain is not None and prefix in drain["readers"]:
            if verify is not None:
                try:
                    verify(snapshot, drain)
                except DeadlineSettlementPending:
                    return None
            return drain
        return None

    drain = wait_until(finished, "DEADLINE prefix dispatch did not finish", peer, 0.5)
    os.kill(int(proc.name), signal.SIGSTOP)
    return drain


def deadline_abandon_batch(batch):
    """Release settlement without admitting the next scripted batch."""
    batch.abandoned.set()
    batch.release.set()
    batch.suffix.set()
    batch.suffix_permit.set()
    batch.ack.set()


def deadline_check_log(log, inconclusive):
    if not inconclusive:
        coalesced_check_log(log, 0)
        return
    timeout_warning = re.compile(
        r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} \[warn\] \d+#\d+: "
        r"(?:\*\d+ )?error_abuse: Redis check failed \(consecutive=\d+\)(?:, .*)?$"
    )
    for line in log.splitlines():
        if re.search(
            r"\[(?:emerg|alert|crit|error|warn)\]", line
        ) and not timeout_warning.fullmatch(line):
            raise AssertionError(f"unexpected DEADLINE error log: {line}")


def deadline_idle(log, completion):
    settled = list(
        re.finditer(rf"EA_DEADLINE complete id={completion['id']} [^\n]*", log)
    )
    idle = [match for match in DEADLINE_ROW.finditer(log) if match[1] == "idle"]
    rows = deadline_rows(log, "idle")
    return bool(
        len(settled) == 1
        and idle
        and idle[-1].start() >= settled[0].end()
        and rows[-1].get("owner") == 0
        and rows[-1].get("now", -1) >= completion["now"]
    )


def deadline_script_callback_ledger(log, bindings):
    """Bind every abandoned SCRIPT slot to its own wrapper completion."""
    expected = []
    completions = list(re.finditer(r"EA_DEADLINE complete id=\d+ [^\n]*", log))
    for callback_id, command_id in bindings:
        owned = [
            (match, deadline_rows(match[0], "complete")[0])
            for match in completions
            if deadline_rows(match[0], "complete")[0]["id"] == command_id
        ]
        callbacks = [
            (match, row)
            for match, row in coalesced_callback_rows(log)
            if row[:2] == ("script", callback_id)
        ]
        if len(owned) != 1 or len(callbacks) != 1:
            raise AssertionError("DEADLINE abandoned SCRIPT callback mismatch")
        completion, row = owned[0]
        callback, actual = callbacks[0]
        following = next(
            (
                match.start()
                for match in completions
                if match.start() > completion.start()
            ),
            len(log),
        )
        if (
            actual[2] != (0 if row["null"] else 1)
            or callback.start() < completion.end()
            or callback.end() > following
        ):
            raise AssertionError("DEADLINE abandoned SCRIPT callback mismatch")
        expected.append(actual)
    return expected


def deadline_teardown(
    nginx,
    peer,
    log,
    expected,
    *paths,
    inconclusive=None,
    completions=None,
    posts=None,
    access=None,
    batches=(),
    drain_id=None,
    abandoned=None,
    abandoned_get=None,
    abandoned_record=None,
    abandoned_scripts=(),
    late_release=None,
    completed_callbacks=(),
    completed_batches=(),
) -> None:
    def check():
        final = log()
        deadline_check_log(final, inconclusive is not None)
        # Validate even markers outside the abandoned command's ownership window.
        deadline_rows(final, "arm")
        if abandoned is not None:
            rows = [
                row
                for row in deadline_rows(final, "complete")
                if row["id"] == abandoned[0]
            ]
            if (
                late_release is not None
                and not deadline_expiries(final)
                and len(rows) == 1
                and rows[0]["null"] == 0
            ):
                dispatch = deadline_suffix_dispatch(
                    final,
                    late_release["prefix_drain"],
                    abandoned[1],
                    abandoned[0],
                    late_release.get("release_ms"),
                )
                deadline_completion(
                    final,
                    abandoned[0],
                    False,
                    dispatch,
                    late_release["callback"],
                    late_release["length"],
                )
                deadline_observed_completion(final, *abandoned)
                keys = ("id", "queued", "due")
                queue_ledger = [
                    tuple(row.get(key) for key in keys)
                    for row in deadline_rows(final, "queue")
                ]
                completion_ledger = [
                    tuple(row.get(key) for key in keys)
                    for row in deadline_rows(final, "complete")
                ]
                started_commands = sum(
                    len(batch.frames) for batch in batches if batch.queued.is_set()
                )
                if queue_ledger != completion_ledger or (
                    batches and len(queue_ledger) != started_commands
                ):
                    raise AssertionError(
                        "DEADLINE saved successful queue ledger changed"
                    )
                callback = late_release["callback"]
                if [
                    row for row in coalesced_callbacks(final) if row[:2] == callback[:2]
                ] != [callback]:
                    raise AssertionError(
                        "DEADLINE saved successful callback ledger changed"
                    )
            else:
                if late_release is not None:
                    try:
                        dispatch = deadline_suffix_dispatch(
                            final,
                            late_release["prefix_drain"],
                            abandoned[1],
                            abandoned[0],
                            late_release.get("release_ms"),
                        )
                        deadline_completion(
                            final,
                            abandoned[0],
                            False,
                            dispatch,
                            late_release["callback"],
                            late_release["length"],
                        )
                    except DeadlineInconclusive:
                        # The saved late release is still inconclusive after
                        # its observed read/expiry path passes strict checks.
                        pass
                read_local = not deadline_expiries(
                    final
                ) and deadline_read_local_timeout(final, *abandoned)
                deadline_observed_completion(
                    final, *abandoned, require_expiry_settlement=not read_local
                )
                timeout = deadline_connection_timeout(
                    final, *abandoned, read_local=read_local
                )
                if re.search(r"EA_DEADLINE queue ", final[timeout.end() :]):
                    raise AssertionError(
                        "DEADLINE command queued after connection timeout"
                    )
                for kind, callback_id in (
                    ("get", abandoned_get),
                    ("record", abandoned_record),
                ):
                    if callback_id is None:
                        continue
                    # Command IDs and application callback IDs are separate.
                    callbacks = [
                        (match, row)
                        for match, row in coalesced_callback_rows(final)
                        if row[:2] == (kind, callback_id)
                    ]
                    completion = re.search(
                        rf"EA_DEADLINE complete id={abandoned[0]} [^\n]*", final
                    )
                    if (
                        len(callbacks) != 1
                        or callbacks[0][1][2] != 0
                        or completion is None
                        or callbacks[0][0].start() < completion.end()
                    ):
                        raise AssertionError(
                            f"DEADLINE abandoned {kind.upper()} callback mismatch"
                        )
        completed_kinds = {row[0] for row in completed_callbacks}
        if [
            row
            for row in coalesced_callbacks(final)
            if row[0] in completed_kinds and row[:2] != ("record", abandoned_record)
        ] != list(completed_callbacks):
            raise AssertionError("DEADLINE shutdown changed completed callback ledger")
        if abandoned is not None and (
            abandoned_scripts
            or abandoned_get is not None
            or abandoned_record is not None
        ):
            final_callbacks = list(completed_callbacks)
            if abandoned_scripts:
                final_callbacks.extend(
                    deadline_script_callback_ledger(final, abandoned_scripts)
                )
            else:
                final_callbacks.extend(
                    row
                    for row in coalesced_callbacks(final)
                    if row[:2] in (("get", abandoned_get), ("record", abandoned_record))
                )
            coalesced_check_callbacks(final, final_callbacks)
        if (
            abandoned is not None
            and batches
            and len(deadline_rows(final, "queue"))
            != sum(len(batch.frames) for batch in batches if batch.queued.is_set())
        ):
            raise AssertionError("DEADLINE timeout queue ledger changed")
        if expected is None:
            if access is not None:
                # A saved Redis callback may finish while HTTP output is blocked.
                # Only responses completed before client closure require rows.
                lines = access()
                coalesced_check_access(lines, completed_batches)
                for batch in batches:
                    if not batch.queued.is_set():
                        continue
                    for frame in batch.frames:
                        if frame.kind != "script" and any(
                            line.startswith(f"{frame.identity} ") for line in lines
                        ):
                            assert_one_completion(
                                lines, frame.identity, str(frame.status)
                            )
            return
        if inconclusive is None and deadline_expiries(final):
            raise AssertionError("DEADLINE active expiry after completed attempt")
        if inconclusive is None and completions is not None:
            keys = ("id", "queued", "due")
            if [
                tuple(row.get(key) for key in keys)
                for row in deadline_rows(final, "queue")
            ] != [tuple(row.get(key) for key in keys) for row in completions]:
                raise AssertionError("DEADLINE shutdown changed queue ledger")
        if inconclusive is None:
            for owner in {row["owner"] for row in deadline_rows(final, "arm")} - {0}:
                deadline_owner(final, owner)
        final_completions = deadline_rows(final, "complete")
        if completions is not None and final_completions != completions:
            raise AssertionError("DEADLINE shutdown changed completion ledger")
        if (
            inconclusive is None
            and final_completions
            and not deadline_idle(final, final_completions[-1])
        ):
            raise AssertionError("DEADLINE final deadline owner did not become idle")
        if drain_id is not None:
            coalesced_require_final_idle(final, drain_id)
        coalesced_check_callbacks(final, expected)
        if access is not None:
            coalesced_check_access(access(), batches)
        if (
            posts is not None
            and [row for row in script_states(final) if row["where"] == "post"] != posts
        ):
            raise AssertionError("DEADLINE shutdown changed SCRIPT post ledger")

    coalesced_teardown(
        nginx,
        peer,
        *paths,
        check_log=check,
    )
    if inconclusive is not None:
        raise DeadlineInconclusive(inconclusive)


def test_deadline_baseline(binary, module, root, port, case):
    """SCRIPT/GET/record finish at original due time despite a consumed prefix.

    Negative control: bypass only the assignment clamping t to the connected
    command's due time in ngx_http_error_abuse_redis_schedule_timer; retain
    owner selection and tracing. Rebuild and run --family deadline --case whole.
    Require "DEADLINE oldest-command due extended by activity", not just a
    nonzero exit, before any suffix can hide the extension.
    """
    check, record = scripts(
        pathlib.Path(__file__).resolve().parents[2]
        / "src/ngx_http_error_abuse_module.c"
    )
    batches = [
        CoalescedBatch(
            [
                CoalescedFrame("script", "0", b"$40\r\n" + digest(check) + b"\r\n"),
                CoalescedFrame("script", "1", b"$40\r\n" + digest(record) + b"\r\n"),
            ],
            split=1,
        ),
        CoalescedBatch([CoalescedFrame("get", "deadline-get", b"$-1\r\n")], split=1),
        CoalescedBatch(
            [
                CoalescedFrame(
                    "record", "deadline-record", integer_reply(1, 1, 0, 0), status=404
                )
            ],
            split=1,
        ),
    ]
    peer = CoalescedPeer(check, record, batches, ack_timeout=3.0)
    peer.start()
    nginx = Nginx(binary, module, root, port, "", False, peer.port)
    clients = []
    evidence = []
    expected = []
    completed_callbacks = []
    completed_batches = []
    completions = None
    posts = None
    inconclusive = None
    abandoned = None
    late_release = None
    drain = None
    log_path = root / "logs/error.log"

    def log():
        return log_path.read_text(encoding="ascii", errors="replace")

    try:
        (root / "conf").mkdir(parents=True)
        (root / "logs").mkdir()
        (root / "conf/nginx.conf").write_text(
            f"""load_module {module};
worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log debug;
events {{ worker_connections 64; }}
http {{
 log_format protocol '$arg_client $status';
 access_log {root}/access.log protocol;
 error_abuse_redis host=127.0.0.1 port={peer.port} prefix=ea02-get: timeout=1s;
 error_abuse_zone zone=get:1m key=$arg_client statuses=404 interval=60s threshold=10 block=60s inactive=120s redis=on;
 server {{ listen 127.0.0.1:{port};
 location = /get.gif {{ error_abuse zone=get; empty_gif; }}
 location = /record.gif {{ error_abuse zone=get; return 404; }}
 location = /health.gif {{ empty_gif; }}
 }}
}}
""",
            encoding="ascii",
        )
        with mock.patch.object(nginx, "write_config"):
            nginx.start()
        fetch(port, "/health.gif")
        assert nginx.process is not None
        children = (
            pathlib.Path(f"/proc/{nginx.process.pid}/task/{nginx.process.pid}/children")
            .read_text()
            .split()
        )
        if len(children) != 1:
            raise AssertionError("DEADLINE requires one owned normal worker")
        proc = pathlib.Path(f"/proc/{children[0]}")
        for batch in batches:
            frame = batch.frames[-1]
            client = None
            if frame.kind == "get":
                client = socket.create_connection(("127.0.0.1", port))
                clients.append(client)
                client.sendall(
                    f"GET /get.gif?client={frame.identity} HTTP/1.0\r\nHost: localhost\r\n\r\n".encode()
                )
            elif frame.kind == "record":
                if http_call(port, f"/record.gif?client={frame.identity}")[0] != 404:
                    raise AssertionError("DEADLINE record HTTP status")
            peer.wait(batch.queued, "DEADLINE exact queued vector")
            ids = [r["id"] for r in deadline_rows(log(), "queue")]
            identity = ids[-1]
            queued = deadline_rows(log(), "queue")[-1]
            # Preserve the setup clock sample while classifying settlement
            # at the stop barrier before rejecting a stale enqueue.
            queue_age = time.monotonic() * 1000 - queued["queued"]
            inode = next(
                (
                    f"socket:[{fields[9]}]"
                    for line in (proc / "net/tcp").read_text().splitlines()[1:]
                    if (fields := line.split())
                    and int(fields[2].split(":")[1], 16) == peer.port
                    and fields[3] == "01"
                ),
                None,
            )
            deadline_wait(queued["queued"] + 150)
            snapshot = log()
            offset = len(snapshot)
            base = (
                states(snapshot)[-1]
                if states(snapshot)
                else {"length": 0, "pos": 0, "bytes": ""}
            )
            if base["length"] != base["pos"]:
                raise AssertionError("DEADLINE prior reader not at frame boundary")
            suffix_callback = (
                ("script", str(int(frame.identity) + 1), 1, 0)
                if frame.kind == "script"
                else (
                    "get",
                    next(
                        value
                        for event, value in reversed(events(snapshot))
                        if event == "park"
                    ),
                    4,
                    0,
                )
                if frame.kind == "get"
                else (
                    "record",
                    str(
                        next(
                            row["id"]
                            for row in reversed(record_states(snapshot))
                            if row["where"] == "queue"
                        )
                    ),
                    2,
                    0,
                )
            )
            prefix_callbacks = deadline_prefix_callbacks(batch.frames[:-1])

            def prefix_consumed(
                offset=offset,
                identity=identity,
                batch=batch,
                base=base,
                frame=frame,
                prefix_callbacks=prefix_callbacks,
                due=queued["due"],
            ):
                return deadline_acquire_prefix(
                    log(), offset, identity, due, batch, base, frame, prefix_callbacks
                )

            try:
                receive = deadline_release_prefix(
                    proc,
                    inode,
                    batch,
                    peer,
                    log,
                    identity,
                    queued["due"],
                    queue_age=queue_age,
                )
                prefix = wait_until(
                    prefix_consumed, "DEADLINE consumed prefix missing", peer, 0.5
                )
            except DeadlineInconclusive as error:
                abandoned = deadline_abandon_attempt(
                    batch, log, identity, queued["due"]
                )
                inconclusive = str(error)
                break
            queued, _ = deadline_owner(log(), identity)
            preceding_scripts = [
                deadline_completion(log(), r["id"], False)
                for r in deadline_rows(log(), "queue")
                if frame.kind == "script" and r["id"] != identity
            ]
            if prefix["bytes"][-2:] != frame.wire[:1].hex():
                raise AssertionError("DEADLINE consumed byte milestone mismatch")
            first = b"".join(item.wire for item in batch.frames[:-1])
            barrier = {}

            def verify_prefix(
                snapshot,
                observed_drain=None,
                base=base,
                first=first,
                frame=frame,
                split=batch.split,
                prefix_callbacks=prefix_callbacks,
                prefix=prefix,
                identity=identity,
                due=queued["due"],
                barrier=barrier,
                offset=offset,
            ):
                drain = (
                    observed_drain
                    if observed_drain is not None
                    else barrier.get("drain")
                )
                deadline_verify_prefix(
                    snapshot,
                    offset,
                    base,
                    first,
                    frame,
                    split,
                    prefix_callbacks,
                    prefix,
                    drain,
                    identity,
                    due,
                    True,
                )

            # Hold the worker while the exact remaining bytes arrive. The
            # boundary target uses the original due time minus its allowance;
            # the traced completion, rather than the wait, proves the result.
            try:
                prefix_drain = deadline_stop_after_prefix(
                    proc,
                    log,
                    prefix,
                    peer,
                    verify_prefix,
                    prefix_callbacks,
                    offset,
                )
                barrier["drain"] = prefix_drain
            except DeadlineInconclusive as error:
                abandoned = deadline_abandon_attempt(
                    batch, log, identity, queued["due"]
                )
                inconclusive = str(error)
                break
            barrier_error = None
            try:
                wait_until(
                    lambda: re.search(
                        r"^State:\s+T", (proc / "status").read_text(), re.MULTILINE
                    ),
                    "DEADLINE worker did not stop",
                    peer,
                    0.5,
                )
                try:
                    deadline_permit_suffix(
                        batch,
                        peer,
                        verify_prefix,
                        log,
                    )
                except DeadlineInconclusive as error:
                    barrier_error = error
                except DeadlineSettlementPending as error:
                    barrier_error = error
                if barrier_error is None:
                    peer.wait(batch.suffix_sent, "DEADLINE suffix send")
                    tail_bytes = len(frame.wire) - batch.split
                    tail = wait_until(
                        lambda inode=inode, tail_bytes=tail_bytes: (
                            coalesced_receive_queue(proc, inode, tail_bytes)
                        ),
                        "DEADLINE suffix TCP delivery missing",
                        peer,
                        0.5,
                    )
                    release = deadline_wait(
                        queued["due"] - (10 if case == "boundary" else 150)
                    )
            finally:
                os.kill(int(proc.name), signal.SIGCONT)
                resumed = time.monotonic_ns() / 1_000_000
            if isinstance(barrier_error, DeadlineSettlementPending):
                try:
                    deadline_wait_prefix_settlement(
                        log, peer, prefix_drain["id"], identity, queued["due"]
                    )
                except DeadlineInconclusive as error:
                    barrier_error = error
            if barrier_error is not None:
                abandoned = deadline_abandon_attempt(
                    batch, log, identity, queued["due"]
                )
                inconclusive = str(barrier_error)
                break
            release_reason = None
            try:
                on_time = deadline_release_on_time(
                    release, resumed, queued["due"], case == "boundary"
                )
            except DeadlineInconclusive as error:
                release_reason = str(error)
                on_time = False
            if not on_time:
                reason = release_reason or "DEADLINE whole release was late"
                late_release = {
                    "prefix_drain": prefix_drain["id"],
                    "release_ms": release,
                    "callback": suffix_callback,
                    "length": base["length"] + len(first) + len(frame.wire),
                }
                abandoned = deadline_abandon_attempt(
                    batch, log, identity, queued["due"]
                )
                inconclusive = reason
                break
            wait_until(
                lambda identity=identity, prefix_drain=prefix_drain: (
                    deadline_attempt_settled(log(), prefix_drain["id"], identity)
                ),
                "DEADLINE successful completion missing",
                peer,
                0.5,
            )
            try:
                dispatch = deadline_suffix_dispatch(
                    log(), prefix_drain["id"], queued["due"], identity, release
                )
                completion = deadline_completion(
                    log(),
                    identity,
                    case == "boundary",
                    dispatch,
                    suffix_callback,
                    base["length"] + len(first) + len(frame.wire),
                )
            except DeadlineInconclusive as error:
                reason = str(error)
                abandoned = deadline_abandon_attempt(
                    batch, log, identity, queued["due"]
                )
                inconclusive = reason
                break
            if client is not None:
                coalesced_http(client, frame)
                assert_completion(log())
            wait_until(
                lambda completion=completion: deadline_idle(
                    log(), completion["complete"]
                ),
                "DEADLINE drained queue did not clear owner",
                peer,
                0.5,
            )
            evidence.append(
                {
                    "kind": frame.kind,
                    "preceding_scripts": preceding_scripts,
                    "prefix_receive": receive,
                    "prefix": prefix,
                    "prefix_drain": prefix_drain,
                    "suffix_receive": tail,
                    "suffix_dispatch": dispatch,
                    "release_monotonic_ms": release,
                    "resumed_monotonic_ms": resumed,
                    **completion,
                }
            )
            completed_callbacks.extend([*prefix_callbacks, suffix_callback])
            completed_batches.append(batch)
            batch.ack.set()
        else:
            drain = int(re.findall(r"EA_DRAIN end id=(\d+)", log())[-1])
            final = wait_until(
                lambda drain=drain: coalesced_final_idle(log(), drain),
                "DEADLINE idle timer did not settle drained queue",
                peer,
                0.5,
            )
            assert_resources(final["script"], True)
            callbacks = coalesced_callbacks(log())
            get_identity = next(
                identity for event, identity in events(log()) if event == "park"
            )
            expected = [
                ("script", "1", 1, 0),
                ("script", "2", 1, 0),
                ("get", get_identity, 4, 0),
                ("record", "1", 2, 0),
            ]
            if callbacks != expected:
                raise AssertionError("DEADLINE exact callback class/order/count")
            assert_one_completion(
                (root / "access.log").read_text().splitlines(), "deadline-get", "200"
            )
            assert_one_completion(
                (root / "access.log").read_text().splitlines(), "deadline-record", "404"
            )
            completions = deadline_rows(log(), "complete")
            if peer.sessions != 1 or len(completions) != 4:
                raise AssertionError(
                    "DEADLINE duplicate/missing callbacks or reconnect"
                )
            if any(r["null"] for r in completions):
                raise AssertionError("DEADLINE unexpected timeout settlement")
            settled_log = log()
            assert_ledger(
                settled_log,
                [(i, 1, digest(s)) for i, s in enumerate((check, record), 1)],
            )
            posts = [
                row for row in script_states(settled_log) if row["where"] == "post"
            ]
            coalesced_check_log(log(), 0)
            peer.check()
            (root / "deadline-evidence.json").write_text(
                json.dumps(evidence, indent=2) + "\n"
            )
    finally:
        for client in clients:
            client.close()
        deadline_teardown(
            nginx,
            peer,
            log,
            expected if inconclusive is None else None,
            nginx.output_path,
            root / "logs/error.log",
            inconclusive=inconclusive,
            completions=completions,
            posts=posts,
            access=lambda: (root / "access.log").read_text().splitlines(),
            batches=batches,
            drain_id=drain,
            abandoned=abandoned,
            abandoned_get=(
                suffix_callback[1]
                if abandoned is not None and frame.kind == "get"
                else None
            ),
            abandoned_record=(
                suffix_callback[1]
                if abandoned is not None and frame.kind == "record"
                else None
            ),
            abandoned_scripts=(
                tuple(
                    (str(int(item.identity) + 1), queue["id"])
                    if queue is not None
                    else (str(int(item.identity) + 1), None)
                    for item, queue in itertools.zip_longest(
                        batch.frames,
                        deadline_rows(log(), "queue")[: len(batch.frames)],
                    )
                )
                if abandoned is not None and frame.kind == "script"
                else ()
            ),
            late_release=late_release,
            completed_callbacks=completed_callbacks,
            completed_batches=completed_batches,
        )
    print(f"OK: DEADLINE-BASELINE {case}", flush=True)


class DeadlineDripPeer(RecordPeer):
    """Two exact Redis generations; the first holds an incomplete reply."""

    def __init__(self, check, record, kind):
        super().__init__(check, record, 10, ack_timeout=3.0)
        self.kind = kind
        self.target = threading.Event()
        self.release = [threading.Event() for _ in range(3)]
        self.sent = [threading.Event() for _ in range(3)]
        self.ack = [threading.Event() for _ in range(3)]
        self.old_closed = threading.Event()
        self.reconnected = threading.Event()
        self.reuse_get = threading.Event()
        self.reuse_record = threading.Event()

    def start(self):
        super().start()

        def allow_two(request, _address):
            with self.condition:
                self.sessions += 1
                if self.sessions > 2:
                    self.error = AssertionError(
                        "DEADLINE unexpected third Redis generation"
                    )
                    self.condition.notify_all()
                    return False
                self.connections.add(request)
                self.condition.notify_all()
                return True

        self.server.verify_request = allow_two

    def _command(self, stream, expected, record=False):
        command = read_record_command(stream) if record else read_command(stream)
        if record:
            self.record_vector(command, RecordReply(expected, b"", 0, 0, 4))
            self.record_vectors.append(command)
        elif command != expected:
            raise AssertionError("DEADLINE wrong generation command vector")
        self.history.append(command)
        return command

    def serve(self, stream):
        with self.condition:
            generation = self.sessions
        for script in self.expected_scripts:
            self._command(stream, [b"SCRIPT", b"LOAD", script])
            if generation == 2 or self.kind != "script":
                stream.write(b"$40\r\n" + digest(script) + b"\r\n")
                stream.flush()
        if generation == 1:
            if self.kind == "get":
                self._command(
                    stream,
                    [
                        b"EVALSHA",
                        digest(self.expected_scripts[0]),
                        b"1",
                        block_key("deadline-drip-get"),
                    ],
                )
            elif self.kind == "record":
                self._command(stream, "deadline-drip-record", record=True)
            self.notify(self.target)
            for index, value in enumerate(
                b"$40"
                if self.kind == "script"
                else b"$-1"
                if self.kind == "get"
                else b"*4\r"[:3]
            ):
                if not self.release[index].wait(self.ack_timeout):
                    raise AssertionError("DEADLINE missing drip release")
                if self.stopping.is_set():
                    return
                stream.write(bytes([value]))
                stream.flush()
                self.notify(self.sent[index])
                if not self.ack[index].wait(self.ack_timeout):
                    raise AssertionError(
                        "DEADLINE missing consumed drip acknowledgement"
                    )
            try:
                if stream.read(1):
                    raise AssertionError("DEADLINE old generation sent extra command")
            except ConnectionResetError:
                pass
            self.notify(self.old_closed)
            return
        self.notify(self.reconnected)
        self._command(
            stream,
            [
                b"EVALSHA",
                digest(self.expected_scripts[0]),
                b"1",
                block_key("deadline-reuse-get"),
            ],
        )
        stream.write(b"$-1\r\n")
        stream.flush()
        self.notify(self.reuse_get)
        self._command(stream, "deadline-reuse-record", record=True)
        stream.write(integer_reply(1, 1, 0, 0))
        stream.flush()
        self.notify(self.reuse_record)
        if stream.read(1):
            raise AssertionError("DEADLINE new generation sent extra command")

    def stop(self):
        for event in (*self.release, *self.ack):
            event.set()
        super().stop()


def deadline_drip_settlement(log, identity, due):
    """Require the production timer to settle the oldest consumed prefix."""
    expiries = list(
        re.finditer(rf"EA_DEADLINE expiry owner={identity}(?=\s|$)[^\n]*", log)
    )
    expiry = (
        re.fullmatch(
            rf"EA_DEADLINE expiry owner={identity} due=(\d+) now=(\d+)",
            expiries[0][0],
        )
        if len(expiries) == 1
        else None
    )
    completion = re.search(rf"EA_DEADLINE complete id={identity} [^\n]*", log)
    rows = [row for row in deadline_rows(log, "complete") if row["id"] == identity]
    if (
        len(expiries) != 1
        or expiry is None
        or int(expiry[1]) != due
        or not due <= int(expiry[2]) <= due + 200
        or completion is None
        or len(rows) != 1
        or rows[0]["null"] != 1
        or not expiries[0].end() < completion.start()
        or rows[0]["due"] != due
        or rows[0]["now"] < due
        or rows[0]["now"] < int(expiry[2])
        or rows[0]["now"] > due + 200
    ):
        raise AssertionError("DEADLINE consumed prefix did not settle at due")
    return {"expiry": int(expiry[2]), "completion": rows[0]}


def deadline_drip_reconnect_timer(log):
    cleanup = re.search(r"EA_SCRIPT state=cleanup gen=1 [^\n]*", log)
    previous = re.search(r"EA_SCRIPT state=previous gen=1 [^\n]*", log)
    if cleanup is None or previous is None or cleanup.end() >= previous.start():
        raise AssertionError("DEADLINE reconnect generation boundary missing")
    segment = log[cleanup.end() : previous.start()]
    adds = list(re.finditer(r"event timer add: 0: (\d+):(\d+)", segment))
    deletes = list(re.finditer(r"event timer del: 0: (\d+)", segment))
    if (
        len(adds) != 1
        or len(deletes) != 1
        or adds[0].end() >= deletes[0].start()
        or int(adds[0][1]) <= 0
        or adds[0][2] != deletes[0][1]
    ):
        raise AssertionError("DEADLINE reconnect timer accounting drift")
    return {"delay_ms": int(adds[0][1]), "due": int(adds[0][2])}


def deadline_mixed_handoff(log, older_id, younger_id):
    """Bind every mixed-queue arm and completion to its live FIFO owner."""
    queues = deadline_rows(log, "queue")
    older = [row for row in queues if row["id"] == older_id]
    younger = [row for row in queues if row["id"] == younger_id]
    older_done = list(re.finditer(rf"EA_DEADLINE complete id={older_id} [^\n]*", log))
    younger_done = list(
        re.finditer(rf"EA_DEADLINE complete id={younger_id} [^\n]*", log)
    )
    younger_queue = re.search(rf"EA_DEADLINE queue id={younger_id} [^\n]*", log)
    if (
        len(older) != 1
        or len(younger) != 1
        or len(older_done) != 1
        or len(younger_done) != 1
        or younger_queue is None
        or not younger_queue.end() < older_done[0].start() < younger_done[0].start()
        or not older[0]["queued"] < younger[0]["queued"]
        or older[0]["due"] >= younger[0]["due"]
    ):
        raise AssertionError("DEADLINE mixed FIFO ownership missing")
    overlapping = deadline_rows(log[younger_queue.end() : older_done[0].start()], "arm")
    handoff = deadline_rows(log[older_done[0].end() : younger_done[0].start()], "arm")
    if (
        not overlapping
        or not handoff
        or any(
            (row["owner"], row["due"], row["timer"])
            != (older_id, older[0]["due"], max(older[0]["due"], row["now"]))
            for row in overlapping
        )
        or any(
            (row["owner"], row["due"], row["timer"])
            != (younger_id, younger[0]["due"], max(younger[0]["due"], row["now"]))
            for row in handoff
        )
    ):
        raise AssertionError("DEADLINE younger command displaced oldest timer")
    completions = deadline_rows(log, "complete")
    completed = [row for row in completions if row["id"] in (older_id, younger_id)]
    if (
        [row["id"] for row in completed] != [older_id, younger_id]
        or any(
            (row["queued"], row["due"]) != (queue["queued"], queue["due"])
            for row, queue in zip(completed, (older[0], younger[0]), strict=True)
        )
        or any(row["null"] for row in completed)
        or completed[0]["now"] >= older[0]["due"]
        or not older[0]["due"] < completed[1]["now"] < younger[0]["due"]
        or deadline_expiries(log)
    ):
        raise AssertionError("DEADLINE mixed one-time completion drift")
    deadline_owner(log, older_id)
    deadline_owner(log, younger_id)
    return {
        "older": older[0],
        "younger": younger[0],
        "overlap": overlapping,
        "handoff": handoff,
        "completions": completed,
    }


class DeadlineMixedPeer(RecordPeer):
    def __init__(self, check, record, case):
        super().__init__(check, record, 10, ack_timeout=3.0)
        self.case = case
        self.get_seen = threading.Event()
        self.record_seen = threading.Event()
        self.prefix_sent = threading.Event()
        self.older_release = threading.Event()
        self.older_sent = threading.Event()
        self.younger_release = threading.Event()
        self.younger_sent = threading.Event()

    def serve(self, stream):
        for script in self.expected_scripts:
            command = read_command(stream)
            if command != [b"SCRIPT", b"LOAD", script]:
                raise AssertionError("DEADLINE mixed SCRIPT vector")
            self.history.append(command)
            stream.write(b"$40\r\n" + digest(script) + b"\r\n")
            stream.flush()
        command = read_command(stream)
        if command != [
            b"EVALSHA",
            digest(self.expected_scripts[0]),
            b"1",
            block_key("deadline-mixed-get"),
        ]:
            raise AssertionError("DEADLINE mixed GET vector")
        self.history.append(command)
        self.notify(self.get_seen)
        stream.write(b"-" if self.case == "error" else b"$")
        stream.flush()
        self.notify(self.prefix_sent)
        command = read_record_command(stream)
        self.record_vector(command, RecordReply("deadline-mixed-record", b"", 0, 0, 4))
        self.record_vectors.append(command)
        self.history.append(command)
        self.notify(self.record_seen)
        if not self.older_release.wait(self.ack_timeout):
            raise AssertionError("DEADLINE mixed older release missing")
        if self.stopping.is_set():
            return
        stream.write(ERROR[1:] if self.case == "error" else b"-1\r\n")
        stream.flush()
        self.notify(self.older_sent)
        if not self.younger_release.wait(self.ack_timeout):
            raise AssertionError("DEADLINE mixed younger release missing")
        if self.stopping.is_set():
            return
        stream.write(integer_reply(1, 1, 0, 0))
        stream.flush()
        self.notify(self.younger_sent)
        if stream.read(1):
            raise AssertionError("DEADLINE mixed extra command")

    def stop(self):
        self.older_release.set()
        self.younger_release.set()
        super().stop()


def deadline_redis_socket(worker, peer_port):
    owned = set()
    for fd in (worker / "fd").iterdir():
        try:
            owned.add(str(fd.readlink()))
        except FileNotFoundError:
            # Other worker descriptors can close during the snapshot.
            continue
    sockets = [
        f"socket:[{fields[9]}]"
        for line in (worker / "net/tcp").read_text().splitlines()[1:]
        if (fields := line.split())
        and int(fields[2].split(":")[1], 16) == peer_port
        and fields[3] == "01"
        and f"socket:[{fields[9]}]" in owned
    ]
    if len(sockets) != 1:
        raise AssertionError("DEADLINE mixed Redis socket identity drift")
    return sockets[0]


def deadline_reconnected_fds(pre_timeout, old_inode, connected, new_inode):
    baseline = {fd: value for fd, value in pre_timeout.items() if value != old_inode}
    if (
        new_inode == old_inode
        or new_inode not in connected.values()
        or old_inode in connected.values()
        or {fd: value for fd, value in connected.items() if value != new_inode}
        != baseline
    ):
        raise AssertionError("DEADLINE later generation fd drift")
    return baseline


def deadline_mixed_ready(log, younger_id):
    """Return a snapshot only after the younger callback and read settle."""
    completions = [
        row for row in deadline_rows(log, "complete") if row["id"] == younger_id
    ]
    callbacks = [
        match for match, row in coalesced_callback_rows(log) if row[0] == "record"
    ]
    if len(completions) != 1 or len(callbacks) != 1:
        return None
    readers = states(log[callbacks[0].end() :])
    if not any(
        row["where"] == "read"
        and row["length"] == row["pos"]
        and row["task"] == 0
        and not any(row[key] for key in ("pending", "tokens", "parked"))
        for row in readers
    ) or not deadline_idle(log, completions[0]):
        return None
    return log


def deadline_shutdown_settled(log, completions, callbacks, last):
    if (
        deadline_rows(log, "complete") != completions
        or coalesced_callbacks(log) != callbacks
        or not deadline_idle(log, last)
    ):
        raise AssertionError("DEADLINE shutdown settlement drift")


def test_deadline_mixed(binary, module, root, port, case):
    check, record = scripts(
        pathlib.Path(__file__).resolve().parents[2]
        / "src/ngx_http_error_abuse_module.c"
    )
    peer = DeadlineMixedPeer(check, record, case)
    peer.start()
    nginx = Nginx(binary, module, root, port, "", False, peer.port)
    log_path = root / "logs/error.log"
    client = None
    settled_ledger = None
    expected = None

    def log():
        return log_path.read_text(encoding="ascii", errors="replace")

    try:
        (root / "conf").mkdir(parents=True)
        (root / "logs").mkdir()
        (root / "conf/nginx.conf").write_text(
            f"""load_module {module};
worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log debug;
events {{ worker_connections 64; }}
http {{
 log_format protocol '$arg_client $status';
 access_log {root}/access.log protocol;
 error_abuse_redis host=127.0.0.1 port={peer.port} prefix=ea02-get: timeout=1s;
 error_abuse_zone zone=get:1m key=$arg_client statuses=404 interval=60s threshold=10 block=60s inactive=120s redis=on;
 server {{ listen 127.0.0.1:{port};
 location = /get.gif {{ error_abuse zone=get; empty_gif; }}
 location = /record.gif {{ error_abuse zone=get; return 404; }}
 location = /health.gif {{ empty_gif; }}
 }}
}}
""",
            encoding="ascii",
        )
        with mock.patch.object(nginx, "write_config"):
            nginx.start()
        fetch(port, "/health.gif")
        assert nginx.process is not None
        children = (
            pathlib.Path(f"/proc/{nginx.process.pid}/task/{nginx.process.pid}/children")
            .read_text(encoding="ascii")
            .split()
        )
        if len(children) != 1:
            raise AssertionError("DEADLINE mixed requires one owned worker")
        worker = pathlib.Path(f"/proc/{children[0]}")
        warm_fds = wait_until(
            lambda: worker_fds(worker, port),
            "DEADLINE mixed warm fd baseline missing",
            peer,
            0.5,
        )
        inode = deadline_redis_socket(worker, peer.port)
        client = socket.create_connection(("127.0.0.1", port))
        client.sendall(
            b"GET /get.gif?client=deadline-mixed-get HTTP/1.0\r\n"
            b"Host: localhost\r\n\r\n"
        )
        peer.wait(peer.prefix_sent, "DEADLINE mixed prefix write")
        queues = deadline_rows(log(), "queue")
        older = queues[-1]
        prefix = b"-" if case == "error" else b"$"
        consumed = wait_until(
            lambda: next(
                (
                    row
                    for row in states(log())
                    if row["where"] == "read"
                    and row["bytes"].endswith(prefix.hex())
                    and row["tokens"] == row["parked"] == 1
                ),
                None,
            ),
            "DEADLINE mixed prefix not consumed",
            peer,
            0.5,
        )
        deadline_wait(older["queued"] + 250)
        if http_call(port, "/record.gif?client=deadline-mixed-record")[0] != 404:
            raise AssertionError("DEADLINE mixed record HTTP status")
        peer.wait(peer.record_seen, "DEADLINE mixed record vector")
        younger = deadline_rows(log(), "queue")[-1]
        if younger["id"] == older["id"] or younger["queued"] >= older["due"]:
            raise AssertionError("DEADLINE mixed commands did not overlap")
        before = log()
        if any(
            row[0] in ("get", "record") for row in coalesced_callbacks(before)
        ) or any(row["owner"] == younger["id"] for row in deadline_rows(before, "arm")):
            raise AssertionError(
                "DEADLINE younger command settled or owned timer early"
            )
        if deadline_redis_socket(worker, peer.port) != inode:
            raise AssertionError("DEADLINE mixed pending socket changed")
        deadline_wait(older["queued"] + (800 if case == "boundary" else 650))
        if time.monotonic() * 1000 >= older["due"]:
            raise AssertionError("DEADLINE mixed older release missed due")
        peer.older_release.set()
        peer.wait(peer.older_sent, "DEADLINE mixed older write")
        older_done = wait_until(
            lambda: next(
                (
                    row
                    for row in deadline_rows(log(), "complete")
                    if row["id"] == older["id"]
                ),
                None,
            ),
            "DEADLINE mixed older completion missing",
            peer,
            0.5,
        )
        if older_done["null"] or older_done["now"] >= older["due"]:
            raise AssertionError("DEADLINE mixed older expired")
        after_older = log()
        if [
            row
            for row in deadline_rows(after_older, "complete")
            if row["id"] == younger["id"]
        ]:
            raise AssertionError("DEADLINE mixed younger completed early")
        deadline_wait(older["due"] + 70)
        if time.monotonic() * 1000 >= younger["due"]:
            raise AssertionError("DEADLINE mixed younger release missed due")
        peer.younger_release.set()
        peer.wait(peer.younger_sent, "DEADLINE mixed younger write")
        coalesced_http(client, CoalescedFrame("get", "deadline-mixed-get", b"$-1\r\n"))
        client = None
        final = wait_until(
            lambda: deadline_mixed_ready(log(), younger["id"]),
            "DEADLINE mixed younger callback/reader/idle missing",
            peer,
            1.0,
        )
        ledger = deadline_mixed_handoff(final, older["id"], younger["id"])
        expected = [
            ("script", "1", 1, 0),
            ("script", "2", 1, 0),
            (
                "get",
                events(final)[0][1],
                6 if case == "error" else 4,
                1 if case == "error" else 0,
            ),
            ("record", "1", 2, 0),
        ]
        coalesced_check_callbacks(final, expected)
        assert_completion(final)
        last_get = states(final)[-1]
        live = script_states(final)[-1]
        if (
            last_get["length"] != last_get["pos"]
            or last_get["task"] != 0
            or any(last_get[key] for key in ("pending", "tokens", "parked"))
            or (
                live["connected"],
                live["timer"],
                live["outstanding"],
                live["reconnect"],
                live["cleanup"],
            )
            != (1, 1, 0, 0, 0)
            or not deadline_idle(final, ledger["completions"][-1])
        ):
            raise AssertionError("DEADLINE mixed live lifecycle/timer drift")
        final_fds = wait_until(
            lambda: worker_fds(worker, port),
            "DEADLINE mixed final fd snapshot missing",
            peer,
            0.5,
        )
        if (
            final_fds != warm_fds
            or deadline_redis_socket(worker, peer.port) != inode
            or len(peer.history) != 4
        ):
            raise AssertionError("DEADLINE mixed generation resource drift")
        lines = (root / "access.log").read_text().splitlines()
        assert_one_completion(lines, "deadline-mixed-get", "200")
        assert_one_completion(lines, "deadline-mixed-record", "404")
        coalesced_check_log(final, int(case == "error"))
        settled_ledger = deadline_rows(final, "complete")
        (root / "deadline-mixed-evidence.json").write_text(
            json.dumps(
                {
                    "case": case,
                    "consumed": consumed,
                    "ledger": ledger,
                    "callbacks": expected,
                    "socket_fds": {
                        "warm": warm_fds,
                        "final": final_fds,
                        "redis_inode": inode,
                    },
                    "vectors_hex": [
                        [item.hex() for item in vector] for vector in peer.history
                    ],
                },
                indent=2,
            )
            + "\n"
        )
    finally:
        if client is not None:
            client.close()

        def check_shutdown():
            if settled_ledger is not None:
                ended = log()
                deadline_shutdown_settled(
                    ended, settled_ledger, expected, ledger["completions"][-1]
                )
                cleanup = [
                    row
                    for row in script_states(ended)
                    if row["where"] == "cleanup" and row["gen"] == 1
                ]
                if len(cleanup) != 1 or any(
                    cleanup[0][key]
                    for key in ("connected", "timer", "outstanding", "reconnect")
                ):
                    raise AssertionError("DEADLINE mixed shutdown resource drift")

        coalesced_teardown(
            nginx, peer, nginx.output_path, log_path, check_log=check_shutdown
        )
    print(f"OK: DEADLINE-MIXED {case}", flush=True)


def test_deadline_drip(binary, module, root, port, kind):
    check, record = scripts(
        pathlib.Path(__file__).resolve().parents[2]
        / "src/ngx_http_error_abuse_module.c"
    )
    peer = DeadlineDripPeer(check, record, kind)
    peer.start()
    nginx = Nginx(binary, module, root, port, "", False, peer.port)
    log_path = root / "logs/error.log"
    client = None
    worker = None
    settled_ledger = None
    callback_ledger = None
    reuse_completion = None

    def log():
        return log_path.read_text(encoding="ascii", errors="replace")

    try:
        (root / "conf").mkdir(parents=True)
        (root / "logs").mkdir()
        (root / "conf/nginx.conf").write_text(
            f"""load_module {module};
worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log debug;
events {{ worker_connections 64; }}
http {{
 log_format protocol '$arg_client $status';
 access_log {root}/access.log protocol;
 error_abuse_redis host=127.0.0.1 port={peer.port} prefix=ea02-get: timeout=1s;
 error_abuse_zone zone=get:1m key=$arg_client statuses=404 interval=60s threshold=10 block=60s inactive=120s redis=on;
 server {{ listen 127.0.0.1:{port};
 location = /get.gif {{ error_abuse zone=get; empty_gif; }}
 location = /record.gif {{ error_abuse zone=get; return 404; }}
 location = /health.gif {{ empty_gif; }}
 }}
}}
""",
            encoding="ascii",
        )
        with mock.patch.object(nginx, "write_config"):
            nginx.start()
        fetch(port, "/health.gif")
        assert nginx.process is not None
        children = (
            pathlib.Path(f"/proc/{nginx.process.pid}/task/{nginx.process.pid}/children")
            .read_text()
            .split()
        )
        if len(children) != 1:
            raise AssertionError("DEADLINE requires one owned normal worker")
        worker = pathlib.Path(f"/proc/{children[0]}")
        pre_timeout_fds = wait_until(
            lambda: worker_fds(worker, port),
            "DEADLINE pre-timeout fd baseline missing",
            peer,
            0.5,
        )
        if kind == "get":
            client = socket.create_connection(("127.0.0.1", port))
            client.sendall(
                b"GET /get.gif?client=deadline-drip-get HTTP/1.0\r\n"
                b"Host: localhost\r\n\r\n"
            )
        elif kind == "record":
            if http_call(port, "/record.gif?client=deadline-drip-record")[0] != 404:
                raise AssertionError("DEADLINE record HTTP status")
        peer.wait(peer.target, "DEADLINE target command", 1.0)
        queues = deadline_rows(log(), "queue")
        target = queues[0] if kind == "script" else queues[-1]
        identity, due = target["id"], target["due"]
        prior_states = states(log())
        before = prior_states[-1] if prior_states else {"length": 0, "pos": 0}
        if before["length"] != before["pos"]:
            raise AssertionError("DEADLINE prior frame not complete")
        base = before["length"]
        inode = deadline_redis_socket(worker, peer.port)
        prefix = b"$4" if kind == "script" else b"$-" if kind == "get" else b"*4"
        consumed = []
        for index, offset in enumerate((150, 400)):
            deadline_wait(target["queued"] + offset)
            start = len(log())
            peer.release[index].set()
            peer.wait(peer.sent[index], "DEADLINE drip write", 0.5)
            state = wait_until(
                lambda start=start, index=index: next(
                    (
                        row
                        for row in states(log()[start:])
                        if row["where"] == "read"
                        and row["length"] == base + index + 1
                        and row["pos"] == base + 1
                        and row["task"] == 0
                        and row["bytes"].endswith(prefix[: index + 1].hex())
                        and row["pending"] == row["timer"] == 1
                        and row["tokens"] == row["parked"] == int(kind == "get")
                    ),
                    None,
                ),
                "DEADLINE consumed drip missing",
                peer,
                0.5,
            )
            if time.monotonic() * 1000 >= due:
                raise AssertionError("DEADLINE prefix acknowledgement was late")
            consumed.append(state)
            peer.ack[index].set()
            deadline_owner(log(), identity)
        os.kill(int(worker.name), signal.SIGSTOP)
        try:
            wait_until(
                lambda: re.search(
                    r"^State:\s+T", (worker / "status").read_text(), re.MULTILINE
                ),
                "DEADLINE worker stop missing",
                peer,
                0.5,
            )
            peer.release[2].set()
            peer.wait(peer.sent[2], "DEADLINE due drip write", 0.5)
            wait_until(
                lambda: coalesced_receive_queue(worker, inode, 1),
                "DEADLINE due drip TCP delivery missing",
                peer,
                0.5,
            )
            deadline_wait(due + 15)
        finally:
            os.kill(int(worker.name), signal.SIGCONT)
        settled = wait_until(
            lambda: (
                deadline_drip_settlement(log(), identity, due)
                if re.search(rf"EA_DEADLINE complete id={identity} ", log())
                else None
            ),
            "DEADLINE consumed prefix settlement missing",
            peer,
            1.0,
        )
        peer.ack[2].set()
        peer.wait(peer.old_closed, "DEADLINE old Redis socket release", 1.0)
        old_log = log()
        if kind == "script":
            old_callbacks = [
                row
                for row in script_states(old_log)
                if row["where"] == "callback" and row["gen"] == 1
            ]
            if [(row["slot"], row["kind"]) for row in old_callbacks] != [
                (1, 0),
                (2, 0),
            ]:
                raise AssertionError("DEADLINE SCRIPT FIFO NULL settlement")
        else:
            callbacks = [row for row in coalesced_callbacks(old_log) if row[0] == kind]
            expected = (kind, "1", 0, 1) if kind == "record" else None
            if kind == "record" and callbacks != [expected]:
                raise AssertionError("DEADLINE record NULL settlement")
            if kind == "get":
                if (
                    len(callbacks) != 1
                    or callbacks[0][0::2] != ("get", 0)
                    or callbacks[0][3] != 1
                ):
                    raise AssertionError("DEADLINE GET NULL settlement")
                assert_completion(old_log)
                coalesced_http(
                    client, CoalescedFrame("get", "deadline-drip-get", b"$-1\r\n")
                )
                client = None
        old_cleanups = [
            row
            for row in script_states(old_log)
            if row["where"] == "cleanup" and row["gen"] == 1
        ]
        if (
            len(
                [
                    row
                    for row in deadline_rows(old_log, "complete")
                    if row["id"] == identity
                ]
            )
            != 1
            or len(old_cleanups) != 1
            or any(
                old_cleanups[0][key]
                for key in ("connected", "timer", "outstanding", "reconnect")
            )
            or inode in (worker_fds(worker, port) or {}).values()
        ):
            raise AssertionError("DEADLINE old generation resource drift")
        peer.wait(peer.reconnected, "DEADLINE later Redis generation", 2.5)
        reused = wait_until(
            lambda: any(
                row["where"] == "post"
                and row["gen"] == 2
                and row["slot"] == 2
                and row["kind"] == 1
                for row in script_states(log())
            ),
            "DEADLINE reconnect script load missing",
            peer,
            1.0,
        )
        if not reused:
            raise AssertionError("DEADLINE reconnect not ready")
        if http_call(port, "/get.gif?client=deadline-reuse-get")[0] != 200:
            raise AssertionError("DEADLINE reused GET failed")
        peer.wait(peer.reuse_get, "DEADLINE reused GET vector")
        if http_call(port, "/record.gif?client=deadline-reuse-record")[0] != 404:
            raise AssertionError("DEADLINE reused record failed")
        peer.wait(peer.reuse_record, "DEADLINE reused record vector")
        wait_until(
            lambda: any(
                row["gen"] == 2 and row["where"] == "callback" and row["nulls"] == 0
                for row in record_states(log())
            ),
            "DEADLINE reused record callback missing",
            peer,
            0.5,
        )

        def reuse_ready():
            snapshot = log()
            queues = deadline_rows(snapshot, "queue")
            if not queues:
                return None
            completed = [
                row
                for row in deadline_rows(snapshot, "complete")
                if row["id"] == queues[-1]["id"]
            ]
            return (
                snapshot
                if len(completed) == 1 and deadline_idle(snapshot, completed[0])
                else None
            )

        final_log = wait_until(
            reuse_ready, "DEADLINE reused record owner did not clear", peer, 1.0
        )
        reuse_completion = deadline_rows(final_log, "complete")[-1]
        assert_completion(final_log[len(old_log) :])
        deadline_check_log(final_log, True)
        reconnect_timer = deadline_drip_reconnect_timer(final_log)
        if peer.sessions != 2 or len(peer.history) != (6 if kind == "script" else 7):
            raise AssertionError("DEADLINE generation command count")
        assert_one_completion(
            (root / "access.log").read_text().splitlines(), "deadline-reuse-get", "200"
        )
        assert_one_completion(
            (root / "access.log").read_text().splitlines(),
            "deadline-reuse-record",
            "404",
        )
        if kind != "script":
            assert_one_completion(
                (root / "access.log").read_text().splitlines(),
                f"deadline-drip-{kind}",
                "200" if kind == "get" else "404",
            )
        if any(
            row["null"]
            for row in deadline_rows(final_log, "complete")
            if row["id"] != identity and row["queued"] > settled["completion"]["now"]
        ):
            raise AssertionError("DEADLINE stale callback changed new generation")
        if [
            row
            for row in script_states(final_log)
            if row["gen"] == 1 and row["where"] == "callback"
        ] != [
            row
            for row in script_states(old_log)
            if row["gen"] == 1 and row["where"] == "callback"
        ]:
            raise AssertionError("DEADLINE old callback changed after reconnect")
        new_posts = [
            row
            for row in script_states(final_log)
            if row["gen"] == 2 and row["where"] == "post"
        ]
        if (
            [(row["slot"], row["kind"]) for row in new_posts] != [(1, 1), (2, 1)]
            or new_posts[-1]["outstanding"] != 0
            or (
                new_posts[-1]["ready"],
                new_posts[-1]["connected"],
                new_posts[-1]["timer"],
                new_posts[-1]["reconnect"],
            )
            != (1, 1, 1, 0)
            or len(
                [
                    row
                    for row in record_states(final_log)
                    if row["gen"] == 2
                    and row["where"] == "callback"
                    and row["nulls"] == 0
                ]
            )
            != 1
        ):
            raise AssertionError("DEADLINE new generation callback/timer drift")
        connected_fds = wait_until(
            lambda: worker_fds(worker, port),
            "DEADLINE connected fd baseline missing",
            peer,
            0.5,
        )
        new_inode = deadline_redis_socket(worker, peer.port)
        pre_timeout_non_redis_fds = deadline_reconnected_fds(
            pre_timeout_fds, inode, connected_fds, new_inode
        )
        (root / "deadline-drip-evidence.json").write_text(
            json.dumps(
                {
                    "kind": kind,
                    "target": target,
                    "consumed": consumed,
                    "settled": settled,
                    "sessions": peer.sessions,
                    "vectors_hex": [
                        [item.hex() for item in vector] for vector in peer.history
                    ],
                    "old_inode": inode,
                    "new_inode": new_inode,
                    "pre_timeout_non_redis_fds": pre_timeout_non_redis_fds,
                    "reconnect_timer": reconnect_timer,
                },
                indent=2,
            )
            + "\n"
        )
        settled_ledger = deadline_rows(final_log, "complete")
        callback_ledger = coalesced_callbacks(final_log)
    finally:
        if client is not None:
            client.close()

        def check_shutdown():
            if settled_ledger is not None:
                deadline_shutdown_settled(
                    log(), settled_ledger, callback_ledger, reuse_completion
                )

        coalesced_teardown(
            nginx, peer, nginx.output_path, log_path, check_log=check_shutdown
        )
    print(f"OK: DEADLINE-DRIP {kind}", flush=True)


def truncate_frames():
    check, record = scripts(
        pathlib.Path(__file__).resolve().parents[2]
        / "src/ngx_http_error_abuse_module.c"
    )
    frames = [
        (f"script-{slot}", b"$40\r\n" + digest(script) + b"\r\n")
        for slot, script in enumerate((check, record), 1)
    ]
    frames.extend(
        (name, wire)
        for name, wire in (
            ("get-nil", b"$-1\r\n"),
            ("get-bulk", b"$4\r\n1234\r\n"),
            ("get-error", ERROR),
        )
    )
    frames.extend(
        (f"record-{frame.identity}", frame.wire) for frame in record_split_frames()
    )
    return frames


def reset_cases():
    frames = dict(truncate_frames())
    return [
        (kind, split)
        for kind in ("script-1", "script-2", "get-nil", "record-two-unarmed")
        for split in (0, 1, len(frames[kind]))
    ]


class TruncatePeer(RecordPeer):
    """One exact generation, then an acknowledged EOF or SO_LINGER reset."""

    def __init__(self, check, record, kind, wire, split, break_kind="eof"):
        super().__init__(check, record, 10, ack_timeout=3.0)
        self.kind, self.wire, self.split = kind, wire, split
        self.break_kind = break_kind
        self.target = threading.Event()
        self.release = threading.Event()
        self.sent = threading.Event()
        self.close_write = threading.Event()
        self.closed = threading.Event()

    def serve(self, stream):
        slot = int(self.kind[-1]) if self.kind.startswith("script-") else 0
        for index, script in enumerate(self.expected_scripts, 1):
            command = read_command(stream)
            if command != [b"SCRIPT", b"LOAD", script]:
                raise AssertionError("TRUNCATE wrong SCRIPT command vector")
            self.history.append(command)
            if slot == 0 or index < slot:
                stream.write(b"$40\r\n" + digest(script) + b"\r\n")
                stream.flush()
        if self.kind.startswith("get-"):
            command = read_command(stream)
            if command != [
                b"EVALSHA",
                digest(self.expected_scripts[0]),
                b"1",
                block_key("truncate-get"),
            ]:
                raise AssertionError("TRUNCATE wrong GET command vector")
            self.history.append(command)
        elif self.kind.startswith("record-"):
            command = read_record_command(stream)
            self.record_vector(command, RecordReply("truncate-record", b"", 0, 0, 4))
            self.record_vectors.append(command)
            self.history.append(command)
        self.notify(self.target)
        if not self.release.wait(self.ack_timeout):
            raise AssertionError("TRUNCATE release missing")
        if self.stopping.is_set():
            return
        if self.split:
            stream.write(self.wire[: self.split])
            stream.flush()
        self.notify(self.sent)
        if not self.close_write.wait(self.ack_timeout):
            raise AssertionError("TRUNCATE consumed-prefix acknowledgement missing")
        if self.stopping.is_set():
            return
        stream.flush()
        with self.condition:
            connection = next(iter(self.connections))
        if self.break_kind == "rst":
            connection.setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
            )
            if connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, 8
            ) != struct.pack("ii", 1, 0):
                raise AssertionError("RESET SO_LINGER was not armed")
            stream.close()
            connection.close()
        else:
            connection.shutdown(socket.SHUT_WR)
            if stream.read(1):
                raise AssertionError("TRUNCATE unexpected old-generation command")
        self.notify(self.closed)

    def stop(self):
        self.release.set()
        self.close_write.set()
        super().stop()


class TruncateReconnectPeer(TruncatePeer):
    """Break the first connection, then require exact commands on the second."""

    def __init__(self, check, record, kind, wire, split, break_kind):
        super().__init__(check, record, kind, wire, split, break_kind)
        self.primed_again = threading.Event()
        self.get_again = threading.Event()
        self.record_again = threading.Event()

    def start(self):
        super().start()

        def allow_two(request, _address):
            with self.condition:
                self.sessions += 1
                if self.sessions > 2:
                    self.error = AssertionError("TRUNCATE unexpected third generation")
                    self.condition.notify_all()
                    return False
                self.connections.add(request)
                self.condition.notify_all()
                return True

        self.server.verify_request = allow_two

    def serve(self, stream):
        with self.condition:
            generation = self.sessions
        if generation == 1:
            super().serve(stream)
            return
        for script in self.expected_scripts:
            command = read_command(stream)
            if command != [b"SCRIPT", b"LOAD", script]:
                raise AssertionError("TRUNCATE new SCRIPT command vector")
            self.history.append(command)
            stream.write(b"$40\r\n" + digest(script) + b"\r\n")
            stream.flush()
        self.notify(self.primed_again)
        command = read_command(stream)
        if command != [
            b"EVALSHA",
            digest(self.expected_scripts[0]),
            b"1",
            block_key("truncate-reuse-get"),
        ]:
            raise AssertionError("TRUNCATE new GET command vector")
        self.history.append(command)
        stream.write(b"$-1\r\n")
        stream.flush()
        self.notify(self.get_again)
        command = read_record_command(stream)
        self.record_vector(command, RecordReply("truncate-reuse-record", b"", 0, 0, 4))
        self.record_vectors.append(command)
        self.history.append(command)
        stream.write(integer_reply(0, 1, 0, 0))
        stream.flush()
        self.notify(self.record_again)
        if stream.read(1):
            raise AssertionError("TRUNCATE new generation sent extra command")


def truncate_prefix(log, base, wire, split, kind):
    """Accept only the native reader's exact frame-relative consumed prefix."""
    if split == 0:
        return None
    position, task = coalesced_position(wire, split)
    expected = (
        base["length"] + split,
        base["pos"] + position,
        task,
        1,
        int(kind.startswith("get-")),
        int(kind.startswith("get-")),
        1,
        (bytes.fromhex(base["bytes"]) + wire[:split])[-32:].hex(),
    )
    for row in states(log):
        if (
            row["where"] == "read"
            and tuple(
                row[key]
                for key in (
                    "length",
                    "pos",
                    "task",
                    "pending",
                    "tokens",
                    "parked",
                    "timer",
                    "bytes",
                )
            )
            == expected
        ):
            return row
    return None


def truncate_complete(log, base, wire, kind):
    """Require the target callback and a complete native reader frame."""
    expected_kind = (
        1 if kind.startswith("script-") else 4 if kind.startswith("get-") else 2
    )
    target = "script" if kind.startswith("script-") else kind.split("-", 1)[0]
    callbacks = coalesced_callbacks(log)
    if not callbacks or callbacks[-1][0] != target or callbacks[-1][2] != expected_kind:
        return None
    return next(
        (
            row
            for row in states(log)
            if row["where"] == "read"
            and row["length"] == base["length"] + len(wire)
            and row["pos"] == base["pos"] + len(wire)
            and row["task"] == 0
            and row["bytes"] == (bytes.fromhex(base["bytes"]) + wire)[-32:].hex()
        ),
        None,
    )


def truncate_script_two_baseline(log, check):
    """Require slot 1 to settle and its complete reply to reach the reader."""
    frame = b"$40\r\n" + digest(check) + b"\r\n"
    callbacks = [
        match for match in SCRIPT_STATE.finditer(log) if match[1] == "callback"
    ]
    if len(callbacks) != 1:
        return None
    callback = script_states(callbacks[0][0])[0]
    if (
        callback["gen"],
        callback["slot"],
        callback["queued"],
        callback["called"],
        callback["outstanding"],
        callback["kind"],
        callback["length"],
        callback["bytes"],
    ) != (1, 1, 2, 1, 1, 1, 40, digest(check).hex()):
        return None
    posts = [
        match
        for match in SCRIPT_STATE.finditer(log[callbacks[0].end() :])
        if match[1] == "post"
    ]
    if len(posts) != 1:
        return None
    post = script_states(posts[0][0])[0]
    if post != {**callback, "where": "post"}:
        return None
    readers = states(log[callbacks[0].end() + posts[0].end() :])
    if not readers:
        return None
    reader = readers[-1]
    if tuple(
        reader[key]
        for key in (
            "where",
            "length",
            "pos",
            "task",
            "pending",
            "tokens",
            "parked",
            "timer",
            "bytes",
        )
    ) != ("read", len(frame), len(frame), 0, 1, 0, 0, 1, frame[-32:].hex()):
        return None
    return reader


def truncate_settlement(
    log, kind, old_inode, before_fds, after_fds, split, break_kind="eof"
):
    """Bind broken-generation settlement, cleanup and reconnect timer."""
    complete_frame = split == len(dict(truncate_frames())[kind])
    callbacks = coalesced_callbacks(log)
    if kind == "script-1":
        expected = [("script", "1", int(complete_frame), 0), ("script", "2", 0, 0)]
    elif kind == "script-2":
        expected = [("script", "1", 1, 0), ("script", "2", int(complete_frame), 0)]
    else:
        expected = [("script", "1", 1, 0), ("script", "2", 1, 0)]
        if kind.startswith("record-"):
            expected.append(
                ("record", "1", 2 if complete_frame else 0, 0 if complete_frame else 1)
            )
        else:
            get = [row for row in callbacks if row[0] == "get"]
            if len(get) != 1 or get[0][2:] != ((4, 0) if complete_frame else (0, 1)):
                raise AssertionError("TRUNCATE GET callback identity")
            expected.append(get[0])
    if callbacks != expected:
        raise AssertionError("TRUNCATE old-generation FIFO NULL settlement")
    complete = deadline_rows(log, "complete")
    queues = deadline_rows(log, "queue")
    if (
        len(complete) != len(expected)
        or [row["id"] for row in queues] != list(range(1, len(expected) + 1))
        or [row["id"] for row in complete] != [row["id"] for row in queues]
        or [row["null"] for row in complete] != [int(row[2] == 0) for row in expected]
        or any(
            (done["queued"], done["due"]) != (queued["queued"], queued["due"])
            or done["now"] >= done["due"]
            for queued, done in zip(queues, complete, strict=True)
        )
    ):
        raise AssertionError("TRUNCATE command completion identity/count")
    if deadline_expiries(log):
        raise AssertionError("TRUNCATE break credited to command timeout")
    breaks = re.findall(
        r"EA_BREAK disconnect status=(-?\d+) error=(\d+) text=([^\n]*)", log
    )
    expected_error = 1 if break_kind == "rst" else 3
    expected_text = (
        "Connection reset by peer"
        if break_kind == "rst"
        else "Server closed the connection"
    )
    if breaks != [("-1", str(expected_error), expected_text)]:
        raise AssertionError("TRUNCATE RST/EOF disconnect cause drift")
    cleanup = [row for row in script_states(log) if row["where"] == "cleanup"]
    if (
        len(cleanup) != 1
        or any(cleanup[0][key] for key in ("connected", "timer", "reconnect"))
        or cleanup[0]["outstanding"]
        != sum(row[0] == "script" and row[2] == 0 for row in expected)
        or cleanup[0]["cleanup"] != 1
    ):
        raise AssertionError("TRUNCATE old adapter cleanup/timer drift")
    drained = [row for row in script_states(log) if row["where"] == "drained"]
    if (
        len(drained) != 1
        or drained[0]["reconnect"] != 1
        or drained[0]["outstanding"] != 0
        or drained[0]["timer"] != 0
    ):
        raise AssertionError("TRUNCATE reconnect timer not witnessed")
    if (
        old_inode not in before_fds.values()
        or old_inode in after_fds.values()
        or {fd: value for fd, value in before_fds.items() if value != old_inode}
        != after_fds
    ):
        raise AssertionError("TRUNCATE old-generation fd drift")
    if re.findall(r"EA_SCRIPT settled tokens=(\d+) parked=(\d+)", log) != [("0", "0")]:
        raise AssertionError("TRUNCATE stale GET token/park reference")
    if kind.startswith("get-"):
        assert_completion(log)
        if len([event for event, _ in events(log) if event == "park"]) != 1:
            raise AssertionError("TRUNCATE GET park reference count")
    elif events(log):
        raise AssertionError("TRUNCATE non-GET callback owned request lifecycle")
    marker = re.search(r"EA_SCRIPT state=cleanup gen=1 [^\n]*", log)
    if marker is None:
        raise AssertionError("TRUNCATE missing old cleanup marker")
    segment = log[marker.end() :]
    adds = re.findall(r"event timer add: 0: (\d+):(\d+)", segment)
    if len(adds) != 1 or int(adds[0][0]) <= 0:
        raise AssertionError("TRUNCATE reconnect timer add accounting")
    if re.search(r"event timer del: 0: ", segment):
        raise AssertionError("TRUNCATE reconnect timer fired before capture")
    return {
        "callbacks": callbacks,
        "queues": queues,
        "completions": complete,
        "cleanup": cleanup[0],
        "reconnect_timer": adds[0],
        "split": split,
    }


def truncate_shutdown(log, saved):
    if (
        coalesced_callbacks(log) != saved["callbacks"]
        or deadline_rows(log, "complete") != saved["completions"]
        or re.search(r"EA_SCRIPT state=previous gen=1 [^\n]*", log)
    ):
        raise AssertionError("TRUNCATE old callback changed after capture")
    marker = re.search(r"EA_SCRIPT state=cleanup gen=1 [^\n]*", log)
    if marker is None:
        raise AssertionError("TRUNCATE old cleanup missing at shutdown")
    segment = log[marker.end() :]
    due = saved["reconnect_timer"][1]
    if re.findall(r"event timer del: 0: (\d+)", segment) != [due]:
        raise AssertionError("TRUNCATE reconnect timer deletion drift")


def truncate_reuse_shutdown(log, saved_log):
    old_callbacks = [
        row
        for row in script_states(log)
        if row["where"] == "callback" and row["gen"] == 1
    ]
    saved_old_callbacks = [
        row
        for row in script_states(saved_log)
        if row["where"] == "callback" and row["gen"] == 1
    ]
    if (
        coalesced_callbacks(log) != coalesced_callbacks(saved_log)
        or old_callbacks != saved_old_callbacks
        or deadline_rows(log, "complete") != deadline_rows(saved_log, "complete")
    ):
        raise AssertionError("TRUNCATE callback changed after reconnect")


def truncate_reuse_commands(log, old_log):
    if not log.startswith(old_log):
        raise AssertionError("TRUNCATE new command log lost old generation")
    suffix = log[len(old_log) :]
    assert_completion(suffix)
    get_id = events(suffix)[0][1]
    callbacks = coalesced_callbacks(suffix)
    if callbacks != [
        ("script", "1", 1, 0),
        ("script", "2", 1, 0),
        ("get", get_id, 4, 0),
        ("record", "1", 2, 0),
    ]:
        raise AssertionError("TRUNCATE new command callback identity/type")
    records = [
        row
        for row in record_states(suffix)
        if row["where"] == "callback" and row["gen"] == 2
    ]
    if len(records) != 1 or tuple(
        records[0][key] for key in ("id", "nulls", "type", "elements", "armed")
    ) != (1, 0, 2, 4, 0):
        raise AssertionError("TRUNCATE new record reply identity/type")
    queues = deadline_rows(suffix, "queue")
    completions = deadline_rows(suffix, "complete")
    identities = [1, 2, 3, 4]
    queue_marks = list(re.finditer(r"EA_DEADLINE queue id=(\d+) [^\n]*", suffix))
    complete_marks = list(re.finditer(r"EA_DEADLINE complete id=(\d+) [^\n]*", suffix))
    if (
        [row["id"] for row in queues] != identities
        or [row["id"] for row in completions] != identities
        or len(queue_marks) != 4
        or len(complete_marks) != 4
        or any(
            queue.start() >= complete.start()
            or queued["queued"] != done["queued"]
            or queued["due"] != done["due"]
            or done["null"] != 0
            or not queued["queued"] <= done["now"] < done["due"]
            for queue, complete, queued, done in zip(
                queue_marks, complete_marks, queues, completions, strict=True
            )
        )
    ):
        raise AssertionError("TRUNCATE new command queue/completion FIFO")
    return {"callbacks": callbacks, "queues": queues, "completions": completions}


def test_truncate_eof(
    binary, module, root, port, kind, split, break_kind="eof", reuse=False
):
    check, record = scripts(
        pathlib.Path(__file__).resolve().parents[2]
        / "src/ngx_http_error_abuse_module.c"
    )
    frame = dict(truncate_frames()).get(kind)
    if (
        frame is None
        or not 0 <= split <= len(frame)
        or (break_kind == "eof" and split == len(frame))
    ):
        raise AssertionError("TRUNCATE invalid frame/split")
    peer_type = TruncateReconnectPeer if reuse else TruncatePeer
    peer = peer_type(check, record, kind, frame, split, break_kind)
    peer.start()
    nginx = Nginx(binary, module, root, port, "", False, peer.port)
    client = None
    log_path = root / "logs/error.log"

    def log():
        return log_path.read_text(encoding="ascii", errors="replace")

    try:
        (root / "conf").mkdir(parents=True)
        (root / "logs").mkdir()
        (root / "conf/nginx.conf").write_text(
            f"""load_module {module};
worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log debug;
events {{ worker_connections 64; }}
http {{
 log_format protocol '$arg_client $status';
 access_log {root}/access.log protocol;
 error_abuse_redis host=127.0.0.1 port={peer.port} prefix=ea02-get: timeout=1s;
 error_abuse_zone zone=get:1m key=$arg_client statuses=404 interval=60s threshold=10 block=60s inactive=120s redis=on;
 server {{ listen 127.0.0.1:{port};
 location = /get.gif {{ error_abuse zone=get; empty_gif; }}
 location = /record.gif {{ error_abuse zone=get; return 404; }}
 location = /health.gif {{ empty_gif; }}
 }}
}}
""",
            encoding="ascii",
        )
        with mock.patch.object(nginx, "write_config"):
            nginx.start()
        fetch(port, "/health.gif")
        assert nginx.process is not None
        children = (
            pathlib.Path(f"/proc/{nginx.process.pid}/task/{nginx.process.pid}/children")
            .read_text(encoding="ascii")
            .split()
        )
        if len(children) != 1:
            raise AssertionError("TRUNCATE requires one owned worker")
        worker = pathlib.Path(f"/proc/{children[0]}")
        wait_until(
            lambda: len(peer.history) >= 2, "TRUNCATE SCRIPT vectors missing", peer, 0.5
        )
        before_fds = wait_until(
            lambda: record_fd_baseline(worker, port),
            "TRUNCATE warm fd baseline missing",
            peer,
            0.5,
        )
        old_inode = deadline_redis_socket(worker, peer.port)
        if kind.startswith("get-"):
            client = socket.create_connection(("127.0.0.1", port))
            client.sendall(
                b"GET /get.gif?client=truncate-get HTTP/1.0\r\nHost: localhost\r\n\r\n"
            )
        elif kind.startswith("record-"):
            if http_call(port, "/record.gif?client=truncate-record")[0] != 404:
                raise AssertionError("TRUNCATE record HTTP status")
        peer.wait(peer.target, "TRUNCATE target command", 1.0)
        if kind == "script-2":
            base = wait_until(
                lambda: truncate_script_two_baseline(log(), check),
                "TRUNCATE slot-1 callback and complete reader missing",
                peer,
                0.5,
            )
        else:
            before = states(log())
            base = before[-1] if before else {"length": 0, "pos": 0, "bytes": ""}
        if base["length"] != base["pos"]:
            raise AssertionError("TRUNCATE prior frame not complete")
        offset = len(log())
        peer.release.set()
        peer.wait(peer.sent, "TRUNCATE prefix write", 0.5)
        prefix = None
        if split == len(frame):
            prefix = wait_until(
                lambda: truncate_complete(log()[offset:], base, frame, kind),
                "RESET complete target callback and reader missing",
                peer,
                0.5,
            )
        elif split:
            prefix = wait_until(
                lambda: truncate_prefix(log()[offset:], base, frame, split, kind),
                "TRUNCATE native consumed prefix missing",
                peer,
                0.5,
            )
        if split < len(frame) and coalesced_callbacks(log()[offset:]):
            raise AssertionError("TRUNCATE callback preceded EOF")
        if (
            client is not None
            and split < len(frame)
            and select.select([client], [], [], 0)[0]
        ):
            raise AssertionError("TRUNCATE GET completed before EOF")
        if client is not None and split == len(frame):
            coalesced_http(client, CoalescedFrame("get", "truncate-get", frame))
            client = None
        peer.close_write.set()
        peer.wait(peer.closed, "TRUNCATE old socket close", 0.7)
        if client is not None:
            coalesced_http(client, CoalescedFrame("get", "truncate-get", frame))
            client = None
        settled = wait_until(
            lambda: (
                script_states(log())[-1]
                if script_states(log())[-1]["where"] == "drained"
                else None
            ),
            "TRUNCATE old-generation drain missing",
            peer,
            0.5,
        )
        after_fds = wait_until(
            lambda: worker_fds(worker, port), "TRUNCATE fd snapshot missing", peer, 0.5
        )
        final = log()
        evidence = truncate_settlement(
            final, kind, old_inode, before_fds, after_fds, split, break_kind
        )
        if settled != script_states(final)[-1]:
            raise AssertionError("TRUNCATE old state changed after drain")
        if kind.startswith("get-"):
            assert_one_completion(
                (root / "access.log").read_text().splitlines(), "truncate-get", "200"
            )
        elif kind.startswith("record-"):
            assert_one_completion(
                (root / "access.log").read_text().splitlines(), "truncate-record", "404"
            )
        if not reuse and peer.sessions != 1:
            raise AssertionError("TRUNCATE unexpected reconnect before capture")
        peer.check()
        (root / "truncate-evidence.json").write_text(
            json.dumps(
                {
                    "kind": kind,
                    "split": split,
                    "break_kind": break_kind,
                    "wire_hex": frame.hex(),
                    "prefix": prefix,
                    "before_fds": before_fds,
                    "after_fds": after_fds,
                    "old_inode": old_inode,
                    "history_hex": [
                        [item.hex() for item in row] for row in peer.history
                    ],
                    **evidence,
                },
                indent=2,
            )
            + "\n"
        )
        if reuse:
            old_log = final
            old_callbacks = coalesced_callbacks(old_log)
            old_completions = deadline_rows(old_log, "complete")
            old_script_callbacks = [
                row
                for row in script_states(old_log)
                if row["where"] == "callback" and row["gen"] == 1
            ]
            peer.wait(peer.primed_again, "TRUNCATE new SCRIPT vectors", 2.5)
            wait_until(
                lambda: (
                    [
                        row
                        for row in script_states(log())
                        if row["where"] == "post"
                        and row["gen"] == 2
                        and row["kind"] == 1
                    ]
                    if len(
                        [
                            row
                            for row in script_states(log())
                            if row["where"] == "post"
                            and row["gen"] == 2
                            and row["kind"] == 1
                        ]
                    )
                    == 2
                    else None
                ),
                "TRUNCATE new SCRIPT callbacks missing",
                peer,
                1.0,
            )
            if http_call(port, "/get.gif?client=truncate-reuse-get")[0] != 200:
                raise AssertionError("TRUNCATE new GET failed")
            peer.wait(peer.get_again, "TRUNCATE new GET vector")
            if http_call(port, "/record.gif?client=truncate-reuse-record")[0] != 404:
                raise AssertionError("TRUNCATE new record failed")
            peer.wait(peer.record_again, "TRUNCATE new record vector")
            wait_until(
                lambda: next(
                    (
                        row
                        for row in record_states(log())
                        if row["gen"] == 2
                        and row["where"] == "callback"
                        and row["nulls"] == 0
                    ),
                    None,
                ),
                "TRUNCATE new record callback missing",
                peer,
                0.5,
            )
            new_log = log()
            reuse_ledger = truncate_reuse_commands(new_log, old_log)
            if (
                peer.sessions != 2
                or len(peer.history) != len(evidence["queues"]) + 4
                or [
                    row
                    for row in script_states(new_log)
                    if row["where"] == "callback" and row["gen"] == 1
                ]
                != old_script_callbacks
                or coalesced_callbacks(new_log)[: len(old_callbacks)] != old_callbacks
                or deadline_rows(new_log, "complete")[: len(old_completions)]
                != old_completions
            ):
                raise AssertionError("TRUNCATE old callback changed new commands")
            new_posts = [
                row
                for row in script_states(new_log)
                if row["gen"] == 2 and row["where"] == "post"
            ]
            if (
                [(row["slot"], row["kind"]) for row in new_posts] != [(1, 1), (2, 1)]
                or new_posts[-1]["outstanding"] != 0
                or (
                    new_posts[-1]["ready"],
                    new_posts[-1]["connected"],
                    new_posts[-1]["timer"],
                    new_posts[-1]["reconnect"],
                )
                != (1, 1, 1, 0)
            ):
                raise AssertionError("TRUNCATE new SCRIPT callback/timer drift")
            if deadline_expiries(new_log):
                raise AssertionError("TRUNCATE reconnect credited to command timeout")
            timer = deadline_drip_reconnect_timer(new_log)
            connected_fds = worker_fds(worker, port)
            new_inode = deadline_redis_socket(worker, peer.port)
            deadline_reconnected_fds(before_fds, old_inode, connected_fds, new_inode)
            for identity, status in (
                ("truncate-reuse-get", "200"),
                ("truncate-reuse-record", "404"),
            ):
                assert_one_completion(
                    (root / "access.log").read_text().splitlines(), identity, status
                )
            (root / "reconnect-evidence.json").write_text(
                json.dumps(
                    {
                        "sessions": peer.sessions,
                        "vectors_hex": [
                            [item.hex() for item in row] for row in peer.history
                        ],
                        "old_inode": old_inode,
                        "new_inode": new_inode,
                        "reconnect_timer": timer,
                        "new_posts": new_posts,
                        "new_ledger": reuse_ledger,
                    },
                    indent=2,
                )
                + "\n"
            )
    finally:
        try:
            if client is not None:
                client.close()
            nginx.stop()
        finally:
            peer.stop()
    if reuse:
        truncate_reuse_shutdown(log(), new_log)
    else:
        truncate_shutdown(log(), evidence)
    peer.check()
    suffix = "-REUSE" if reuse else ""
    print(f"OK: TRUNCATE-{break_kind.upper()}{suffix} {kind} split={split}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx-binary", type=pathlib.Path, required=True)
    parser.add_argument("--module", type=pathlib.Path, required=True)
    parser.add_argument("--root", type=pathlib.Path, required=True)
    parser.add_argument("--port", type=int, default=18968)
    parser.add_argument("--kind", choices=[name for name, _ in truncate_frames()])
    parser.add_argument("--split", type=int)
    parser.add_argument(
        "--family",
        choices=("script", "record", "coalesced", "deadline", "truncate"),
        required=True,
    )
    parser.add_argument(
        "--case",
        choices=(
            "whole",
            "boundary",
            "drain",
            "splits",
            "errors",
            "noscript",
            "null",
            "error-check",
            "error-record",
            "error-split",
            "drip-script",
            "drip-get",
            "drip-record",
            "mixed",
            "mixed-boundary",
            "mixed-error",
            "eof",
            "matrix",
            "rst",
            "rst-matrix",
            "reuse-eof",
            "reuse-rst",
        ),
        required=True,
    )
    args = parser.parse_args()
    if args.family == "truncate":
        if args.case not in (
            "eof",
            "matrix",
            "rst",
            "rst-matrix",
            "reuse-eof",
            "reuse-rst",
        ):
            parser.error(f"case {args.case} is not valid for TRUNCATE")
        if args.case in ("eof", "rst", "reuse-eof", "reuse-rst"):
            if args.kind is None or args.split is None:
                parser.error("TRUNCATE single case requires --kind and --split")
            if (
                args.case in ("rst", "reuse-rst")
                and (args.kind, args.split) not in reset_cases()
            ):
                parser.error("RESET requires a selected boundary or prefix")
            test_truncate_eof(
                args.nginx_binary.resolve(),
                args.module.resolve(),
                args.root.resolve(),
                args.port,
                args.kind,
                args.split,
                "rst" if args.case in ("rst", "reuse-rst") else "eof",
                args.case.startswith("reuse-"),
            )
        elif args.case == "matrix":
            if args.split is not None:
                parser.error("TRUNCATE matrix selects every split")
            for name, wire in truncate_frames():
                if args.kind is not None and name != args.kind:
                    continue
                for split in range(len(wire)):
                    test_truncate_eof(
                        args.nginx_binary.resolve(),
                        args.module.resolve(),
                        args.root.resolve() / f"{name}-{split}",
                        args.port,
                        name,
                        split,
                    )
        else:
            if args.split is not None:
                parser.error("RESET matrix selects its fixed split set")
            cases = reset_cases()
            if args.kind is not None and all(kind != args.kind for kind, _ in cases):
                parser.error("RESET matrix kind has no selected cases")
            for kind, split in cases:
                if args.kind is not None and kind != args.kind:
                    continue
                test_truncate_eof(
                    args.nginx_binary.resolve(),
                    args.module.resolve(),
                    args.root.resolve() / f"{kind}-{split}",
                    args.port,
                    kind,
                    split,
                    "rst",
                )
        return
    if (
        args.case in ("eof", "matrix", "rst", "rst-matrix", "reuse-eof", "reuse-rst")
        or args.kind is not None
        or args.split is not None
    ):
        parser.error("truncate options require --family truncate")
    if args.family != "deadline" and args.case in (
        "boundary",
        "drip-script",
        "drip-get",
        "drip-record",
        "mixed",
        "mixed-boundary",
        "mixed-error",
    ):
        parser.error(f"case {args.case} is only valid for DEADLINE")
    if args.family == "deadline":
        if args.case not in (
            "whole",
            "boundary",
            "drip-script",
            "drip-get",
            "drip-record",
            "mixed",
            "mixed-boundary",
            "mixed-error",
        ):
            parser.error(f"case {args.case} is not valid for DEADLINE")
        if args.case.startswith("drip-"):
            test_deadline_drip(
                args.nginx_binary.resolve(),
                args.module.resolve(),
                args.root.resolve(),
                args.port,
                args.case[5:],
            )
        elif args.case.startswith("mixed"):
            test_deadline_mixed(
                args.nginx_binary.resolve(),
                args.module.resolve(),
                args.root.resolve(),
                args.port,
                args.case.removeprefix("mixed-")
                if args.case != "mixed"
                else "positive",
            )
        else:
            try:
                test_deadline_baseline(
                    args.nginx_binary.resolve(),
                    args.module.resolve(),
                    args.root.resolve(),
                    args.port,
                    args.case,
                )
            except DeadlineInconclusive as error:
                print(f"INCONCLUSIVE: {error}", flush=True)
    elif args.family == "coalesced":
        if args.case not in ("whole", "splits", "errors", "drain"):
            parser.error(f"case {args.case} is not valid for COALESCE")
        test_coalesced(
            args.nginx_binary.resolve(),
            args.module.resolve(),
            args.root.resolve(),
            args.port,
            args.case,
        )
    elif args.family == "script":
        if args.case in ("splits", "errors", "noscript", "null", "drain"):
            parser.error(f"case {args.case} is not valid for SCRIPT")
        test_script(
            args.nginx_binary.resolve(),
            args.module.resolve(),
            args.root.resolve(),
            args.port,
            args.case,
        )
    else:
        if args.case.startswith("error-") or args.case == "drain":
            parser.error(f"case {args.case} is not valid for RECORD")
        arguments = (
            args.nginx_binary.resolve(),
            args.module.resolve(),
            args.root.resolve(),
            args.port,
        )
        if args.case == "splits":
            test_record_splits(*arguments)
        else:
            test_record(*arguments, args.case)


if __name__ == "__main__":
    main()
