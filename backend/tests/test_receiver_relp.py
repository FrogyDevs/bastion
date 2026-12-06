"""RELP on the receiver port: acknowledged only once stored, strict framing."""

import asyncio
from collections.abc import Sequence
from pathlib import Path

import pytest

from app.ingest.framing import FrameError
from app.ingest.relp import PrefixedStream, read_relp_frame, sniff_relp
from app.ingest.sink import MemorySink, ReceivedMessage
from tests.receiver_harness import Harness, running_receiver, wait_for
from tests.test_receiver import LINE, closed_by_server, run

OPEN_DATA = b"relp_version=0\nrelp_software=librelp,1.11.0,test\ncommands=syslog"


def relp(txnr: int, command: str, data: bytes = b"") -> bytes:
    if not data:
        return f"{txnr} {command} 0\n".encode()
    return f"{txnr} {command} {len(data)} ".encode() + data + b"\n"


async def read_rsp(reader: asyncio.StreamReader, timeout: float = 3) -> tuple[int, bytes]:
    frame = await asyncio.wait_for(
        read_relp_frame(reader, hard_max=8192, frame_timeout=timeout, idle_timeout=timeout),
        timeout=timeout,
    )
    assert frame is not None and frame.command == "rsp", frame
    return frame.txnr, frame.data


async def open_session(h: Harness) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await h.connect(h.client())
    writer.write(relp(1, "open", OPEN_DATA))
    await writer.drain()
    txnr, data = await read_rsp(reader)
    assert txnr == 1 and data.startswith(b"200 OK\n") and b"commands=syslog" in data
    return reader, writer


def stream(data: bytes) -> asyncio.StreamReader:
    r = asyncio.StreamReader()
    r.feed_data(data)
    r.feed_eof()
    return r


def test_relp_session_acknowledges_after_storage(tmp_path: Path) -> None:
    async def scenario() -> None:
        sink = MemorySink(delay_s=0.2)
        async with running_receiver(tmp_path, sink=sink) as h:
            reader, writer = await open_session(h)
            for n in range(2, 7):
                writer.write(relp(n, "syslog", LINE.encode()))
            await writer.drain()
            acked = [await read_rsp(reader) for _ in range(5)]
            assert acked == [(n, b"200 OK") for n in range(2, 7)]
            assert len(sink.messages) == 5  # every ack came after the write
            assert sink.messages[0].parsed.app_name == "sshd"
            writer.write(relp(7, "close"))
            await writer.drain()
            assert await read_rsp(reader) == (7, b"")
            assert await closed_by_server(reader)
            assert h.receiver.metrics.relp_connections == 1

    run(scenario())


def test_relp_withholds_ack_while_storage_fails(tmp_path: Path) -> None:
    class DownSink(MemorySink):
        def __init__(self) -> None:
            super().__init__()
            self.down = True

        async def write(self, batch: Sequence[ReceivedMessage]) -> None:
            if self.down:
                raise RuntimeError("db down")
            await super().write(batch)

    async def scenario() -> None:
        sink = DownSink()
        async with running_receiver(tmp_path, sink=sink) as h:
            reader, writer = await open_session(h)
            writer.write(relp(2, "syslog", LINE.encode()))
            await writer.drain()
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(reader.read(1), timeout=1.0)  # no ack yet
            sink.down = False
            assert await read_rsp(reader, timeout=5) == (2, b"200 OK")
            assert len(sink.messages) == 1

    run(scenario())


@pytest.mark.parametrize(
    "first",
    [
        b"1 open 5 abcdeX",  # no trailer
        b"1 open 99999 " + b"x" * 10,  # open data over its limit
        b"1 open x\n",  # datalen not a number
    ],
)
def test_relp_protocol_errors_close_the_connection(tmp_path: Path, first: bytes) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            reader, writer = await h.connect(h.client())
            writer.write(first)
            await writer.drain()
            assert await closed_by_server(reader)
            errors = h.receiver.metrics.errors
            assert errors["malformed_frame"] + errors["oversize"] == 1
            assert h.sink.messages == []

    run(scenario())


def test_relp_oversize_message_and_unknown_command(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            reader, writer = await open_session(h)
            writer.write(relp(2, "starttls"))
            await writer.drain()
            assert await read_rsp(reader) == (2, b"500 unknown command")
            writer.write(relp(3, "syslog", b"<38>1 - web1 sshd - - - " + b"A" * 2000))
            await writer.drain()
            assert await read_rsp(reader) == (3, b"200 OK")
            assert h.sink.messages[0].truncated  # over max_message: kept, cut, flagged
            writer.write(b"4 syslog 9000 " + b"A" * 100)
            await writer.drain()
            assert await closed_by_server(reader)
            assert h.receiver.metrics.errors["oversize"] == 1

    run(scenario())


def test_relp_revocation_ends_the_session(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            c = h.client()
            reader, writer = await h.connect(c)
            writer.write(relp(1, "open", OPEN_DATA))
            await writer.drain()
            await read_rsp(reader)
            del h.resolver.identities[c.identity.serial_hex]
            await asyncio.sleep(0.3)  # past identity_recheck_s
            writer.write(relp(2, "syslog", LINE.encode()))
            await writer.drain()
            frame = await read_relp_frame(reader, hard_max=100, frame_timeout=3, idle_timeout=3)
            assert frame is not None and frame.command == "serverclose"
            assert await closed_by_server(reader)
            assert h.receiver.metrics.errors["revoked_during_connection"] == 1
            assert await wait_for(lambda: h.sink.messages == [])

    run(scenario())


@pytest.mark.parametrize(
    ("data", "is_relp"),
    [
        (b"1 open 0\n", True),
        (b"123456789 open 0\n", True),
        (b"12 <38>1 - - - - - x", False),
        (b"999999 AAAA", False),
        (b"1 opex 0\n", False),
        (b"1 syslog 3 abc\n", False),  # RELP must open first; this is junk syslog
        (b"<38>hello\n", False),
        (b"", False),
    ],
)
def test_sniff_tells_relp_from_syslog_and_replays(data: bytes, is_relp: bool) -> None:
    async def scenario() -> None:
        got, s = await sniff_relp(stream(data), frame_timeout=1, idle_timeout=1)
        assert got is is_relp
        assert await s.read() + await s.read() == data  # nothing consumed is lost

    run(scenario())


def test_relp_frame_parser() -> None:
    async def parse(data: bytes) -> object:
        return await read_relp_frame(
            PrefixedStream(b"", stream(data)), hard_max=100, frame_timeout=1, idle_timeout=1
        )

    async def scenario() -> None:
        f = await parse(b"7 syslog 3 abc\n")
        assert f is not None and (f.txnr, f.command, f.data) == (7, "syslog", b"abc")  # type: ignore[attr-defined]
        assert await parse(b"") is None
        for bad in (b"7 syslog 3 abcd", b"7  syslog 0\n", b"7 sys1og 0\n", b"1234567890 x 0\n",
                    b"7 syslog 0 \n", b"7 syslog 101 " + b"a" * 101 + b"\n"):  # fmt: skip
            with pytest.raises(FrameError):
                await parse(bad)

    run(scenario())
