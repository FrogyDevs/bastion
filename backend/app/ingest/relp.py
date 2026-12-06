"""RELP (Reliable Event Logging Protocol) framing, as spoken by rsyslog's omrelp.

Plain syslog over TCP has no acknowledgement: whatever sits in the socket
buffers when a connection breaks (a receiver restart, a network blip) is lost
and rsyslog never knows. The stress test of 2026-12-06 lost 24% of a burst
that way. With RELP every message carries a transaction number and rsyslog
keeps it (in its disk-assisted queue) until we answer ``rsp 200``; the
receiver only answers once the message is stored, so nothing acknowledged is
ever lost and anything unacknowledged is re-sent.

Frame: ``TXNR SP COMMAND SP DATALEN [SP DATA] LF``. Every read is bounded the
same way as syslog framing; anything malformed ends the connection.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
from dataclasses import dataclass

from app.ingest.framing import ByteStream, FrameError

MAX_TXNR_DIGITS = 9
MAX_COMMAND = 32
MAX_DATALEN_DIGITS = 9
MAX_OPEN_DATA = 4096
SOFTWARE = "bastion"
COMMANDS = "syslog"


@dataclass(frozen=True)
class RelpFrame:
    txnr: int
    command: str
    data: bytes


async def _token(reader: ByteStream, limit: int, *, alpha: bool) -> tuple[str, bytes]:
    """Read a number or a word up to SP or LF; returns (token, the separator)."""
    out = bytearray()
    while True:
        c = await reader.readexactly(1)
        if c in (b" ", b"\n"):
            if not out:
                raise FrameError("malformed_frame", "empty RELP header field")
            return out.decode("ascii"), c
        ok = c.isalpha() if alpha else c.isdigit()
        if not ok or len(out) >= limit:
            raise FrameError("malformed_frame", "invalid RELP header")
        out += c


async def _read_rest(reader: ByteStream, hard_max: int) -> RelpFrame:
    txnr, sep = await _token(reader, MAX_TXNR_DIGITS, alpha=False)
    if sep != b" ":
        raise FrameError("malformed_frame", "invalid RELP header")
    command, sep = await _token(reader, MAX_COMMAND, alpha=True)
    if sep != b" ":
        raise FrameError("malformed_frame", "invalid RELP header")
    datalen_s, sep = await _token(reader, MAX_DATALEN_DIGITS, alpha=False)
    datalen = int(datalen_s)
    limit = MAX_OPEN_DATA if command == "open" else hard_max
    if datalen > limit:
        raise FrameError("oversize", f"RELP frame of {datalen} bytes exceeds the hard limit")
    if datalen == 0:
        if sep != b"\n":
            raise FrameError("malformed_frame", "RELP frame without trailer")
        return RelpFrame(int(txnr), command, b"")
    if sep != b" ":
        raise FrameError("malformed_frame", "RELP data must follow a space")
    data = await reader.readexactly(datalen)
    if await reader.readexactly(1) != b"\n":
        raise FrameError("malformed_frame", "RELP frame without trailer")
    return RelpFrame(int(txnr), command, data)


async def read_relp_frame(
    reader: ByteStream, *, hard_max: int, frame_timeout: float, idle_timeout: float
) -> RelpFrame | None:
    """Read one RELP frame. Returns None on a clean EOF between frames."""
    try:
        first = await asyncio.wait_for(reader.read(1), timeout=idle_timeout)
    except (ConnectionError, asyncio.IncompleteReadError):
        return None
    if not first:
        return None
    if not first.isdigit():
        raise FrameError("malformed_frame", "RELP frame must start with a number")
    return await asyncio.wait_for(
        _read_rest(PrefixedStream(first, reader), hard_max), timeout=frame_timeout
    )


def response(txnr: int, text: str = "200 OK") -> bytes:
    data = text.encode("ascii")
    if not data:
        return f"{txnr} rsp 0\n".encode("ascii")
    return f"{txnr} rsp {len(data)} ".encode("ascii") + data + b"\n"


def open_response(txnr: int) -> bytes:
    return response(txnr, f"200 OK\nrelp_version=0\nrelp_software={SOFTWARE}\ncommands={COMMANDS}")


SERVER_CLOSE = b"0 serverclose 0\n"


class PrefixedStream:
    """A reader with some bytes already taken off the front put back.

    The receiver reads the first bytes of a connection to tell syslog framing
    from RELP; this hands those bytes to whichever parser takes over.
    """

    def __init__(self, prefix: bytes, reader: ByteStream) -> None:
        self._prefix = prefix
        self._reader = reader

    def _take(self, n: int) -> bytes:
        out, self._prefix = self._prefix[:n], self._prefix[n:]
        return out

    async def read(self, n: int = -1) -> bytes:
        if self._prefix:
            return self._take(len(self._prefix) if n < 0 else n)
        return await self._reader.read(n)

    async def readexactly(self, n: int) -> bytes:
        head = self._take(n)
        if len(head) == n:
            return head
        return head + await self._reader.readexactly(n - len(head))

    async def readuntil(self, separator: bytes = b"\n") -> bytes:
        i = self._prefix.find(separator)
        if i >= 0:
            return self._take(i + len(separator))
        return self._take(len(self._prefix)) + await self._reader.readuntil(separator)


async def sniff_relp(
    reader: ByteStream, *, frame_timeout: float, idle_timeout: float
) -> tuple[bool, PrefixedStream]:
    """Tell RELP (``1 open ...``) from octet-counted syslog (``123 <38>...``).

    Both start with digits and a space. A RELP session always opens with the
    ``open`` command; anything else is left to the syslog parser, which also
    reports malformed input. Returns (is_relp, a stream replaying what was read).
    """
    try:
        first = await asyncio.wait_for(reader.read(1), timeout=idle_timeout)
    except (ConnectionError, asyncio.IncompleteReadError):
        first = b""
    seen = bytearray(first)

    async def more() -> None:
        while len(seen) <= MAX_TXNR_DIGITS:
            c = await reader.read(1)
            if not c:
                return
            seen.extend(c)
            if c == b" ":
                break
            if not c.isdigit():
                return
        else:
            return
        for want in OPEN:  # stop at the first byte that can't be RELP
            c = await reader.read(1)
            seen.extend(c)
            if c != bytes([want]):
                return

    if first.isdigit():
        with contextlib.suppress(ConnectionError, asyncio.IncompleteReadError):
            await asyncio.wait_for(more(), timeout=frame_timeout)
    is_relp = _OPENING.fullmatch(bytes(seen)) is not None
    return is_relp, PrefixedStream(bytes(seen), reader)


OPEN = b"open "
_OPENING = re.compile(rb"[0-9]{1,9} open ")
