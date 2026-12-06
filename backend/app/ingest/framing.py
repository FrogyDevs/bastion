"""Syslog-over-TCP framing (RFC 6587 / RFC 5425).

Octet counting (``MSG-LEN SP MSG``) is the default for rsyslog with
``TCP_Framing="octet-counted"``; LF-terminated frames are accepted as a
fallback. Every read is bounded: a frame larger than ``max_message`` is
truncated (and flagged), one larger than ``hard_max`` ends the connection
because it can't be resynchronised cheaply.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Protocol

MAX_LEN_DIGITS = 7


class ByteStream(Protocol):
    """What the frame readers need: asyncio.StreamReader or relp.PrefixedStream."""

    async def read(self, n: int = -1) -> bytes: ...
    async def readexactly(self, n: int) -> bytes: ...
    async def readuntil(self, separator: bytes = b"\n") -> bytes: ...


class FrameError(Exception):
    """The byte stream is not valid syslog framing. The connection must close."""

    def __init__(self, kind: str, detail: str) -> None:
        super().__init__(detail)
        self.kind = kind  # "malformed_frame" or "oversize"


@dataclass(frozen=True)
class Frame:
    data: bytes
    truncated: bool
    original_size: int


async def read_frame(
    reader: ByteStream,
    *,
    max_message: int,
    hard_max: int,
    frame_timeout: float,
    idle_timeout: float,
) -> Frame | None:
    """Read one frame. Returns None on a clean EOF between frames."""
    try:
        first = await asyncio.wait_for(reader.read(1), timeout=idle_timeout)
    except (ConnectionError, asyncio.IncompleteReadError):
        return None
    if not first:
        return None
    return await asyncio.wait_for(
        _read_rest(reader, first, max_message=max_message, hard_max=hard_max),
        timeout=frame_timeout,
    )


async def _read_rest(reader: ByteStream, first: bytes, *, max_message: int, hard_max: int) -> Frame:
    if first.isdigit():
        if first == b"0":
            raise FrameError("malformed_frame", "message length starts with 0")
        digits = bytearray(first)
        while True:
            c = await reader.readexactly(1)
            if c == b" ":
                break
            if not c.isdigit() or len(digits) >= MAX_LEN_DIGITS:
                raise FrameError("malformed_frame", "invalid octet-count header")
            digits += c
        length = int(digits)
        if length > hard_max:
            raise FrameError("oversize", f"frame of {length} bytes exceeds the hard limit")
        data = await reader.readexactly(length)
        return cap_message(data, max_message)

    if first == b"<":
        try:
            line = await reader.readuntil(b"\n")
        except asyncio.LimitOverrunError:
            raise FrameError("oversize", "LF-framed line exceeds the hard limit") from None
        data = first + line
        if len(data) > hard_max:
            raise FrameError("oversize", "LF-framed line exceeds the hard limit")
        return cap_message(data.rstrip(b"\r\n"), max_message)

    if first in (b"\n", b"\r", b"\x00"):
        # Stray separators between frames (some senders add them): skip quietly.
        return Frame(data=b"", truncated=False, original_size=0)
    raise FrameError("malformed_frame", "frame starts with neither a length nor '<'")


def cap_message(data: bytes, max_message: int) -> Frame:
    size = len(data)
    if size > max_message:
        return Frame(data=data[:max_message], truncated=True, original_size=size)
    return Frame(data=data, truncated=False, original_size=size)


def encode_octet_counted(message: bytes) -> bytes:
    return str(len(message)).encode() + b" " + message
