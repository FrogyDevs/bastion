"""Syslog message parsing (RFC 5424 and RFC 3164).

Everything in a syslog message is untrusted: a compromised server can put
anything in the hostname, app name or text. The parser never fails and never
drops a line: anything it can't parse comes back with `format="unknown"` and
the raw text, so later stages can count and keep it. All scanning is linear
in the input length (no backtracking regexes on attacker-controlled text).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Literal

SyslogFormat = Literal["rfc5424", "rfc3164", "unknown"]

# Field caps (characters). Longer values are cut, never rejected.
MAX_HOSTNAME = 255
MAX_APP_NAME = 48
MAX_PROCID = 128
MAX_MSGID = 32
MAX_SD = 8192

DEFAULT_FACILITY = 1  # user
DEFAULT_SEVERITY = 5  # notice

_MONTHS = {
    m: i + 1
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    )
}
# Anchored, no nested quantifiers: safe on any input.
_RFC3339 = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?([Zz]|[+-]\d{2}:\d{2})\Z"
)
_BSD_TS = re.compile(r"([A-Z][a-z]{2}) ([ \d]\d) (\d{2}):(\d{2}):(\d{2})")
_TAG_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-./@")


@dataclass(frozen=True)
class SyslogMessage:
    format: SyslogFormat
    facility: int
    severity: int
    timestamp: datetime | None
    hostname: str | None  # as reported by the sender: untrusted, display only
    app_name: str | None
    procid: str | None
    msgid: str | None
    structured_data: str | None
    message: str
    pri_valid: bool = True
    notes: tuple[str, ...] = field(default_factory=tuple)


def _nil(value: str, cap: int) -> str | None:
    return None if value in ("", "-") else value[:cap]


def _parse_pri(text: str) -> tuple[int, int, bool, str] | None:
    """Return (facility, severity, valid, rest) or None if there is no <PRI>."""
    if not text.startswith("<"):
        return None
    end = text.find(">", 1, 6)
    if end == -1:
        return None
    digits = text[1:end]
    if not digits.isdigit() or (len(digits) > 1 and digits[0] == "0"):
        return DEFAULT_FACILITY, DEFAULT_SEVERITY, False, text[end + 1 :]
    pri = int(digits)
    if pri > 191:
        return DEFAULT_FACILITY, DEFAULT_SEVERITY, False, text[end + 1 :]
    return pri >> 3, pri & 7, True, text[end + 1 :]


def _parse_rfc3339(value: str) -> datetime | None:
    m = _RFC3339.match(value)
    if m is None:
        return None
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    frac, tz = m.group(7), m.group(8)
    micro = int((frac[1:] + "000000")[:6]) if frac else 0
    try:
        if tz in ("Z", "z"):
            offset = timedelta(0)
        else:
            sign = 1 if tz[0] == "+" else -1
            offset = sign * timedelta(hours=int(tz[1:3]), minutes=int(tz[4:6]))
        local = datetime(year, month, day, hour, minute, second, micro, tzinfo=UTC)
    except ValueError:
        return None
    return local - offset


def _take_token(text: str, pos: int) -> tuple[str, int]:
    """Read up to the next space; return (token, position after the space)."""
    end = text.find(" ", pos)
    if end == -1:
        return text[pos:], len(text)
    return text[pos:end], end + 1


def _scan_structured_data(text: str, pos: int) -> int | None:
    """Return the end index of the SD-ELEMENTs starting at pos, or None if malformed."""
    n = len(text)
    i = pos
    if i >= n or text[i] != "[":
        return None
    while i < n and text[i] == "[":
        i += 1
        in_quotes = False
        while i < n:
            c = text[i]
            if in_quotes:
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == '"':
                    in_quotes = False
            elif c == '"':
                in_quotes = True
            elif c == "]":
                break
            i += 1
        if i >= n:
            return None
        i += 1  # past ']'
    return i


def _parse_5424(fac: int, sev: int, pri_ok: bool, rest: str) -> SyslogMessage | None:
    # rest starts after <PRI>: VERSION SP TIMESTAMP SP HOSTNAME SP APP SP PROCID SP MSGID SP SD
    version, pos = _take_token(rest, 0)
    if not version.isdigit() or version == "0" or len(version) > 2:
        return None
    ts_raw, pos = _take_token(rest, pos)
    host, pos = _take_token(rest, pos)
    app, pos = _take_token(rest, pos)
    procid, pos = _take_token(rest, pos)
    msgid, pos = _take_token(rest, pos)
    if pos >= len(rest) and not rest.endswith("-"):
        return None
    notes: list[str] = []
    timestamp = None if ts_raw == "-" else _parse_rfc3339(ts_raw)
    if ts_raw != "-" and timestamp is None:
        notes.append("bad_timestamp")
    if rest[pos : pos + 1] == "-":
        sd = None
        end = pos + 1
    else:
        sd_end = _scan_structured_data(rest, pos)
        if sd_end is None:
            notes.append("bad_structured_data")
            sd, end = None, pos
        else:
            sd, end = rest[pos:sd_end][:MAX_SD], sd_end
    msg = rest[end:]
    if msg.startswith(" "):
        msg = msg[1:]
    if msg.startswith("﻿"):
        msg = msg[1:]
    return SyslogMessage(
        format="rfc5424",
        facility=fac,
        severity=sev,
        timestamp=timestamp,
        hostname=_nil(host, MAX_HOSTNAME),
        app_name=_nil(app, MAX_APP_NAME),
        procid=_nil(procid, MAX_PROCID),
        msgid=_nil(msgid, MAX_MSGID),
        structured_data=sd,
        message=msg,
        pri_valid=pri_ok,
        notes=tuple(notes),
    )


def _bsd_year(month: int, day: int, received_at: datetime) -> int:
    # RFC 3164 has no year: pick the one that puts the timestamp closest to now.
    year = received_at.year
    try:
        candidate = datetime(year, month, day, tzinfo=UTC)
    except ValueError:
        return year
    if candidate - received_at > timedelta(days=2):
        return year - 1
    if received_at - candidate > timedelta(days=360):
        return year + 1
    return year


def _parse_3164(
    fac: int, sev: int, pri_ok: bool, rest: str, received_at: datetime
) -> SyslogMessage | None:
    m = _BSD_TS.match(rest)
    if m is None:
        return None
    mon = _MONTHS.get(m.group(1))
    if mon is None:
        return None
    day, hour, minute, second = (int(m.group(i)) for i in range(2, 6))
    try:
        # BSD timestamps carry no zone; rsyslog on Debian/Ubuntu sends local time.
        # Treated as UTC here and flagged; the RFC 5424 format is preferred.
        timestamp: datetime | None = datetime(
            _bsd_year(mon, day, received_at), mon, day, hour, minute, second, tzinfo=UTC
        )
    except ValueError:
        timestamp = None
    pos = m.end()
    if rest[pos : pos + 1] != " ":
        return None
    host, pos = _take_token(rest, pos + 1)
    body = rest[pos:]
    # TAG: up to 48 tag characters, optional [PID], then ':'
    i = 0
    while i < len(body) and i < MAX_APP_NAME and body[i] in _TAG_CHARS:
        i += 1
    app: str | None = body[:i] or None
    procid: str | None = None
    j = i
    if app and body[j : j + 1] == "[":
        close = body.find("]", j, j + MAX_PROCID + 2)
        if close != -1:
            procid = body[j + 1 : close]
            j = close + 1
    if app and body[j : j + 1] == ":":
        msg = body[j + 1 :].removeprefix(" ")
    else:
        app, procid, msg = None, None, body
    return SyslogMessage(
        format="rfc3164",
        facility=fac,
        severity=sev,
        timestamp=timestamp,
        hostname=_nil(host, MAX_HOSTNAME),
        app_name=app,
        procid=procid,
        msgid=None,
        structured_data=None,
        message=msg,
        pri_valid=pri_ok,
        notes=("timestamp_without_zone",),
    )


def parse_syslog(text: str, *, received_at: datetime | None = None) -> SyslogMessage:
    """Parse one syslog message. Never raises; unknown formats keep the raw text."""
    received_at = received_at or datetime.now(UTC)
    text = text.rstrip("\r\n\x00")
    pri = _parse_pri(text)
    if pri is not None:
        fac, sev, ok, rest = pri
        parsed = _parse_5424(fac, sev, ok, rest)
        if parsed is None:
            parsed = _parse_3164(fac, sev, ok, rest, received_at)
        if parsed is not None:
            return parsed
        return SyslogMessage(
            format="unknown",
            facility=fac,
            severity=sev,
            timestamp=None,
            hostname=None,
            app_name=None,
            procid=None,
            msgid=None,
            structured_data=None,
            message=rest,
            pri_valid=ok,
        )
    return SyslogMessage(
        format="unknown",
        facility=DEFAULT_FACILITY,
        severity=DEFAULT_SEVERITY,
        timestamp=None,
        hostname=None,
        app_name=None,
        procid=None,
        msgid=None,
        structured_data=None,
        message=text,
        pri_valid=False,
        notes=("no_pri",),
    )
