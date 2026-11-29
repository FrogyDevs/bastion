import time
from datetime import UTC, datetime

import pytest

from app.ingest.syslog import parse_syslog

NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)


def test_rfc5424_full() -> None:
    m = parse_syslog(
        '<38>1 2026-11-29T11:59:58.123456+01:00 web1 sshd 4242 - [origin ip="192.0.2.1"] '
        "Failed password for root from 203.0.113.5 port 52314 ssh2"
    )
    assert m.format == "rfc5424"
    assert (m.facility, m.severity) == (4, 6)
    assert m.timestamp == datetime(2026, 11, 29, 10, 59, 58, 123456, tzinfo=UTC)
    assert (m.hostname, m.app_name, m.procid, m.msgid) == ("web1", "sshd", "4242", None)
    assert m.structured_data == '[origin ip="192.0.2.1"]'
    assert m.message.startswith("Failed password for root")


def test_rfc5424_nil_values_and_escaped_sd() -> None:
    m = parse_syslog(r'<13>1 - - - - - [a b="x\]y" c="q\"r"][d] hello')
    assert m.format == "rfc5424"
    assert m.timestamp is None and m.hostname is None and m.app_name is None
    assert m.structured_data == r'[a b="x\]y" c="q\"r"][d]'
    assert m.message == "hello"


def test_rfc5424_bom_stripped() -> None:
    m = parse_syslog("<13>1 2026-11-29T10:00:00Z h app - - - ﻿hi")
    assert m.message == "hi"


def test_rfc3164() -> None:
    m = parse_syslog(
        "<86>Nov 29 11:00:01 web1 sudo[811]: alice : TTY=pts/0 ; COMMAND=/bin/true",
        received_at=NOW,
    )
    assert m.format == "rfc3164"
    assert (m.facility, m.severity) == (10, 6)
    assert m.timestamp == datetime(2026, 11, 29, 11, 0, 1, tzinfo=UTC)
    assert (m.hostname, m.app_name, m.procid) == ("web1", "sudo", "811")
    assert m.message.startswith("alice : TTY")


def test_rfc3164_year_rollover() -> None:
    m = parse_syslog("<13>Dec 31 23:59:59 h app: x", received_at=datetime(2027, 1, 1, tzinfo=UTC))
    assert m.timestamp is not None and m.timestamp.year == 2026


def test_rfc3164_without_tag() -> None:
    m = parse_syslog("<13>Nov 29 11:00:01 web1 just some text", received_at=NOW)
    assert m.app_name is None
    assert m.message == "just some text"


@pytest.mark.parametrize(
    "line",
    ["", "no pri at all", "<999>1 x", "<abc>hello", "<13>", "<13>garbage", "<0013>1 - - - - - -"],
)
def test_never_raises_and_keeps_text(line: str) -> None:
    m = parse_syslog(line, received_at=NOW)
    assert isinstance(m.message, str)
    if m.format == "unknown":
        assert line.endswith(m.message) or m.message == ""


def test_invalid_pri_defaults() -> None:
    m = parse_syslog("<200>1 - - - - - - x")
    assert not m.pri_valid
    assert (m.facility, m.severity) == (1, 5)


def test_hostile_fields_are_capped() -> None:
    m = parse_syslog("<13>1 - " + "h" * 5000 + " " + "a" * 5000 + " - - - msg")
    assert m.hostname is not None and len(m.hostname) == 255
    assert m.app_name is not None and len(m.app_name) == 48


@pytest.mark.parametrize(
    "line",
    [
        "<13>1 - - - - - [" + 'a="' + "\\" * 100_000,
        "<13>1 - - - - - " + "[" * 100_000,
        "<13>" + "Nov 29 11:00:01 h " + "a" * 200_000,
        "<13>1 " + "2026-11-29T10:00:00" + "9" * 100_000 + " h a - - - x",
    ],
)
def test_adversarial_input_is_linear(line: str) -> None:
    start = time.perf_counter()
    parse_syslog(line)
    assert time.perf_counter() - start < 0.5
