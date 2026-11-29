"""The fixture sets parse, contain no real or private data, and replay losslessly."""

import asyncio
import ipaddress
import json
import re
from pathlib import Path

import pytest

from app.ingest.replay import fixture_lines, send_lines
from app.ingest.syslog import parse_syslog
from tests.pki import REPO_ROOT
from tests.receiver_harness import running_receiver, wait_for

FIXTURES = REPO_ROOT / "fixtures" / "linux"
SETS = sorted(p for p in FIXTURES.iterdir() if p.is_dir())
FILES = sorted(FIXTURES.glob("*/*.log"))
EXPECTED_RECORDED = {"debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04"}
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Passwords used by scripts/record-fixtures.sh must never show up in a log line.
TEST_PASSWORDS = ("Alice-Fixture-1", "Bob-Fixture-1")


def test_all_sets_present() -> None:
    names = {p.name for p in SETS}
    assert names >= EXPECTED_RECORDED
    assert "synthetic" in names
    for d in SETS:
        manifest = json.loads((d / "manifest.json").read_text())
        assert manifest["provenance"] in {"recorded", "synthetic"}
        for name, count in manifest["files"].items():
            assert len(list(fixture_lines([d / name]))) == count, (d.name, name)


@pytest.mark.parametrize("path", FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_fixture_lines_parse_as_rfc5424(path: Path) -> None:
    for line in fixture_lines([path]):
        m = parse_syslog(line)
        assert m.format == "rfc5424", line
        assert m.timestamp is not None and m.hostname, line


@pytest.mark.parametrize("path", FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_no_private_addresses_or_secrets(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for pw in TEST_PASSWORDS:
        assert pw not in text
    for match in _IPV4.findall(text):
        try:
            addr = ipaddress.ip_address(match)
        except ValueError:
            continue
        documentation = any(
            addr in ipaddress.ip_network(n)
            for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
        )
        assert documentation or addr.is_loopback or addr.is_unspecified, (path, match)


def test_recorded_sets_cover_required_sources() -> None:
    for name in EXPECTED_RECORDED:
        files = {p.name for p in (FIXTURES / name).glob("*.log")}
        assert {"sshd.log", "sudo.log", "su.log", "accounts.log", "cron.log", "apt.log"} <= files


def test_replay_all_fixtures_through_receiver(tmp_path: Path) -> None:
    lines = list(fixture_lines(FILES))

    async def scenario() -> None:
        async with running_receiver(
            tmp_path, max_message_bytes=16384, hard_max_frame_bytes=65536
        ) as h:
            c = h.client()
            sent = await send_lines(
                lines, host="127.0.0.1", port=h.receiver.port, ctx=h.ctx(c), server_name="localhost"
            )
            assert sent == len(lines)
            assert await wait_for(lambda: len(h.sink.messages) == len(lines), timeout=10)
            assert [m.raw for m in h.sink.messages] == lines
            assert not any(m.truncated for m in h.sink.messages)

    asyncio.run(scenario())
