"""Receiver over real TLS on localhost: auth, framing, limits, fairness."""

import asyncio
import contextlib
import ssl
import time
from collections.abc import Sequence
from pathlib import Path

import pytest

from app.ingest.framing import encode_octet_counted
from app.ingest.receiver import ReceiverConfig, TokenBucket
from app.ingest.replay import client_context, send_lines
from app.ingest.sink import MemorySink, ReceivedMessage
from tests.receiver_harness import Harness, make_client, new_ca, running_receiver, wait_for

LINE = "<38>1 2026-11-29T10:00:00Z web1 sshd 42 - - Accepted publickey for alice"


def run(coro: object) -> None:
    asyncio.run(coro)  # type: ignore[arg-type]


async def closed_by_server(reader: asyncio.StreamReader) -> bool:
    try:
        data = await asyncio.wait_for(reader.read(100), timeout=3)
    except (ConnectionError, ssl.SSLError):
        return True
    return data == b""


async def try_connect_and_send(h: Harness, ctx: ssl.SSLContext) -> None:
    with contextlib.suppress(ConnectionError, ssl.SSLError, OSError):
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", h.receiver.port, ssl=ctx, server_hostname="localhost"
        )
        writer.write(encode_octet_counted(LINE.encode()))
        await writer.drain()
        await closed_by_server(reader)
        writer.close()


def test_valid_client_octet_and_lf(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            c = h.client()
            await send_lines(
                [LINE] * 3,
                host="127.0.0.1",
                port=h.receiver.port,
                ctx=h.ctx(c),
                server_name="localhost",
            )
            await send_lines(
                [LINE] * 2,
                host="127.0.0.1",
                port=h.receiver.port,
                ctx=h.ctx(c),
                server_name="localhost",
                lf=True,
            )
            assert await wait_for(lambda: len(h.sink.messages) == 5)
            m = h.sink.messages[0]
            assert m.server_id == c.identity.server_id
            assert m.tenant_id == c.identity.tenant_id
            assert m.parsed.app_name == "sshd"
            assert h.receiver.metrics.accepted[c.identity.server_id] == 5

    run(scenario())


def test_identity_comes_from_certificate_not_content(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            a, b = h.client(), h.client()
            b_id = b.identity
            forged = f'<38>1 - {b_id.server_id} sshd - - [bastion tenant="{b_id.tenant_id}"] x'
            await send_lines(
                [forged],
                host="127.0.0.1",
                port=h.receiver.port,
                ctx=h.ctx(a),
                server_name="localhost",
            )
            assert await wait_for(lambda: len(h.sink.messages) == 1)
            m = h.sink.messages[0]
            assert (m.tenant_id, m.server_id) == (a.identity.tenant_id, a.identity.server_id)
            assert m.parsed.hostname == str(b.identity.server_id)  # stored as untrusted data only

    run(scenario())


def test_no_client_cert_rejected(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            await try_connect_and_send(h, h.ctx(None))
            assert await wait_for(lambda: h.receiver.metrics.errors["tls_no_client_cert"] == 1)
            assert h.sink.messages == []

    run(scenario())


def test_foreign_ca_cert_rejected(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            foreign = make_client(new_ca(), tmp_path)
            h.resolver.identities[foreign.identity.serial_hex] = foreign.identity  # even if known
            ctx = client_context(h.ca.cert_pem, foreign.cert_file, foreign.key_file)
            await try_connect_and_send(h, ctx)
            assert await wait_for(lambda: h.receiver.metrics.errors["tls_untrusted_cert"] == 1)
            assert h.sink.messages == []

    run(scenario())


def test_revoked_or_unknown_cert_rejected(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            revoked = h.client(register=False)  # signed by our CA, but no active server
            await try_connect_and_send(h, h.ctx(revoked))
            assert await wait_for(lambda: h.receiver.metrics.errors["unknown_or_revoked"] == 1)
            assert h.sink.messages == []

    run(scenario())


def test_cn_must_match_server(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            other = h.client()
            c = make_client(h.ca, tmp_path, cn_server_id=other.identity.server_id)
            h.resolver.identities[c.identity.serial_hex] = c.identity
            await try_connect_and_send(h, h.ctx(c))
            assert await wait_for(lambda: h.receiver.metrics.errors["bad_client_cert"] == 1)
            assert h.sink.messages == []

    run(scenario())


def test_revocation_during_connection(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            c = h.client()
            reader, writer = await h.connect(c)
            writer.write(encode_octet_counted(LINE.encode()))
            await writer.drain()
            assert await wait_for(lambda: len(h.sink.messages) == 1)
            del h.resolver.identities[c.identity.serial_hex]
            await asyncio.sleep(0.3)  # past identity_recheck_s
            writer.write(encode_octet_counted(LINE.encode()))
            await writer.drain()
            assert await closed_by_server(reader)
            assert h.receiver.metrics.errors["revoked_during_connection"] == 1
            assert len(h.sink.messages) == 1
            writer.close()

    run(scenario())


def test_not_tls_at_all(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            reader, writer = await asyncio.open_connection("127.0.0.1", h.receiver.port)
            writer.write(b"<13>plain text syslog\n" * 10)
            await writer.drain()
            assert await closed_by_server(reader)
            assert await wait_for(lambda: h.receiver.metrics.errors["tls_error"] == 1)

    run(scenario())


def test_oversize_closes_but_receiver_survives(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            c = h.client()
            reader, writer = await h.connect(c)
            writer.write(b"999999 " + b"A" * 100)
            await writer.drain()
            assert await closed_by_server(reader)
            assert h.receiver.metrics.errors["oversize"] == 1
            writer.close()
            await send_lines(
                [LINE],
                host="127.0.0.1",
                port=h.receiver.port,
                ctx=h.ctx(c),
                server_name="localhost",
            )
            assert await wait_for(lambda: len(h.sink.messages) == 1)

    run(scenario())


def test_long_message_truncated_and_flagged(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            c = h.client()
            long_line = LINE + " " + "x" * 3000  # max_message_bytes=1024, hard max 8192
            await send_lines(
                [long_line],
                host="127.0.0.1",
                port=h.receiver.port,
                ctx=h.ctx(c),
                server_name="localhost",
            )
            assert await wait_for(lambda: len(h.sink.messages) == 1)
            m = h.sink.messages[0]
            assert m.truncated and len(m.raw) == 1024 and m.original_size == len(long_line)
            assert h.receiver.metrics.errors["truncated"] == 1

    run(scenario())


@pytest.mark.parametrize("garbage", [b"abc def\n", b"12x34 hello", b"0 ", b"12345678 x"])
def test_malformed_frames(tmp_path: Path, garbage: bytes) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path) as h:
            reader, writer = await h.connect(h.client())
            writer.write(encode_octet_counted(LINE.encode()) + garbage)
            await writer.drain()
            assert await closed_by_server(reader)
            assert h.receiver.metrics.errors["malformed_frame"] == 1
            assert len(h.sink.messages) == 1  # the good frame before it was kept
            writer.close()

    run(scenario())


def test_per_server_connection_limit(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with running_receiver(tmp_path, max_connections_per_server=2) as h:
            c = h.client()
            conns = [await h.connect(c) for _ in range(2)]
            for _, w in conns:
                w.write(encode_octet_counted(LINE.encode()))
                await w.drain()
            assert await wait_for(lambda: len(h.sink.messages) == 2)
            reader, writer = await h.connect(c)
            assert await closed_by_server(reader)
            assert h.receiver.metrics.errors["connection_limit"] == 1
            for _, w in [*conns, (reader, writer)]:
                w.close()

    run(scenario())


def test_flood_from_one_server_does_not_starve_others(tmp_path: Path) -> None:
    async def scenario() -> None:
        sink = MemorySink(delay_s=0.002)  # storage a bit slow
        async with running_receiver(
            tmp_path,
            sink=sink,
            server_rate_msgs_per_s=2000,
            server_burst_msgs=200,
            queue_per_server=100,
            batch_size=50,
        ) as h:
            flooder, quiet = h.client(), h.client()
            flood = asyncio.create_task(
                send_lines(
                    [LINE] * 20_000,
                    host="127.0.0.1",
                    port=h.receiver.port,
                    ctx=h.ctx(flooder),
                    server_name="localhost",
                )
            )
            await asyncio.sleep(0.3)  # flood in full swing
            start = time.monotonic()
            await send_lines(
                [LINE] * 20,
                host="127.0.0.1",
                port=h.receiver.port,
                ctx=h.ctx(quiet),
                server_name="localhost",
                rate=200,
            )
            assert await wait_for(lambda: len(sink.for_server(quiet.identity.server_id)) == 20)
            elapsed = time.monotonic() - start
            flood_done = len(sink.for_server(flooder.identity.server_id))
            assert elapsed < 2.0, elapsed
            assert (
                flood_done < 20_000
            )  # the flood was still going: quiet one wasn't queued behind it
            assert h.receiver.metrics.errors["rate_limited"] > 0
            flood.cancel()
            with contextlib.suppress(asyncio.CancelledError, ConnectionError, ssl.SSLError):
                await flood

    run(scenario())


def test_sink_failure_is_retried_without_loss(tmp_path: Path) -> None:
    class FlakySink(MemorySink):
        def __init__(self) -> None:
            super().__init__()
            self.failures = 2

        async def write(self, batch: Sequence[ReceivedMessage]) -> None:
            if self.failures:
                self.failures -= 1
                raise RuntimeError("db down")
            await super().write(batch)

    async def scenario() -> None:
        sink = FlakySink()
        async with running_receiver(tmp_path, sink=sink) as h:
            c = h.client()
            await send_lines(
                [LINE] * 10,
                host="127.0.0.1",
                port=h.receiver.port,
                ctx=h.ctx(c),
                server_name="localhost",
            )
            assert await wait_for(lambda: len(sink.messages) == 10, timeout=5)

    run(scenario())


def test_accepted_messages_flushed_on_shutdown(tmp_path: Path) -> None:
    async def scenario() -> None:
        sink = MemorySink(delay_s=0.05)
        async with running_receiver(tmp_path, sink=sink, batch_size=5) as h:
            c = h.client()
            await send_lines(
                [LINE] * 50,
                host="127.0.0.1",
                port=h.receiver.port,
                ctx=h.ctx(c),
                server_name="localhost",
            )
            assert await wait_for(lambda: h.receiver.metrics.accepted[c.identity.server_id] == 50)
        assert len(sink.messages) == 50  # close() drained the queues

    run(scenario())


def test_token_bucket() -> None:
    now = [0.0]
    b = TokenBucket(rate=10, burst=5, clock=lambda: now[0])
    assert [b.wait_time(1) for _ in range(5)] == [0.0] * 5
    assert b.wait_time(1) == pytest.approx(0.1)
    now[0] = 10.0
    assert b.wait_time(1) == 0.0


def test_default_config_is_sane() -> None:
    cfg = ReceiverConfig()
    assert cfg.max_message_bytes < cfg.hard_max_frame_bytes
    assert cfg.idle_timeout_s > 300  # longer than the heartbeat interval
