"""Receiver service entry point.

Run:          python -m app.ingest.serve
Healthcheck:  python -m app.ingest.serve --check

On start it loads the CA (creating it if needed), issues itself a fresh TLS
server certificate for RECEIVER_HOST with a key that only lives in memory,
and re-issues it well before it expires.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
import sys
import time
from pathlib import Path

from app.core.config import ConfigError, Settings, load_settings
from app.core.db import make_engine, make_session_factory
from app.core.keys import get_secretbox
from app.core.logging import configure_logging
from app.ingest.ca import ensure_ca
from app.ingest.identity import DbResolver
from app.ingest.receiver import (
    ReceiverConfig,
    SyslogReceiver,
    build_server_context,
    issue_receiver_identity,
    load_chain,
)
from app.ingest.storage import DbSink

log = logging.getLogger("app.receiver")


def receiver_config(settings: Settings) -> ReceiverConfig:
    return ReceiverConfig(
        port=settings.receiver_port,
        max_message_bytes=settings.receiver_max_message_bytes,
        hard_max_frame_bytes=settings.receiver_hard_max_frame_bytes,
        max_connections=settings.receiver_max_connections,
        max_connections_per_server=settings.receiver_max_connections_per_server,
        server_rate_msgs_per_s=settings.receiver_server_rate_msgs_per_s,
        server_burst_msgs=settings.receiver_server_burst_msgs,
        queue_per_server=settings.receiver_queue_per_server,
        idle_timeout_s=settings.receiver_idle_timeout_s,
        identity_recheck_s=settings.receiver_identity_recheck_s,
        stats_interval_s=settings.receiver_stats_interval_s,
    )


def dns_names(settings: Settings) -> list[str]:
    if not settings.receiver_host:
        raise ConfigError("RECEIVER_HOST must be set for the receiver")
    extra = [n for n in settings.receiver_extra_names.split(",") if n]
    return [settings.receiver_host, *extra]


async def run(settings: Settings, stop: asyncio.Event) -> None:
    engine = make_engine(settings.database_url.get_secret_value())
    factory = make_session_factory(engine)
    box = get_secretbox(settings)
    names = dns_names(settings)
    with factory() as session:
        ca = ensure_ca(session, box)
        session.commit()
    cert_pem, key_pem = issue_receiver_identity(ca, names, settings.receiver_cert_validity_days)
    ctx = build_server_context(ca.cert_pem, cert_pem, key_pem)
    del key_pem

    sink = DbSink(factory)
    receiver = SyslogReceiver(
        receiver_config(settings),
        ctx,
        DbResolver(factory, ttl_s=settings.receiver_identity_cache_s),
        sink,
    )
    await receiver.start()
    log.info("receiver ready", extra={"names": names, "ca_sha256": ca.fingerprint_sha256})

    heartbeat = Path(settings.receiver_heartbeat_path)
    rotate_every = max(3600.0, settings.receiver_cert_validity_days * 86400 / 3)
    next_rotate = time.monotonic() + rotate_every
    next_stats = time.monotonic() + settings.receiver_stats_interval_s
    try:
        while not stop.is_set():
            heartbeat.write_text(str(time.time()), encoding="utf-8")
            now = time.monotonic()
            if now >= next_stats:
                stats = receiver.metrics.snapshot()
                stats["storage"] = sink.summary()
                stats["queued"] = receiver.dispatcher.pending()
                log.info("receiver stats", extra=stats)
                next_stats = now + settings.receiver_stats_interval_s
            if now >= next_rotate:
                cert_pem, key_pem = issue_receiver_identity(
                    ca, names, settings.receiver_cert_validity_days
                )
                load_chain(ctx, cert_pem, key_pem)  # new connections get the new cert
                del key_pem
                log.info("receiver certificate rotated")
                next_rotate = now + rotate_every
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    stop.wait(), timeout=min(5.0, settings.receiver_stats_interval_s)
                )
    finally:
        await receiver.close()
        log.info("receiver stopped", extra=receiver.metrics.snapshot())
        engine.dispose()


def _heartbeat_fresh(path: Path, max_age_s: float) -> bool:
    try:
        return time.time() - float(path.read_text(encoding="utf-8")) <= max_age_s
    except (OSError, ValueError):
        return False


async def _main(settings: Settings) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await run(settings, stop)


def main(argv: list[str]) -> int:
    try:
        settings = load_settings()
        dns_names(settings)
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if "--check" in argv:
        return 0 if _heartbeat_fresh(Path(settings.receiver_heartbeat_path), 30.0) else 1
    configure_logging(settings.log_level)
    asyncio.run(_main(settings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
