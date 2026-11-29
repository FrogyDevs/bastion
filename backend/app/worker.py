"""Background worker.

M0 ships only the process skeleton: a loop that writes a heartbeat file so the
container healthcheck can tell the worker is alive. Collectors and detection
jobs are added by later work packages.

Run:          python -m app.worker
Healthcheck:  python -m app.worker --check
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.orm import Session, sessionmaker

from app.core.config import ConfigError, Settings, load_settings
from app.core.db import make_engine, make_session_factory
from app.core.logging import configure_logging
from app.ingest.storage import mark_silent_servers

log = logging.getLogger("app.worker")


def write_heartbeat(path: Path) -> None:
    path.write_text(str(time.time()), encoding="utf-8")


def heartbeat_is_fresh(path: Path, max_age_s: float) -> bool:
    try:
        last = float(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return (time.time() - last) <= max_age_s


SILENCE_CHECK_INTERVAL_S = 60.0


def check_silent_servers(factory: sessionmaker[Session]) -> int:
    """One run of the silence job (WP-07). Returns how many servers went silent."""
    with factory() as session:
        flipped = mark_silent_servers(session, datetime.now(UTC))
        session.commit()
    if flipped:
        log.warning("servers went silent", extra={"servers": [str(s) for s in flipped]})
    return len(flipped)


async def run(settings: Settings, stop: asyncio.Event) -> None:
    path = Path(settings.worker_heartbeat_path)
    log.info("worker started", extra={"ai_enabled": settings.ai_enabled})
    engine = make_engine(settings.database_url.get_secret_value())
    factory = make_session_factory(engine)
    next_silence_check = time.monotonic() + SILENCE_CHECK_INTERVAL_S
    try:
        while not stop.is_set():
            write_heartbeat(path)
            if time.monotonic() >= next_silence_check:
                try:
                    await asyncio.to_thread(check_silent_servers, factory)
                except Exception:
                    # A failing job must not stop the worker; it is retried next interval.
                    log.exception("silence check failed")
                next_silence_check = time.monotonic() + SILENCE_CHECK_INTERVAL_S
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=settings.worker_heartbeat_interval_s)
    finally:
        engine.dispose()
    log.info("worker stopped")


async def _main(settings: Settings) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await run(settings, stop)


def main(argv: list[str]) -> int:
    try:
        settings = load_settings()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if "--check" in argv:
        fresh = heartbeat_is_fresh(
            Path(settings.worker_heartbeat_path), settings.worker_heartbeat_interval_s * 3
        )
        return 0 if fresh else 1
    configure_logging(settings.log_level)
    asyncio.run(_main(settings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
