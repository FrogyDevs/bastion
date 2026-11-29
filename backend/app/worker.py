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
from pathlib import Path

from app.core.config import ConfigError, Settings, load_settings
from app.core.logging import configure_logging

log = logging.getLogger("app.worker")


def write_heartbeat(path: Path) -> None:
    path.write_text(str(time.time()), encoding="utf-8")


def heartbeat_is_fresh(path: Path, max_age_s: float) -> bool:
    try:
        last = float(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return (time.time() - last) <= max_age_s


async def run(settings: Settings, stop: asyncio.Event) -> None:
    path = Path(settings.worker_heartbeat_path)
    log.info("worker started", extra={"ai_enabled": settings.ai_enabled})
    while not stop.is_set():
        write_heartbeat(path)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=settings.worker_heartbeat_interval_s)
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
