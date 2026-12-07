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
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.orm import Session, sessionmaker

from app.core.config import ConfigError, Settings, load_settings
from app.core.db import make_engine, make_session_factory
from app.core.logging import configure_logging
from app.detect.engine import run_detection
from app.detect.incidents import group_alerts
from app.enrich.pipeline import enrich_alerts
from app.ingest.normalize import normalize_pending
from app.ingest.retention import run_retention
from app.ingest.storage import mark_silent_servers
from app.ingest.streams import check_log_streams
from app.respond.approvals import expire_proposals
from app.triage.base import get_triager
from app.triage.pipeline import triage_incidents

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


def check_streams(factory: sessionmaker[Session]) -> int:
    """One run of the log stream check (canaries, heartbeats, config hash)."""
    with factory() as session:
        findings = check_log_streams(session, datetime.now(UTC))
        session.commit()
    if findings:
        log.warning(
            "log stream problems",
            extra={"findings": [f"{f.server_id}:{f.kind}" for f in findings][:50]},
        )
    return len(findings)


MAX_NORMALIZE_ROUNDS = 20  # per tick, so one huge backlog can't starve the other jobs


def normalize_events(factory: sessionmaker[Session], batch: int) -> int:
    """One run of the normalization job (WP-08). Returns how many raw events it handled."""
    handled = 0
    for _ in range(MAX_NORMALIZE_ROUNDS):
        with factory() as session:
            stats = normalize_pending(session, datetime.now(UTC), limit=batch)
            session.commit()
        handled += stats.raw
        if stats.errors:
            log.warning("normalization errors", extra={"errors": stats.errors})
        if stats.raw < batch:
            break
    return handled


def apply_retention(factory: sessionmaker[Session], default_days: int) -> None:
    """One run of the retention job (WP-08)."""
    with factory() as session:
        results = run_retention(session, datetime.now(UTC), default_days)
        session.commit()
    log.info(
        "retention run",
        extra={
            "tenants": len(results),
            "deleted_events": sum(r.events for r in results),
            "deleted_raw_events": sum(r.raw_events for r in results),
        },
    )


def detect(factory: sessionmaker[Session], ai_enabled: bool = False) -> None:
    """Detection (WP-09), enrichment (WP-15), grouping (WP-13), triage (WP-16), expiry (WP-20)."""
    with factory() as session:
        now = datetime.now(UTC)
        stats = run_detection(session, now)
        enriched = enrich_alerts(session, now)
        grouped = group_alerts(session, now)
        triaged = triage_incidents(session, now, get_triager(ai_enabled))
        expired = expire_proposals(session, now)
        session.commit()
    if (stats.created or stats.errors or grouped.grouped_alerts or triaged.triaged
            or triaged.failed or expired):  # fmt: skip
        log.info(
            "detection run",
            extra={
                "alerts_created": stats.created,
                "alerts_updated": stats.updated,
                "rule_errors": stats.errors,
                "failed_rules": dict(stats.failed_rules),
                "incidents_created": grouped.created,
                "incidents_updated": grouped.updated,
                "alerts_enriched": enriched.alerts,
                "incidents_triaged": triaged.triaged,
                "triage_failures": triaged.failed,
                "proposals_expired": expired,
            },
        )


@dataclass
class Job:
    name: str
    interval_s: float
    fn: Callable[[], object]
    next_run: float = 0.0


async def run(settings: Settings, stop: asyncio.Event) -> None:
    path = Path(settings.worker_heartbeat_path)
    log.info("worker started", extra={"ai_enabled": settings.ai_enabled})
    engine = make_engine(settings.database_url.get_secret_value())
    factory = make_session_factory(engine)
    start = time.monotonic()
    jobs = [
        Job(
            "silence check",
            SILENCE_CHECK_INTERVAL_S,
            lambda: check_silent_servers(factory),
            start + SILENCE_CHECK_INTERVAL_S,
        ),
        Job(
            "stream check",
            SILENCE_CHECK_INTERVAL_S,
            lambda: check_streams(factory),
            start + SILENCE_CHECK_INTERVAL_S,
        ),
        Job(
            "normalize",
            settings.worker_normalize_interval_s,
            lambda: normalize_events(factory, settings.worker_normalize_batch),
            start,
        ),
        Job(
            "detect",
            settings.worker_detect_interval_s,
            lambda: detect(factory, settings.ai_enabled),
            start + settings.worker_detect_interval_s,
        ),
        Job(
            "retention",
            settings.worker_retention_interval_s,
            lambda: apply_retention(factory, settings.retention_days_default),
            start + 300.0,
        ),
    ]
    tick = min(settings.worker_heartbeat_interval_s, *(j.interval_s for j in jobs))
    try:
        while not stop.is_set():
            write_heartbeat(path)
            for job in jobs:
                if time.monotonic() < job.next_run:
                    continue
                try:
                    await asyncio.to_thread(job.fn)
                except Exception:
                    # A failing job must not stop the worker; it is retried next interval.
                    log.exception("job failed", extra={"job": job.name})
                job.next_run = time.monotonic() + job.interval_s
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=tick)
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
