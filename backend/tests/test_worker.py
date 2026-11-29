import asyncio
from pathlib import Path

import pytest

from app import worker
from app.core.config import Settings


def test_heartbeat_freshness(tmp_path: Path) -> None:
    path = tmp_path / "hb"
    assert not worker.heartbeat_is_fresh(path, 30)
    worker.write_heartbeat(path)
    assert worker.heartbeat_is_fresh(path, 30)


def test_run_writes_heartbeat_and_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, settings: Settings
) -> None:
    path = tmp_path / "hb"
    cfg = settings.model_copy(
        update={"worker_heartbeat_path": str(path), "worker_heartbeat_interval_s": 0.01}
    )

    async def scenario() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(worker.run(cfg, stop))
        await asyncio.sleep(0.05)
        stop.set()
        await asyncio.wait_for(task, timeout=1)

    asyncio.run(scenario())
    assert worker.heartbeat_is_fresh(path, 30)


def test_detect_job_logs_its_stats(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Regression: the log used `created` as an extra key, which LogRecord reserves,
    so every run that created alerts ended in "job failed" after committing."""
    from contextlib import nullcontext
    from unittest.mock import MagicMock

    from app.detect.engine import DetectStats
    from app.detect.incidents import GroupStats
    from app.enrich.pipeline import EnrichStats

    monkeypatch.setattr(worker, "run_detection", lambda s, n: DetectStats(created=2))
    monkeypatch.setattr(worker, "enrich_alerts", lambda s, n: EnrichStats(alerts=2))
    monkeypatch.setattr(
        worker, "group_alerts", lambda s, n: GroupStats(created=1, grouped_alerts=2)
    )
    session = MagicMock()
    with caplog.at_level("INFO", logger="app.worker"):
        worker.detect(lambda: nullcontext(session))  # type: ignore[arg-type,return-value]
    session.commit.assert_called_once()
    [rec] = [r for r in caplog.records if r.getMessage() == "detection run"]
    assert rec.alerts_created == 2 and rec.alerts_enriched == 2  # type: ignore[attr-defined]
