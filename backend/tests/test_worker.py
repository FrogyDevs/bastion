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
