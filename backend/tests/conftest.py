from collections.abc import Iterator

import pytest

from app.core.config import Settings, get_settings

# An unreachable placeholder; tests that need a real DB use TEST_DATABASE_URL.
UNREACHABLE_DB = "postgresql://kmusoc:placeholder-pw@127.0.0.1:1/kmusoc"


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[Settings]:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", UNREACHABLE_DB)
    get_settings.cache_clear()
    yield get_settings()
    get_settings.cache_clear()
