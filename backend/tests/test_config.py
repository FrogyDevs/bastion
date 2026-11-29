import pytest

from app.core.config import ConfigError, load_settings


def test_loads_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:supersecret@db/x")
    settings = load_settings()
    assert settings.app_env == "production"
    assert settings.database_url.get_secret_value() == "postgresql://u:supersecret@db/x"
    # The secret never shows up in the repr.
    assert "supersecret" not in repr(settings)


def test_ai_flags_reserved_and_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@db/x")
    settings = load_settings()
    assert settings.ai_enabled is False
    assert settings.ai_endpoint is None
    assert settings.ai_model is None


def test_missing_required_config_fails_fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("APP_ENV", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(ConfigError) as exc_info:
        load_settings()
    message = str(exc_info.value)
    assert "APP_ENV is required but not set" in message
    assert "DATABASE_URL is required but not set" in message


def test_invalid_value_named_without_echoing_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "staging-with-secret-xyz")
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@db/x")
    with pytest.raises(ConfigError) as exc_info:
        load_settings()
    assert "APP_ENV is invalid" in str(exc_info.value)
    assert "secret-xyz" not in str(exc_info.value)


@pytest.mark.parametrize("entrypoint", ["app.serve", "app.worker"])
def test_entrypoints_exit_with_clear_message(
    entrypoint: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import importlib

    monkeypatch.delenv("APP_ENV", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    module = importlib.import_module(entrypoint)
    code = module.main() if entrypoint == "app.serve" else module.main([])
    assert code == 2
    assert "DATABASE_URL is required but not set" in capsys.readouterr().err
