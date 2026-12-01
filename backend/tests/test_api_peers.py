"""Only the UI's proxy may talk to the API (peer allowlist)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.api.security import PeerAllowlistMiddleware, parse_networks
from app.core.config import Settings
from app.main import create_app


def _client(settings: Settings, peer: str) -> TestClient:
    return TestClient(create_app(settings), client=(peer, 50000))


def _cfg(settings: Settings, peers: str) -> Settings:
    return settings.model_copy(update={"api_allowed_peers": peers})


UI = "172.30.10.11/32,127.0.0.1/32"


def test_the_ui_proxy_and_loopback_get_through(settings: Settings) -> None:
    cfg = _cfg(settings, UI)
    for peer in ("172.30.10.11", "127.0.0.1"):
        assert _client(cfg, peer).get("/health").status_code == 200


@pytest.mark.parametrize("peer", ["172.30.10.6", "172.30.10.1", "10.0.0.5", "::1", "testclient"])
def test_everyone_else_is_refused(settings: Settings, peer: str) -> None:
    r = _client(_cfg(settings, UI), peer).get("/health")
    assert r.status_code == 403
    assert r.json() == {"error": {"code": "forbidden", "message": "not allowed"}}


def test_forwarded_headers_cannot_fake_the_peer(settings: Settings) -> None:
    """X-Forwarded-For is applied after the check: a direct caller can't claim the UI's address."""
    cfg = _cfg(settings, UI).model_copy(update={"trusted_proxies": "0.0.0.0/0"})
    r = _client(cfg, "172.30.10.6").get("/health", headers={"X-Forwarded-For": "172.30.10.11"})
    assert r.status_code == 403


def test_every_path_is_covered(settings: Settings) -> None:
    c = _client(_cfg(settings, UI), "172.30.10.6")
    for path in ("/auth/login", "/incidents", "/openapi.json", "/enroll/install.sh", "/nope"):
        assert c.get(path).status_code == 403, path
    assert c.post("/auth/login", json={}).status_code == 403


def test_empty_list_means_no_restriction(settings: Settings) -> None:
    assert _client(_cfg(settings, ""), "203.0.113.9").get("/health").status_code == 200


def test_ipv6_networks(settings: Settings) -> None:
    cfg = _cfg(settings, "fd00::/64")
    assert _client(cfg, "fd00::5").get("/health").status_code == 200
    assert _client(cfg, "fd01::5").get("/health").status_code == 403


def test_bad_networks_are_rejected() -> None:
    with pytest.raises(ValueError, match="not a network"):
        parse_networks("172.30.10.11/33")
    assert parse_networks(" 10.0.0.0/8, ,127.0.0.1 ") and PeerAllowlistMiddleware


def test_docs_and_schema_are_off_by_default(settings: Settings) -> None:
    c = _client(_cfg(settings, ""), "127.0.0.1")
    for path in ("/docs", "/openapi.json", "/redoc"):
        assert c.get(path).status_code == 404, path


def test_docs_never_in_production(settings: Settings) -> None:
    cfg = _cfg(settings, "").model_copy(update={"api_docs": True, "app_env": "production"})
    assert _client(cfg, "127.0.0.1").get("/openapi.json").status_code == 404
