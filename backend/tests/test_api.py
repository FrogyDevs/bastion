from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def test_health(settings: Settings) -> None:
    client = TestClient(create_app(settings))
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_ready_reports_unavailable_when_db_down(settings: Settings) -> None:
    client = TestClient(create_app(settings))
    response = client.get("/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable", "db": "down"}


def test_request_id_generated_and_echoed(settings: Settings) -> None:
    client = TestClient(create_app(settings))
    generated = client.get("/health").headers["x-request-id"]
    assert len(generated) == 32

    echoed = client.get("/health", headers={"X-Request-ID": "abc-123-def"})
    assert echoed.headers["x-request-id"] == "abc-123-def"


def test_untrusted_request_id_is_replaced(settings: Settings) -> None:
    client = TestClient(create_app(settings))
    response = client.get("/health", headers={"X-Request-ID": 'x"><script>alert(1)</script>'})
    assert "script" not in response.headers["x-request-id"]
