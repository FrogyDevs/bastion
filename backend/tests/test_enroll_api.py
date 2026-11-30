"""HTTP surface of enrollment: /enroll and /enroll/install.sh."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.audit import Actor
from app.core.config import Settings
from app.core.db import get_session
from app.core.keys import get_secretbox
from app.ingest.enrollment import add_server, create_enrollment, install_script_sha256
from app.main import create_app
from tests.conftest import TwoTenants
from tests.pki import SERVER_KIT, enrollment_settings, make_csr


@pytest.fixture
def cfg(tmp_path: Path, db_url: str) -> Settings:
    return enrollment_settings(tmp_path, db_url)


@pytest.fixture
def client(cfg: Settings, db_session: Session) -> Iterator[TestClient]:
    app = create_app(cfg)

    def _session() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_session] = _session
    with TestClient(app) as c:
        yield c


@pytest.fixture
def token(db_session: Session, tenants: TwoTenants, cfg: Settings) -> str:
    server = add_server(db_session, tenants.a.id, name="web1", actor=Actor.system("t"))
    offer = create_enrollment(
        db_session, cfg, get_secretbox(cfg), tenants.a.id, server.id, actor=Actor.system("t")
    )
    return offer.token


def _post(client: TestClient, token: str, body: bytes, **headers: str) -> object:
    return client.post(
        "/enroll",
        content=body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/pkcs10",
            "X-Bastion-Hostname": "web1",
            "X-Bastion-Os": "Debian GNU/Linux 12",
            **headers,
        },
    )


def test_install_script_served_and_matches_hash(client: TestClient, cfg: Settings) -> None:
    response = client.get("/enroll/install.sh")
    assert response.status_code == 200
    assert response.text == (SERVER_KIT / "enroll.sh").read_text(encoding="utf-8")
    import hashlib

    assert hashlib.sha256(response.content).hexdigest() == install_script_sha256(cfg)


def test_enroll_ok(client: TestClient, token: str) -> None:
    response = _post(client, token, make_csr()[0])
    assert response.status_code == 200  # type: ignore[attr-defined]
    body = response.text  # type: ignore[attr-defined]
    assert body.startswith("BASTION-ENROLL v1\n")
    assert "receiver_host=logs.soc.example.test\n" in body
    assert "receiver_port=6514\n" in body


def test_token_reuse_rejected_with_generic_error(client: TestClient, token: str) -> None:
    assert _post(client, token, make_csr()[0]).status_code == 200  # type: ignore[attr-defined]
    again = _post(client, token, make_csr()[0])
    assert again.status_code == 401  # type: ignore[attr-defined]
    assert again.json()["error"]["message"] == "enrollment token is invalid, used or expired"  # type: ignore[attr-defined]


@pytest.mark.parametrize("auth", [None, "Basic abc", "Bearer ", "Bearer wrong-token-1234567890"])
def test_missing_or_bad_auth(client: TestClient, auth: str | None) -> None:
    headers = {"Content-Type": "application/pkcs10"}
    if auth is not None:
        headers["Authorization"] = auth
    response = client.post("/enroll", content=make_csr()[0], headers=headers)
    assert response.status_code == 401


def test_bad_csr_keeps_token_usable(client: TestClient, token: str) -> None:
    bad = _post(client, token, b"not a csr")
    assert bad.status_code == 400  # type: ignore[attr-defined]
    assert _post(client, token, make_csr()[0]).status_code == 200  # type: ignore[attr-defined]


def test_oversized_body_rejected(client: TestClient, token: str) -> None:
    response = _post(client, token, b"A" * 20_000)
    assert response.status_code == 413  # type: ignore[attr-defined]


def test_enrollment_unconfigured_is_503(
    client: TestClient, token: str, cfg: Settings, db_session: Session
) -> None:
    app = create_app(cfg.model_copy(update={"receiver_host": None}))

    def _session() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_session] = _session
    with TestClient(app) as c:
        response = _post(c, token, make_csr()[0])
    assert response.status_code == 503  # type: ignore[attr-defined]
