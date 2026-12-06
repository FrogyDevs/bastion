"""The authenticated API (WP-21): login, TOTP, lockout, sessions, CSRF, roles, tenancy."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api import deps
from app.audit import Actor, EventType
from app.auth.credentials import PasswordPolicyError, verify_totp
from app.auth.service import enroll_totp, set_password
from app.core.config import Settings
from app.core.db import get_session
from app.core.keys import get_secretbox
from app.core.tenancy import TENANT_OPTION
from app.core.users import add_user, update_user
from app.main import create_app
from app.models import AuditEntry, Incident, LoginFailure
from app.respond.approvals import sync_proposals
from app.respond.pipeline import plan_actions
from app.respond.policy import PolicyEngine
from app.respond.ssh import configure_server_ssh, ensure_executor_key
from tests.conftest import TwoTenants
from tests.pki import enrollment_settings
from tests.test_executor import HOST_KEY, FakeTransport
from tests.test_policy import ATTACKER, _enable, _incident
from tests.test_storage import _active_server

CLI = Actor.system("test")
PASSWORD = "correct horse battery staple"


@dataclass
class Acct:
    email: str
    tenant: str
    secret: str


@dataclass
class Env:
    cfg: Settings
    client: TestClient
    transport: FakeTransport
    admin: Acct
    viewer: Acct
    other: Acct  # admin of tenant B
    incident: Incident
    clock: list[datetime]


def _account(
    session: Session,
    cfg: Settings,
    tenant_id: uuid.UUID,
    slug: str,
    email: str,
    role: str,
    now: datetime,
) -> Acct:
    add_user(session, tenant_id, email, role=role, actor=CLI)
    set_password(session, tenant_id, email, PASSWORD, actor=CLI, now=now)
    _, secret, _ = enroll_totp(session, get_secretbox(cfg), tenant_id, email, actor=CLI, now=now)
    return Acct(email, slug, secret)


@pytest.fixture
def env(
    tmp_path: Path,
    db_url: str,
    db_session: Session,
    tenants: TwoTenants,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[Env]:
    cfg = enrollment_settings(tmp_path, db_url).model_copy(
        update={"auth_cookie_secure": False, "api_rate_per_minute": 10_000, "api_docs": True}
    )
    clock = [datetime.now(UTC)]
    monkeypatch.setattr(deps, "now", lambda: clock[0])
    import app.api.auth as auth_api

    monkeypatch.setattr(auth_api, "now", lambda: clock[0])
    a, b = tenants.a, tenants.b
    admin = _account(db_session, cfg, a.id, a.slug, "admin@a.example", "admin", clock[0])
    viewer = _account(db_session, cfg, a.id, a.slug, "viewer@a.example", "viewer", clock[0])
    other = _account(db_session, cfg, b.id, b.slug, "admin@b.example", "admin", clock[0])

    server = _active_server(db_session, a.id)
    configure_server_ssh(db_session, server, actor=CLI, host="198.51.100.10", host_key=HOST_KEY)
    incident = _incident(db_session, server, ("R02", {"src_ip": ATTACKER, "user": "deploy"}))
    _enable(db_session, a.id)
    ensure_executor_key(db_session, get_secretbox(cfg), a.id, actor=CLI)
    planned = plan_actions(PolicyEngine(db_session, a.id), incident, "account_takeover")
    sync_proposals(db_session, a.id, incident, planned, clock[0], actor=CLI)

    transport = FakeTransport()
    app = create_app(cfg)

    def _session() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_session] = _session
    app.dependency_overrides[deps.get_transport] = lambda: transport
    with TestClient(app) as c:
        yield Env(cfg, c, transport, admin, viewer, other, incident, clock)


def _code(acct: Acct, when: datetime) -> str:
    return pyotp.TOTP(acct.secret).at(when)


def _login(
    e: Env,
    acct: Acct,
    *,
    password: str = PASSWORD,
    code: str | None = None,
    client: TestClient | None = None,
) -> Any:
    c = client or e.client
    return c.post(
        "/auth/login",
        json={
            "tenant": acct.tenant,
            "email": acct.email,
            "password": password,
            "totp": code or _code(acct, e.clock[0]),
        },
    )


def _as(e: Env, acct: Acct) -> dict[str, str]:
    """Log in; the client keeps the cookie. Returns the CSRF header for writes."""
    r = _login(e, acct)
    assert r.status_code == 200, r.text
    e.clock[0] += timedelta(seconds=31)  # next TOTP step for the next login
    return {deps.CSRF_HEADER: r.json()["csrf_token"]}


def _audit(session: Session, tenant_id: uuid.UUID, event: str) -> list[AuditEntry]:
    return list(
        session.scalars(
            select(AuditEntry).where(AuditEntry.event_type == event).order_by(AuditEntry.seq),
            execution_options={TENANT_OPTION: tenant_id},
        )
    )


# --- login -----------------------------------------------------------------------------------
def test_login_sets_a_strict_http_only_cookie(env: Env) -> None:
    r = _login(env, env.admin)
    assert r.status_code == 200
    cookie = r.headers["set-cookie"]
    assert "bastion_session=" in cookie and "HttpOnly" in cookie
    assert "SameSite=strict" in cookie or "samesite=strict" in cookie.lower()
    body = r.json()
    assert body["user"]["email"] == "admin@a.example" and body["user"]["role"] == "admin"
    assert env.client.get("/auth/me").json()["csrf_token"] == body["csrf_token"]


def test_cookie_is_secure_by_default(tmp_path: Path, db_url: str) -> None:
    assert enrollment_settings(tmp_path, db_url).auth_cookie_secure is True


@pytest.mark.parametrize("change", ["tenant", "email", "password", "totp", "no_totp"])
def test_every_failure_gives_the_same_answer(env: Env, change: str) -> None:
    body = {
        "tenant": "alpha",
        "email": "admin@a.example",
        "password": PASSWORD,
        "totp": _code(env.admin, env.clock[0]),
    }
    match change:
        case "tenant":
            body["tenant"] = "nope"
        case "email":
            body["email"] = "ghost@a.example"
        case "password":
            body["password"] = "wrong password!!"
        case "totp":
            body["totp"] = "000000" if body["totp"] != "000000" else "111111"
        case _:
            body.pop("totp")
    r = env.client.post("/auth/login", json=body)
    assert r.status_code == 401
    assert r.json() == {"error": {"code": "login_failed", "message": _LOGIN_FAILED}}
    assert "set-cookie" not in r.headers


_LOGIN_FAILED = "login failed: check tenant, e-mail, password and code, or try again later"


def test_failed_logins_are_audited_without_the_attempted_secret(
    env: Env, db_session: Session, tenants: TwoTenants
) -> None:
    _login(env, env.admin, password="hunter2-wrong-password")
    rows = _audit(db_session, tenants.a.id, EventType.AUTH_LOGIN_FAILED)
    assert rows[-1].payload["reason"] == "password" and rows[-1].payload["failures"] == 1
    everything = json.dumps([r.payload for r in _audit(db_session, tenants.a.id, "%")])
    assert "hunter2" not in json.dumps([r.payload for r in rows]) and "hunter2" not in everything


def test_lockout_after_repeated_failures(
    env: Env, db_session: Session, tenants: TwoTenants
) -> None:
    for _ in range(env.cfg.auth_max_failures):
        assert _login(env, env.admin, password="wrong password!!").status_code == 401
    # Locked: even the right password and code fail now ...
    assert _login(env, env.admin).status_code == 401
    assert _audit(db_session, tenants.a.id, EventType.AUTH_LOCKED)
    # ... until the lock expires.
    env.clock[0] += timedelta(minutes=env.cfg.auth_lockout_minutes, seconds=1)
    assert _login(env, env.admin).status_code == 200


def test_address_is_throttled_after_many_failures(env: Env, db_session: Session) -> None:
    for _ in range(env.cfg.auth_ip_max_failures):
        env.client.post(
            "/auth/login", json={"tenant": "x", "email": "a@b.example", "password": "nope"}
        )
    r = _login(env, env.viewer)
    assert r.status_code == 429 and r.json()["error"]["code"] == "rate_limited"
    assert db_session.scalars(select(LoginFailure)).first() is not None


def test_totp_codes_work_once_and_drift_is_limited(env: Env) -> None:
    code = _code(env.admin, env.clock[0])
    assert _login(env, env.admin, code=code).status_code == 200
    assert _login(env, env.admin, code=code).status_code == 401  # replay
    secret, now = env.admin.secret, env.clock[0]
    assert verify_totp(secret, pyotp.TOTP(secret).at(now - timedelta(seconds=30)), now, None)
    assert (
        verify_totp(secret, pyotp.TOTP(secret).at(now - timedelta(seconds=90)), now, None) is None
    )
    assert verify_totp(secret, "12345", now, None) is None


def test_totp_is_required_by_default(env: Env, db_session: Session, tenants: TwoTenants) -> None:
    add_user(db_session, tenants.a.id, "new@a.example", role="admin", actor=CLI)
    set_password(db_session, tenants.a.id, "new@a.example", PASSWORD, actor=CLI, now=env.clock[0])
    r = env.client.post(
        "/auth/login", json={"tenant": "alpha", "email": "new@a.example", "password": PASSWORD}
    )
    assert r.status_code == 401
    assert _audit(db_session, tenants.a.id, EventType.AUTH_LOGIN_FAILED)[-1].payload["reason"] == (
        "totp_not_enrolled"
    )


def test_password_policy() -> None:
    from app.auth.credentials import hash_password

    for bad in ("short", "a" * 20, " padded password ", "x" * 300):
        with pytest.raises(PasswordPolicyError):
            hash_password(bad)
    assert hash_password(PASSWORD).startswith("$argon2id$")


# --- sessions --------------------------------------------------------------------------------
def test_sessions_expire_when_idle(env: Env) -> None:
    _as(env, env.admin)
    assert env.client.get("/auth/me").status_code == 200
    env.clock[0] += timedelta(minutes=env.cfg.auth_session_idle_minutes + 1)
    r = env.client.get("/auth/me")
    assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated"


def test_sessions_expire_absolutely(env: Env) -> None:
    _as(env, env.admin)
    for _ in range(env.cfg.auth_session_absolute_hours * 3):  # stay active every 20 min
        env.clock[0] += timedelta(minutes=20)
        if env.client.get("/auth/me").status_code != 200:
            break
    assert env.client.get("/auth/me").status_code == 401
    assert env.clock[0] - timedelta(hours=env.cfg.auth_session_absolute_hours) < env.clock[0]


def test_logout_ends_the_session(env: Env) -> None:
    csrf = _as(env, env.admin)
    cookie = env.client.cookies.get(deps.SESSION_COOKIE)
    assert env.client.post("/auth/logout", headers=csrf).status_code == 200
    env.client.cookies.set(deps.SESSION_COOKIE, cookie or "")
    assert env.client.get("/auth/me").status_code == 401  # the old token is dead server-side


def test_password_change_and_deactivation_end_sessions(
    env: Env, db_session: Session, tenants: TwoTenants
) -> None:
    _as(env, env.admin)
    set_password(
        db_session, tenants.a.id, env.admin.email, PASSWORD + "!", actor=CLI, now=env.clock[0]
    )
    assert env.client.get("/auth/me").status_code == 401
    _as(env, env.viewer)
    update_user(db_session, tenants.a.id, env.viewer.email, actor=CLI, active=False)
    assert env.client.get("/incidents").status_code == 401


def test_forged_or_missing_cookie_is_refused(env: Env) -> None:
    assert env.client.get("/incidents").status_code == 401
    env.client.cookies.set(deps.SESSION_COOKIE, "x" * 43)
    assert env.client.get("/incidents").status_code == 401


# --- CSRF and roles --------------------------------------------------------------------------
def test_writes_need_the_csrf_token(env: Env) -> None:
    csrf = _as(env, env.admin)
    url = f"/incidents/{env.incident.id}/feedback"
    body = {"verdict": "true_positive"}
    r = env.client.post(url, json=body)
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf"
    assert env.client.post(url, json=body, headers={deps.CSRF_HEADER: "nope"}).status_code == 403
    assert env.client.post(url, json=body, headers=csrf).status_code == 200


def test_viewer_reads_but_cannot_decide(env: Env) -> None:
    csrf = _as(env, env.viewer)
    assert env.client.get("/incidents").json()["total"] == 1
    proposals = env.client.get("/proposals").json()
    assert proposals
    pid = proposals[0]["id"]
    for path in ("approve", "reject", "execute", "undo"):
        r = env.client.post(f"/proposals/{pid}/{path}", json={}, headers=csrf)
        assert r.status_code == 403, path
    assert (
        env.client.post(
            f"/incidents/{env.incident.id}/status", json={"status": "resolved"}, headers=csrf
        ).status_code
        == 403
    )
    assert (
        env.client.put("/settings/response", json={"enabled": False}, headers=csrf).status_code
        == 403
    )
    assert env.client.get("/audit").status_code == 403
    assert env.transport.calls == []


def test_tenant_a_data_is_invisible_to_tenant_b(env: Env) -> None:
    csrf = _as(env, env.other)
    assert env.client.get("/incidents").json() == {
        "items": [],
        "total": 0,
        "limit": 50,
        "offset": 0,
    }
    assert env.client.get(f"/incidents/{env.incident.id}").status_code == 404
    assert env.client.get("/alerts").json()["total"] == 0
    assert env.client.get("/proposals").json() == []
    assert env.client.get("/tenant").json()["servers"] == []
    for p in _a_proposals(env):
        assert env.client.post(f"/proposals/{p}/approve", json={}, headers=csrf).status_code == 404
        assert env.client.get(f"/proposals/{p}").status_code == 404
    assert (
        env.client.post(
            f"/incidents/{env.incident.id}/feedback",
            json={"verdict": "false_positive"},
            headers=csrf,
        ).status_code
        == 404
    )
    audit = env.client.get("/audit").json()["items"]
    assert audit and all(str(env.incident.id) not in json.dumps(a) for a in audit)
    assert env.transport.calls == []


def _a_proposals(env: Env) -> list[str]:
    other = TestClient(env.client.app)
    _as_client(env, env.admin, other)
    return [p["id"] for p in other.get("/proposals").json()]


def _as_client(env: Env, acct: Acct, client: TestClient) -> dict[str, str]:
    r = _login(env, acct, client=client)
    assert r.status_code == 200, r.text
    env.clock[0] += timedelta(seconds=31)
    return {deps.CSRF_HEADER: r.json()["csrf_token"]}


# --- the workflow over HTTP ------------------------------------------------------------------
def test_admin_approves_executes_and_undoes(env: Env, db_session: Session) -> None:
    csrf = _as(env, env.admin)
    detail = env.client.get(f"/incidents/{env.incident.id}").json()
    block = next(p for p in detail["proposals"] if p["action"] == "block_ip")
    assert block["status"] == "proposed" and detail["alerts"]
    r = env.client.post(
        f"/proposals/{block['id']}/approve", json={"execute": True, "note": "go"}, headers=csrf
    )
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["proposal"]["status"] == "done" and out["runs"][0]["status"] == "done"
    assert env.transport.calls[-1][1] == f"block_ip {ATTACKER}"
    again = env.client.post(f"/proposals/{block['id']}/approve", json={}, headers=csrf)
    assert again.status_code == 409 and again.json()["error"]["code"] == "conflict"
    undo = env.client.post(f"/proposals/{block['id']}/undo", json={}, headers=csrf).json()
    assert undo["proposal"]["status"] == "undone" and len(undo["runs"]) == 2
    kill = next(p for p in detail["proposals"] if p["action"] == "kill_sessions")
    r = env.client.post(f"/proposals/{kill['id']}/approve", json={}, headers=csrf)
    assert r.status_code == 409 and "confirmation" in r.json()["error"]["message"]


def test_incident_status_feedback_and_pagination(env: Env) -> None:
    csrf = _as(env, env.admin)
    url = f"/incidents/{env.incident.id}"
    fb = env.client.post(
        f"{url}/feedback", json={"verdict": "false_positive", "note": "test"}, headers=csrf
    ).json()
    assert fb["feedback"]["verdict"] == "false_positive" and fb["status"] == "new"
    assert (
        env.client.post(f"{url}/status", json={"status": "resolved"}, headers=csrf).json()["status"]
        == "resolved"
    )
    bad = env.client.post(f"{url}/status", json={"status": "new", "extra": 1}, headers=csrf)
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "invalid_request"
    page = env.client.get("/alerts", params={"limit": 1}).json()
    assert page["limit"] == 1 and len(page["items"]) == 1 and page["total"] >= 1
    assert env.client.get("/alerts", params={"limit": 1000}).status_code == 422
    audit = env.client.get("/audit", params={"event": "incident."}).json()["items"]
    assert {a["event_type"] for a in audit} >= {"incident.feedback", "incident.status_changed"}


def test_response_settings_over_http(env: Env) -> None:
    csrf = _as(env, env.admin)
    r = env.client.put(
        "/settings/response",
        json={"second_approval": True, "rate_limits": {"per_hour": 3}},
        headers=csrf,
    )
    assert r.status_code == 200 and r.json()["second_approval"] is True
    assert r.json()["rate_limits"]["per_hour"] == 3
    bad = env.client.put("/settings/response", json={"execute_within_minutes": 0}, headers=csrf)
    assert bad.status_code == 400 and bad.json()["error"]["code"] == "bad_request"


# --- what the API never does ------------------------------------------------------------------
SECRET_PATTERNS = re.compile(
    r"argon2|password_hash|totp_secret|BEGIN [A-Z ]*PRIVATE KEY|key_encrypted|token_hash|"
    r"csrf_hash|" + "|".join(re.escape(s) for s in ("PRIVATE", "v1:"))
)


def test_no_endpoint_returns_secrets(env: Env, db_session: Session) -> None:
    csrf = _as(env, env.admin)
    pid = env.client.get("/proposals").json()[0]["id"]
    env.client.post(f"/proposals/{pid}/approve", json={"execute": True}, headers=csrf)
    bodies = [
        env.client.get(p).text
        for p in (
            "/auth/me",
            "/tenant",
            "/incidents",
            f"/incidents/{env.incident.id}",
            "/alerts",
            "/proposals",
            f"/proposals/{pid}",
            "/settings/response",
            "/audit?limit=200",
            "/openapi.json",
        )
    ]
    for body in bodies:
        assert not SECRET_PATTERNS.search(body), SECRET_PATTERNS.search(body)
        for acct in (env.admin, env.viewer, env.other):
            assert acct.secret not in body
        assert PASSWORD not in body


def test_validation_errors_do_not_echo_input(env: Env) -> None:
    r = env.client.post(
        "/auth/login",
        json={"tenant": "alpha", "email": "a@a.example", "password": PASSWORD, "bogus": "x"},
    )
    assert r.status_code == 422 and PASSWORD not in r.text
    assert r.json()["error"]["fields"][0]["field"] == "body.bogus"


def test_security_headers_and_no_cors(env: Env) -> None:
    r = env.client.get("/health", headers={"Origin": "https://evil.example"})
    for h in (
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "content-security-policy",
        "cache-control",
    ):
        assert h in r.headers, h
    assert "access-control-allow-origin" not in r.headers
    pre = env.client.options(
        "/incidents",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert "access-control-allow-origin" not in pre.headers


def test_openapi_schema_lists_the_api(env: Env) -> None:
    paths = env.client.get("/openapi.json").json()["paths"]
    for p in (
        "/auth/login",
        "/incidents",
        "/incidents/{incident_id}",
        "/alerts",
        "/proposals",
        "/proposals/{proposal_id}/approve",
        "/audit",
        "/settings/response",
        "/tenant",
    ):
        assert p in paths, p


def test_rate_limit_per_address(tmp_path: Path, db_url: str, db_session: Session) -> None:
    cfg = enrollment_settings(tmp_path, db_url).model_copy(update={"api_rate_per_minute": 10})
    app = create_app(cfg)
    app.dependency_overrides[get_session] = lambda: iter([db_session])
    with TestClient(app) as c:
        codes = [c.get("/incidents").status_code for _ in range(12)]
        assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]
        assert c.get("/health").status_code == 200  # health checks are never limited


def test_cli_password_from_stdin_and_totp_enrollment(
    env: Env, db_session: Session, tenants: TwoTenants, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io

    from app import cli

    monkeypatch.setattr(cli, "get_secretbox", lambda _s: get_secretbox(env.cfg))
    slug = tenants.a.slug
    cli.run(
        ["user", "add", "--tenant", slug, "--email", "ops@a.example", "--role", "admin"],
        env.cfg,
        db_session,
    )
    monkeypatch.setattr("sys.stdin", io.StringIO("too short\n"))
    with pytest.raises(cli.CliError, match="12 to 256"):
        cli.run(
            ["user", "password", "--tenant", slug, "--email", "ops@a.example"], env.cfg, db_session
        )
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    out = cli.run(
        ["user", "password", "--tenant", slug, "--email", "ops@a.example"], env.cfg, db_session
    )
    assert "password set" in out and PASSWORD not in out
    out = cli.run(
        ["user", "totp", "--tenant", slug, "--email", "ops@a.example"], env.cfg, db_session
    )
    secret = re.search(r"secret: ([A-Z2-7]+)", out).group(1)  # type: ignore[union-attr]
    assert "otpauth://totp/" in out
    ops = Acct("ops@a.example", slug, secret)
    assert _login(env, ops).status_code == 200
    events = {e.event_type for e in _audit(db_session, tenants.a.id, "%")} | {
        e.event_type
        for e in db_session.scalars(
            select(AuditEntry).where(AuditEntry.event_type.like("user.%")),
            execution_options={TENANT_OPTION: tenants.a.id},
        )
    }
    assert {"user.password_set", "user.totp_changed"} <= events


def test_nul_characters_are_refused_not_a_server_error(env: Env) -> None:
    # Stress test 2026-12-06: ?user=%00 reached the JSONB filter and gave a 500.
    csrf = _as(env, env.admin)
    for url in ("/incidents?user=%00", "/incidents?ip=1%00", "/incidents?x%00=1",
                f"/incidents/{env.incident.id}?q=%00"):  # fmt: skip
        r = env.client.get(url)
        assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_request", url
    r = env.client.post(f"/incidents/{env.incident.id}/status",
                        json={"status": "triaged", "note": "a\u0000b"}, headers=csrf)  # fmt: skip
    assert r.status_code == 422 and "\u0000" not in r.text
    r = env.client.post("/auth/login", json={"tenant": "a", "email": "x@a.example",
                                             "password": "p\u0000w"})  # fmt: skip
    assert r.status_code == 422 and "p\\u0000w" not in r.text
    assert env.client.get("/incidents?user=deploy").status_code == 200


def test_cross_site_writes_are_refused(env: Env) -> None:
    # Stress test 2026-12-06: a foreign Origin was only stopped by the CSRF token.
    csrf = _as(env, env.admin)
    url = f"/incidents/{env.incident.id}/status"
    body = {"status": "investigating"}
    login = {"tenant": "a", "email": "x@a.example", "password": "p"}
    for bad in ({"Origin": "http://evil.example"}, {"Origin": "null"},
                {"Origin": "http://testserver.evil.example"},
                {"Sec-Fetch-Site": "cross-site", "Origin": "http://testserver"}):  # fmt: skip
        r = env.client.post(url, json=body, headers={**csrf, **bad})
        assert r.status_code == 403 and r.json()["error"]["code"] == "cross_origin", bad
        r = env.client.post("/auth/login", json=login, headers=bad)
        assert r.status_code == 403 and r.json()["error"]["code"] == "cross_origin", bad
    # Reads are untouched; the UI's own host (any port) and non-browser clients still write.
    assert (
        env.client.get("/incidents", headers={"Origin": "http://evil.example"}).status_code == 200
    )
    ok = {"Origin": "http://testserver:8080", "Sec-Fetch-Site": "same-origin"}
    assert env.client.post(url, json=body, headers={**csrf, **ok}).status_code == 200
    assert env.client.post("/auth/login", json=login).status_code == 401


def test_invalid_incident_transition_is_a_conflict(env: Env) -> None:
    csrf = _as(env, env.admin)
    url = f"/incidents/{env.incident.id}/status"
    assert env.client.post(url, json={"status": "resolved"}, headers=csrf).status_code == 200
    r = env.client.post(url, json={"status": "new"}, headers=csrf)
    assert r.status_code == 409 and r.json()["error"]["code"] == "conflict"


def test_incident_filters_sorting_and_evidence(env: Env) -> None:
    _as(env, env.admin)
    sev = env.incident.severity.value
    other = "low" if sev != "low" else "high"

    def total(**params: Any) -> int:
        r = env.client.get("/incidents", params=params)
        assert r.status_code == 200, r.text
        return int(r.json()["total"])

    assert total(user="deploy") == 1 and total(user="nobody") == 0
    assert total(severity=sev) == 1 and total(severity=other) == 0
    assert total(severity=[sev, other], status="new") == 1
    for sort in ("last_seen", "first_seen", "severity", "alerts"):
        assert total(sort=sort) == 1
    assert env.client.get("/incidents", params={"sort": "id; drop"}).status_code == 422
    ev = env.client.get(f"/incidents/{env.incident.id}/evidence").json()
    assert ev["incident"]["id"] == str(env.incident.id) and ev["alerts"]
    assert "untrusted" in ev["notice"].lower()


def test_proposals_carry_risk_labels(env: Env) -> None:
    _as(env, env.viewer)
    by_action = {p["action"]: p for p in env.client.get("/proposals").json()}
    assert by_action["block_ip"]["risk"] == "low" and by_action["block_ip"]["undoable"]
    kill = by_action["kill_sessions"]
    assert kill["needs_confirmation"] and kill["title"] and not kill["undoable"]


def test_evidence_is_tenant_scoped(env: Env) -> None:
    _as(env, env.other)
    assert env.client.get(f"/incidents/{env.incident.id}/evidence").status_code == 404
