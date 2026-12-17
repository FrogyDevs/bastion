# ruff: noqa: F811 - pytest fixtures imported from test_api are redefined as parameters
"""WP-23 API: servers, settings, audit view and the labeled-incident export."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType
from app.core.tenancy import TENANT_OPTION
from app.detect.feedback import Verdict, set_feedback
from app.evalset.export import Redactor, export_labeled
from app.evalset.loader import load_scenario
from app.evalset.replay import replay
from app.evalset.schema import Scenario
from app.models import Incident
from tests.test_api import Env, _as, _audit, env  # noqa: F401 - env is a fixture
from tests.test_evalset import SCENARIOS

ANALYST = Actor.user("00000000-0000-4000-8000-000000000001")


# --- settings ------------------------------------------------------------------------------------
def test_rule_settings_change_is_validated_and_audited(env: Env, db_session: Session) -> None:
    csrf = _as(env, env.admin)
    rules = env.client.get("/settings/rules").json()
    r01 = next(r for r in rules if r["id"] == "R01")
    assert r01["enabled"] and "attempts" in r01["fields"] and not r01["customized"]

    r = env.client.put(
        "/settings/rules/R01", json={"override": {"attempts": 40, "severity": "high"}}, headers=csrf
    )
    assert r.status_code == 200, r.text
    assert r.json()["config"]["attempts"] == 40 and r.json()["severity"] == "high"
    entry = _audit(db_session, env.incident.tenant_id, EventType.SETTINGS_CHANGED)[-1]
    assert entry.payload["key"] == "rules.R01" and entry.payload["new"]["attempts"] == 40

    bad = env.client.put(
        "/settings/rules/R01", json={"override": {"attempts": "x<script>"}}, headers=csrf
    )
    assert bad.status_code == 400 and "<script>" not in bad.text
    assert (
        env.client.put("/settings/rules/R99", json={"override": {}}, headers=csrf).status_code
        == 404
    )
    off = env.client.put(
        "/settings/rules/R01", json={"override": {"enabled": False}}, headers=csrf
    ).json()
    assert off["enabled"] is False and off["config"]["attempts"] == off["defaults"]["attempts"]
    reset = env.client.put("/settings/rules/R01", json={"override": {}}, headers=csrf).json()
    assert reset["enabled"] and not reset["customized"]


def test_protected_retention_and_notifications(env: Env, db_session: Session) -> None:
    csrf = _as(env, env.admin)
    tid = env.incident.tenant_id
    p = env.client.put(
        "/settings/protected-accounts", json={"accounts": ["backup", "root"]}, headers=csrf
    ).json()
    assert p == {"always": ["root", "bastion"], "accounts": ["backup"]}
    assert (
        env.client.put(
            "/settings/protected-accounts", json={"accounts": ["bad name"]}, headers=csrf
        ).status_code
        == 400
    )

    r = env.client.put("/settings/retention", json={"days": 30}, headers=csrf)
    assert r.json()["days"] == 30
    assert env.client.put("/settings/retention", json={"days": 0}, headers=csrf).status_code == 400

    n = env.client.put(
        "/settings/notifications",
        json={"recipients": ["it@firm.example", "IT@firm.example"], "min_severity": "medium"},
        headers=csrf,
    ).json()
    assert n["recipients"] == ["it@firm.example"] and n["min_severity"] == "medium"
    for bad in (["not an address"], ["a@b.example\nBcc: x@y.example"]):
        r = env.client.put("/settings/notifications", json={"recipients": bad}, headers=csrf)
        assert r.status_code == 400 and "Bcc" not in r.text

    keys = {e.payload["key"] for e in _audit(db_session, tid, EventType.SETTINGS_CHANGED)}
    assert {"protected_accounts", "retention_days", "notifications"} <= keys


def test_viewers_read_settings_but_cannot_change_them(env: Env) -> None:
    csrf = _as(env, env.viewer)
    for path in (
        "/settings/rules",
        "/settings/protected-accounts",
        "/settings/retention",
        "/settings/notifications",
        "/settings/response/install",
        "/servers",
    ):
        assert env.client.get(path).status_code == 200, path
    writes = [
        ("put", "/settings/rules/R01", {"override": {"enabled": False}}),
        ("put", "/settings/retention", {"days": 5}),
        ("put", "/settings/notifications", {"recipients": []}),
        ("post", "/settings/response/executor-key", {"rotate": True}),
        ("post", "/servers", {"name": "x1"}),
    ]
    for method, path, body in writes:
        assert getattr(env.client, method)(path, json=body, headers=csrf).status_code == 403
    assert env.client.get("/audit").status_code == 403
    assert env.client.get("/eval/export").status_code == 403


def test_install_steps_show_the_public_key_only(env: Env) -> None:
    csrf = _as(env, env.admin)
    first = env.client.get("/settings/response/install").json()
    assert first["executor_key"]["public_key"].startswith("ssh-ed25519 ")
    assert "--allow 192.0.2.0/28" in first["command"] and "PRIVATE" not in json.dumps(first)
    rotated = env.client.post(
        "/settings/response/executor-key", json={"rotate": True}, headers=csrf
    ).json()
    assert rotated["executor_key"]["fingerprint"] != first["executor_key"]["fingerprint"]


# --- servers -------------------------------------------------------------------------------------
def test_server_lifecycle_over_http(env: Env, db_session: Session) -> None:
    csrf = _as(env, env.admin)
    created = env.client.post("/servers", json={"name": "db1"}, headers=csrf)
    assert created.status_code == 201 and created.json()["status"] == "pending"
    sid = created.json()["id"]
    assert env.client.post("/servers", json={"name": "db1"}, headers=csrf).status_code == 400

    test = env.client.post(f"/servers/{sid}/test", headers=csrf).json()
    assert test["result"] == "fail" and test["checks"][0]["id"] == "enrolled"

    offer = env.client.post(f"/servers/{sid}/enroll", json={}, headers=csrf).json()
    assert "sudo sh" in offer["command"] and offer["with_auditd"].endswith("--with-auditd")
    assert _audit(db_session, env.incident.tenant_id, EventType.SERVER_ENROLLMENT_ISSUED)

    ctx = env.client.put(
        f"/servers/{sid}/context",
        json={"role": "db", "criticality": "high", "maintenance_windows": ["sat 02:00-04:00"]},
        headers=csrf,
    )
    assert ctx.status_code == 200, ctx.text
    assert ctx.json()["role"] == "db" and ctx.json()["maintenance_windows"] == ["sat 02:00-04:00"]
    bad = env.client.put(f"/servers/{sid}/context", json={"criticality": "<b>x</b>"}, headers=csrf)
    assert bad.status_code == 400 and "<b>" not in bad.text

    gone = env.client.post(
        f"/servers/{sid}/revoke", json={"reason": "decommissioned"}, headers=csrf
    ).json()
    assert gone["status"] == "revoked"
    assert env.client.post(f"/servers/{sid}/enroll", json={}, headers=csrf).status_code == 409
    assert _audit(db_session, env.incident.tenant_id, EventType.SERVER_REVOKED)


def test_active_server_test_reports_each_check(env: Env) -> None:
    _as(env, env.admin)
    web = next(s for s in env.client.get("/servers").json() if s["name"] == "web1")
    assert web["ssh_host_key"] and "ssh-ed25519" not in web["ssh_host_key"]  # fingerprint only
    out = env.client.post(f"/servers/{web['id']}/test", headers={"X-CSRF-Token": "x"})
    assert out.status_code == 403  # writes need the real CSRF token, even read-only ones


def test_other_tenants_servers_are_invisible(env: Env) -> None:
    _as(env, env.admin)
    web = next(s for s in env.client.get("/servers").json() if s["name"] == "web1")
    csrf_b = _as(env, env.other)
    assert all(s["name"] != "web1" for s in env.client.get("/servers").json())
    for path in ("test", "revoke"):
        body = {"reason": "x"} if path == "revoke" else None
        r = env.client.post(f"/servers/{web['id']}/{path}", json=body, headers=csrf_b)
        assert r.status_code == 404


# --- audit view ----------------------------------------------------------------------------------
def test_audit_filters_and_chain_check(env: Env, db_session: Session) -> None:
    csrf = _as(env, env.admin)
    v = env.client.post("/audit/verify", headers=csrf).json()
    assert v["ok"] is True and v["entries"] > 5 and v["broken_at_seq"] is None
    assert _audit(db_session, env.incident.tenant_id, EventType.AUDIT_CHAIN_VERIFIED)
    me = env.client.get("/auth/me").json()["user"]["id"]
    mine = env.client.get("/audit", params={"actor": me, "limit": 200}).json()["items"]
    assert mine and all(e["actor_id"] == me for e in mine)
    future = (env.clock[0] + timedelta(days=1)).isoformat()
    assert env.client.get("/audit", params={"since": future}).json()["total"] == 0


# --- feedback and export -------------------------------------------------------------------------
def test_feedback_keeps_the_analysts_labels(env: Env, db_session: Session) -> None:
    csrf = _as(env, env.admin)
    url = f"/incidents/{env.incident.id}/feedback"
    r = env.client.post(
        url,
        json={
            "verdict": "true_positive",
            "severity": "critical",
            "playbook": "account_takeover",
            "note": "confirmed",
        },
        headers=csrf,
    )
    assert r.json()["feedback"]["playbook"] == "account_takeover"
    assert (
        env.client.post(
            url, json={"verdict": "true_positive", "playbook": "rm -rf"}, headers=csrf
        ).status_code
        == 400
    )
    export = env.client.get("/eval/export")
    assert export.status_code == 200 and "attachment" in export.headers["content-disposition"]
    # The fixture incident has no raw lines behind it: it is listed as skipped, not dropped.
    body = export.json()
    assert body["scenarios"] == [] and body["skipped"][0]["incident_id"] == str(env.incident.id)
    assert _audit(db_session, env.incident.tenant_id, EventType.EVAL_EXPORTED)


REAL_IP = "81.2.69.160"
REAL_USER = "anna.mueller"
REAL_HOST = "webprod.firma.ch"


def _realistic(sid: str) -> Scenario:
    """An eval scenario dressed up with customer-like names, to test the redaction."""
    raw = load_scenario(SCENARIOS / f"{sid}.json").model_dump(mode="json")
    text = (
        json.dumps(raw)
        .replace("203.0.113.66", REAL_IP)
        .replace("alice", REAL_USER)
        .replace("srv-web-1", REAL_HOST)
    )
    return Scenario.model_validate(json.loads(text))


def _feedback_all(session: Session, tenant_id: Any, verdict: Verdict) -> list[Incident]:
    incidents = list(
        session.scalars(
            select(Incident).where(Incident.tenant_id == tenant_id),
            execution_options={TENANT_OPTION: tenant_id},
        )
    )
    for i in incidents:
        set_feedback(
            session,
            tenant_id,
            i.id,
            verdict,
            actor=ANALYST,
            note=f"{REAL_USER} confirmed",
            playbook="account_takeover",
            now=i.last_seen,
        )
    return incidents


def test_export_is_redacted_valid_and_replays_the_same(db_session: Session) -> None:
    original = _realistic("atk-028-full-account-takeover")
    first = replay(db_session, original, slug_prefix="exp")
    assert first.incidents
    _feedback_all(db_session, first.tenant_id, Verdict.TRUE_POSITIVE)

    result = export_labeled(db_session, first.tenant_id, actor=ANALYST)
    assert result.scenarios and not result.skipped
    dumped = json.dumps(result.scenarios)
    for secret in (REAL_IP, REAL_USER, REAL_HOST, "firma.ch"):
        assert secret not in dumped
    exported = [Scenario.model_validate(s) for s in result.scenarios]  # validates
    s = exported[0]
    assert (
        s.source == "pilot"
        and s.labels.verdict == "malicious"
        and s.id.startswith("atk-001-pilot-")
    )
    assert s.labels.playbook == "account_takeover" and s.labels.labeled_by.startswith("analyst:")
    assert "user-" in s.labels.notes

    again = replay(db_session, s, slug_prefix="exp2")
    assert set(s.labels.expected_rules) <= again.rules  # same detections on redacted lines


def test_false_positive_exports_as_benign(db_session: Session) -> None:
    run = replay(db_session, _realistic("ben-001-admin-mistypes-password"), slug_prefix="fp")
    if not run.alerts:  # this benign scenario is quiet: label a noisy one instead
        run = replay(db_session, _realistic("atk-001-ssh-password-spray"), slug_prefix="fp")
    _feedback_all(db_session, run.tenant_id, Verdict.FALSE_POSITIVE)
    out = export_labeled(db_session, run.tenant_id, actor=ANALYST).scenarios
    assert out and all(Scenario.model_validate(x).labels.verdict == "benign" for x in out)
    assert all(x["id"].startswith("ben-") and x["labels"]["exercises"] for x in out)


def test_redactor_is_consistent_and_keeps_system_accounts() -> None:
    r = Redactor()
    r.user("root")
    r.user("jdoe")
    r.server("db-main")
    line = (
        "Accepted publickey for jdoe from 81.2.69.160 port 22 ssh2: ED25519 "
        "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd on db-main mail jdoe@corp.example "
        "root 10.1.2.3 81.2.69.160 2a02:1210::42"
    )
    out = r.text(line)
    assert "jdoe" not in out and "81.2.69.160" not in out and "corp.example" not in out
    assert "db-main" not in out and "AbCdEf" not in out and "2a02:1210" not in out
    assert out.count("203.0.113.1") == 2 and "user-1" in out and "root" in out
    assert "10.99." in out and "srv-1" in out
