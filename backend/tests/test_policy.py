"""WP-18: action catalog, playbook planner and the policy engine."""

import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import Actor
from app.core.repositories import SettingRepository
from app.core.tenancy import TENANT_OPTION
from app.detect.incidents import group_alerts
from app.enrich.context import set_protected_accounts, set_server_context
from app.evalset.loader import load_dataset
from app.evalset.replay import replay
from app.models import AuditEntry, Incident, IncidentStatus, Server
from app.respond.actions import ACTIONS, Risk, validate_params
from app.respond.plan import PlaybookPlanner, ProposedAction
from app.respond.playbooks import PLAYBOOKS
from app.respond.policy import AllowedAction, PolicyBypassError, PolicyEngine
from app.respond.proposals import Proposal
from app.respond.settings import (
    RESPONSE_SETTING,
    ResponseSettings,
    response_settings,
    set_response_settings,
)
from app.respond.targets import collect
from tests.conftest import TwoTenants
from tests.pki import REPO_ROOT
from tests.test_enrich import _alert
from tests.test_storage import _active_server

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)
ADMIN = Actor.user("admin@example.test")
ATTACKER = "203.0.113.66"
FP = "SHA256:" + "A" * 43


# --- catalog ---------------------------------------------------------------------------------
def test_catalog_entries_are_complete() -> None:
    for spec in ACTIONS.values():
        sudo = f"/usr/bin/sudo -n /usr/local/lib/bastion/bastion-action --root {spec.id}"
        assert spec.privilege and spec.privilege[0].startswith(sudo), spec.id
        assert all(c.startswith(("/", "(")) for c in spec.privilege), spec.id
        assert spec.undo or spec.irreversible or spec.undo_of, f"{spec.id} has no way back"
        if spec.undo:
            back = ACTIONS[spec.undo]
            assert (
                back.undo_of == spec.id
                and back.params is spec.params
                and back.target == spec.target
            )
    assert (
        ACTIONS["kill_sessions"].needs_confirmation and ACTIONS["isolate_server"].needs_confirmation
    )
    assert ACTIONS["isolate_server"].risk is Risk.HIGH
    assert not ACTIONS["block_ip"].needs_confirmation
    for pb in PLAYBOOKS.values():
        assert all(step in ACTIONS and not ACTIONS[step].undo_of for step in pb.steps), pb.id


@pytest.mark.parametrize(
    ("action", "params"),
    [
        ("lock_user", {"user": "root; rm -rf /"}),
        ("lock_user", {"user": "-oProxyCommand=x"}),
        ("lock_user", {"user": "Alice"}),
        ("lock_user", {"user": "a" * 40}),
        ("lock_user", {"user": "alice", "extra": 1}),
        ("block_ip", {"ip": "203.0.113.1; nft flush ruleset"}),
        ("block_ip", {"ip": "203.0.113.0/24"}),
        ("disable_unit", {"unit": "../../etc/passwd.service"}),
        ("disable_unit", {"unit": "-x.service"}),
        ("disable_unit", {"unit": "evil.socket"}),
        ("disable_cron", {"file": "/etc/passwd"}),
        ("disable_cron", {"file": "/etc/cron.d/../shadow"}),
        ("disable_cron", {"file": "/var/spool/cron/crontabs/../../x"}),
        ("remove_ssh_key", {"user": "alice", "fingerprint": "MD5:aa:bb"}),
        ("isolate_server", {"nets": "0.0.0.0/0"}),
        ("rm_rf", {}),
    ],
)
def test_parameters_reject_anything_unexpected(action: str, params: dict[str, Any]) -> None:
    validated, reason = validate_params(action, params)
    assert validated is None and reason


def test_parameters_accept_real_values() -> None:
    for action, params in (
        ("lock_user", {"user": "deploy"}),
        ("lock_user", {"user": "host$"}),
        ("block_ip", {"ip": "2001:db8::1"}),
        ("disable_unit", {"unit": "evil@1.service"}),
        ("disable_cron", {"file": "/var/spool/cron/crontabs/www-data"}),
        ("disable_cron", {"file": "/etc/cron.d/backdoor"}),
        ("remove_ssh_key", {"user": "deploy", "fingerprint": FP}),
    ):
        assert validate_params(action, params)[0] is not None, (action, params)


# --- fixtures --------------------------------------------------------------------------------
def _incident(session: Session, server: Server, *alerts: tuple[str, dict[str, Any]]) -> Incident:
    for i, (rule, entities) in enumerate(alerts):
        _alert(session, server, rule, NOW + timedelta(minutes=i), **entities)
    group_alerts(session, NOW + timedelta(hours=1))
    return session.scalars(
        select(Incident).order_by(Incident.first_seen.desc()),
        execution_options={TENANT_OPTION: server.tenant_id},
    ).first()  # type: ignore[return-value]


def _enable(session: Session, tenant_id: uuid.UUID, **extra: Any) -> None:
    set_response_settings(
        session,
        tenant_id,
        {"enabled": True, "dry_run": False, "soc_networks": ["192.0.2.0/28"], **extra},
        actor=ADMIN,
    )


def _pa(action: str, server: Server, **params: Any) -> ProposedAction:
    return ProposedAction(action=action, params=params, server_id=server.id)


@pytest.fixture
def takeover(db_session: Session, tenants: TwoTenants) -> tuple[Server, Incident]:
    web = _active_server(db_session, tenants.a.id)
    inc = _incident(
        db_session,
        web,
        ("R01", {"src_ip": ATTACKER, "user": "admin"}),
        ("R02", {"src_ip": ATTACKER, "user": "deploy"}),
        ("R07", {"user": "deploy", "key_fingerprint": FP, "signal": "fingerprint"}),
        ("R05", {"user": "root"}),
    )
    return web, inc


# --- planner ---------------------------------------------------------------------------------
def test_planner_uses_only_targets_from_voting_alerts(
    db_session: Session, takeover: tuple[Server, Incident]
) -> None:
    web, inc = takeover
    engine = PolicyEngine(db_session, web.tenant_id)
    plan = PlaybookPlanner().plan(Proposal("account_takeover", "", ("R02",)), engine.targets(inc))
    assert [(p.action, p.params) for p in plan] == [
        ("block_ip", {"ip": ATTACKER}),
        ("lock_user", {"user": "deploy"}),
        ("kill_sessions", {"user": "deploy"}),
    ]
    # R01's "user" was only tried, so it never becomes a lock target.
    assert ("user", web.id, ("admin",)) not in {
        (t.kind, t.server_id, t.value) for t in engine.targets(inc)
    }


def test_planner_skips_steps_without_a_target(db_session: Session, tenants: TwoTenants) -> None:
    web = _active_server(db_session, tenants.a.id)
    inc = _incident(db_session, web, ("R09", {"kind": "cron_file", "file": "/etc/cron.d/x;id"}))
    plan = PlaybookPlanner().plan(
        Proposal("remove_persistence", "", ("R09",)),
        PolicyEngine(db_session, web.tenant_id).targets(inc),
    )
    assert plan == []  # the file name is not a valid cron path, so nothing is proposed


def test_targets_from_persistence_alerts() -> None:
    sid = uuid.uuid4()
    t = collect(
        [
            ("R09", {"kind": "crontab_replace", "user": "www-data"}, sid, 1),
            ("R09", {"kind": "systemd_file", "file": "/etc/systemd/system/evil.service"}, sid, 2),
            ("R09", {"kind": "new_unit", "unit": "miner.service"}, sid, 3),
        ]
    )
    got = {(x.kind, x.value) for x in t}
    assert ("cron_file", ("/var/spool/cron/crontabs/www-data",)) in got
    assert ("unit", ("evil.service",)) in got and ("unit", ("miner.service",)) in got


# --- policy ----------------------------------------------------------------------------------
def test_response_is_off_by_default(db_session: Session, takeover: tuple[Server, Incident]) -> None:
    web, inc = takeover
    assert response_settings(db_session, web.tenant_id) == ResponseSettings()
    d = PolicyEngine(db_session, web.tenant_id).check(
        inc, _pa("block_ip", web, ip=ATTACKER), phase="propose"
    )
    assert not d.allowed and d.reason == "denied: response is switched off for this tenant"


def test_allowed_when_enabled(db_session: Session, takeover: tuple[Server, Incident]) -> None:
    web, inc = takeover
    _enable(db_session, web.tenant_id)
    engine = PolicyEngine(db_session, web.tenant_id)
    d, grant = engine.authorize(inc, _pa("block_ip", web, ip=ATTACKER), actor=ADMIN)
    assert d.allowed and d.reason == "allowed" and grant is not None
    assert grant.action == "block_ip" and grant.params == {"ip": ATTACKER} and not grant.dry_run


@pytest.mark.parametrize("user", ["root", "bastion", "backup-admin"])
@pytest.mark.parametrize("action", ["lock_user", "kill_sessions", "remove_ssh_key"])
def test_protected_accounts_are_always_denied(
    db_session: Session, tenants: TwoTenants, user: str, action: str
) -> None:
    web = _active_server(db_session, tenants.a.id)
    set_protected_accounts(db_session, web.tenant_id, add=["backup-admin"], actor=ADMIN)
    inc = _incident(
        db_session,
        web,
        ("R02", {"src_ip": ATTACKER, "user": user}),
        ("R07", {"user": user, "key_fingerprint": FP, "signal": "fingerprint"}),
    )
    _enable(db_session, web.tenant_id)
    params: dict[str, Any] = {"user": user} | (
        {"fingerprint": FP} if action == "remove_ssh_key" else {}
    )
    engine = PolicyEngine(db_session, web.tenant_id)
    for phase in ("propose", "execute"):
        d = engine.check(inc, ProposedAction(action, params, web.id), phase=phase, confirmed=True)  # type: ignore[arg-type]
        assert not d.allowed and d.failed[0].code == "protected_account", (phase, d)
    assert (
        engine.authorize(inc, ProposedAction(action, params, web.id), actor=ADMIN, confirmed=True)[
            1
        ]
        is None
    )


def test_actions_outside_the_incident_are_denied(
    db_session: Session, tenants: TwoTenants, takeover: tuple[Server, Incident]
) -> None:
    web, inc = takeover
    _enable(db_session, web.tenant_id)
    other = _active_server(db_session, web.tenant_id, name="db1")
    foreign = _active_server(db_session, tenants.b.id, name="web1")
    engine = PolicyEngine(db_session, web.tenant_id)
    cases = {
        "another user": (_pa("lock_user", web, user="alice"), "target_not_in_incident"),
        "another address": (_pa("block_ip", web, ip="198.51.100.9"), "target_not_in_incident"),
        "right ip, wrong server": (_pa("block_ip", other, ip=ATTACKER), "server_not_in_incident"),
        "other tenant's server": (_pa("block_ip", foreign, ip=ATTACKER), "server_not_in_incident"),
        "made-up server": (
            ProposedAction("isolate_server", {}, uuid.uuid4()),
            "server_not_in_incident",
        ),
        "other key": (
            _pa("remove_ssh_key", web, user="deploy", fingerprint="SHA256:" + "B" * 43),
            "target_not_in_incident",
        ),
        "unknown action": (_pa("reboot", web), "unknown_action"),
        "bad params": (_pa("lock_user", web, user="deploy; id"), "invalid_params"),
    }
    for label, (pa, code) in cases.items():
        d = engine.check(inc, pa, phase="execute", confirmed=True)
        assert not d.allowed and d.failed[0].code == code, (label, d)


def test_protected_addresses(db_session: Session, tenants: TwoTenants) -> None:
    web = _active_server(db_session, tenants.a.id)
    set_server_context(
        db_session, web.tenant_id, web.id, {"admin_networks": ["198.51.100.0/24"]}, actor=ADMIN
    )
    ips = ["127.0.0.1", "198.51.100.7", "192.0.2.5", "203.0.113.200", "::1", ATTACKER]
    inc = _incident(db_session, web, *[("R01", {"src_ip": ip}) for ip in ips])
    _enable(db_session, web.tenant_id, protected_networks=["203.0.113.192/26"])
    engine = PolicyEngine(db_session, web.tenant_id)
    for ip in ips:
        d = engine.check(inc, _pa("block_ip", web, ip=ip), phase="execute")
        assert d.allowed == (ip == ATTACKER), (ip, d.reason)
        if ip != ATTACKER:
            assert d.failed[0].code == "protected_address"
    # Unblocking a protected address is fine: it can only make things more open.
    assert engine.check(inc, _pa("unblock_ip", web, ip="192.0.2.5"), phase="execute").allowed


def test_confirmation_and_isolation_preconditions(
    db_session: Session, takeover: tuple[Server, Incident]
) -> None:
    web, inc = takeover
    _enable(db_session, web.tenant_id, soc_networks=[])
    engine = PolicyEngine(db_session, web.tenant_id)
    kill = _pa("kill_sessions", web, user="deploy")
    assert engine.check(inc, kill, phase="propose").allowed  # shown as allowed-after-confirmation
    assert engine.check(inc, kill, phase="execute").failed[0].code == "confirmation_required"
    assert engine.check(inc, kill, phase="execute", confirmed=True).allowed
    iso = engine.check(inc, _pa("isolate_server", web), phase="execute", confirmed=True)
    assert iso.failed[0].code == "isolation_unsafe"


def test_closed_incidents_allow_only_undo(
    db_session: Session, takeover: tuple[Server, Incident]
) -> None:
    web, inc = takeover
    _enable(db_session, web.tenant_id)
    inc.status = IncidentStatus.RESOLVED
    engine = PolicyEngine(db_session, web.tenant_id)
    assert (
        engine.check(inc, _pa("block_ip", web, ip=ATTACKER), phase="execute").failed[0].code
        == "incident_closed"
    )
    assert engine.check(inc, _pa("unblock_ip", web, ip=ATTACKER), phase="execute").allowed


def test_rate_limits_hold(db_session: Session, tenants: TwoTenants) -> None:
    web = _active_server(db_session, tenants.a.id)
    ips = [f"203.0.113.{i}" for i in range(10, 16)]
    inc = _incident(db_session, web, *[("R01", {"src_ip": ip}) for ip in ips])
    _enable(db_session, web.tenant_id, rate_limits={"per_hour": 3})
    engine = PolicyEngine(db_session, web.tenant_id)
    results = [engine.authorize(inc, _pa("block_ip", web, ip=ip), actor=ADMIN)[0] for ip in ips[:4]]
    assert [d.allowed for d in results] == [True, True, True, False]
    assert results[3].failed[0].code == "rate_limited"
    # Denied and dry-run decisions don't use up the budget; propose-phase never does.
    assert engine.check(inc, _pa("block_ip", web, ip=ips[5]), phase="propose").allowed


def test_rate_limit_per_server_and_dry_run(db_session: Session, tenants: TwoTenants) -> None:
    web = _active_server(db_session, tenants.a.id)
    ips = [f"203.0.113.{i}" for i in range(20, 24)]
    inc = _incident(db_session, web, *[("R01", {"src_ip": ip}) for ip in ips])
    _enable(db_session, web.tenant_id, dry_run=True, rate_limits={"per_server_per_hour": 1})
    engine = PolicyEngine(db_session, web.tenant_id)
    dry = [engine.authorize(inc, _pa("block_ip", web, ip=ip), actor=ADMIN) for ip in ips[:3]]
    assert all(d.allowed and g and g.dry_run for d, g in dry)  # dry runs touch nothing: not limited
    set_response_settings(db_session, web.tenant_id, {"dry_run": False}, actor=ADMIN)
    engine = PolicyEngine(db_session, web.tenant_id)
    assert engine.authorize(inc, _pa("block_ip", web, ip=ips[0]), actor=ADMIN)[0].allowed
    d = engine.authorize(inc, _pa("block_ip", web, ip=ips[1]), actor=ADMIN)[0]
    assert d.failed[0].code == "rate_limited" and "per server" in d.reason


def test_undo_is_never_rate_limited_and_uses_no_budget(
    db_session: Session, tenants: TwoTenants
) -> None:
    """Restoring access must not be blocked by a limit meant to stop runaway containment."""
    web = _active_server(db_session, tenants.a.id)
    ips = [f"203.0.113.{i}" for i in range(30, 34)]
    inc = _incident(db_session, web, *[("R01", {"src_ip": ip}) for ip in ips])
    _enable(db_session, web.tenant_id, rate_limits={"per_hour": 2, "per_server_per_hour": 2})
    engine = PolicyEngine(db_session, web.tenant_id)
    for ip in ips[:2]:
        assert engine.authorize(inc, _pa("block_ip", web, ip=ip), actor=ADMIN)[0].allowed
    blocked = engine.authorize(inc, _pa("block_ip", web, ip=ips[2]), actor=ADMIN)[0]
    assert blocked.failed[0].code == "rate_limited"
    for _ in range(3):  # budget used up, undos still pass
        d, grant = engine.authorize(inc, _pa("unblock_ip", web, ip=ips[0]), actor=ADMIN)
        assert d.allowed and grant is not None
    # ... and they used no budget: only the two blocks count, not the three undos.
    assert engine._executed_last_hour() == 2
    assert engine._executed_last_hour(server=str(web.id)) == 2
    # Every other check still applies to undos.
    set_response_settings(db_session, web.tenant_id, {"enabled": False}, actor=ADMIN)
    d = PolicyEngine(db_session, web.tenant_id).authorize(
        inc, _pa("unblock_ip", web, ip=ips[0]), actor=ADMIN
    )[0]
    assert not d.allowed and d.failed[0].code == "response_disabled"


def test_every_decision_is_audited_and_deterministic(
    db_session: Session, takeover: tuple[Server, Incident]
) -> None:
    web, inc = takeover
    engine = PolicyEngine(db_session, web.tenant_id)
    pa = _pa("lock_user", web, user="root")
    first = engine.evaluate(inc, pa, phase="propose", actor=ADMIN)
    second = engine.evaluate(inc, pa, phase="propose", actor=ADMIN)
    assert first == second and first.reason == "denied: the account is protected (root)"
    rows = db_session.scalars(
        select(AuditEntry.payload).where(AuditEntry.event_type == "policy.decision"),
        execution_options={TENANT_OPTION: web.tenant_id},
    ).all()
    assert len(rows) == 2 and rows[0]["codes"] == ["protected_account", "response_disabled"]
    assert rows[0]["reason"] == first.reason and rows[0]["action"] == "lock_user"


def test_allowed_action_cannot_be_forged(
    db_session: Session, takeover: tuple[Server, Incident]
) -> None:
    web, inc = takeover
    _enable(db_session, web.tenant_id)
    d, grant = PolicyEngine(db_session, web.tenant_id).authorize(
        inc, _pa("block_ip", web, ip=ATTACKER), actor=ADMIN
    )
    assert grant is not None
    with pytest.raises(PolicyBypassError):
        AllowedAction(
            object(),
            tenant_id=web.tenant_id,
            incident_id=inc.id,
            proposed=_pa("isolate_server", web),
            decision=d,
            audit_seq=1,
        )


def test_only_the_policy_engine_builds_allowed_actions() -> None:
    app = REPO_ROOT / "backend" / "app"
    users = [
        p for p in app.rglob("*.py") if re.search(r"\bAllowedAction\(|\b_GRANT\b", p.read_text())
    ]
    assert users == [app / "respond" / "policy.py"]


def test_policy_is_tenant_isolated(
    db_session: Session, tenants: TwoTenants, takeover: tuple[Server, Incident]
) -> None:
    web, inc = takeover
    _enable(db_session, tenants.b.id)
    other = PolicyEngine(db_session, tenants.b.id)  # tenant B evaluating tenant A's incident
    assert other.targets(inc) == []
    d = other.check(inc, _pa("block_ip", web, ip=ATTACKER), phase="execute")
    assert not d.allowed and d.failed[0].code == "server_not_in_incident"


# --- settings --------------------------------------------------------------------------------
def test_settings_validate_audit_and_fail_closed(db_session: Session, tenants: TwoTenants) -> None:
    tid = tenants.a.id
    with pytest.raises(ValueError):
        set_response_settings(db_session, tid, {"protected_networks": ["not-a-net"]}, actor=ADMIN)
    with pytest.raises(ValueError):
        set_response_settings(db_session, tid, {"rate_limits": {"per_hour": -1}}, actor=ADMIN)
    s = set_response_settings(db_session, tid, {"enabled": True}, actor=ADMIN)
    assert s.enabled and s.dry_run  # switching on keeps dry-run until it is turned off too
    changes = db_session.scalars(
        select(AuditEntry.payload).where(AuditEntry.event_type == "settings.changed"),
        execution_options={TENANT_OPTION: tid},
    ).all()
    assert changes[-1]["key"] == RESPONSE_SETTING and changes[-1]["new"]["enabled"] is True
    SettingRepository(db_session, tid).set_value(RESPONSE_SETTING, {"enabled": True, "bogus": 1})
    assert response_settings(db_session, tid) == ResponseSettings()  # broken -> off


# --- pipeline --------------------------------------------------------------------------------
def test_triage_stores_proposals_with_decisions(db_session: Session) -> None:
    dataset = load_dataset(REPO_ROOT / "eval" / "scenarios")
    scenario = next(
        s
        for s in dataset.scenarios
        if s.labels.incidents and s.labels.incidents[0].playbook == "account_takeover"
    )
    result = replay(db_session, scenario)
    inc = db_session.scalars(
        select(Incident), execution_options={TENANT_OPTION: result.tenant_id}
    ).first()
    assert inc is not None and inc.proposals
    actions = [p["action"] for p in inc.proposals]
    assert actions[0] == "block_ip" and "lock_user" in actions
    for p in inc.proposals:
        assert p["decision"]["phase"] == "propose" and "response_disabled" in p["decision"]["codes"]


def test_paths_exist() -> None:
    assert Path(REPO_ROOT / "backend" / "app" / "respond" / "policy.py").is_file()
