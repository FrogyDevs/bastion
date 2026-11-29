"""WP-15: offline enrichment. Lookups, graceful degradation, no network, context, pipeline."""

import gzip
import ipaddress
import json
import socket
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import cli
from app.audit import Actor, verify_chain
from app.core.config import Settings
from app.core.tenancy import TENANT_OPTION
from app.detect.base import Severity
from app.detect.incidents import group_alerts
from app.enrich import store
from app.enrich.context import (
    MaintenanceWindow,
    ServerContext,
    protected_accounts,
    set_protected_accounts,
    set_server_context,
    user_context,
)
from app.enrich.importer import EnrichImportError, ImportPlan, Source, run_import
from app.enrich.pipeline import enrich_alerts
from app.enrich.ranges import RangeTable, networks_table
from app.enrich.store import EnrichmentDB
from app.enrich.summary import merge
from app.models import Alert, AuditEntry, Event, Incident, Server
from tests.conftest import TwoTenants
from tests.test_storage import _active_server

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)
D = timedelta(days=1)
H = timedelta(hours=1)
ADMIN = Actor.user(uuid.UUID("00000000-0000-0000-0000-00000000ad01"))
TOR = "203.0.113.66"


# --- fixtures: a tiny offline data set in the documented layout ------------------------------
def write_data(root: Path) -> Path:
    geo = root / "geo"
    lists = root / "lists"
    geo.mkdir(parents=True)
    lists.mkdir()
    (geo / "country.csv").write_text(
        "198.51.100.0,198.51.100.255,DE\n"
        "203.0.113.0,203.0.113.127,NL\n"
        "203.0.113.128,203.0.113.255,BR\n"
        "2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,CH\n"
        "garbage,row\n"
        "192.0.2.0,192.0.2.255,ZZ\n",
        encoding="utf-8",
    )
    with gzip.open(geo / "asn.csv.gz", "wt", encoding="utf-8") as f:
        f.write('203.0.113.0,203.0.113.255,64500,"Example Hosting BV"\n')
        f.write("198.51.100.0,198.51.100.255,64501,Office ISP\n")
        f.write("not,an,asn,row\n")
    (lists / "tor_exit.txt").write_text(f"# exits\n{TOR}\nnot-an-ip\n", encoding="utf-8")
    (lists / "hosting.txt").write_text("203.0.113.0/25\n203.0.113.0/26\n", encoding="utf-8")
    (lists / "Bad Name.txt").write_text("1.2.3.4\n", encoding="utf-8")
    (root / "manifest.json").write_text(json.dumps({"imported_at": "x"}), encoding="utf-8")
    return root


@pytest.fixture
def data_db(tmp_path: Path) -> Iterator[EnrichmentDB]:
    db = EnrichmentDB.load(write_data(tmp_path / "enrich"))
    store.use(db)
    yield db
    store.use(None)


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_: object, **__: object) -> None:
        raise AssertionError("enrichment opened a network connection")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


# --- ranges ----------------------------------------------------------------------------------
def test_range_table_boundaries_and_families() -> None:
    t: RangeTable[str] = RangeTable()
    t.add(ipaddress.ip_address("10.0.0.0"), ipaddress.ip_address("10.0.0.255"), "a")
    t.add_network(ipaddress.ip_network("2001:db8::/32"), "v6")
    t.freeze()
    get = lambda s: t.get(ipaddress.ip_address(s))  # noqa: E731
    assert get("10.0.0.0") == get("10.0.0.255") == "a"
    assert get("9.255.255.255") is None and get("10.0.1.0") is None
    assert get("2001:db8:1234::1") == "v6" and get("2001:db9::1") is None
    with pytest.raises(ValueError):
        t.add(ipaddress.ip_address("10.0.0.9"), ipaddress.ip_address("10.0.0.1"), "bad")


def test_overlapping_list_entries_merge() -> None:
    table, rejected = networks_table(["10.0.0.0/24", "10.0.0.0/25", "10.0.0.128/25", "x"], True)
    assert rejected == 1 and len(table) == 1
    assert table.get(ipaddress.ip_address("10.0.0.200"))


# --- store -----------------------------------------------------------------------------------
def test_lookup_country_asn_lists(data_db: EnrichmentDB, no_network: None) -> None:
    info = data_db.lookup(TOR)
    assert info and not info.private
    assert (info.country, info.asn, info.as_org) == ("NL", 64500, "Example Hosting BV")
    assert info.lists == ("hosting", "tor_exit")
    other = data_db.lookup("203.0.113.200")
    assert other and other.country == "BR" and other.lists == ()
    assert data_db.lookup("2001:db8::5") is not None


def test_private_invalid_and_unknown_country(data_db: EnrichmentDB) -> None:
    priv = data_db.lookup("10.1.2.3")
    assert priv and priv.private and priv.country is None
    assert data_db.lookup("not an ip") is None and data_db.lookup("") is None
    assert data_db.lookup("1" * 100) is None


def test_bad_rows_and_list_names_are_warned_not_fatal(data_db: EnrichmentDB) -> None:
    text = " ".join(data_db.warnings)
    assert "geo country: 1 invalid rows" in text and "ASN: 1 invalid rows" in text
    assert "tor_exit: 1 invalid lines" in text and "invalid name: Bad Name.txt" in text
    assert "bad name" not in data_db.lists and set(data_db.lists) == {"hosting", "tor_exit"}


def test_missing_data_degrades_with_warnings(tmp_path: Path, no_network: None) -> None:
    db = EnrichmentDB.load(tmp_path / "nowhere")
    assert db.warnings and "missing" in db.warnings[0]
    info = db.lookup(TOR)
    assert info and info.country is None and info.asn is None and info.lists == ()
    (tmp_path / "partial").mkdir()
    db = EnrichmentDB.load(tmp_path / "partial")
    assert any("country database missing" in w for w in db.warnings)
    assert any("ASN database missing" in w for w in db.warnings)


def test_current_reloads_after_import(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, settings: Settings
) -> None:
    data = tmp_path / "data"
    monkeypatch.setenv("ENRICH_DATA_DIR", str(data))
    from app.core.config import get_settings

    get_settings.cache_clear()
    monkeypatch.setattr(store, "_current", None)
    monkeypatch.setattr(store, "_override", None)
    monkeypatch.setattr(store, "RELOAD_CHECK_S", 0.0)
    try:
        assert store.current().lookup(TOR).lists == ()  # type: ignore[union-attr]
        src = tmp_path / "tor.txt"
        src.write_text(f"{TOR}\n", encoding="utf-8")
        run_import(data, ImportPlan(lists={"tor_exit": Source(src, "test", "public domain")}))
        assert store.current().lookup(TOR).lists == ("tor_exit",)  # type: ignore[union-attr]
    finally:
        get_settings.cache_clear()


# --- importer --------------------------------------------------------------------------------
def test_import_installs_validates_and_keeps_other_files(tmp_path: Path, no_network: None) -> None:
    src = write_data(tmp_path / "src")
    data = tmp_path / "data"
    m = run_import(
        data,
        ImportPlan(
            country=Source(src / "geo" / "country.csv", "DB-IP Lite 2026-11", "CC BY 4.0"),
            asn=Source(src / "geo" / "asn.csv.gz", "DB-IP Lite 2026-11", "CC BY 4.0"),
        ),
        now=NOW,
    )
    assert m["counts"]["country_ranges"] == 5 and m["counts"]["asn_ranges"] == 2
    assert m["sources"]["geo_country"]["license"] == "CC BY 4.0"
    assert (data / "geo" / "asn.csv.gz").is_file()
    run_import(
        data,
        ImportPlan(lists={"tor_exit": Source(src / "lists" / "tor_exit.txt", "Tor", "public")}),
    )
    m2 = json.loads((data / "manifest.json").read_text(encoding="utf-8"))
    assert set(m2["sources"]) == {"geo_country", "geo_asn", "list:tor_exit"}
    assert m2["counts"]["country_ranges"] == 5  # kept from the first import
    assert not list(tmp_path.glob(".enrich-*")) and not (tmp_path / "data.previous").exists()


def test_import_rejects_bad_input_and_keeps_old_data(tmp_path: Path) -> None:
    src = write_data(tmp_path / "src")
    data = tmp_path / "data"
    run_import(data, ImportPlan(country=Source(src / "geo" / "country.csv", "DB-IP", "CC BY")))
    empty = tmp_path / "empty.csv"
    empty.write_text("junk\n", encoding="utf-8")
    with pytest.raises(EnrichImportError, match="no valid rows"):
        run_import(data, ImportPlan(country=Source(empty, "DB-IP", "CC BY")))
    with pytest.raises(EnrichImportError, match="invalid list name"):
        run_import(data, ImportPlan(lists={"../etc": Source(empty, "x", "y")}))
    with pytest.raises(EnrichImportError, match="license"):
        run_import(data, ImportPlan(country=Source(empty, "DB-IP", " ")))
    with pytest.raises(EnrichImportError, match="not a file"):
        run_import(data, ImportPlan(asn=Source(tmp_path / "missing", "x", "y")))
    assert EnrichmentDB.load(data).status()["country_ranges"] == 5  # untouched


# --- server context --------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("spec", "at", "inside"),
    [
        ("sun 02:00-04:00", datetime(2026, 11, 22, 3, 0, tzinfo=UTC), True),  # a Sunday
        ("sun 02:00-04:00", datetime(2026, 11, 22, 4, 0, tzinfo=UTC), False),
        ("sun 02:00-04:00", datetime(2026, 11, 23, 3, 0, tzinfo=UTC), False),
        ("mon-fri 22:00-23:30", datetime(2026, 11, 20, 22, 15, tzinfo=UTC), True),  # Friday
        ("mon-fri 22:00-23:30", datetime(2026, 11, 21, 22, 15, tzinfo=UTC), False),  # Saturday
        ("sat 23:00-01:00", datetime(2026, 11, 22, 0, 30, tzinfo=UTC), True),  # Sunday 00:30
        ("sat 23:00-01:00", datetime(2026, 11, 21, 0, 30, tzinfo=UTC), False),  # Sat 00:30
        ("fri-mon 00:00-06:00", datetime(2026, 11, 23, 5, 0, tzinfo=UTC), True),  # wraps
        ("mon,wed 08:00-09:00", datetime(2026, 11, 18, 8, 30, tzinfo=UTC), True),
    ],
)
def test_maintenance_windows(spec: str, at: datetime, inside: bool) -> None:
    assert MaintenanceWindow(spec=spec).contains(at) is inside


@pytest.mark.parametrize(
    "spec", ["sunday 02:00-04:00", "sun 2-4", "sun 25:00-26:00", "xyz 01:00-02:00", ""]
)
def test_maintenance_window_rejects(spec: str) -> None:
    with pytest.raises(ValidationError):
        MaintenanceWindow(spec=spec)


def test_server_context_validation() -> None:
    for bad in (
        {"role": "printer"},
        {"criticality": "extreme"},
        {"admin_networks": ["x"]},
        {"unknown": 1},
    ):
        with pytest.raises(ValidationError):
            ServerContext.model_validate(bad)


# --- database: context, pipeline, isolation --------------------------------------------------
def _event(session: Session, server: Server, type_: str, at: datetime, **cols: Any) -> None:
    session.add(
        Event(
            tenant_id=server.tenant_id,
            server_id=server.id,
            event_key=uuid.uuid4().hex,
            schema_version=1,
            time=at,
            received_at=at,
            source="test",
            category="test",
            type=type_,
            outcome=cols.pop("outcome", "success"),
            details={},
            raw_refs=[],
            **cols,
        )
    )


def _alert(session: Session, server: Server, rule: str, at: datetime, **entities: Any) -> Alert:
    a = Alert(
        tenant_id=server.tenant_id,
        rule_id=rule,
        rule_version=1,
        dedup_key=uuid.uuid4().hex,
        severity=Severity.MEDIUM,
        title=f"{rule} alert",
        server_id=server.id,
        first_seen=at,
        last_seen=at,
        event_count=1,
        evidence_event_ids=[],
        entities={"servers": [str(server.id)], **entities},
    )
    session.add(a)
    session.flush()
    return a


def test_user_context_from_events(db_session: Session, tenants: TwoTenants) -> None:
    web = _active_server(db_session, tenants.a.id)
    other = _active_server(db_session, tenants.b.id)
    for i in range(3):
        _event(
            db_session,
            web,
            "ssh_login",
            NOW - (i + 1) * D,
            actor_user="alice",
            src_ip="198.51.100.20",
            src_country="DE",
        )
    _event(db_session, web, "sudo_command", NOW - D, actor_user="alice")
    _event(
        db_session, web, "group_member_added", NOW - 2 * D, target_user="bob", target_group="sudo"
    )
    _event(db_session, web, "group_member_removed", NOW - D, target_user="bob", target_group="sudo")
    _event(db_session, web, "ssh_login", NOW + H, actor_user="alice", src_ip=TOR)  # after
    _event(db_session, other, "ssh_login", NOW - D, actor_user="alice", src_ip="192.0.2.9")
    db_session.flush()

    alice = user_context(db_session, tenants.a.id, "alice", NOW + 2 * H, before=NOW)
    assert alice.admin and alice.sudo_commands_30d == 1 and alice.logins_30d == 3
    assert alice.usual_src_ips == ("198.51.100.20",) and alice.usual_countries == ("DE",)
    assert not alice.protected
    bob = user_context(db_session, tenants.a.id, "bob", NOW)
    assert not bob.admin  # removed again
    assert user_context(db_session, tenants.a.id, "root", NOW).protected
    # Tenant B's alice is a different person.
    assert user_context(db_session, tenants.b.id, "alice", NOW).usual_src_ips == ("192.0.2.9",)


def test_enrich_alerts_and_incident_merge(
    db_session: Session, tenants: TwoTenants, data_db: EnrichmentDB, no_network: None
) -> None:
    web = _active_server(db_session, tenants.a.id)
    set_server_context(
        db_session,
        tenants.a.id,
        web.id,
        {"role": "web", "criticality": "critical", "maintenance_windows": ["fri 11:00-13:00"]},
        actor=ADMIN,
    )
    set_protected_accounts(db_session, tenants.a.id, add=["breakglass"], actor=ADMIN)
    a1 = _alert(db_session, web, "R01", NOW, src_ip=TOR)
    a2 = _alert(
        db_session, web, "R02", NOW + 60 * timedelta(seconds=1), src_ip=TOR, user="breakglass"
    )
    b_server = _active_server(db_session, tenants.b.id)
    b1 = _alert(db_session, b_server, "R01", NOW, src_ip="10.0.0.1")

    stats = enrich_alerts(db_session, NOW + H)
    assert stats.alerts == 3 and stats.tenants == 2
    db_session.refresh(a1)
    e = a1.enrichment
    assert e["ips"][TOR]["country"] == "NL" and e["ips"][TOR]["lists"] == ["hosting", "tor_exit"]
    srv = e["servers"][str(web.id)]
    assert srv["role"] == "web" and srv["in_maintenance"] is True  # NOW is a Friday 12:00
    assert e["flags"] == ["critical_server", "hosting", "in_maintenance_window", "tor_exit"]
    assert e["source"]["geo"] is True and a1.enriched_at == NOW + H
    db_session.refresh(a2)
    assert a2.enrichment["users"]["breakglass"]["protected"] is True
    assert "protected_account" in a2.enrichment["flags"]
    db_session.refresh(b1)
    assert b1.enrichment["ips"]["10.0.0.1"]["private"] is True
    assert str(web.id) not in json.dumps(b1.enrichment)  # nothing from tenant A

    assert enrich_alerts(db_session, NOW + 2 * H).alerts == 0  # once
    group_alerts(db_session, NOW + H)
    [inc] = db_session.scalars(select(Incident), execution_options={TENANT_OPTION: tenants.a.id})
    assert set(inc.enrichment["users"]) == {"breakglass"} and TOR in inc.enrichment["ips"]
    assert "protected_account" in inc.enrichment["flags"]


def test_grown_alert_is_enriched_again(
    db_session: Session, tenants: TwoTenants, data_db: EnrichmentDB
) -> None:
    from app.detect.engine import store_alerts
    from app.detect.rules.r01_ssh_brute_force import SshBruteForce

    web = _active_server(db_session, tenants.a.id)
    rule = SshBruteForce()
    from app.detect.base import AlertDraft

    def draft(n: int, ip: str) -> AlertDraft:
        return AlertDraft(
            dedup_key="k",
            title="t",
            first_seen=NOW,
            last_seen=NOW + n * H,
            entities={"src_ip": ip},
            evidence=list(range(n)),
            server_id=web.id,
        )

    cfg = rule.config_model()
    store_alerts(db_session, tenants.a.id, rule, cfg, [draft(1, "198.51.100.20")])
    enrich_alerts(db_session, NOW)
    store_alerts(db_session, tenants.a.id, rule, cfg, [draft(2, TOR)])
    a = db_session.scalars(select(Alert), execution_options={TENANT_OPTION: tenants.a.id}).one()
    db_session.refresh(a)
    assert a.enriched_at is None
    enrich_alerts(db_session, NOW + 2 * H)
    db_session.refresh(a)
    assert TOR in a.enrichment["ips"]


def test_context_changes_are_validated_and_audited(
    db_session: Session, tenants: TwoTenants
) -> None:
    web = _active_server(db_session, tenants.a.id)
    set_server_context(
        db_session,
        tenants.a.id,
        web.id,
        {"admin_networks": ["192.0.2.0/28"], "criticality": "high"},
        actor=ADMIN,
    )
    set_server_context(db_session, tenants.a.id, web.id, {"criticality": "high"}, actor=ADMIN)
    with pytest.raises(ValidationError):
        set_server_context(db_session, tenants.a.id, web.id, {"role": "toaster"}, actor=ADMIN)
    with pytest.raises(ValueError, match="unknown"):
        set_server_context(db_session, tenants.a.id, web.id, {"name": "x"}, actor=ADMIN)
    with pytest.raises(LookupError):  # tenant B cannot touch tenant A's server
        set_server_context(db_session, tenants.b.id, web.id, {"role": "db"}, actor=ADMIN)
    with pytest.raises(ValueError, match="always protected"):
        set_protected_accounts(db_session, tenants.a.id, remove=["root"], actor=ADMIN)
    with pytest.raises(ValueError, match="valid account"):
        set_protected_accounts(db_session, tenants.a.id, add=["bad name;rm"], actor=ADMIN)
    assert protected_accounts(db_session, tenants.a.id) == ("root", "bastion")
    db_session.refresh(web)
    assert web.admin_networks == ["192.0.2.0/28"] and web.criticality == "high"
    types = db_session.scalars(
        select(AuditEntry.event_type).order_by(AuditEntry.seq),
        execution_options={TENANT_OPTION: tenants.a.id},
    ).all()
    assert types.count("server.context_changed") == 1  # the no-op change isn't audited
    assert verify_chain(db_session, tenants.a.id).ok


def test_admin_network_flag(
    db_session: Session, tenants: TwoTenants, data_db: EnrichmentDB
) -> None:
    web = _active_server(db_session, tenants.a.id)
    set_server_context(
        db_session, tenants.a.id, web.id, {"admin_networks": ["198.51.100.0/24"]}, actor=ADMIN
    )
    a = _alert(db_session, web, "R03", NOW, src_ip="198.51.100.20", user="root")
    enrich_alerts(db_session, NOW)
    db_session.refresh(a)
    assert a.enrichment["servers"][str(web.id)]["from_admin_network"] is True
    assert {"from_admin_network", "protected_account"} <= set(a.enrichment["flags"])


def test_merge_of_nothing_is_empty() -> None:
    assert merge([{}, {}]) == {}
    m = merge([{"ips": {"a": {"lists": ["tor_exit"]}}}, {"users": {"u": {"admin": True}}}])
    assert m["flags"] == ["admin_account", "tor_exit"] and set(m["ips"]) == {"a"}


def test_normalize_sets_geo_columns(
    db_session: Session, tenants: TwoTenants, data_db: EnrichmentDB
) -> None:
    from app.ingest.normalize import normalize_pending
    from app.ingest.storage import store_batch
    from tests.test_storage import _msg

    web = _active_server(db_session, tenants.a.id)
    line = (
        f"<38>1 {NOW:%Y-%m-%dT%H:%M:%S}+00:00 srv sshd 4242 - -  Accepted password for alice "
        f"from {TOR} port 50000 ssh2"
    )
    store_batch(db_session, [_msg(web, line, NOW)])
    normalize_pending(db_session, NOW + H, settle_s=0)
    ev = db_session.scalars(
        select(Event).where(Event.type == "ssh_login"),
        execution_options={TENANT_OPTION: tenants.a.id},
    ).one()
    assert (ev.src_country, ev.src_asn) == ("NL", 64500)


# --- CLI -------------------------------------------------------------------------------------
def test_cli_enrich_and_context(
    db_session: Session, tenants: TwoTenants, settings: Settings, tmp_path: Path
) -> None:
    src = write_data(tmp_path / "src")
    data = tmp_path / "data"
    cfg = settings.model_copy(update={"enrich_data_dir": str(data)})
    out = cli.run(
        [
            "enrich",
            "import",
            "--country",
            str(src / "geo" / "country.csv"),
            "--list",
            f"tor_exit={src / 'lists' / 'tor_exit.txt'}",
            "--source",
            "DB-IP Lite",
            "--license",
            "CC BY 4.0",
        ],
        cfg,
        db_session,
    )
    assert '"country_ranges": 5' in out
    assert json.loads(cli.run(["enrich", "lookup", "--ip", TOR], cfg, db_session))["lists"] == [
        "tor_exit"
    ]
    status = json.loads(cli.run(["enrich", "status"], cfg, db_session))
    assert status["sources"]["geo_country"]["license"] == "CC BY 4.0"
    with pytest.raises(cli.CliError):
        cli.run(["enrich", "import", "--source", "x", "--license", "y"], cfg, db_session)

    _active_server(db_session, tenants.a.id, name="web1")
    out = cli.run(
        [
            "server",
            "context",
            "--tenant",
            "alpha",
            "--name",
            "web1",
            "--role",
            "web",
            "--maintenance",
            "sun 02:00-04:00",
            "--admin-net",
            "192.0.2.0/28",
        ],
        cfg,
        db_session,
    )
    assert '"role": "web"' in out and "sun 02:00-04:00" in out
    out = cli.run(
        ["server", "context", "--tenant", "alpha", "--name", "web1", "--clear", "maintenance"],
        cfg,
        db_session,
    )
    assert '"maintenance_windows": []' in out and '"role": "web"' in out
    out = cli.run(
        ["tenant", "protected", "--tenant", "alpha", "--add", "breakglass"], cfg, db_session
    )
    assert out.endswith("root, bastion, breakglass")


def test_fast_ip_agrees_with_ipaddress() -> None:
    import random

    from app.enrich.ranges import fast_ip

    rng = random.Random(15)  # noqa: S311 (test data)
    for _ in range(2000):
        v4 = ipaddress.IPv4Address(rng.getrandbits(32))
        v6 = ipaddress.IPv6Address(rng.getrandbits(128))
        assert fast_ip(str(v4)) == (4, int(v4)) and fast_ip(str(v6)) == (6, int(v6))
    for bad in ("", "garbage", "1.2.3", "1.2.3.4.5", "256.1.1.1", " 1.2.3.4", "fe80::1%eth0"):
        assert fast_ip(bad) is None, bad
