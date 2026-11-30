"""WP-19: the action executor, with a mocked SSH transport (no server is ever contacted).

The real transport and bastion-action are tested together against disposable
containers in tests/test_server_kit_containers.py.
"""

import json
import os
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType
from app.core.config import Settings
from app.core.secretbox import SecretBox, SecretBoxError
from app.core.tenancy import TENANT_OPTION
from app.models import (
    ActionProposal,
    ActionRun,
    AuditEntry,
    Incident,
    IncidentStatus,
    ProposalStatus,
    RunStatus,
    Server,
)
from app.respond.executor import Executor, ExecutorError, approve, interpret
from app.respond.plan import ProposedAction
from app.respond.policy import AllowedAction, PolicyBypassError, PolicyEngine
from app.respond.ssh import (
    EXECUTOR_KEY_SETTING,
    OpenSshTransport,
    SshConfigError,
    SshTarget,
    TransportResult,
    build_command,
    configure_server_ssh,
    ensure_executor_key,
    executor_key,
    key_fingerprint,
    load_private_key,
    parse_host_key,
    parse_ssh_host,
)
from tests.conftest import TwoTenants
from tests.test_policy import ATTACKER, FP, _enable, _incident
from tests.test_storage import _active_server

ADMIN = Actor.user("admin@example.test")
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICzhk8IwH0J16oEmRp+6nhVfxxyta2DnZJvwX+2/6Zpo"


def _answer(action: str, status: str = "done", **extra: Any) -> str:
    body = {
        "v": 1,
        "action": action,
        "status": status,
        "message": f"{status} {action}",
        "changed": status == "done",
        "before": {"blocked": False},
        "after": {},
        **extra,
    }
    return json.dumps(body) + "\n"  # fmt: skip


EXIT = {"done": 0, "noop": 0, "dry_run": 0, "partial": 3, "failed": 1, "rejected": 2}


@dataclass
class FakeTransport:
    """Answers like bastion-action would; records exactly what was sent."""

    replies: list[TransportResult | Exception] = field(default_factory=list)
    calls: list[tuple[SshTarget, str]] = field(default_factory=list)
    keys: list[bytes] = field(default_factory=list)

    def run(self, target: SshTarget, private_key: bytes, command: str) -> TransportResult:
        self.calls.append((target, command))
        self.keys.append(private_key)
        if self.replies:
            reply = self.replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply
        action = command.split(" ")[0]
        status = "dry_run" if " --dry-run" in command else "done"
        return TransportResult(EXIT[status], _answer(action, status), "")


@pytest.fixture
def box() -> SecretBox:
    return SecretBox(b"k" * 32)


@dataclass
class World:
    server: Server
    incident: Incident
    transport: FakeTransport
    executor: Executor


@pytest.fixture
def world(db_session: Session, tenants: TwoTenants, box: SecretBox) -> World:
    server = _active_server(db_session, tenants.a.id)
    configure_server_ssh(db_session, server, actor=ADMIN, host="198.51.100.10", host_key=HOST_KEY)
    incident = _incident(
        db_session,
        server,
        ("R02", {"src_ip": ATTACKER, "user": "deploy"}),
        ("R07", {"user": "deploy", "key_fingerprint": FP, "signal": "fingerprint"}),
    )
    _enable(db_session, tenants.a.id)
    ensure_executor_key(db_session, box, tenants.a.id, actor=ADMIN)
    transport = FakeTransport()
    return World(server, incident, transport,
                 Executor(db_session, box, transport, commit=db_session.flush))  # fmt: skip


def _approve(session: Session, w: World, action: str = "block_ip", *, confirmed: bool = False,
             **params: Any) -> ActionRun:  # fmt: skip
    """An approved run whose proposal is `executing`, as the approval workflow leaves it."""
    params = params or ({"ip": ATTACKER} if action in ("block_ip", "unblock_ip") else {})
    pa = ProposedAction(action, params, w.server.id)
    run = approve(session, w.server.tenant_id, w.incident, pa, actor=ADMIN, confirmed=confirmed)
    _link(session, run, ProposalStatus.EXECUTING)
    return run


def _link(session: Session, run: ActionRun, status: ProposalStatus) -> ActionProposal:
    p = ActionProposal(
        tenant_id=run.tenant_id, incident_id=run.incident_id, server_id=run.server_id,
        action=run.action, params=run.params, key=uuid.uuid4().hex, reason="", source="rules",
        status=status, needs_confirmation=False, needs_second=False, confirmed=run.confirmed,
        expires_at=datetime.now(UTC) + timedelta(hours=1), run_id=run.id,
    )  # fmt: skip
    session.add(p)
    session.flush()
    return p


def _mark(session: Session, run: ActionRun, status: ProposalStatus) -> None:
    p = session.scalars(
        select(ActionProposal).where(ActionProposal.run_id == run.id),
        execution_options={TENANT_OPTION: run.tenant_id},
    ).one()
    p.status = status
    session.flush()


def _events(session: Session, tenant_id: uuid.UUID, target: str | None = None) -> list[str]:
    q = select(AuditEntry).where(AuditEntry.tenant_id == tenant_id).order_by(AuditEntry.seq)
    if target:
        q = q.where(AuditEntry.target == target)
    rows = session.scalars(q, execution_options={TENANT_OPTION: tenant_id})
    return [r.event_type for r in rows]


# --- the happy path --------------------------------------------------------------------------
def test_approved_action_runs_once_with_the_exact_command(
    db_session: Session, world: World
) -> None:
    run = _approve(db_session, world)
    assert run.status == RunStatus.APPROVED and world.transport.calls == []
    done = world.executor.run(run.tenant_id, run.id, actor=ADMIN)
    assert done.status == RunStatus.DONE and done.attempts == 1 and done.error is None
    target, command = world.transport.calls[0]
    assert command == f"block_ip {ATTACKER}"
    assert (target.host, target.port, target.host_key) == ("198.51.100.10", 22, HOST_KEY)
    assert done.snapshot == {"blocked": False} and done.result["status"] == "done"
    assert world.transport.keys[0].startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----")
    # Finished runs are never sent again.
    again = world.executor.run(run.tenant_id, run.id, actor=ADMIN)
    assert again.status == RunStatus.DONE and len(world.transport.calls) == 1
    assert _events(db_session, run.tenant_id, f"action_run:{run.id}") == [
        EventType.ACTION_APPROVED, EventType.ACTION_STARTED, EventType.ACTION_EXECUTED,
    ]  # fmt: skip
    started = db_session.scalars(
        select(AuditEntry).where(AuditEntry.event_type == EventType.ACTION_STARTED.value),
        execution_options={TENANT_OPTION: run.tenant_id},
    ).one()
    assert started.payload["command"] == f"block_ip {ATTACKER}"
    assert "PRIVATE" not in json.dumps(started.payload)


def test_dry_run_mode_sends_dry_run_and_records_it(
    db_session: Session, world: World, tenants: TwoTenants
) -> None:
    _enable(db_session, tenants.a.id, dry_run=True)
    run = world.executor.run(tenants.a.id, _approve(db_session, world).id, actor=ADMIN)
    assert world.transport.calls[0][1] == f"block_ip --dry-run {ATTACKER}"
    assert run.status == RunStatus.DRY_RUN and run.dry_run is True


# --- refusals --------------------------------------------------------------------------------
def test_nothing_runs_without_an_approved_record(db_session: Session, world: World) -> None:
    with pytest.raises(ExecutorError):
        world.executor.run(world.server.tenant_id, uuid.uuid4(), actor=ADMIN)
    assert world.transport.calls == []


@pytest.mark.parametrize(
    "status", [None, *(s for s in ProposalStatus if s != ProposalStatus.EXECUTING)]
)
def test_runs_only_while_the_proposal_is_executing(
    db_session: Session, world: World, status: ProposalStatus | None
) -> None:
    """An approved run alone is not enough: the approval workflow must have started it."""
    pa = ProposedAction("block_ip", {"ip": ATTACKER}, world.server.id)
    run = approve(db_session, world.server.tenant_id, world.incident, pa, actor=ADMIN)
    if status is not None:
        _link(db_session, run, status)
    with pytest.raises(ExecutorError, match="approval workflow"):
        world.executor.run(run.tenant_id, run.id, actor=ADMIN)
    engine = PolicyEngine(db_session, run.tenant_id)
    _, grant = engine.authorize(world.incident, pa, actor=ADMIN)
    assert grant is not None
    with pytest.raises(ExecutorError, match="approval workflow"):
        world.executor.execute(grant, run, actor=ADMIN)
    assert world.transport.calls == [] and run.status == RunStatus.APPROVED


def test_undo_runs_only_while_the_original_proposal_is_done(
    db_session: Session, world: World
) -> None:
    run = world.executor.run(world.server.tenant_id, _approve(db_session, world).id, actor=ADMIN)
    assert run.status == RunStatus.DONE  # proposal still "executing", not "done"
    with pytest.raises(ExecutorError, match="approval workflow"):
        world.executor.undo(run.tenant_id, run.id, actor=ADMIN)
    assert len(world.transport.calls) == 1


def test_executor_accepts_only_policy_grants(db_session: Session, world: World) -> None:
    run = _approve(db_session, world)
    with pytest.raises(PolicyBypassError):
        world.executor.execute(object(), run, actor=ADMIN)  # type: ignore[arg-type]
    with pytest.raises(PolicyBypassError):
        AllowedAction(object(), tenant_id=run.tenant_id, incident_id=run.incident_id,
                      proposed=ProposedAction("block_ip", {"ip": ATTACKER}, run.server_id),
                      decision=None, audit_seq=1)  # type: ignore[arg-type]  # fmt: skip
    assert world.transport.calls == []


def test_grant_for_another_action_is_refused(db_session: Session, world: World) -> None:
    run = _approve(db_session, world)
    other = ProposedAction("lock_user", {"user": "deploy"}, world.server.id)
    _, grant = PolicyEngine(db_session, run.tenant_id).authorize(world.incident, other, actor=ADMIN)
    assert grant is not None
    with pytest.raises(PolicyBypassError):
        world.executor.execute(grant, run, actor=ADMIN)
    assert world.transport.calls == []


def test_policy_is_checked_again_at_execution(
    db_session: Session, world: World, tenants: TwoTenants
) -> None:
    run = _approve(db_session, world)
    _enable(db_session, tenants.a.id, enabled=False)  # switched off after approval
    out = world.executor.run(tenants.a.id, run.id, actor=ADMIN)
    assert out.status == RunStatus.FAILED and "response is" in (out.error or "")
    assert world.transport.calls == []
    assert _events(db_session, tenants.a.id, f"action_run:{run.id}")[-1] == EventType.ACTION_FAILED


def test_confirmation_is_required_for_irreversible_actions(
    db_session: Session, world: World
) -> None:
    run = _approve(db_session, world, "kill_sessions", user="deploy")
    out = world.executor.run(run.tenant_id, run.id, actor=ADMIN)
    assert out.status == RunStatus.FAILED and "confirm" in (out.error or "")
    confirmed = _approve(db_session, world, "kill_sessions", confirmed=True, user="deploy")
    assert world.executor.run(run.tenant_id, confirmed.id, actor=ADMIN).status == RunStatus.DONE
    assert world.transport.calls[0][1] == "kill_sessions deploy"


def test_invalid_parameters_are_not_even_approved(db_session: Session, world: World) -> None:
    with pytest.raises(ExecutorError):
        _approve(db_session, world, "block_ip", ip="203.0.113.7; nft flush ruleset")
    with pytest.raises(ExecutorError):
        _approve(db_session, world, "rm_rf")


def test_server_without_pinned_host_key_is_not_contacted(db_session: Session, world: World) -> None:
    world.server.ssh_host_key = None
    out = world.executor.run(world.server.tenant_id, _approve(db_session, world).id, actor=ADMIN)
    assert out.status == RunStatus.FAILED and "host key" in (out.error or "")
    assert world.transport.calls == []


def test_tenant_without_executor_key_fails_cleanly(
    db_session: Session, world: World, tenants: TwoTenants
) -> None:
    from app.core.repositories import SettingRepository

    SettingRepository(db_session, tenants.a.id).set_value(EXECUTOR_KEY_SETTING, {})
    out = world.executor.run(tenants.a.id, _approve(db_session, world).id, actor=ADMIN)
    assert out.status == RunStatus.FAILED and "executor key" in (out.error or "")
    assert world.transport.calls == []


def test_tenant_b_cannot_run_tenant_a_actions(
    db_session: Session, world: World, tenants: TwoTenants
) -> None:
    run = _approve(db_session, world)
    with pytest.raises(ExecutorError):
        world.executor.run(tenants.b.id, run.id, actor=ADMIN)
    with pytest.raises(ExecutorError):
        other = ProposedAction("block_ip", {"ip": ATTACKER}, world.server.id)
        approve(db_session, tenants.b.id, world.incident, other, actor=ADMIN)
    assert world.transport.calls == []


# --- failures never end up "done" ------------------------------------------------------------
BAD_REPLIES = [
    TransportResult(255, "", "Host key verification failed.\n"),
    TransportResult(255, "", "", timed_out=True),
    TransportResult(0, "not json\n", ""),
    TransportResult(0, json.dumps([1, 2]) + "\n", ""),
    TransportResult(0, json.dumps({"v": 2, "action": "block_ip", "status": "done"}) + "\n", ""),
    TransportResult(0, _answer("lock_user"), ""),  # answer for another action
    TransportResult(1, _answer("block_ip"), ""),  # says done, exit code says otherwise
    TransportResult(0, _answer("block_ip", "dry_run"), ""),  # did not run for real
    TransportResult(1, _answer("block_ip", "failed"), ""),
    TransportResult(
        2,
        json.dumps({"v": 1, "action": None, "status": "rejected", "message": "unknown action"})
        + "\n",
        "",
    ),
    TransportResult(0, _answer("block_ip", "weird"), ""),
    OSError("network down"),
]


@pytest.mark.parametrize("reply", BAD_REPLIES)
def test_failures_are_never_marked_done(
    db_session: Session, world: World, reply: TransportResult | Exception
) -> None:
    world.transport.replies = [reply]
    out = world.executor.run(world.server.tenant_id, _approve(db_session, world).id, actor=ADMIN)
    assert out.status == RunStatus.FAILED and out.error
    assert out.finished_at is not None


def test_failed_runs_can_be_retried(db_session: Session, world: World) -> None:
    world.transport.replies = [TransportResult(255, "", "Connection timed out")]
    run = _approve(db_session, world)
    first = world.executor.run(run.tenant_id, run.id, actor=ADMIN)
    assert first.status == RunStatus.FAILED and "Connection timed out" in (first.error or "")
    second = world.executor.run(run.tenant_id, run.id, actor=ADMIN)
    assert second.status == RunStatus.DONE and second.attempts == 2 and second.error is None
    assert [c[1] for c in world.transport.calls] == [f"block_ip {ATTACKER}"] * 2


def test_partial_results_are_kept_apart(db_session: Session, world: World) -> None:
    world.transport.replies = [TransportResult(3, _answer("block_ip", "partial"), "")]
    out = world.executor.run(world.server.tenant_id, _approve(db_session, world).id, actor=ADMIN)
    assert out.status == RunStatus.PARTIAL and out.error


def test_a_running_action_is_not_started_twice(db_session: Session, world: World) -> None:
    run = _approve(db_session, world)
    run.status = RunStatus.RUNNING
    from datetime import UTC, datetime

    run.started_at = datetime.now(UTC)
    with pytest.raises(ExecutorError):
        world.executor.run(run.tenant_id, run.id, actor=ADMIN)


def test_server_output_is_redacted_and_capped(db_session: Session, world: World) -> None:
    before = {"content": "* * * * * root curl -H 'Authorization: Bearer abc.def' x token=s3cr3t"}
    world.transport.replies = [
        TransportResult(0, _answer("block_ip", before=before, message="ok \x1b[31m red"), ""),
    ]
    out = world.executor.run(world.server.tenant_id, _approve(db_session, world).id, actor=ADMIN)
    stored = json.dumps(out.snapshot)
    assert "s3cr3t" not in stored and "abc.def" not in stored
    assert "\x1b" not in out.result["message"]
    big = TransportResult(0, _answer("block_ip", before={"x": "y" * 40000}), "")
    assert interpret(big, action="block_ip", dry_run=False).snapshot == {"truncated": True}


# --- undo ------------------------------------------------------------------------------------
def test_undo_reverts_a_done_action(db_session: Session, world: World) -> None:
    run = world.executor.run(world.server.tenant_id, _approve(db_session, world).id, actor=ADMIN)
    _mark(db_session, run, ProposalStatus.DONE)
    undo = world.executor.undo(run.tenant_id, run.id, actor=ADMIN)
    assert undo.action == "unblock_ip" and undo.status == RunStatus.DONE
    assert undo.undo_of == run.id and run.status == RunStatus.UNDONE
    assert world.transport.calls[-1][1] == f"unblock_ip {ATTACKER}"
    assert EventType.ACTION_UNDONE in _events(db_session, run.tenant_id, f"action_run:{run.id}")
    # Asking again does not run another undo.
    assert world.executor.undo(run.tenant_id, run.id, actor=ADMIN).id == undo.id
    assert len(world.transport.calls) == 2


def test_undo_works_on_closed_incidents(db_session: Session, world: World) -> None:
    run = world.executor.run(world.server.tenant_id, _approve(db_session, world).id, actor=ADMIN)
    _mark(db_session, run, ProposalStatus.DONE)
    world.incident.status = IncidentStatus.RESOLVED
    assert world.executor.undo(run.tenant_id, run.id, actor=ADMIN).status == RunStatus.DONE


def test_undo_is_refused_where_it_could_do_harm(db_session: Session, world: World) -> None:
    kill = _approve(db_session, world, "kill_sessions", confirmed=True, user="deploy")
    kill = world.executor.run(kill.tenant_id, kill.id, actor=ADMIN)
    with pytest.raises(ExecutorError, match="cannot be undone"):
        world.executor.undo(kill.tenant_id, kill.id, actor=ADMIN)
    world.transport.replies = [TransportResult(0, _answer("block_ip", "noop"), "")]
    noop = world.executor.run(kill.tenant_id, _approve(db_session, world).id, actor=ADMIN)
    assert noop.status == RunStatus.NOOP
    with pytest.raises(ExecutorError, match="only done or partial"):
        world.executor.undo(noop.tenant_id, noop.id, actor=ADMIN)


# --- keys, host keys, command lines ------------------------------------------------------------
def test_executor_key_is_encrypted_per_tenant(
    db_session: Session, tenants: TwoTenants, box: SecretBox
) -> None:
    key = ensure_executor_key(db_session, box, tenants.a.id, actor=ADMIN)
    assert key.public_key.startswith("ssh-ed25519 ") and key.public_key.endswith(
        " bastion-executor"
    )
    assert ensure_executor_key(db_session, box, tenants.a.id, actor=ADMIN) == key
    assert executor_key(db_session, tenants.b.id) is None
    pem = load_private_key(db_session, box, tenants.a.id)
    assert pem and b"OPENSSH PRIVATE KEY" in pem
    from app.core.repositories import SettingRepository

    stored = SettingRepository(db_session, tenants.a.id).get_value(EXECUTOR_KEY_SETTING, None)
    assert "PRIVATE" not in json.dumps(stored)
    # The ciphertext is bound to tenant A: copied to tenant B it does not decrypt.
    SettingRepository(db_session, tenants.b.id).set_value(EXECUTOR_KEY_SETTING, stored)
    with pytest.raises(SecretBoxError):
        load_private_key(db_session, box, tenants.b.id)
    rotated = ensure_executor_key(db_session, box, tenants.a.id, actor=ADMIN, rotate=True)
    assert rotated.fingerprint != key.fingerprint
    assert _events(db_session, tenants.a.id).count(EventType.EXECUTOR_KEY_CREATED) == 2


def test_host_keys_and_addresses_are_validated() -> None:
    assert parse_host_key(HOST_KEY + " root@web1") == HOST_KEY
    assert key_fingerprint(HOST_KEY) == "SHA256:11dEfPyOlAazOQ3xuWFEstQOlcK9sd42jjcEkunn1LI"
    for bad in ("", "ssh-ed25519", "ssh-dss AAAA", "ssh-ed25519 !!!",
                "ssh-rsa " + HOST_KEY.split()[1]):  # fmt: skip
        with pytest.raises(SshConfigError):
            parse_host_key(bad)
    assert parse_ssh_host("Web1.Example.CH") == "web1.example.ch"
    assert parse_ssh_host("2001:db8::1") == "2001:db8::1"
    for bad in ("-oProxyCommand=id", "a b", "x;id", "", "a" * 300, "web1."):
        with pytest.raises(SshConfigError):
            parse_ssh_host(bad)


def test_server_ssh_settings_are_audited(db_session: Session, world: World) -> None:
    cfg = configure_server_ssh(db_session, world.server, actor=ADMIN, port=2222)
    assert cfg == {"host": "198.51.100.10", "port": 2222, "host_key": key_fingerprint(HOST_KEY)}
    events = _events(db_session, world.server.tenant_id, f"server:{world.server.id}")
    assert events.count(EventType.SERVER_SSH_CHANGED) == 2
    with pytest.raises(SshConfigError):
        configure_server_ssh(db_session, world.server, actor=ADMIN, port=0)


def test_command_lines_come_only_from_validated_parameters() -> None:
    assert (
        build_command("block_ip", {"ip": "2001:0db8::0001"}, dry_run=False)
        == "block_ip 2001:db8::1"
    )
    assert build_command("remove_ssh_key", {"fingerprint": FP, "user": "deploy"}, dry_run=True) == (
        f"remove_ssh_key --dry-run deploy {FP}"
    )
    assert build_command("isolate_server", {}, dry_run=False) == "isolate_server"
    with pytest.raises(ValueError):
        build_command("lock_user", {"user": "x; id"}, dry_run=False)


# --- the OpenSSH transport (with a stand-in ssh binary) ----------------------------------------
FAKE_SSH = """#!/bin/sh
# Stand-in for /usr/bin/ssh: records its arguments and the key file it was given.
out="$BASTION_FAKE_OUT"
printf '%s\\n' "$@" > "$out/argv"
while [ $# -gt 0 ]; do
  case "$1" in
    -i) stat -c '%a' "$2" > "$out/keymode"; cp "$2" "$out/key"; dirname "$2" > "$out/dir"; shift ;;
    -o) case "$2" in
          UserKnownHostsFile=*) cp "${2#UserKnownHostsFile=}" "$out/known_hosts" ;;
        esac
        shift ;;
  esac
  shift
done
case "$BASTION_FAKE_MODE" in
  flood) head -c 300000 /dev/zero | tr '\\0' 'x' ;;
  sleep) sleep 30 ;;
  *) echo '{"v": 1, "action": "block_ip", "status": "done", "message": "ok"}' ;;
esac
"""


@pytest.fixture
def fake_ssh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    binary = tmp_path / "ssh"
    binary.write_text(FAKE_SSH)
    binary.chmod(0o755)
    out = tmp_path / "out"
    out.mkdir()
    import app.respond.ssh as ssh_mod

    real_exec = ssh_mod.OpenSshTransport._exec

    def _exec(self: OpenSshTransport, argv: list[str], env: dict[str, str]) -> TransportResult:
        env = {**env, "BASTION_FAKE_OUT": str(out),
               "BASTION_FAKE_MODE": os.environ.get("BASTION_FAKE_MODE", "")}  # fmt: skip
        return real_exec(self, argv, env)

    monkeypatch.setattr(ssh_mod.OpenSshTransport, "_exec", _exec)
    return binary, out


def test_openssh_transport_pins_the_host_key_and_cleans_up(fake_ssh: tuple[Path, Path]) -> None:
    binary, out = fake_ssh
    t = OpenSshTransport(str(binary))
    res = t.run(SshTarget("web1.example.test", 2222, HOST_KEY), b"PRIVATE-KEY", "block_ip 1.2.3.4")
    assert res.exit_code == 0 and '"status": "done"' in res.stdout
    argv = (out / "argv").read_text().splitlines()
    assert argv[-3:] == ["--", "web1.example.test", "block_ip 1.2.3.4"]
    for opt in ("StrictHostKeyChecking=yes", "BatchMode=yes", "IdentitiesOnly=yes",
                "IdentityAgent=none", "PasswordAuthentication=no", "ForwardAgent=no",
                "ClearAllForwardings=yes", "PermitLocalCommand=no", "ControlPath=none",
                "HostKeyAlgorithms=ssh-ed25519", "GlobalKnownHostsFile=/dev/null"):  # fmt: skip
        assert opt in argv, opt
    assert argv[argv.index("-F") + 1] == "/dev/null" and "-l" in argv and "bastion" in argv
    assert (out / "known_hosts").read_text() == f"[web1.example.test]:2222 {HOST_KEY}\n"
    assert (out / "keymode").read_text().strip() == "600"
    assert (out / "key").read_bytes() == b"PRIVATE-KEY"
    assert not Path((out / "dir").read_text().strip()).exists()  # key removed afterwards


def test_openssh_transport_caps_output_and_times_out(
    fake_ssh: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, _ = fake_ssh
    monkeypatch.setenv("BASTION_FAKE_MODE", "flood")
    res = OpenSshTransport(str(binary)).run(SshTarget("10.0.0.5", 22, HOST_KEY), b"k", "ping")
    assert len(res.stdout) == 64 * 1024
    monkeypatch.setenv("BASTION_FAKE_MODE", "sleep")
    res = OpenSshTransport(str(binary), command_timeout=1).run(
        SshTarget("10.0.0.5", 22, HOST_KEY), b"k", "ping"
    )
    assert res.timed_out and res.exit_code == 255


def test_openssh_transport_refuses_unsafe_targets() -> None:
    with pytest.raises(SshConfigError):
        OpenSshTransport("/nonexistent").run(
            SshTarget("-oProxyCommand=id", 22, HOST_KEY), b"k", "x"
        )
    res = OpenSshTransport("/nonexistent/ssh").run(SshTarget("10.0.0.5", 22, HOST_KEY), b"k", "x")
    assert res.exit_code == 255 and "could not start ssh" in res.stderr


# --- CLI -------------------------------------------------------------------------------------
def test_cli_executor_key_and_server_ssh(
    db_session: Session,
    tenants: TwoTenants,
    world: World,
    settings: Settings,
    box: SecretBox,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app import cli

    monkeypatch.setattr(cli, "get_secretbox", lambda _s: box)
    slug = tenants.a.slug

    def run(*argv: str) -> str:
        return cli.run(list(argv), settings, db_session, transport=world.transport)

    key_out = run("tenant", "executor-key", "--tenant", slug)
    assert executor_key(db_session, tenants.a.id).public_key in key_out  # type: ignore[union-attr]
    assert "install-response.sh --public-key" in key_out
    ssh_out = run("server", "ssh", "--tenant", slug, "--name", world.server.name, "--port", "2200")
    assert "198.51.100.10:2200" in ssh_out and key_fingerprint(HOST_KEY) in ssh_out
    with pytest.raises(cli.CliError):
        run("server", "ssh", "--tenant", slug, "--name", world.server.name, "--host=-oX=y")
