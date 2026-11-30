"""WP-19: install-response.sh + bastion-action on disposable Debian and Ubuntu containers.

Never a real server: each test talks to a throwaway container (systemd as PID 1,
its own network namespace) over SSH with a throwaway key, through the real
`OpenSshTransport` and, at the end, the real `Executor`.

Opt in (needs Docker and network access to the container's bridge address):
    BASTION_CONTAINER_TESTS=1 [BASTION_DOCKER="sudo docker"] \
        uv run pytest tests/test_server_kit_containers.py
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.respond.ssh import OpenSshTransport, SshTarget, TransportResult, parse_host_key
from tests.pki import REPO_ROOT

pytestmark = pytest.mark.skipif(
    os.environ.get("BASTION_CONTAINER_TESTS") != "1",
    reason="container tests are opt-in: BASTION_CONTAINER_TESTS=1",
)

DOCKER = shlex.split(os.environ.get("BASTION_DOCKER", "docker"))
KIT = REPO_ROOT / "server-kit"
IMAGES = {"debian": "debian:12", "ubuntu": "ubuntu:24.04"}
ATTACKER = "203.0.113.66"


def docker(*args: str, check: bool = True, timeout: int = 600) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - test harness, fixed arguments
        [*DOCKER, *args], capture_output=True, text=True, timeout=timeout, check=check
    )


def new_key() -> tuple[bytes, str]:
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                            serialization.NoEncryption())  # fmt: skip
    pub = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                        serialization.PublicFormat.OpenSSH).decode()  # fmt: skip
    return pem, f"{pub} bastion-test"


@dataclass
class Box:
    name: str
    ip: str
    gateway: str
    host_key: str
    private_key: bytes
    public_key: str

    def sh(self, script: str, *, check: bool = True) -> str:
        return docker("exec", self.name, "sh", "-c", script, check=check).stdout

    def code(self, script: str) -> int:
        return docker("exec", self.name, "sh", "-c", script, check=False).returncode

    def raw(self, command: str, key: bytes | None = None) -> TransportResult:
        target = SshTarget(self.ip, 22, self.host_key)
        return OpenSshTransport(connect_timeout=5, command_timeout=60).run(
            target, key or self.private_key, command
        )

    def x(self, command: str) -> dict[str, Any]:
        res = self.raw(command)
        assert res.stdout.strip(), res.stderr
        out: dict[str, Any] = json.loads(res.stdout.strip().splitlines()[-1])
        out["_exit"] = res.exit_code
        return out

    def install(self, public_key: str | None = None) -> str:
        allow = f"{self.gateway}/32"
        key = public_key or self.public_key
        return self.sh(f"sh /kit/install-response.sh --public-key '{key}' "
                       f"--allow {allow} --allow 192.0.2.0/24")  # fmt: skip


@pytest.fixture(scope="module", params=sorted(IMAGES))
def box(request: pytest.FixtureRequest) -> Iterator[Box]:
    flavour = request.param
    tag = f"bastion-kit-test:{flavour}"
    docker("build", "-q", "--build-arg", f"BASE={IMAGES[flavour]}", "-t", tag,
           str(KIT / "tests"), timeout=1200)  # fmt: skip
    name = f"bastion-kit-{flavour}-{uuid.uuid4().hex[:8]}"
    docker(
        "run", "-d", "-t", "--name", name, "-e", "container=docker", "--cgroupns=private",
        "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN",
        "--security-opt", "apparmor=unconfined", "--security-opt", "seccomp=unconfined",
        "--tmpfs", "/run", "--tmpfs", "/run/lock", "-v", f"{KIT}:/kit:ro",
        "--entrypoint", "/bin/sh", tag, "-c",
        "mount -o remount,rw /sys/fs/cgroup && exec /sbin/init",
    )  # fmt: skip
    try:
        for _ in range(60):
            state = docker("exec", name, "systemctl", "is-system-running", check=False).stdout
            if state.strip() in ("running", "degraded"):
                break
            time.sleep(1)
        else:
            pytest.fail(f"systemd did not start in {name}")
        info = json.loads(docker("inspect", name).stdout)[0]["NetworkSettings"]["Networks"]
        net = next(iter(info.values()))
        host_key = docker("exec", name, "cat", "/etc/ssh/ssh_host_ed25519_key.pub").stdout
        pem, pub = new_key()
        b = Box(name, net["IPAddress"], net["Gateway"], parse_host_key(host_key), pem, pub)
        b.sh("systemctl is-active ssh || systemctl start ssh")
        b.sh("useradd -m -s /bin/bash alice && echo 'alice:Wonderland-1' | chpasswd "
             "&& chage -E 2031-01-01 alice")  # fmt: skip
        b.install()
        yield b
    finally:
        docker("rm", "-f", name, check=False)


# --- the forced command and sudo ---------------------------------------------------------------
@pytest.mark.parametrize(
    "command",
    ["rm -rf /", "block_ip 1.2.3.4;id", "block_ip $(id)", "block_ip 1.2.3.4 extra",
     "lock_user root", "disable_unit ssh.service", "block_ip 192.0.2.7", "--boot", ""],
)  # fmt: skip
def test_only_valid_requests_get_through(box: Box, command: str) -> None:
    out = box.x(command)
    assert out["status"] == "rejected" and out["_exit"] == 2, out


def test_ping_and_wrong_key(box: Box) -> None:
    assert box.x("ping")["status"] == "done"
    res = box.raw("ping", key=new_key()[0])
    assert res.exit_code == 255 and not res.stdout  # not authorised


def test_bastion_account_has_no_other_way_in(box: Box) -> None:
    as_bastion = "su -s /bin/sh bastion -c"
    assert box.code(f"{as_bastion} 'sudo -n /bin/sh -c id'") != 0
    assert box.code(f"{as_bastion} 'sudo -n /usr/local/lib/bastion/bastion-action --boot'") != 0
    lst = f"{as_bastion} 'sudo -n -l /usr/local/lib/bastion/bastion-action --root"
    assert box.code(f"{lst} block_ip 1.2.3.4'") == 0
    assert box.code(f"{lst} block_ip 1.2.3.4 extra'") != 0
    assert box.code(f'{lst} lock_user "alice;id"\'') != 0
    assert box.sh("stat -c '%U %a' /usr/local/lib/bastion/bastion-action /etc/sudoers.d/bastion "
                  "/var/lib/bastion-home/.ssh/authorized_keys /var/lib/bastion") == (
        "root 755\nroot 440\nroot 644\nroot 700\n"
    )  # fmt: skip
    assert box.sh("getent shadow bastion | cut -d: -f2") == "*\n"
    assert 'restrict,command="/usr/local/lib/bastion/bastion-action"' in box.sh(
        "cat /var/lib/bastion-home/.ssh/authorized_keys"
    )


# --- actions and their undo restore the state -----------------------------------------------------
def nft_has(box: Box, ip: str) -> bool:
    return box.code(f"nft get element inet bastion blocked_v4 '{{ {ip} }}'") == 0


def test_block_dry_run_undo_and_reboot(box: Box) -> None:
    assert box.x(f"block_ip --dry-run {ATTACKER}")["status"] == "dry_run"
    assert not nft_has(box, ATTACKER)
    assert box.x(f"block_ip {ATTACKER}")["status"] == "done" and nft_has(box, ATTACKER)
    assert box.x(f"block_ip {ATTACKER}")["status"] == "noop"
    # The table and the block come back after a reboot (simulated).
    box.sh("nft delete table inet bastion && systemctl restart bastion-firewall")
    assert nft_has(box, ATTACKER)
    assert box.x(f"unblock_ip {ATTACKER}")["status"] == "done" and not nft_has(box, ATTACKER)
    assert "ufw" not in box.sh("nft list tables")  # only our own table


def _shadow(box: Box) -> list[str]:
    return box.sh("getent shadow alice").strip().split(":")


def test_lock_and_unlock_restore_the_account(box: Box) -> None:
    before = _shadow(box)
    out = box.x("lock_user alice")
    assert out["status"] == "done" and "hash" not in json.dumps(out) and before[1] not in str(out)
    locked = _shadow(box)
    assert locked[1].startswith("!") and locked[7] == "1"
    assert box.x("lock_user alice")["status"] == "noop"
    assert box.x("unlock_user alice")["status"] == "done"
    assert _shadow(box) == before
    # Locked by an admin before: undo keeps it locked and only restores the expiry.
    box.sh("usermod -L alice")
    admin_locked = _shadow(box)
    assert box.x("lock_user alice")["status"] == "done"
    assert box.x("unlock_user alice")["status"] == "done"
    assert _shadow(box) == admin_locked
    box.sh("usermod -U alice")


def test_kill_sessions_ends_logins(box: Box) -> None:
    assert box.x("kill_sessions alice")["status"] == "noop"
    box.sh("systemd-run --quiet --uid=alice --property=PAMName=login --property=TTYPath=/dev/null "
           "--unit=alice-login /bin/sleep 300")  # fmt: skip
    for _ in range(20):
        if box.sh("loginctl show-user alice -p Sessions --value 2>/dev/null || true").strip():
            break
        time.sleep(0.5)
    out = box.x("kill_sessions --dry-run alice")
    assert out["status"] == "dry_run" and out["before"]["sessions"]
    assert box.x("kill_sessions alice")["status"] == "done"
    for _ in range(20):
        if not box.sh("loginctl show-user alice -p Sessions --value 2>/dev/null || true").strip():
            break
        time.sleep(0.5)
    assert not box.sh("loginctl show-user alice -p Sessions --value 2>/dev/null || true").strip()


def test_ssh_key_removal_and_restore(box: Box) -> None:
    _, k1 = new_key()
    _, k2 = new_key()
    box.sh(f"""mkdir -p ~alice/.ssh && printf '%s\\n' '# keys' 'from="10.0.0.1" {k1}' '{k2}' \
              > ~alice/.ssh/authorized_keys && chown -R alice: ~alice/.ssh \
              && chmod 600 ~alice/.ssh/authorized_keys""")  # fmt: skip
    original = box.sh("cat ~alice/.ssh/authorized_keys")
    fp = box.sh(f"echo '{k1}' | ssh-keygen -lf - | cut -d' ' -f2").strip()
    out = box.x(f"remove_ssh_key alice {fp}")
    assert out["status"] == "done" and k1.split()[1] in out["before"]["lines"][0]
    after = box.sh("cat ~alice/.ssh/authorized_keys")
    assert k1.split()[1] not in after and k2.split()[1] in after
    assert box.sh("stat -c '%U %a' ~alice/.ssh/authorized_keys") == "alice 600\n"
    assert box.x(f"restore_ssh_key alice {fp}")["status"] == "done"
    restored = box.sh("cat ~alice/.ssh/authorized_keys")
    assert sorted(restored.splitlines()) == sorted(original.splitlines())
    # A symlinked authorized_keys is never followed.
    box.sh(
        "mv ~alice/.ssh/authorized_keys /tmp/ak && ln -s /etc/shadow ~alice/.ssh/authorized_keys"
    )
    assert box.x(f"remove_ssh_key alice {fp}")["status"] == "failed"
    box.sh("rm ~alice/.ssh/authorized_keys && mv /tmp/ak ~alice/.ssh/authorized_keys")


def test_cron_quarantine_and_restore(box: Box) -> None:
    box.sh(
        "printf '* * * * * root /tmp/x # token=abc\\n' > /etc/cron.d/evil "
        "&& chmod 640 /etc/cron.d/evil"
    )
    box.sh("echo '*/5 * * * * /tmp/y' | crontab -u alice -")
    spool = "/var/spool/cron/crontabs/alice"
    for path in ("/etc/cron.d/evil", spool):
        meta = box.sh(f"stat -c '%U %G %a' {path} && sha256sum {path}")
        out = box.x(f"disable_cron {path}")
        assert out["status"] == "done" and out["before"]["exists"], out
        assert box.code(f"test -e {path}") != 0
        assert box.x(f"restore_cron {path}")["status"] == "done"
        assert box.sh(f"stat -c '%U %G %a' {path} && sha256sum {path}") == meta


def test_unit_disable_and_restore(box: Box) -> None:
    box.sh("printf '[Unit]\\nDescription=evil\\n[Service]\\nExecStart=/bin/sleep infinity\\n"
           "[Install]\\nWantedBy=multi-user.target\\n' > /etc/systemd/system/evil.service "
           "&& systemctl daemon-reload && systemctl enable --now evil.service")  # fmt: skip
    unit_file = box.sh("sha256sum /etc/systemd/system/evil.service")
    out = box.x("disable_unit evil.service")
    assert out["status"] == "done", out
    assert box.sh("systemctl is-enabled evil.service || true").strip() == "masked"
    assert box.sh("systemctl is-active evil.service || true").strip() != "active"
    assert box.x("restore_unit evil.service")["status"] == "done"
    assert box.sh("systemctl is-enabled evil.service").strip() == "enabled"
    assert box.sh("systemctl is-active evil.service").strip() == "active"
    assert box.sh("sha256sum /etc/systemd/system/evil.service") == unit_file


def test_isolation_keeps_bastion_reachable(box: Box) -> None:
    assert box.x("isolate_server --dry-run")["status"] == "dry_run"
    assert box.x("isolate_server")["status"] == "done"
    ruleset = box.sh("nft list chain inet bastion iso_in")
    assert "policy drop" in ruleset and box.gateway in box.sh("nft list set inet bastion allow_v4")
    assert box.x("ping")["status"] == "done"  # still reachable from the allowed network
    box.sh("nft delete table inet bastion && systemctl restart bastion-firewall")
    assert box.code("nft list chain inet bastion iso_in") == 0  # survives a reboot
    assert box.x("release_server")["status"] == "done"
    assert box.code("nft list chain inet bastion iso_in") != 0


def test_uninstall_refuses_while_state_is_pending(box: Box) -> None:
    assert box.x("lock_user alice")["status"] == "done"
    assert box.code("sh /kit/install-response.sh --uninstall") != 0
    assert box.x("unlock_user alice")["status"] == "done"
    assert box.x(f"block_ip {ATTACKER}")["status"] == "done"
    box.sh("sh /kit/install-response.sh --uninstall --force")
    assert box.code("id bastion") != 0 and box.code("nft list table inet bastion") != 0
    assert box.code("test -e /etc/sudoers.d/bastion") != 0
    assert box.raw("ping").exit_code == 255
    box.install()  # leave it installed for the executor test


# --- the real executor against the container ---------------------------------------------------
def test_executor_end_to_end(box: Box, db_session: Any, tenants: Any) -> None:
    """Proposal -> admin approval -> executor -> real sshd + bastion-action -> undo."""
    from datetime import UTC, datetime

    from sqlalchemy import select

    from app.audit import Actor
    from app.core.secretbox import SecretBox
    from app.core.tenancy import TENANT_OPTION
    from app.core.users import add_user
    from app.models import ActionRun, ProposalStatus, RunStatus
    from app.respond import approvals
    from app.respond.executor import Executor
    from app.respond.pipeline import plan_actions
    from app.respond.policy import PolicyEngine
    from app.respond.ssh import configure_server_ssh, ensure_executor_key
    from tests.test_policy import _enable, _incident
    from tests.test_storage import _active_server

    t = tenants.a.id
    admin = Actor.system("test")
    secretbox = SecretBox(b"c" * 32)
    server = _active_server(db_session, t)
    configure_server_ssh(db_session, server, actor=admin, host=box.ip, host_key=box.host_key)
    incident = _incident(db_session, server, ("R02", {"src_ip": ATTACKER, "user": "alice"}))
    _enable(db_session, t, soc_networks=[f"{box.gateway}/32"])
    key = ensure_executor_key(db_session, secretbox, t, actor=admin)
    box.install(key.public_key)
    executor = Executor(db_session, secretbox, OpenSshTransport(connect_timeout=5),
                        commit=db_session.flush)  # fmt: skip
    alice = add_user(db_session, t, "alice@a.example", role="admin", actor=admin)
    planned = plan_actions(PolicyEngine(db_session, t), incident, "account_takeover")
    proposals = {p.action: p for p in approvals.sync_proposals(
        db_session, t, incident, planned, datetime.now(UTC), actor=admin)}  # fmt: skip

    def run_of(run_id: Any) -> ActionRun:
        return db_session.scalars(select(ActionRun).where(ActionRun.id == run_id),
                                  execution_options={TENANT_OPTION: t}).one()  # type: ignore[no-any-return]  # fmt: skip

    block = proposals["block_ip"]
    approvals.approve(db_session, t, block.id, user_id=alice.id)
    block = approvals.execute(db_session, t, block.id, user_id=alice.id, executor=executor)
    run = run_of(block.run_id)
    assert block.status == ProposalStatus.DONE and run.status == RunStatus.DONE, run.error
    assert run.snapshot == {"blocked": False} and nft_has(box, ATTACKER)
    block = approvals.undo(db_session, t, block.id, user_id=alice.id, executor=executor)
    assert block.status == ProposalStatus.UNDONE and run.status == RunStatus.UNDONE
    assert not nft_has(box, ATTACKER)

    # A changed host key stops everything before a command is sent.
    _, other = new_key()
    configure_server_ssh(db_session, server, actor=admin, host_key=other)
    lock = proposals["lock_user"]
    approvals.approve(db_session, t, lock.id, user_id=alice.id)
    lock = approvals.execute(db_session, t, lock.id, user_id=alice.id, executor=executor)
    assert lock.status == ProposalStatus.FAILED
    assert "ssh failed" in (run_of(lock.run_id).error or "")
    assert _shadow(box)[7] != "1"
