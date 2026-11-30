"""WP-19: server-kit/bastion-action request parsing (no root, no server needed).

The behaviour on a real system (sudo, nftables, accounts, keys, units) is tested
in disposable containers: tests/test_server_kit_containers.py.
"""

import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from app.respond import actions as backend_actions
from tests.pki import REPO_ROOT

SCRIPT = REPO_ROOT / "server-kit" / "bastion-action"
INSTALLER = REPO_ROOT / "server-kit" / "install-response.sh"
FP = "SHA256:" + "A" * 43


def _load() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader("bastion_action", str(SCRIPT))
    spec = importlib.util.spec_from_loader("bastion_action", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


ba = _load()


def _forced(command: str | None) -> tuple[int, dict[str, Any]]:
    env = {"PATH": "/usr/bin:/bin"}
    if command is not None:
        env["SSH_ORIGINAL_COMMAND"] = command
    proc = subprocess.run(  # noqa: S603 - test runs the script under test
        [sys.executable, "-I", str(SCRIPT)], env=env, capture_output=True, text=True,
        timeout=20, check=False,
    )  # fmt: skip
    lines = proc.stdout.strip().splitlines()
    assert len(lines) == 1, proc.stdout + proc.stderr
    return proc.returncode, json.loads(lines[0])


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf /",
        "block_ip 203.0.113.7; id",
        "block_ip 203.0.113.7 && id",
        "block_ip 203.0.113.7|id",
        "block_ip $(id)",
        "block_ip `id`",
        "block_ip 203.0.113.7\nid",
        "block_ip\t203.0.113.7",
        "block_ip  203.0.113.7",
        " block_ip 203.0.113.7",
        "block_ip 203.0.113.7 ",
        "block_ip 203.0.113.7 extra",
        "block_ip",
        "block_ip 203.0.113.0/24",
        "block_ip 127.0.0.1",
        "block_ip 0.0.0.0",
        "block_ip 224.0.0.1",
        "block_ip ::ffff:203.0.113.7",
        "block_ip --dry-run",
        "block_ip 203.0.113.7 --dry-run",
        "block_ip --root 203.0.113.7",
        "lock_user root",
        "lock_user bastion",
        "lock_user -oProxyCommand=id",
        "lock_user Alice",
        "lock_user ../../etc",
        "lock_user alïce",
        "kill_sessions " + "a" * 40,
        "remove_ssh_key alice MD5:aa:bb",
        "remove_ssh_key alice",
        "disable_cron /etc/passwd",
        "disable_cron /etc/cron.d/../shadow",
        "disable_cron /var/spool/cron/crontabs/../../x",
        "disable_unit ../x.service",
        "disable_unit -x.service",
        "disable_unit evil.socket",
        "disable_unit ssh.service",
        "disable_unit sshd.service",
        "disable_unit rsyslog.service",
        "disable_unit systemd-logind.service",
        "disable_unit bastion-firewall.service",
        "isolate_server now",
        "ping now",
        "--root block_ip 203.0.113.7",
        "--boot",
        "x" * 600,
        "",
    ],
)
def test_forced_command_rejects(command: str) -> None:
    code, out = _forced(command)
    assert code == 2 and out["status"] == "rejected", (command, out)
    assert out["v"] == 1 and out["message"]


def test_interactive_login_is_rejected() -> None:
    code, out = _forced(None)
    assert code == 2 and out["message"] == "interactive logins are not allowed"


def test_ping_needs_no_privileges() -> None:
    code, out = _forced("ping")
    assert code == 0 and out["status"] == "done"
    assert out["actions"] == sorted(backend_actions.ACTIONS)


def test_root_mode_and_unknown_invocations_are_refused_without_root() -> None:
    for argv in (["--root", "block_ip", "203.0.113.7"], ["--boot"], ["block_ip", "1.2.3.4"]):
        proc = subprocess.run(  # noqa: S603
            [sys.executable, "-I", str(SCRIPT), *argv], capture_output=True, text=True,
            timeout=20, check=False, env={"PATH": "/usr/bin:/bin"},
        )  # fmt: skip
        assert proc.returncode == 2, argv
        assert json.loads(proc.stdout)["status"] == "rejected"


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("block_ip 203.0.113.7", ("block_ip", False, ["203.0.113.7"])),
        ("block_ip --dry-run 2001:db8::1", ("block_ip", True, ["2001:db8::1"])),
        ("lock_user host$", ("lock_user", False, ["host$"])),
        ("remove_ssh_key deploy " + FP, ("remove_ssh_key", False, ["deploy", FP])),
        ("disable_cron /var/spool/cron/crontabs/www-data",
         ("disable_cron", False, ["/var/spool/cron/crontabs/www-data"])),
        ("disable_unit evil@1.service", ("disable_unit", False, ["evil@1.service"])),
        ("isolate_server --dry-run", ("isolate_server", True, [])),
    ],
)  # fmt: skip
def test_parse_accepts_real_requests(command: str, expected: tuple[str, bool, list[str]]) -> None:
    assert ba.parse(ba.split_command(command)) == expected


def test_server_and_backend_agree_on_actions_and_patterns() -> None:
    assert set(ba.ACTIONS) == set(backend_actions.ACTIONS)
    assert ba.PROTECTED_UNITS == backend_actions.PROTECTED_UNITS
    assert ba.PROTECTED_UNIT_PREFIXES == backend_actions.PROTECTED_UNIT_PREFIXES
    for spec in backend_actions.ACTIONS.values():
        assert len(ba.ACTIONS[spec.id]) == len(spec.params.model_fields), spec.id
    pairs = [
        (ba.USERNAME_RE, backend_actions.USERNAME_RE),
        (ba.FINGERPRINT_RE, backend_actions.FINGERPRINT_RE),
        (ba.CRON_FILE_RE, backend_actions.CRON_FILE_RE),
    ]
    samples = ["alice", "host$", "Alice", "-x", FP, "/etc/cron.d/x", "/etc/cron.d/../x",
               "/var/spool/cron/crontabs/bob", "a" * 33]  # fmt: skip
    for server_re, backend_re in pairs:
        for s in samples:
            assert bool(server_re.fullmatch(s)) == bool(backend_re.fullmatch(s)), (s, server_re)


def test_fingerprint_matches_openssh() -> None:
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))
    b64 = base64.b64encode(blob).decode()
    want = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert ba.fingerprint(f"ssh-ed25519 {b64} me@host\n") == want
    assert ba.fingerprint(f'from="10.0.0.1",command="echo ssh-rsa x" ssh-ed25519 {b64} c') == want
    assert ba.fingerprint(f"ssh-rsa {b64}") is None  # type in the blob must match
    assert ba.fingerprint("ssh-ed25519 not-base64!") is None


def test_sudoers_rules_cover_exactly_the_actions() -> None:
    text = INSTALLER.read_text()
    rules = [ln for ln in text.splitlines() if ln.startswith("Cmnd_Alias BASTION_")]
    covered = set()
    for line in rules:
        assert "$ACTION ^--root (" in line and line.endswith("\\$"), line
        covered.update(line.split("^--root (")[1].split(")")[0].split("|"))
    assert covered == set(backend_actions.ACTIONS)
    assert "NOPASSWD: BASTION_IP, BASTION_USER, BASTION_KEY, BASTION_CRON, BASTION_UNIT, " \
           "BASTION_HOST" in text  # fmt: skip
    assert "ALL=(root) NOPASSWD: ALL" not in text


def test_script_is_plain_stdlib() -> None:
    source = SCRIPT.read_text()
    assert source.startswith("#!/usr/bin/python3 -I\n")
    for banned in ("shell=True", "os.system", "eval(", "exec(", "pickle", "import requests"):
        assert banned not in source, banned


def test_installer_and_script_paths_agree() -> None:
    assert Path("/usr/local/lib/bastion/bastion-action") == Path(ba.SELF)
    assert "LIB=/usr/local/lib/bastion" in INSTALLER.read_text()
