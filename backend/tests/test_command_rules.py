# ruff: noqa: S108, E501  (literal attacker command lines from the attack simulation)
"""F5 and F6 of the 2026-12-06 attack simulation.

F5: root-level changes made with sudo (sudoers.d, /etc/passwd, /etc/cron.d,
chmod 4755) are read from the sudo command line. F6: report windows use the
time Bastion received an event, so a backdated line is still reported.
"""

from datetime import timedelta
from typing import Any

import pytest

from app.detect.base import EventView, Severity
from app.detect.commands import setuid_targets, writes_under, written_files
from app.detect.rules.r03_privileged_login import PrivilegedLogin
from app.detect.rules.r04_new_source import NewSource
from app.detect.rules.r05_new_user import NewUser
from app.detect.rules.r06_admin_rights import AdminRights
from app.detect.rules.r09_persistence import Persistence
from app.detect.rules.r10_defense_evasion import DefenseEvasion
from app.detect.rules.r12_suspicious_exec import SuspiciousExec
from app.detect.testing import T0, event, run_rule

D = timedelta(days=1)


def sudo(command: str, user: str = "alice", **kw: Any) -> EventView:
    return event(
        "sudo_command", outcome="success", actor_user=user, target_user="root",
        command=command, **kw,
    )  # fmt: skip


# --- what a command writes -------------------------------------------------------------------
@pytest.mark.parametrize(
    ("command", "paths"),
    [
        ("/usr/bin/bash -c echo \"bob ALL=(ALL) NOPASSWD:ALL\" > /etc/sudoers.d/90-bob",
         ["/etc/sudoers.d/90-bob"]),
        ("/usr/bin/bash -c echo svc:x:0:0::/root:/bin/bash >> /etc/passwd", ["/etc/passwd"]),
        ("/usr/bin/tee -a /etc/sudoers", ["/etc/sudoers"]),
        ("/usr/bin/cp /tmp/x /etc/cron.d/job", ["/etc/cron.d/job"]),
        ("/usr/bin/sed -i s/a/b/ /etc/passwd", ["/etc/passwd"]),
        ("/usr/sbin/visudo", ["/etc/sudoers"]),
        ("/usr/bin/bash -c printf 'x' >/etc/cron.d/0update", ["/etc/cron.d/0update"]),
        ("/usr/bin/bash -c echo x>/etc/passwd", ["/etc/passwd"]),
        ("/usr/bin/dd if=/tmp/x of=/etc/shadow", ["/etc/shadow"]),
        ("/usr/bin/env FOO=1 /usr/bin/tee /etc/group", ["/etc/group"]),
        ("/usr/bin/sh -c cat /etc/passwd 2>/dev/null; id", ["/dev/null"]),
    ],
)  # fmt: skip
def test_written_files(command: str, paths: list[str]) -> None:
    assert [c.path for c in written_files(command)] == paths


@pytest.mark.parametrize(
    "command",
    [
        "/usr/bin/cat /etc/passwd",
        "/usr/bin/grep alice /etc/passwd",
        "/usr/bin/cp /etc/passwd /tmp/passwd.bak",
        "/usr/sbin/visudo -c -f /tmp/check",  # an explicit other file
        "/usr/bin/less /etc/sudoers",
        "/usr/bin/apt-get install -y nginx",
    ],
)
def test_reads_are_not_writes(command: str) -> None:
    assert writes_under(command, ("/etc/passwd", "/etc/sudoers", "/etc/sudoers.d")) is None


@pytest.mark.parametrize(
    ("command", "targets"),
    [
        ("/usr/bin/bash -c cp /bin/bash /var/tmp/.sh && chmod 4755 /var/tmp/.sh", ["/var/tmp/.sh"]),
        ("/usr/bin/chmod u+s /usr/local/bin/x", ["/usr/local/bin/x"]),
        ("/usr/bin/chmod g+s,o-w /srv/x", ["/srv/x"]),
        ("/usr/bin/chmod 2755 /srv/x", ["/srv/x"]),
        ("/usr/bin/chmod 755 /srv/x", []),
        ("/usr/bin/chmod 1777 /srv/tmp", []),  # sticky bit only
        ("/usr/bin/chmod +x /srv/x", []),
    ],
)  # fmt: skip
def test_setuid_targets(command: str, targets: list[str]) -> None:
    assert setuid_targets(command) == targets


def test_huge_hostile_command_is_bounded() -> None:
    command = "> " * 50_000 + "/etc/passwd"
    written_files(command)  # must return quickly and not raise
    assert setuid_targets("chmod " * 50_000) == []


# --- rules -----------------------------------------------------------------------------------
def test_r06_sudoers_drop_in_written_with_sudo() -> None:
    # P06
    [a] = run_rule(AdminRights(), [sudo(
        "/usr/bin/bash -c echo \"bob ALL=(ALL) NOPASSWD:ALL\" > /etc/sudoers.d/90-bob")])  # fmt: skip
    assert a.title == "sudoers changed with sudo: /etc/sudoers.d/90-bob by alice"
    assert a.entities["file"] == "/etc/sudoers.d/90-bob" and a.entities["signal"] == "sudo"


def test_r06_denied_sudo_is_not_a_change() -> None:
    denied = event("sudo_not_allowed", outcome="failure", actor_user="bob",
                   command="/usr/bin/tee /etc/sudoers")  # fmt: skip
    assert run_rule(AdminRights(), [denied]) == []


def test_r05_uid0_line_appended_to_passwd() -> None:
    # P07
    [a] = run_rule(
        NewUser(), [sudo("/usr/bin/bash -c echo svc:x:0:0::/root:/bin/bash >> /etc/passwd")]
    )
    assert a.severity == Severity.CRITICAL
    assert (a.entities["user"], a.entities["uid"], a.entities["kind"]) == ("svc", 0, "uid0")


def test_r05_other_passwd_edit_is_high() -> None:
    [a] = run_rule(NewUser(), [sudo("/usr/sbin/vipw")])
    assert a.severity == Severity.HIGH and a.entities["kind"] == "account_file_edit"


def test_r09_cron_file_written_with_sudo() -> None:
    # P09
    cmd = '/usr/bin/bash -c cp /bin/true /tmp/.u && printf "* * * * * root /tmp/.u\\n" > /etc/cron.d/0update'
    [a] = run_rule(Persistence(), [sudo(cmd)])
    assert a.title == "cron file written with sudo: /etc/cron.d/0update"
    assert a.entities["kind"] == "cron_file" and a.severity == Severity.HIGH


def test_r09_unit_file_written_with_sudo() -> None:
    # P10: no 7-day baseline needed when the write itself is logged
    cmd = "/usr/bin/bash -c printf x > /etc/systemd/system/sysupd.service && systemctl enable --now sysupd"
    [a] = run_rule(Persistence(), [sudo(cmd)])
    assert a.entities["kind"] == "systemd_file"


def test_r12_setuid_shell_copy() -> None:
    # P17
    [a] = run_rule(SuspiciousExec(), [sudo(
        "/usr/bin/bash -c cp /bin/bash /var/tmp/.sh && chmod 4755 /var/tmp/.sh")])  # fmt: skip
    assert a.entities["kind"] == "setuid" and a.severity == Severity.CRITICAL


def test_r10_logging_config_written_with_sudo() -> None:
    # D07/K4 when the filter is written with sudo
    cmd = "/usr/bin/bash -c echo 'if $syslogfacility-text == \"auth\" then stop' > /etc/rsyslog.d/00-q.conf"
    [a] = run_rule(DefenseEvasion(), [sudo(cmd)])
    assert a.title.startswith("logging configuration changed (/etc/rsyslog.d/00-q.conf)")
    assert a.severity == Severity.HIGH


def test_benign_admin_commands_stay_quiet() -> None:
    benign = [
        sudo("/usr/bin/apt-get install -y nginx"),
        sudo("/usr/bin/systemctl restart nginx"),
        sudo("/usr/bin/cat /etc/sudoers"),
        sudo("/usr/bin/tail -f /var/log/syslog"),
        sudo("/usr/sbin/useradd -m carol"),  # useradd logs its own line for R05
        sudo("/usr/bin/chmod 640 /etc/nginx/key.pem"),
    ]
    for rule in (AdminRights(), NewUser(), Persistence(), SuspiciousExec(), DefenseEvasion()):
        assert run_rule(rule, benign) == [], rule.id


# --- F6: backdated events --------------------------------------------------------------------
def test_backdated_root_login_is_still_reported() -> None:
    # The server's clock says two days ago; Bastion received it just now.
    login = event("ssh_login", outcome="success", actor_user="root", src_ip="203.0.113.9",
                  at=-2 * D, received_at=T0)  # fmt: skip
    assert len(run_rule(PrivilegedLogin(), [login], now=T0)) == 1
    assert run_rule(PrivilegedLogin(), [login.__class__(**{**login.__dict__, "received_at": None})],
                    now=T0) == []  # fmt: skip


def test_backdated_login_from_a_new_network_is_still_reported() -> None:
    history = [
        event(
            "ssh_login",
            outcome="success",
            actor_user="alice",
            src_ip="198.51.100.20",
            at=-i * D,
            received_at=T0 - i * D,
        )
        for i in range(10, 3, -1)
    ]
    backdated = event("ssh_login", outcome="success", actor_user="alice", src_ip="203.0.113.9",
                      at=-40 * D, received_at=T0)  # fmt: skip
    [a] = run_rule(NewSource(), [*history, backdated], now=T0)
    assert a.entities["network"] == "203.0.113.0/24"


def test_backdated_unit_does_not_reset_the_baseline() -> None:
    history = [
        event(
            "unit_started",
            outcome="success",
            target_unit="nginx.service",
            at=-i * D,
            received_at=T0 - i * D,
        )
        for i in range(20, 0, -1)
    ]
    new = event("unit_started", outcome="success", target_unit="sysupd.service", at=-60 * D,
                received_at=T0)  # fmt: skip
    [a] = run_rule(Persistence(), [*history, new], now=T0)
    assert a.entities["unit"] == "sysupd.service"
