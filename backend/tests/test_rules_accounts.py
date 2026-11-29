"""WP-11 rules R05-R08: true positives and benign cases per rule."""

from datetime import timedelta
from typing import Any

from app.detect.base import EventView, Severity
from app.detect.rules.r05_new_user import NewUser
from app.detect.rules.r06_admin_rights import AdminRights
from app.detect.rules.r07_ssh_keys import SshKeys
from app.detect.rules.r08_privilege_misuse import PrivilegeMisuse, is_shell
from app.detect.testing import OTHER_SERVER, T0, event, run_rule

S = timedelta(seconds=1)
M = timedelta(minutes=1)
D = timedelta(days=1)
NOW = T0 + timedelta(hours=1)


def created(user: str, uid: int | None, **kw: Any) -> EventView:
    return event(
        "user_created",
        outcome="success",
        target_user=user,
        target_uid=uid,
        details={"home": f"/home/{user}", "shell": "/bin/bash"},
        **kw,
    )


# --- R05 -------------------------------------------------------------------------------------
class TestR05:
    rule = NewUser()

    def test_new_regular_user(self) -> None:
        [a] = run_rule(self.rule, [created("mallory", 1002)])
        assert a.title == "New local user mallory (uid 1002)" and a.severity == Severity.MEDIUM
        assert a.entities["home"] == "/home/mallory" and a.entities["kind"] == "user"

    def test_second_uid0_account(self) -> None:
        [a] = run_rule(self.rule, [created("toor", 0)])
        assert a.severity == Severity.CRITICAL and "UID 0" in a.title

    def test_existing_user_changed_to_uid0(self) -> None:
        e = event(
            "user_changed",
            target_user="bob",
            target_uid=0,
            details={"attribute": "UID", "old_value": "1001", "new_value": "0"},
        )
        [a] = run_rule(self.rule, [e])
        assert a.severity == Severity.CRITICAL and a.entities["kind"] == "uid0"

    def test_uid0_is_reported_even_when_ignored(self) -> None:
        [a] = run_rule(self.rule, [created("svc-x", 0)], config={"ignore_users": ["svc-*"]})
        assert a.severity == Severity.CRITICAL

    def test_system_user_is_low(self) -> None:
        [a] = run_rule(self.rule, [created("postgres", 114)])
        assert a.severity == Severity.LOW

    def test_benign_planned_user_tuned_out(self) -> None:
        cfg = {"ignore_users": ["deploy", "svc-*"]}
        assert (
            run_rule(self.rule, [created("deploy", 1003), created("svc-backup", 1004)], config=cfg)
            == []
        )

    def test_benign_system_users_tuned_out(self) -> None:
        assert (
            run_rule(self.rule, [created("postgres", 114)], config={"report_system_users": False})
            == []
        )

    def test_benign_other_user_changes(self) -> None:
        events = [
            event("user_changed", target_user="bob", details={"attribute": "shell"}),
            event("user_changed", target_user="root", target_uid=0, details={"attribute": "UID"}),
            event("user_changed", target_user="bob", target_uid=2000, details={"attribute": "UID"}),
        ]
        assert run_rule(self.rule, events) == []


# --- R06 -------------------------------------------------------------------------------------
def sudoers_write(
    path: str = "/etc/sudoers.d/90-x", exe: str = "/usr/bin/tee", **kw: Any
) -> EventView:
    return event(
        "file_access",
        outcome="success",
        target_file=path,
        actor_user="alice",
        actor_process=exe,
        details={"audit_key": "bastion_sudoers"},
        **kw,
    )


class TestR06:
    rule = AdminRights()

    def test_added_to_sudo(self) -> None:
        e = event("group_member_added", target_user="mallory", target_group="sudo")
        [a] = run_rule(self.rule, [e])
        assert a.title == "mallory added to admin group sudo" and a.severity is None

    def test_added_to_wheel_by_someone(self) -> None:
        e = event("group_member_added", target_user="eve", target_group="wheel", actor_user="bob")
        [a] = run_rule(self.rule, [e])
        assert a.entities["by_user"] == "bob"

    def test_sudoers_written(self) -> None:
        [a] = run_rule(self.rule, [sudoers_write()])
        assert a.title == "sudoers changed: /etc/sudoers.d/90-x by alice"
        assert a.entities["process"] == "/usr/bin/tee"

    def test_custom_admin_group(self) -> None:
        e = event("group_member_added", target_user="x", target_group="ops-admins")
        assert run_rule(self.rule, [e], config={"admin_groups": ["ops-admins"]})

    def test_benign_other_groups(self) -> None:
        events = [
            event("group_member_added", target_user="bob", target_group=g)
            for g in ("docker", "www-data", "users")
        ]
        assert run_rule(self.rule, events) == []

    def test_benign_package_upgrade_writes_sudoers(self) -> None:
        assert run_rule(self.rule, [sudoers_write("/etc/sudoers", "/usr/bin/dpkg")]) == []

    def test_benign_config_management_tuned_out(self) -> None:
        cfg = {"ignore_exes": ["/usr/bin/python3*"], "ignore_users": ["ansible"]}
        events = [
            sudoers_write(exe="/usr/bin/python3.12"),
            event("group_member_added", target_user="ansible", target_group="sudo"),
        ]
        assert run_rule(self.rule, events, config=cfg) == []

    def test_benign_other_audit_keys(self) -> None:
        e = event(
            "file_access", target_file="/etc/passwd", details={"audit_key": "bastion_identity"}
        )
        assert run_rule(self.rule, [e]) == []


# --- R07 -------------------------------------------------------------------------------------
def key_login(
    user: str = "alice", fp: str = "SHA256:known", at: timedelta = timedelta(0), **kw: Any
) -> EventView:
    return event(
        "ssh_login",
        outcome="success",
        actor_user=user,
        src_ip="198.51.100.20",
        at=at,
        details={"method": "publickey", "key_type": "ED25519", "key_fingerprint": fp},
        **kw,
    )


def keys_write(path: str = "/root/.ssh/authorized_keys", **kw: Any) -> EventView:
    return event(
        "file_access",
        outcome="success",
        target_file=path,
        actor_user="alice",
        actor_process="/usr/bin/tee",
        details={"audit_key": "bastion_ssh_keys"},
        **kw,
    )


def known_history(user: str = "alice") -> list[EventView]:
    return [key_login(user, at=-(i + 2) * D) for i in range(4)]


class TestR07:
    rule = SshKeys()

    def test_authorized_keys_written(self) -> None:
        [a] = run_rule(self.rule, [keys_write()], now=NOW)
        assert a.entities["user"] == "root" and a.entities["signal"] == "auditd"
        assert a.severity is None  # high

    def test_unknown_key_login(self) -> None:
        events = [*known_history(), key_login(fp="SHA256:evil")]
        [a] = run_rule(self.rule, events, now=NOW)
        assert (
            a.entities["key_fingerprint"] == "SHA256:evil" and a.entities["key_type"] == "ED25519"
        )
        assert a.severity == Severity.MEDIUM and a.entities["known_keys"] == 1

    def test_unknown_key_reported_once_per_key(self) -> None:
        events = [*known_history(), key_login(fp="SHA256:evil"), key_login(fp="SHA256:evil", at=M)]
        assert len(run_rule(self.rule, events, now=NOW)) == 1

    def test_home_user_keys_written(self) -> None:
        [a] = run_rule(self.rule, [keys_write("/home/bob/.ssh/authorized_keys2")], now=NOW)
        assert a.entities["user"] == "bob"

    def test_benign_known_key(self) -> None:
        assert run_rule(self.rule, [*known_history(), key_login()], now=NOW) == []

    def test_benign_no_history_yet(self) -> None:
        events = [key_login(fp="SHA256:a", at=-D), key_login(fp="SHA256:b")]
        assert run_rule(self.rule, events, now=NOW) == []

    def test_benign_other_files_and_tuned_tools(self) -> None:
        tuned = event(
            "file_access",
            target_file="/root/.ssh/authorized_keys",
            actor_process="/usr/bin/puppet",
            details={"audit_key": "bastion_ssh_keys"},
        )
        cfg = {"ignore_exes": ["/usr/bin/puppet"]}
        events = [keys_write("/root/.ssh/known_hosts"), tuned]
        assert run_rule(self.rule, events, config=cfg, now=NOW) == []

    def test_benign_password_login_and_bastion(self) -> None:
        pw = event(
            "ssh_login", outcome="success", actor_user="alice", details={"method": "password"}
        )
        events = [*known_history("bastion"), key_login("bastion", fp="SHA256:rotated"), pw]
        assert run_rule(self.rule, events, now=NOW) == []


# --- R08 -------------------------------------------------------------------------------------
def sudo(command: str, user: str = "alice", **kw: Any) -> EventView:
    return event(
        "sudo_command",
        outcome="success",
        actor_user=user,
        target_user="root",
        command=command,
        **kw,
    )


class TestR08:
    rule = PrivilegeMisuse()

    def test_not_in_sudoers(self) -> None:
        e = event(
            "sudo_not_in_sudoers", outcome="failure", actor_user="www-data", command="/bin/id"
        )
        [a] = run_rule(self.rule, [e])
        assert a.severity == Severity.HIGH and a.entities["kind"] == "not_in_sudoers"

    def test_repeated_sudo_failures(self) -> None:
        e = event("sudo_auth_failed", outcome="failure", actor_user="bob", details={"attempts": 3})
        [a] = run_rule(self.rule, [e])
        assert a.entities["attempts"] == 3 and a.title == "3 failed sudo attempts by bob"

    def test_repeated_su_failures(self) -> None:
        events = [
            event("su", outcome="failure", actor_user="bob", target_user="root", at=i * S)
            for i in range(4)
        ]
        [a] = run_rule(self.rule, events)
        assert a.entities["kind"] == "su_failures" and a.event_count == 4

    def test_sudo_root_shell(self) -> None:
        for cmd in ("/usr/bin/bash", "/bin/su -", "/usr/bin/zsh -l"):
            [a] = run_rule(self.rule, [sudo(cmd)])
            assert a.entities["kind"] == "root_shell", cmd

    def test_command_not_allowed(self) -> None:
        e = event(
            "sudo_command_not_allowed", outcome="failure", actor_user="bob", command="/bin/cat"
        )
        assert run_rule(self.rule, [e])[0].entities["kind"] == "not_allowed"

    def test_benign_normal_sudo(self) -> None:
        events = [
            sudo("/usr/bin/apt update"),
            sudo("/usr/bin/systemctl restart nginx"),
            sudo("/bin/bash -c 'echo hi'"),
        ]
        assert run_rule(self.rule, events) == []

    def test_benign_single_typo(self) -> None:
        e = event("sudo_auth_failed", outcome="failure", actor_user="bob", details={"attempts": 1})
        ok_su = event("su", outcome="success", actor_user="bob", target_user="root")
        assert run_rule(self.rule, [e, ok_su]) == []

    def test_benign_admin_shells_tuned_out(self) -> None:
        cfg = {"allow_shell_users": ["alice", "ops-*"]}
        events = [sudo("/usr/bin/bash"), sudo("/bin/su -", user="ops-jo")]
        assert run_rule(self.rule, events, config=cfg) == []

    def test_benign_failures_spread_over_windows_and_servers(self) -> None:
        events = [
            event("su", outcome="failure", actor_user="bob", at=0 * M),
            event("su", outcome="failure", actor_user="bob", at=15 * M, server_id=OTHER_SERVER),
            event("su", outcome="failure", actor_user="bob", at=30 * M),
        ]
        assert run_rule(self.rule, events) == []


def test_is_shell() -> None:
    assert is_shell("/bin/bash", ("bash",)) and is_shell("bash -i", ("bash",))
    assert not is_shell("/bin/bash -c ls", ("bash",)) and not is_shell("/usr/bin/vim", ("bash",))
    assert not is_shell(None, ("bash",)) and not is_shell("", ("bash",))
