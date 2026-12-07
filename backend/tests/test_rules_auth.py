"""WP-10 rules R01-R04: true positives and benign cases per rule."""

import uuid
from datetime import timedelta
from typing import Any

from app.detect.base import EventView, Severity
from app.detect.rules.r01_ssh_brute_force import SshBruteForce
from app.detect.rules.r02_success_after_failures import SuccessAfterFailures
from app.detect.rules.r03_privileged_login import PrivilegedLogin
from app.detect.rules.r04_new_source import NewSource
from app.detect.testing import OTHER_SERVER, SERVER, T0, event, run_rule

ATTACKER = "203.0.113.9"
ADMIN_IP = "198.51.100.20"
S = timedelta(seconds=1)
M = timedelta(minutes=1)
D = timedelta(days=1)


def failed(
    user: str = "root", ip: str = ATTACKER, at: timedelta = timedelta(0), **kw: Any
) -> EventView:
    return event(
        "ssh_login",
        outcome="failure",
        actor_user=user,
        src_ip=ip,
        at=at,
        **({"details": {"method": "password"}} | kw),
    )


def invalid(user: str, ip: str = ATTACKER, at: timedelta = timedelta(0)) -> EventView:
    return event("ssh_invalid_user", outcome="failure", actor_user=user, src_ip=ip, at=at)


def ok(
    user: str = "alice", ip: str = ADMIN_IP, at: timedelta = timedelta(0), **kw: Any
) -> EventView:
    return event(
        "ssh_login",
        outcome="success",
        actor_user=user,
        src_ip=ip,
        at=at,
        **({"details": {"method": "publickey"}} | kw),
    )


# --- R01 -------------------------------------------------------------------------------------
class TestR01:
    rule = SshBruteForce()

    def test_brute_force_on_one_account(self) -> None:
        [a] = run_rule(self.rule, [failed(at=i * S) for i in range(25)])
        assert a.entities["attempts"] == 25 and a.entities["users"] == ["root"]
        assert "brute force" in a.title and a.severity == Severity.MEDIUM

    def test_password_spray_across_accounts(self) -> None:
        users = ["admin", "test", "oracle", "ubuntu", "pi", "git"]
        events = [invalid(u, at=i * S) for i, u in enumerate(users)]
        events += [failed(u, at=i * S, details={"invalid_user": True}) for i, u in enumerate(users)]
        [a] = run_rule(self.rule, events)
        assert "password spray" in a.title and a.entities["user_count"] == 6
        assert a.entities["attempts"] == 6  # "Invalid user" + "Failed password" count once

    def test_burst_split_by_a_window_boundary(self) -> None:
        # A12 (2026-12-07): 9 tries on 3 servers; server 2 straddles 12:00, so each
        # half of the fixed window sees only 2 servers.
        third = uuid.UUID("00000000-0000-4000-8000-000000000003")
        events = [
            failed(user, at=(n * 3 + k) * 3 * S - 14 * S, server_id=srv)
            for n, srv in enumerate((SERVER, OTHER_SERVER, third))
            for k, user in enumerate(("alice", "bob", "carol"))
        ]
        [a] = run_rule(self.rule, events)
        assert len(a.entities["servers"]) == 3 and a.dedup_key.split(":")[1] == "10m+"

    def test_long_attack_is_reported_once_per_window(self) -> None:
        # The second grid only adds what the first missed.
        events = [failed(at=i * 20 * S) for i in range(90)]  # 3/min for 30 min
        drafts = run_rule(self.rule, events)
        assert {d.dedup_key.split(":")[1] for d in drafts} == {"10m"}
        ids = [i for d in drafts for i in d.evidence]
        assert len(ids) == len(set(ids)) == 90

    def test_one_address_across_servers(self) -> None:
        events = [failed(at=i * S) for i in range(2)]
        events += [failed(at=i * S, server_id=OTHER_SERVER) for i in range(2)]
        [a] = run_rule(self.rule, events, config={"spray_servers": 2})
        assert a.severity == Severity.HIGH and a.server_id is None
        assert len(a.entities["servers"]) == 2

    def test_huge_bursts_are_high(self) -> None:
        [a] = run_rule(
            self.rule, [failed(at=i * 100 * timedelta(milliseconds=1)) for i in range(250)]
        )
        assert a.severity == Severity.HIGH

    def test_benign_admin_typos(self) -> None:
        assert run_rule(self.rule, [failed("alice", ADMIN_IP, at=i * M) for i in range(3)]) == []

    def test_benign_spread_over_time(self) -> None:
        # 9 failures in a 10-minute window and 9 in an hour stay under both thresholds.
        events = [failed(at=i * 60 * S) for i in range(9)]
        assert run_rule(self.rule, events) == []

    def test_burst_under_the_old_threshold(self) -> None:
        # A10 of the 2026-12-06 attack simulation: 15 tries went unseen with a threshold of 20.
        [a] = run_rule(self.rule, [failed("alice", at=i * 10 * S) for i in range(15)])
        assert a.entities["attempts"] == 15 and a.entities["src_ip"] == ATTACKER

    def test_slow_guessing_over_an_hour(self) -> None:
        # 5 tries every 10 minutes for an hour: no window reaches 10, the hour reaches 30.
        events = [failed("alice", at=i * 2 * M) for i in range(30)]
        [a] = run_rule(self.rule, events)
        assert a.title.startswith("Slow SSH guessing") and a.entities["attempts"] == 30
        assert a.dedup_key.startswith(f"{ATTACKER}:1h:")

    def test_slow_guessing_is_not_reported_twice_with_a_burst(self) -> None:
        drafts = run_rule(self.rule, [failed("alice", at=i * 20 * S) for i in range(40)])
        assert not any(d.title.startswith("Slow") for d in drafts)

    def test_distributed_guessing_on_one_account(self) -> None:
        # A11/K5: 5 addresses x 5 tries on alice, each address under the threshold.
        events = [
            failed("alice", f"203.0.113.{k}", at=(k * 5 + i) * 10 * S)
            for k in range(1, 6)
            for i in range(5)
        ]
        [a] = run_rule(self.rule, events)
        assert a.title.startswith("Distributed SSH guessing on alice")
        assert a.entities["attempts"] == 25 and a.entities["source_count"] == 5
        assert a.entities["src_ips"] == [f"203.0.113.{k}" for k in range(1, 6)]
        assert "src_ip" not in a.entities

    def test_distributed_skips_root_and_unknown_accounts(self) -> None:
        # Botnet background noise: single tries on root, or on accounts that don't exist.
        events = [failed("root", f"203.0.113.{i}", at=i * S) for i in range(1, 40)]
        events += [
            failed("oracle", f"198.51.100.{i}", at=i * S, details={"invalid_user": True})
            for i in range(1, 40)
        ]
        assert run_rule(self.rule, events) == []

    def test_distributed_counts_each_server_on_its_own(self) -> None:
        # Local accounts are per server: alice on two servers are two accounts.
        events = [
            failed("alice", f"203.0.113.{n * 10 + k}", at=(k * 3 + i) * 10 * S, server_id=srv)
            for n, srv in enumerate((SERVER, OTHER_SERVER))
            for k in range(3)
            for i in range(3)
        ]
        # 18 tries from 6 addresses together, but 9 from 3 per server: under the threshold.
        assert run_rule(self.rule, events) == []

    def test_benign_ignored_monitoring_address(self) -> None:
        events = [failed("probe", "192.0.2.50", at=i * S) for i in range(50)]
        assert run_rule(self.rule, events, config={"ignore_src": ["192.0.2.0/24"]}) == []

    def test_benign_many_addresses_few_attempts_each(self) -> None:
        events = [failed(ip=f"203.0.113.{i}", at=i * S) for i in range(1, 40)]
        assert run_rule(self.rule, events) == []

    def test_tenant_threshold_override(self) -> None:
        events = [failed(at=i * S) for i in range(8)]
        assert run_rule(self.rule, events) == []
        assert len(run_rule(self.rule, events, config={"attempts": 8})) == 1


# --- R02 -------------------------------------------------------------------------------------
class TestR02:
    rule = SuccessAfterFailures()

    def test_success_after_failures(self) -> None:
        events = [failed("bob", at=i * S) for i in range(6)] + [ok("bob", ATTACKER, at=10 * S)]
        [a] = run_rule(self.rule, events)
        assert a.entities["failures"] == 6 and a.entities["failures_same_user"] == 6
        assert a.severity is None  # rule default (high)
        assert len(a.evidence) == 7

    def test_root_success_is_critical(self) -> None:
        events = [failed("root", at=i * S) for i in range(5)] + [ok("root", ATTACKER, at=6 * S)]
        [a] = run_rule(self.rule, events)
        assert a.severity == Severity.CRITICAL

    def test_spray_then_success_on_other_account(self) -> None:
        events = [failed(u, at=i * S) for i, u in enumerate(["a", "b", "c", "d", "e"])]
        events.append(ok("deploy", ATTACKER, at=M))
        [a] = run_rule(self.rule, events)
        assert a.entities["user"] == "deploy" and a.entities["failures_same_user"] == 0

    def test_benign_typo_then_success(self) -> None:
        events = [failed("alice", ADMIN_IP, at=i * S) for i in range(2)] + [ok(at=5 * S)]
        assert run_rule(self.rule, events) == []

    def test_benign_failures_long_before(self) -> None:
        events = [failed("bob", at=i * S) for i in range(10)] + [ok("bob", ATTACKER, at=2 * 60 * M)]
        assert run_rule(self.rule, events) == []

    def test_benign_failures_from_another_address(self) -> None:
        events = [failed("bob", at=i * S) for i in range(10)] + [ok("bob", ADMIN_IP, at=M)]
        assert run_rule(self.rule, events) == []

    def test_benign_ignored_source(self) -> None:
        events = [failed("ci", "10.0.0.5", at=i * S) for i in range(10)] + [
            ok("ci", "10.0.0.5", at=M)
        ]
        assert run_rule(self.rule, events, config={"ignore_src": ["10.0.0.0/8"]}) == []


# --- R03 -------------------------------------------------------------------------------------
class TestR03:
    rule = PrivilegedLogin()
    now = T0 + timedelta(hours=1)

    def test_root_login(self) -> None:
        [a] = run_rule(self.rule, [ok("root", ATTACKER)], now=self.now)
        assert a.entities["reason"] == "root" and a.title == f"Root login over SSH from {ATTACKER}"

    def test_service_account_login(self) -> None:
        [a] = run_rule(self.rule, [ok("www-data", ATTACKER)], now=self.now)
        assert a.entities["reason"] == "service_account"

    def test_locked_account_login(self) -> None:
        events = [
            event("user_locked", outcome="success", target_user="carol", at=-2 * D),
            ok("carol", ATTACKER),
        ]
        [a] = run_rule(self.rule, events, now=self.now)
        assert a.entities["reason"] == "disabled_account" and a.severity == Severity.CRITICAL
        assert "locked account carol" in a.title and len(a.evidence) == 2

    def test_deleted_account_login(self) -> None:
        events = [
            event("user_deleted", outcome="success", target_user="dave", at=-D),
            ok("dave", ATTACKER),
        ]
        [a] = run_rule(self.rule, events, now=self.now)
        assert "deleted account dave" in a.title

    def test_benign_normal_user(self) -> None:
        assert run_rule(self.rule, [ok("alice")], now=self.now) == []

    def test_benign_root_from_admin_network(self) -> None:
        cfg = {"allow_root_from": ["198.51.100.0/24"]}
        assert run_rule(self.rule, [ok("root", ADMIN_IP)], config=cfg, now=self.now) == []

    def test_benign_unlocked_again(self) -> None:
        events = [
            event("user_locked", outcome="success", target_user="carol", at=-3 * D),
            event("user_unlocked", outcome="success", target_user="carol", at=-2 * D),
            ok("carol"),
        ]
        assert run_rule(self.rule, events, now=self.now) == []

    def test_benign_lock_on_another_server(self) -> None:
        events = [
            event("user_locked", outcome="success", target_user="carol", server_id=OTHER_SERVER),
            ok("carol", at=M),
        ]
        assert run_rule(self.rule, events, now=self.now) == []

    def test_benign_bastion_executor_and_old_logins(self) -> None:
        assert run_rule(self.rule, [ok("bastion", ADMIN_IP)], now=self.now) == []
        assert run_rule(self.rule, [ok("root", ATTACKER, at=-3 * D)], now=self.now) == []


# --- R04 -------------------------------------------------------------------------------------
def history(user: str = "alice", ip: str = ADMIN_IP, n: int = 5) -> list[EventView]:
    return [ok(user, ip, at=-(i + 2) * D) for i in range(n)]


class TestR04:
    rule = NewSource()
    now = T0 + timedelta(hours=1)

    def test_new_network(self) -> None:
        [a] = run_rule(self.rule, [*history(), ok(ip=ATTACKER)], now=self.now)
        assert a.entities["network"] == "203.0.113.0/24" and a.entities["known_networks"] == 1
        assert a.severity is None  # low

    def test_repeat_logins_from_the_new_network_grow_one_alert(self) -> None:
        events = [*history(), ok(ip=ATTACKER), ok(ip="203.0.113.77", at=M)]
        [a] = run_rule(self.rule, events, now=self.now)
        assert a.event_count == 2

    def test_new_network_for_root_is_medium(self) -> None:
        [a] = run_rule(self.rule, [*history("root"), ok("root", ATTACKER)], now=self.now)
        assert a.severity == Severity.MEDIUM

    def test_ipv6_by_prefix(self) -> None:
        events = [
            *history(ip="2001:db8:1::10"),
            ok(ip="2001:db8:1::99"),
            ok(ip="2001:db8:2::1", at=M),
        ]
        [a] = run_rule(self.rule, events, now=self.now)
        assert a.entities["network"] == "2001:db8:2::/64"

    def test_benign_known_network(self) -> None:
        assert run_rule(self.rule, [*history(), ok()], now=self.now) == []

    def test_benign_dynamic_address_in_same_range(self) -> None:
        assert run_rule(self.rule, [*history(), ok(ip="198.51.100.99")], now=self.now) == []

    def test_benign_new_user_without_history(self) -> None:
        assert run_rule(self.rule, [*history(n=2), ok(ip=ATTACKER)], now=self.now) == []

    def test_benign_vpn_range_ignored(self) -> None:
        cfg = {"ignore_src": ["203.0.113.0/24"]}
        assert run_rule(self.rule, [*history(), ok(ip=ATTACKER)], config=cfg, now=self.now) == []

    def test_benign_new_network_long_ago(self) -> None:
        events = [*history(), ok(ip=ATTACKER, at=-D - timedelta(hours=2))]
        assert run_rule(self.rule, events, now=self.now) == []


def test_r02_counts_failures_in_the_same_second() -> None:
    # RFC 3164 timestamps have one-second resolution: failures and success can share it.
    events = [failed("bob") for _ in range(5)] + [ok("bob", ATTACKER)]
    assert len(run_rule(SuccessAfterFailures(), events)) == 1


class TestR04Country:
    """WP-15: with offline geo data, a new network in a new country is medium."""

    rule = NewSource()
    now = T0 + timedelta(hours=1)

    def hist(self, cc: str | None = "DE") -> list[EventView]:
        return [ok(ip=ADMIN_IP, at=-(i + 2) * D, src_country=cc) for i in range(5)]

    def test_new_country_raises_severity(self) -> None:
        [a] = run_rule(self.rule, [*self.hist(), ok(ip=ATTACKER, src_country="BR")], now=self.now)
        assert a.severity == Severity.MEDIUM and a.entities["new_country"] is True
        assert "new country (BR)" in a.title and a.entities["country"] == "BR"

    def test_same_country_stays_low(self) -> None:
        [a] = run_rule(self.rule, [*self.hist(), ok(ip=ATTACKER, src_country="DE")], now=self.now)
        assert a.severity is None and a.entities["new_country"] is False

    def test_without_geo_data_nothing_changes(self) -> None:
        [a] = run_rule(self.rule, [*self.hist(None), ok(ip=ATTACKER)], now=self.now)
        assert a.severity is None and a.entities["country"] is None

    def test_can_be_disabled(self) -> None:
        events = [*self.hist(), ok(ip=ATTACKER, src_country="BR")]
        [a] = run_rule(self.rule, events, now=self.now, config={"new_country": False})
        assert a.severity is None
