"""RuleBasedTriager: the v1 triager and the baseline any AI triager must beat.

Severity: the incident's severity (rule severity + grouping escalation), then at
most one adjustment from offline enrichment:
- up one level when the incident is at least medium and touches a server marked
  `critical`, or a login succeeded from an address on `known_bad`/`tor_exit`;
- down one level (never below low) when every alert happened in a maintenance
  window from an admin network and nothing ran (no execution stage).

Summary: templated plain-language text per alert kind. Texts live in `TEXT`,
keyed by language; only English exists today, German is a second key later.
Values quoted from logs are already cleaned by the evidence builder.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from app.detect.base import Severity
from app.models import Incident
from app.respond.playbooks import PLAYBOOKS
from app.respond.proposals import AlertFacts, ProposalProvider, RulePlaybookMapper
from app.triage.evidence import AlertEvidence, EvidenceBundle
from app.triage.schema import EvidenceRef, TriageResult

MAX_DETAILS = 12
ENTRY_SUCCESS_RULES = {"R02", "R03"}
BAD_LISTS = {"known_bad", "tor_exit"}


def _v(e: Mapping[str, Any], key: str, default: str = "unknown") -> str:
    value = e.get(key)
    if value is None or value == "" or value == []:
        return default
    if isinstance(value, list):
        return ", ".join(str(x) for x in value[:5]) + (" …" if len(value) > 5 else "")
    return str(value)


Template = Callable[[Mapping[str, Any]], str]


def _r08(e: Mapping[str, Any]) -> str:
    kind = _v(e, "kind", "")
    if kind == "not_allowed":
        return f"{_v(e, 'user')} tried a sudo command they are not allowed to run"
    if kind == "not_in_sudoers":
        return f"{_v(e, 'user')}, an account without sudo rights, tried to use sudo"
    if kind == "root_shell":
        return f"{_v(e, 'user')} opened an interactive root shell with sudo"
    if kind.endswith("_failures"):
        tool = kind.removesuffix("_failures")
        return f"{_v(e, 'user')} failed {tool} authentication {_v(e, 'attempts', 'several')} times"
    return f"{_v(e, 'user')} used sudo or su in an unusual way"


def _r09(e: Mapping[str, Any]) -> str:
    kind = _v(e, "kind", "")
    if kind.endswith("_file"):
        what = kind.removesuffix("_file")
        return f"the {what} file {_v(e, 'file')} was written by {_v(e, 'by_user')}"
    if kind == "new_unit":
        return f"a service started for the first time on this server: {_v(e, 'unit')}"
    return f"the crontab of {_v(e, 'user')} was changed by {_v(e, 'by_user')}"


def _r10(e: Mapping[str, Any]) -> str:
    kind = _v(e, "kind", "")
    if kind == "silent":
        minutes = int(e.get("quiet_s") or 0) // 60
        return f"the server stopped sending logs for {minutes} minutes"
    if kind == "logging_unit":
        return f"the logging service {_v(e, 'unit')} was stopped"
    if kind == "log_tampered":
        return f"the log file {_v(e, 'file')} was changed by {_v(e, 'by_user')}"
    if kind == "wipe_command":
        return "a command that wipes logs, audit rules or shell history was run"
    if kind == "forged_log":
        return (
            f"a process running as uid {_v(e, 'uid')} wrote log lines pretending to be "
            f"{_v(e, 'programs')}"
        )
    if kind == "stream_blocked":
        return f"log lines on {_v(e, 'facilities')} stopped arriving while others still arrive"
    if kind == "heartbeat_missing":
        return "the Bastion heartbeat stopped while the server still sends other logs"
    if kind == "config_changed":
        return "the server's logging configuration was changed"
    if kind == "lines_lost":
        return f"the server dropped {_v(e, 'missed')} log lines before forwarding them"
    return "system logging (rsyslog) was stopped"


def _r11(e: Mapping[str, Any]) -> str:
    kind = _v(e, "kind", "")
    if kind == "offensive":
        return f"the attack tool {_v(e, 'package')} was installed"
    if kind == "security_removed":
        return f"the security tool {_v(e, 'package')} was removed"
    return f"packages changed at an hour this server never changes packages: {_v(e, 'packages')}"


def _r12(e: Mapping[str, Any]) -> str:
    kind = _v(e, "kind", "")
    if kind == "reverse_shell":
        return f"a reverse shell command ran as {_v(e, 'user')}: {_v(e, 'command')}"
    if kind == "download_execute":
        return f"a script was downloaded and run directly: {_v(e, 'command')}"
    if kind == "setuid":
        return f"a file was made setuid (runs as its owner for any user): {_v(e, 'command')}"
    return f"a program ran from a temporary directory: {_v(e, 'exe')}"


TEXT: dict[str, dict[str, Any]] = {
    "en": {
        "rules": {
            "R01": lambda e: (
                f"{_v(e, 'attempts', 'many')} failed SSH logins on {_v(e, 'users')} came from "
                f"{_v(e, 'source_count')} different addresses"
                if e.get("src_ips")
                else f"{_v(e, 'attempts', 'many')} failed SSH logins came from "
                f"{_v(e, 'src_ip')} for {_v(e, 'user_count', 'several')} account(s)"
            ),
            "R02": lambda e: (
                f"{_v(e, 'user')} logged in from {_v(e, 'src_ip')} after "
                f"{_v(e, 'failures', 'several')} failed attempts"
            ),
            "R03": lambda e: (
                f"{_v(e, 'user')} logged in over SSH from {_v(e, 'src_ip')} "
                f"({_v(e, 'reason', 'privileged or unexpected account').replace('_', ' ')})"
            ),
            "R04": lambda e: (
                f"{_v(e, 'user')} logged in from a network not used before "
                f"({_v(e, 'network')}"
                + (f", new country {_v(e, 'country')}" if e.get("new_country") else "")
                + ")"
            ),
            "R05": lambda e: (
                f"a second root account {_v(e, 'user')} (UID 0) was created or set"
                if e.get("kind") == "uid0"
                else f"the account file {_v(e, 'file')} was edited directly by {_v(e, 'by_user')}"
                if e.get("kind") == "account_file_edit"
                else f"a new local account {_v(e, 'user')} (UID {_v(e, 'uid', '?')}) was created"
            ),
            "R06": lambda e: (
                f"the admin rights file {_v(e, 'file')} was changed by {_v(e, 'by_user')}"
                if e.get("file")
                else f"{_v(e, 'user')} was added to the admin group {_v(e, 'group')}"
            ),
            "R07": lambda e: (
                f"{_v(e, 'user')} logged in with an SSH key never seen for this account"
                if e.get("signal") == "fingerprint"
                else f"the SSH keys file {_v(e, 'file')} was written by {_v(e, 'by_user')}"
            ),
            "R08": _r08,
            "R09": _r09,
            "R10": _r10,
            "R11": _r11,
            "R12": _r12,
        },
        "headline": "{title}.",
        "scope": "{n} finding(s) on {servers} between {start} and {end} UTC.",
        "detail": "{time} {server}: {text}.",
        "ip": "{ip} is {where}",
        "ip_lists": "listed as {lists}",
        "adjust_up_server": "Rated higher: a critical server is affected.",
        "adjust_up_ip": "Rated higher: a login succeeded from a listed address.",
        "adjust_down": "Rated lower: it happened in a maintenance window from an admin network.",
        "protected": "Protected account involved: {users}. Automatic actions will not touch it.",
        "steps": {
            "initial_access": "Check whether the login was expected; if not, change the password "
            "and review the account's recent commands.",
            "credential_access": "Check the source address and consider blocking it.",
            "privilege_escalation": "Review which accounts gained admin rights and why.",
            "persistence": "Look at what was set up to run again and remove it if unknown.",
            "execution": "Find the process and what it connected to; isolate the server if unsure.",
            "defense_evasion": "Find out why logging stopped and restart it.",
            "discovery": "Check who installed or ran the tools.",
        },
        "playbook": "Suggested response: {title} ({reason}).",
    },
}

SEVERITIES = list(Severity)


def _shift(sev: Severity, by: int) -> Severity:
    return SEVERITIES[max(0, min(len(SEVERITIES) - 1, sev.rank + by))]


class RuleBasedTriager:
    name = "rules"
    version = "1"

    def __init__(self, provider: ProposalProvider | None = None, language: str = "en") -> None:
        self.provider = provider or RulePlaybookMapper()
        self.language = language if language in TEXT else "en"

    def _alert_text(self, a: AlertEvidence) -> str:
        template: Template | None = TEXT[self.language]["rules"].get(a.rule_id)
        if template is None:
            return a.title
        try:
            return template(a.entities)
        except (KeyError, TypeError, ValueError):
            return a.title

    def severity(self, incident: Incident, ev: EvidenceBundle) -> tuple[Severity, str | None]:
        t = TEXT[self.language]
        flags = set(ev.enrichment.get("flags") or [])
        base = incident.severity
        rules = {a.rule_id for a in ev.alerts}
        listed_login = bool(rules & ENTRY_SUCCESS_RULES) and any(
            BAD_LISTS & set(info.get("lists") or [])
            for info in (ev.enrichment.get("ips") or {}).values()
        )
        if base.rank >= Severity.MEDIUM.rank and "critical_server" in flags:
            return _shift(base, 1), t["adjust_up_server"]
        if base.rank >= Severity.MEDIUM.rank and listed_login:
            return _shift(base, 1), t["adjust_up_ip"]
        if (
            {"in_maintenance_window", "from_admin_network"} <= flags
            and "execution" not in incident.stages
            and base.rank > Severity.LOW.rank
        ):
            return _shift(base, -1), t["adjust_down"]
        return base, None

    def triage(self, incident: Incident, evidence: EvidenceBundle) -> TriageResult:
        t = TEXT[self.language]
        severity, adjustment = self.severity(incident, evidence)
        alerts = evidence.alerts
        servers = sorted({a.server for a in alerts if a.server}) or ["unknown server"]
        summary = " ".join(
            [
                t["headline"].format(title=evidence.incident.title.rstrip(".")),
                t["scope"].format(
                    n=incident.alert_count,
                    servers=", ".join(servers[:5]) + (" …" if len(servers) > 5 else ""),
                    start=f"{incident.first_seen:%Y-%m-%d %H:%M}",
                    end=f"{incident.last_seen:%Y-%m-%d %H:%M}",
                ),
            ]
        )
        details: list[str] = []
        seen: set[str] = set()
        for a in alerts:
            text = self._alert_text(a)
            if text in seen:
                continue
            seen.add(text)
            details.append(
                t["detail"].format(
                    time=f"{a.first_seen:%H:%M}", server=a.server or "?", text=text[:400]
                )[:500]
            )
            if len(details) >= MAX_DETAILS:
                break
        for ip, info in sorted((evidence.enrichment.get("ips") or {}).items())[:3]:
            if info.get("private"):
                continue
            where = ", ".join(
                p
                for p in (
                    f"in {info['country']}" if info.get("country") else "",
                    f"AS{info['asn']} {info.get('as_org') or ''}".strip()
                    if info.get("asn")
                    else "",
                    t["ip_lists"].format(lists=", ".join(info["lists"]))
                    if info.get("lists")
                    else "",
                )
                if p
            )
            if where:
                details.append(t["ip"].format(ip=ip, where=where)[:500])
        protected = sorted(
            u for u, c in (evidence.enrichment.get("users") or {}).items() if c.get("protected")
        )
        if protected:
            details.append(t["protected"].format(users=", ".join(protected[:5]))[:500])
        if adjustment:
            details.append(adjustment)

        proposal = self.provider.propose([AlertFacts(a.rule_id, a.entities) for a in alerts])
        steps = [t["steps"][s] for s in incident.stages if s in t["steps"]][:4]
        if proposal is not None:
            steps.insert(
                0,
                t["playbook"].format(
                    title=PLAYBOOKS[proposal.playbook].title, reason=proposal.reason
                ),
            )
        refs = [EvidenceRef(kind="alert", id=a.id) for a in alerts]
        refs += [EvidenceRef(kind="event", id=e.id) for e in evidence.events]
        return TriageResult(
            source="rules",
            triager=f"{self.name}/{self.version}",
            severity=severity,
            summary=summary[:2000],
            details=tuple(details[:30]),
            next_steps=tuple(s[:500] for s in steps[:10]),
            evidence_refs=tuple(refs[:200]),
            suggested_playbook=proposal.playbook if proposal else None,
            playbook_reason=proposal.reason if proposal else None,
            confidence=None,
            language="en",
        )
