"""R12: suspicious command execution.

Matches the *parsed* command line (auditd EXECVE arguments, sudo and cron
commands) and the executable path against fixed patterns. Log content is never
executed or evaluated; the patterns are plain regular expressions over capped
text, written without nested repetition.

Also: a `chmod` that sets the setuid/setgid bit (`chmod 4755 x`, `chmod u+s x`)
in a sudo or root command line, the classic root backdoor (F5 of the
2026-12-06 attack simulation).
"""

# ruff: noqa: S108  (temp paths here are match patterns, not files we use)
from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import timedelta

from pydantic import Field

from app.detect.base import (
    AlertDraft,
    EventView,
    Rule,
    RuleConfig,
    RuleContext,
    Severity,
    bucket,
    display,
    matches_any,
)
from app.detect.commands import setuid_targets

MAX_TEXT = 4096
SHELL = r"(sudo\s+)?(/usr)?(/bin/)?(ba|da|z|k)?sh\b"
INTERP = r"(python[0-9.]*|perl|ruby|php|node)\b"

REVERSE_SHELL = [
    re.compile(r"/dev/(tcp|udp)/[^\s/]{1,255}/\d{1,5}"),
    re.compile(r"\b(nc|ncat|netcat)(\.\w+)?\s[^|;&]{0,200}\s-(e|c)\s"),
    re.compile(r"\bsocat\b[^|;&]{0,300}\b(exec|system):", re.IGNORECASE),
    re.compile(r"\bmkfifo\b[^\n]{0,300}\b(nc|ncat|netcat|telnet)\b"),
    re.compile(INTERP + r"[^\n]{0,40}\s-c?e?\s[^\n]{0,600}socket[^\n]{0,600}(pty\.spawn|subprocess|"
               r"exec|dup2|/bin/(ba)?sh)"),
]  # fmt: skip
DOWNLOAD_EXEC = [
    re.compile(r"\b(curl|wget|fetch)\b[^|;&]{0,500}\|\s*" + SHELL),
    re.compile(r"\b(curl|wget|fetch)\b[^|;&]{0,500}\|\s*(sudo\s+)?" + INTERP),
    re.compile(SHELL + r"\s+(-c\s+)?[\"']?\$\(\s*(curl|wget)\b"),
    re.compile(r"\bbase64\s+(-d|--decode)\b[^|;&]{0,100}\|\s*" + SHELL),
    re.compile(r"\b(curl|wget)\b[^;&|]{0,400}(/tmp|/var/tmp|/dev/shm)/[^;&|]{0,200}"
               r"(;|&&)\s*chmod\s+[0-7+x]"),
]  # fmt: skip
TEMP_DIRS = ("/tmp/*", "/var/tmp/*", "/dev/shm/*", "/run/shm/*")
COMMAND_TYPES = {"process_exec", "sudo_command", "cron_job_run"}
SETUID_TYPES = {"process_exec", "sudo_command"}  # chmod u+s needs root: sudo or a root exec


class Config(RuleConfig):
    temp_dirs: tuple[str, ...] = TEMP_DIRS
    ignore_exes: tuple[str, ...] = Field(
        default=("/tmp/go-build*", "/tmp/.mount_*", "/tmp/pip-*", "/tmp/tmp*/bin/*"),
        description="executables in temp dirs that are expected (builds, AppImages), patterns",
    )
    ignore_users: tuple[str, ...] = ()
    ignore_commands: tuple[str, ...] = Field(default=(), description="exact-pattern exceptions")


def classify(command: str | None) -> tuple[str, Severity] | None:
    if not command:
        return None
    text = command[:MAX_TEXT]
    if any(p.search(text) for p in REVERSE_SHELL):
        return "reverse_shell", Severity.CRITICAL
    if any(p.search(text) for p in DOWNLOAD_EXEC):
        return "download_execute", Severity.HIGH
    return None


class SuspiciousExec(Rule):
    id = "R12"
    name = "Suspicious command execution"
    description = (
        "A reverse shell, download-and-execute, or a program run from a temporary directory."
    )
    mitre = ("T1059.004", "T1105", "T1204.002")  # Unix Shell, Ingress Tool Transfer, Malicious File
    default_severity = Severity.HIGH
    config_model = Config
    event_types = frozenset(COMMAND_TYPES)
    lookback = timedelta(hours=1)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        drafts: dict[str, AlertDraft] = {}
        for e in events:
            if matches_any(e.actor_user, cfg.ignore_users):
                continue
            if e.command and matches_any(e.command, cfg.ignore_commands):
                continue
            hit = classify(e.command)
            argv0 = (e.command or "").split(" ", 1)[0]
            exe = e.actor_process if e.type == "process_exec" else None
            temp = next((p for p in (exe, argv0) if p and matches_any(p, cfg.temp_dirs)), None)
            suid = setuid_targets(e.command) if e.type in SETUID_TYPES else []
            if hit:
                kind, severity = hit
                key = f"event:{e.id}"
                title = f"{kind.replace('_', ' ').capitalize()}: {display(e.command, 100)}"
            elif suid:
                # A root-made setuid copy of a shell is a backdoor any user can run (F5).
                kind = "setuid"
                in_temp = any(matches_any(p, cfg.temp_dirs) for p in suid)
                severity = Severity.CRITICAL if in_temp else Severity.HIGH
                key = f"event:{e.id}"
                title = f"Setuid bit set on {display(suid[0], 80)}: {display(e.command, 80)}"
            elif temp and not matches_any(temp, cfg.ignore_exes):
                kind, severity = "temp_exec", Severity.MEDIUM
                # One alert per program and server per day, not per execution.
                key = f"temp:{e.server_id}:{temp}:{bucket(e.time, timedelta(days=1))}"
                title = f"Program run from a temp directory: {display(temp, 100)}"
            else:
                continue
            if key in drafts:
                d = drafts[key]
                d.evidence.append(e.id)
                d.last_seen = e.time
                d.event_count += 1
                continue
            drafts[key] = AlertDraft(
                dedup_key=key,
                title=title,
                first_seen=e.time,
                last_seen=e.time,
                entities={
                    "kind": kind,
                    "command": e.command,
                    "exe": e.actor_process,
                    "user": e.actor_user,
                    "source": e.type,
                    "cwd": e.details.get("cwd"),
                    "servers": [str(e.server_id)],
                },
                evidence=[e.id],
                severity=severity,
                server_id=e.server_id,
            )
        return list(drafts.values())
