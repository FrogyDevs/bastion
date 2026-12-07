"""Sender trust: who really wrote a log line (F1 of the 2026-12-06 attack simulation).

Any local user can write a syslog line tagged `sshd` or `sudo` (`logger -t sshd
...`). Without a check, such a line reads exactly like the real thing and can
make Bastion propose blocking an innocent address or locking an admin.

The fix uses what the kernel tells rsyslog about the sending process
(SCM_CREDENTIALS: the real uid; journald forwards the original sender's). `enroll.sh` turns
on rsyslog's trusted properties and puts the sender's uid into one structured-
data element of every forwarded line:

    <PRI>1 TIMESTAMP HOST APP PROCID MSGID [bastion@32473 uid="1000"] MSG

The template never forwards the sender's own structured data, so this element
can only come from rsyslog. 32473 is the example enterprise number (RFC 5612).

Programs in `ROOT_ONLY_PROGRAMS` are daemons that run as root, so a line
from them always has uid 0. A parsed line under one of those names from
another uid is a forgery: it is stored, never parsed as that program, and
becomes a `log_forged` event that R10 alerts on. Lines without the element
(kernel, imfile, rsyslog's own, or servers enrolled with an older kit) keep
their old handling: the uid is simply unknown.
"""

from __future__ import annotations

from app.ingest.parsers.base import ParseResult, parsed

TRUST_SD_ID = "bastion@32473"
_PREFIX = f"[{TRUST_SD_ID} "
MAX_UID = 2**32 - 1

# Daemons that run as root: their own lines always come from uid 0. Not in the list:
# setuid tools (sudo, su, passwd, gpasswd, chsh, newgrp, pkexec) keep the caller's real
# uid, which is what the kernel reports, so their lines legitimately carry a user's uid;
# and rsyslogd, which runs as the `syslog` user on Ubuntu (2026-12-07 live run).
ROOT_ONLY_PROGRAMS = frozenset(
    {
        "sshd",
        "sshd-session",
        "login",
        "systemd-logind",
        "useradd",
        "usermod",
        "userdel",
        "groupadd",
        "groupdel",
        "groupmod",
        "chpasswd",
        "CRON",
        "cron",
        "audisp-syslog",
        "audispd",
        "auditd",
        "kernel",
        "dpkg",
        "apt-history",
        "bastion-heartbeat",
    }
)
# systemd also runs per user (`systemd --user`, uid of that user): those lines are
# about the user's own services, never system units, so they are not parsed.
USER_INSTANCE_PROGRAMS = frozenset({"systemd"})

FORGERY_PARSER = "forgery"
FORGED_ACTION = "root_program_forged"


def sender_uid(structured_data: str | None) -> int | None:
    """The uid rsyslog stamped on the line, or None if there is none.

    Only the first SD element counts, and only if it is exactly ours.
    """
    if not structured_data or not structured_data.startswith(_PREFIX):
        return None
    end = structured_data.find("]")
    if end == -1:
        return None
    element = structured_data[len(_PREFIX) : end]
    marker = 'uid="'
    start = element.find(marker)
    if start == -1:
        return None
    value_start = start + len(marker)
    value_end = element.find('"', value_start)
    if value_end == -1:
        return None
    value = element[value_start:value_end]
    if not value.isdigit() or len(value) > 10:
        return None  # empty: rsyslog had no credentials (e.g. imfile, kernel)
    uid = int(value)
    return uid if uid <= MAX_UID else None


def apply_sender_trust(
    program: str | None, uid: int | None, result: ParseResult, ignored: frozenset[tuple[str, str]]
) -> ParseResult:
    """Check a parse result against the sender's uid.

    `ignored` holds the (parser, action) pairs that never become events: a non-root
    line with one of those (sshd's per-user child logging a disconnect) is left
    unparsed, not reported.
    """
    if uid is None or uid == 0 or not program:
        return result
    if program in USER_INSTANCE_PROGRAMS:
        return ParseResult("unknown", None)
    if program not in ROOT_ONLY_PROGRAMS:
        return result
    if (
        result.status != "parsed"
        or result.parser is None
        or result.action is None
        or (result.parser, result.action) in ignored
    ):
        return ParseResult("unknown", None)
    return parsed(
        FORGERY_PARSER,
        FORGED_ACTION,
        program=program[:48],
        uid=uid,
        claimed=f"{result.parser}:{result.action}"[:100],
    )
