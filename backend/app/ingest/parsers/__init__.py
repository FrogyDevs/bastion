"""Pick the parser for a message by its program name and run it safely.

`parse_event` never raises: a parser bug on one line yields status "error"
and the next line is parsed as usual. Programs without a parser, and lines a
parser doesn't recognise, come back as "unknown" so they can be counted.
"""

from __future__ import annotations

import logging
from collections.abc import Callable

from app.ingest.parsers.auth import parse_pam, parse_sshd, parse_su, parse_sudo, parse_unix_chkpwd
from app.ingest.parsers.base import ParseResult
from app.ingest.parsers.kernel import parse_auditd, parse_kernel
from app.ingest.parsers.system import (
    parse_accounts,
    parse_apt_history,
    parse_cron,
    parse_dpkg,
    parse_heartbeat,
    parse_rsyslogd,
    parse_systemd,
)
from app.ingest.syslog import SyslogMessage

log = logging.getLogger(__name__)

Parser = Callable[[str], ParseResult | None]

PARSERS: dict[str, Parser] = {
    "sshd": parse_sshd,
    "sshd-session": parse_sshd,  # OpenSSH >= 9.8 (Debian 13)
    "sudo": parse_sudo,
    "su": parse_su,
    "unix_chkpwd": parse_unix_chkpwd,
    "login": parse_pam,
    "systemd-logind": parse_systemd,
    "useradd": parse_accounts,
    "usermod": parse_accounts,
    "userdel": parse_accounts,
    "groupadd": parse_accounts,
    "groupdel": parse_accounts,
    "groupmod": parse_accounts,
    "gpasswd": parse_accounts,
    "chpasswd": parse_accounts,
    "passwd": parse_accounts,
    "chage": parse_accounts,
    "CRON": parse_cron,
    "cron": parse_cron,
    "crontab": parse_cron,
    "systemd": parse_systemd,
    "apt-history": parse_apt_history,
    "dpkg": parse_dpkg,
    "kernel": parse_kernel,
    "audisp-syslog": parse_auditd,
    "audispd": parse_auditd,
    "auditd": parse_auditd,
    "bastion-heartbeat": parse_heartbeat,
    "rsyslogd": parse_rsyslogd,
}

HEARTBEAT_PROGRAM = "bastion-heartbeat"


def parse_event(message: SyslogMessage) -> ParseResult:
    program = message.app_name or ""
    parser = PARSERS.get(program)
    if parser is None:
        return ParseResult("unknown", None)
    text = message.message.lstrip(" ")
    try:
        result = parser(text)
    except Exception:
        # Log the parser and program only: the message itself is untrusted content.
        log.exception("parser failed", extra={"program": program[:48]})
        return ParseResult("error", program)
    if result is None:
        return ParseResult("unknown", program)
    return result
