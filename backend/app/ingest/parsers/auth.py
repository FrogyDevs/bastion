"""Authentication sources: PAM (any program), sshd, sudo, su, unix_chkpwd."""

from __future__ import annotations

import re

from app.ingest.parsers.base import (
    ParseResult,
    cap,
    kv_pairs,
    parsed,
    split_user_ip_port,
    to_int,
)

_PAM = re.compile(r"pam_([a-z0-9_]{1,32})\(([^:()\s]{1,64}):([a-z]{1,16})\): ")
_SESSION_OPENED = re.compile(
    r"session opened for user (\S{1,64})\(uid=(\d{1,10})\)(?: by (\S{0,64})\(uid=(\d{1,10})\))?"
)
_SESSION_CLOSED = re.compile(r"session closed for user (\S{1,64})$")
_PASSWORD_CHANGED = re.compile(r"password changed for (\S{1,64})$")
_NO_PASSWORD = re.compile(r"auth could not identify password for \[(\S{1,64})\]$")


def parse_pam(text: str) -> ParseResult | None:
    m = _PAM.match(text)
    if m is None:
        return None
    module, service, kind = m.group(1), m.group(2), m.group(3)
    rest = text[m.end() :]
    base = {"pam_module": module, "pam_service": service, "pam_type": kind}
    if module == "unix":
        if s := _SESSION_OPENED.match(rest):
            return parsed(
                "pam",
                "session_opened",
                **base,
                user=s.group(1),
                uid=to_int(s.group(2)),
                by_user=s.group(3) or None,
                by_uid=to_int(s.group(4)),
            )
        if s := _SESSION_CLOSED.match(rest):
            return parsed("pam", "session_closed", **base, user=s.group(1))
        if rest.startswith("authentication failure;"):
            kv, _ = kv_pairs(rest[len("authentication failure;") :])
            return parsed(
                "pam",
                "auth_failure",
                **base,
                user=kv.get("user") or None,
                ruser=kv.get("ruser") or None,
                rhost=kv.get("rhost") or None,
                tty=kv.get("tty") or None,
                uid=to_int(kv.get("uid")),
            )
        if rest.startswith("check pass; user unknown"):
            return parsed("pam", "user_unknown", **base)
        if s := _PASSWORD_CHANGED.match(rest):
            return parsed("pam", "password_changed", **base, user=s.group(1))
        if s := _NO_PASSWORD.match(rest):
            return parsed("pam", "no_password_given", **base, user=s.group(1))
        if rest.startswith("conversation failed"):
            return parsed("pam", "conversation_failed", **base)
    # Other PAM modules (pam_env, pam_systemd, pam_limits...): known, but informational.
    return parsed("pam", "pam_message", **base, text=cap(rest, 300))


# --- sshd / sshd-session --------------------------------------------------------------
_ACCEPTED = re.compile(r"Accepted (\S{1,40}) for (\S{1,64}) from (\S{1,64}) port (\d{1,5})")
# Usernames in these lines are chosen by whoever connects: they may contain spaces
# or even a fake " from <ip> port <n>". sshd always appends the real address last,
# so the address is taken from an anchored trailer at the end of the line and the
# username is everything between the prefix and that trailer.
_TRAILER = re.compile(
    r" ?from (\S{1,64}) port (\d{1,5})(?: ssh2)?(?:: \S{1,32} \S{1,128})?(?: \[preauth\])?$"
)
_FAILED_HEAD = re.compile(r"Failed (\S{1,40}) for (invalid user )?")
_MAX_AUTH_HEAD = re.compile(
    r"(?:error: )?maximum authentication attempts exceeded for (invalid user )?"
)
MAX_USER = 64


def _user_and_source(rest: str) -> tuple[str, str, int | None] | None:
    """(user, src_ip, src_port) from `NAME from IP port N[ ssh2][: KEY][ [preauth]]`."""
    m = _TRAILER.search(rest)
    if m is None:
        return None
    return rest[: m.start()][:MAX_USER], m.group(1), to_int(m.group(2))


_LISTENING = re.compile(r"Server listening on (\S{1,64}) port (\d{1,5})")
_NO_IDENT = re.compile(
    r"(?:Did not receive identification string|banner exchange: Connection) from (\S{1,64}) port (\d{1,5})"  # noqa: E501
)


def parse_sshd(text: str) -> ParseResult | None:
    if text.startswith("pam_"):
        return parse_pam(text)
    if m := _ACCEPTED.match(text):
        key_type = key_fp = None
        tail = text[m.end() :]
        if ": " in tail:
            parts = tail.split(": ", 1)[1].split(" ")
            if len(parts) >= 2:
                key_type, key_fp = parts[0][:32], parts[1][:128]
        return parsed(
            "sshd",
            "login_success",
            method=m.group(1),
            user=m.group(2),
            src_ip=m.group(3),
            src_port=to_int(m.group(4)),
            key_type=key_type,
            key_fingerprint=key_fp,
        )
    if (m := _FAILED_HEAD.match(text)) and (us := _user_and_source(text[m.end() :])):
        return parsed("sshd", "login_failed", method=m.group(1), user=us[0],
                      invalid_user=m.group(2) is not None, src_ip=us[1],
                      src_port=us[2])  # fmt: skip
    if text.startswith("Invalid user ") and (us := _user_and_source(text[13:])):
        return parsed("sshd", "invalid_user", user=us[0], src_ip=us[1], src_port=us[2])
    if (m := _MAX_AUTH_HEAD.match(text)) and (us := _user_and_source(text[m.end() :])):
        return parsed("sshd", "max_auth_exceeded", user=us[0], invalid_user=m.group(1) is not None,
                      src_ip=us[1], src_port=us[2])  # fmt: skip
    for prefix, action in (
        ("Connection closed by ", "connection_closed"),
        ("Disconnected from ", "disconnected"),
        ("Connection reset by ", "connection_closed"),
    ):
        if text.startswith(prefix):
            user, ip, port = split_user_ip_port(text[len(prefix) :])
            if ip is None:
                return None
            return parsed(
                "sshd",
                action,
                user=user,
                src_ip=ip,
                src_port=port,
                preauth=text.endswith("[preauth]"),
            )
    if text.startswith("Received disconnect from "):
        _, ip, port = split_user_ip_port(text[len("Received disconnect from ") :])
        return parsed("sshd", "disconnect_received", src_ip=ip, src_port=port)
    if m := _NO_IDENT.match(text):
        return parsed("sshd", "bad_client_banner", src_ip=m.group(1), src_port=to_int(m.group(2)))
    if m := _LISTENING.match(text):
        return parsed("sshd", "server_listening", address=m.group(1), port=to_int(m.group(2)))
    if text.startswith("Received signal 15"):
        return parsed("sshd", "server_stopping")
    return None


# --- sudo --------------------------------------------------------------------------------
_SUDO_REASONS = (
    ("incorrect password attempt", "auth_failed"),
    ("NOT in sudoers", "not_in_sudoers"),
    ("command not allowed", "command_not_allowed"),
    ("a password is required", "password_required"),
    ("a terminal is required", "terminal_required"),
)


def parse_sudo(text: str) -> ParseResult | None:
    text = text.lstrip(" ")
    if text.startswith("pam_"):
        return parse_pam(text)
    user, sep, rest = text.partition(" : ")
    user = user.strip()
    if not sep or not user or " " in user or "COMMAND=" not in rest:
        return None
    head, _, command = rest.partition("COMMAND=")
    fields: dict[str, str] = {}
    reason: str | None = None
    for part in head.split(" ; "):
        part = part.strip(" ;")
        if not part:
            continue
        key, eq, value = part.partition("=")
        if eq and key.isupper():
            fields[key] = value
        elif reason is None:
            reason = part
    action = "command"
    attempts: int | None = None
    if reason:
        action = "denied"
        for needle, name in _SUDO_REASONS:
            if needle in reason:
                action = name
                break
        first = reason.split(" ", 1)[0]
        attempts = to_int(first) if action == "auth_failed" else None
    return parsed(
        "sudo",
        action,
        user=user,
        run_as=fields.get("USER"),
        tty=fields.get("TTY"),
        cwd=cap(fields.get("PWD")),
        command=cap(command),
        reason=cap(reason, 200),
        attempts=attempts,
    )


# --- su ------------------------------------------------------------------------------------
_SU_OK = re.compile(r"\(to (\S{1,64})\) (\S{1,64}) on (\S{1,64})$")
_SU_FAIL = re.compile(r"FAILED SU \(to (\S{1,64})\) (\S{1,64}) on (\S{1,64})$")
_SU_OK_OLD = re.compile(r"Successful su for (\S{1,64}) by (\S{1,64})$")
_SU_FAIL_OLD = re.compile(r"FAILED su for (\S{1,64}) by (\S{1,64})$")


def parse_su(text: str) -> ParseResult | None:
    if text.startswith("pam_"):
        return parse_pam(text)
    if m := _SU_FAIL.match(text):
        return parsed("su", "su_failed", target=m.group(1), user=m.group(2), tty=m.group(3))
    if m := _SU_OK.match(text):
        return parsed("su", "su_success", target=m.group(1), user=m.group(2), tty=m.group(3))
    if m := _SU_FAIL_OLD.match(text):
        return parsed("su", "su_failed", target=m.group(1), user=m.group(2))
    if m := _SU_OK_OLD.match(text):
        return parsed("su", "su_success", target=m.group(1), user=m.group(2))
    return None


_CHKPWD = re.compile(r"password check failed for user \((\S{1,64})\)$")


def parse_unix_chkpwd(text: str) -> ParseResult | None:
    if m := _CHKPWD.match(text):
        return parsed("pam", "password_check_failed", user=m.group(1))
    return None
