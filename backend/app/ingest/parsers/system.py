"""Accounts (shadow-utils), cron, systemd, apt/dpkg, heartbeat and rsyslogd."""

from __future__ import annotations

import re

from app.ingest.parsers.auth import parse_pam
from app.ingest.parsers.base import MAX_LIST, ParseResult, cap, parsed, to_int

# --- useradd / usermod / userdel / groupadd / groupdel / gpasswd / chpasswd / passwd / chage
_NEW_USER = re.compile(r"new user: (.{1,1000})$")
_NEW_GROUP = re.compile(r"new group: name=([^,\s]{1,64}), GID=(\d{1,10})")
_GROUP_ADDED = re.compile(r"group added to (/etc/g?shadow|/etc/group): name=([^,\s]{1,64})")
_ADD_TO_GROUP = re.compile(r"add '([^']{1,64})' to (shadow )?group '([^']{1,64})'$")
_DEL_FROM_GROUP = re.compile(r"delete '([^']{1,64})' from (shadow )?group '([^']{1,64})'$")
_DELETE_USER = re.compile(r"delete user '([^']{1,64})'$")
_REMOVED_GROUP = re.compile(r"removed (shadow )?group '([^']{1,64})' owned by '([^']{1,64})'$")
_GROUP_REMOVED = re.compile(r"group '([^']{1,64})' removed")
_GPASSWD_ADD = re.compile(r"user (\S{1,64}) added by (\S{1,64}) to group (\S{1,64})$")
_GPASSWD_DEL = re.compile(r"user (\S{1,64}) removed by (\S{1,64}) from group (\S{1,64})$")
_LOCK = re.compile(r"(lock|unlock) user '([^']{1,64})' password$")
_CHANGE = re.compile(
    r"change user '([^']{1,64})' (\S{1,32}) from '([^']{0,256})' to '([^']{0,256})'$"
)
_RENAME = re.compile(r"change user name '([^']{1,64})' to '([^']{1,64})'$")
_PW_CHANGED_BY = re.compile(r"password for '([^']{1,64})' changed by '([^']{1,64})'$")
_EXPIRY = re.compile(r"changed password expiry for (\S{1,64})$")
_FAILED_ADD = re.compile(r"failed adding user '([^']{1,64})'")


def parse_accounts(text: str) -> ParseResult | None:
    if text.startswith("pam_"):
        return parse_pam(text)
    if m := _NEW_USER.match(text):
        kv = dict(part.split("=", 1) for part in m.group(1).split(", ") if "=" in part)
        return parsed(
            "accounts",
            "user_created",
            user=cap(kv.get("name"), 64),
            uid=to_int(kv.get("UID")),
            gid=to_int(kv.get("GID")),
            home=cap(kv.get("home")),
            shell=cap(kv.get("shell")),
        )
    if m := _NEW_GROUP.match(text):
        return parsed("accounts", "group_created", group=m.group(1), gid=to_int(m.group(2)))
    if m := _GROUP_ADDED.match(text):
        return parsed("accounts", "group_file_updated", file=m.group(1), group=m.group(2))
    if m := _ADD_TO_GROUP.match(text):
        return parsed(
            "accounts",
            "group_member_added",
            user=m.group(1),
            group=m.group(3),
            shadow=m.group(2) is not None,
        )
    if m := _DEL_FROM_GROUP.match(text):
        return parsed(
            "accounts",
            "group_member_removed",
            user=m.group(1),
            group=m.group(3),
            shadow=m.group(2) is not None,
        )
    if m := _GPASSWD_ADD.match(text):
        return parsed(
            "accounts",
            "group_member_added",
            user=m.group(1),
            by_user=m.group(2),
            group=m.group(3),
            shadow=False,
        )
    if m := _GPASSWD_DEL.match(text):
        return parsed(
            "accounts",
            "group_member_removed",
            user=m.group(1),
            by_user=m.group(2),
            group=m.group(3),
            shadow=False,
        )
    if m := _DELETE_USER.match(text):
        return parsed("accounts", "user_deleted", user=m.group(1))
    if m := _REMOVED_GROUP.match(text):
        return parsed(
            "accounts",
            "group_deleted",
            group=m.group(2),
            owner=m.group(3),
            shadow=m.group(1) is not None,
        )
    if m := _GROUP_REMOVED.match(text):
        return parsed("accounts", "group_deleted", group=m.group(1), shadow=False)
    if m := _LOCK.match(text):
        return parsed("accounts", f"user_{m.group(1)}ed", user=m.group(2))
    if m := _RENAME.match(text):
        return parsed("accounts", "user_renamed", user=m.group(1), new_name=m.group(2))
    if m := _CHANGE.match(text):
        return parsed(
            "accounts",
            "user_changed",
            user=m.group(1),
            attribute=m.group(2),
            old_value=m.group(3),
            new_value=m.group(4),
        )
    if m := _PW_CHANGED_BY.match(text):
        return parsed("accounts", "password_changed", user=m.group(1), by_user=m.group(2))
    if m := _EXPIRY.match(text):
        return parsed("accounts", "password_expiry_changed", user=m.group(1))
    if m := _FAILED_ADD.match(text):
        return parsed("accounts", "user_create_failed", user=m.group(1))
    return None


# --- cron / CRON / crontab -----------------------------------------------------------------
_CRON_CMD = re.compile(r"\((\S{1,64})\) CMD \((.{0,4000})\)$")
_CRONTAB = re.compile(r"\((\S{1,64})\) (REPLACE|BEGIN EDIT|END EDIT|DELETE|LIST) \((\S{1,64})\)$")
_CRON_RELOAD = re.compile(r"\((\S{1,64})\) RELOAD \((.{1,1000})\)$")


def parse_cron(text: str) -> ParseResult | None:
    if text.startswith("pam_"):
        return parse_pam(text)
    if m := _CRON_CMD.match(text):
        return parsed("cron", "job_run", user=m.group(1), command=cap(m.group(2)))
    if m := _CRONTAB.match(text):
        op = m.group(2).lower().replace(" ", "_")
        return parsed("cron", f"crontab_{op}", by_user=m.group(1), user=m.group(3))
    if m := _CRON_RELOAD.match(text):
        return parsed("cron", "crontab_reload", user=m.group(1), file=cap(m.group(2)))
    if text.startswith("(CRON) "):
        return parsed("cron", "daemon_message", text=cap(text[7:], 300))
    return None


# --- systemd -------------------------------------------------------------------------------
_UNIT_STATE = re.compile(
    r"(Started|Starting|Stopping|Stopped|Reloading|Reloaded|Finished) ([\w@.:\\-]{1,256}?)"
    r"(?: - (.{0,300}?))?\.{0,3}$"
)
_UNIT_EVENT = re.compile(r"([\w@.:\\-]{1,256}): (.{1,500})$")
_EXEC_CONF = re.compile(r"Configuration file (\S{1,512}) is marked (executable|world-writable)")
_RELOAD_REQ = re.compile(r"Reloading requested from client PID (\d{1,10}) \('([^']{0,128})'\)")
_SLICE = re.compile(r"(Created|Removed) slice ([\w@.:\\-]{1,256})")

_UNIT_ACTIONS = {
    "Started": "unit_started",
    "Starting": "unit_starting",
    "Stopping": "unit_stopping",
    "Stopped": "unit_stopped",
    "Reloading": "unit_reloading",
    "Reloaded": "unit_reloaded",
    "Finished": "unit_finished",
}


def parse_systemd(text: str) -> ParseResult | None:
    if text in ("Reloading...", "Reloading."):
        return parsed("systemd", "daemon_reload")
    if text.startswith("Reloading finished"):
        return parsed("systemd", "daemon_reload_finished")
    if m := _RELOAD_REQ.match(text):
        return parsed(
            "systemd", "daemon_reload_requested", pid=to_int(m.group(1)), client=m.group(2)
        )
    if m := _EXEC_CONF.match(text):
        return parsed("systemd", "unit_file_warning", file=m.group(1), problem=m.group(2))
    if m := _SLICE.match(text):
        return parsed("systemd", f"slice_{m.group(1).lower()}", unit=m.group(2))
    if m := _UNIT_STATE.match(text):
        return parsed("systemd", _UNIT_ACTIONS[m.group(1)], unit=m.group(2), description=m.group(3))
    if m := _UNIT_EVENT.match(text):
        unit, detail = m.group(1), m.group(2)
        if "." not in unit:
            return None
        if detail.startswith("Deactivated successfully"):
            return parsed("systemd", "unit_deactivated", unit=unit)
        if detail.startswith("Main process exited"):
            return parsed("systemd", "unit_process_exited", unit=unit, detail=cap(detail, 300))
        if detail.startswith("Failed with result"):
            return parsed("systemd", "unit_failed", unit=unit, detail=cap(detail, 300))
        return parsed("systemd", "unit_message", unit=unit, detail=cap(detail, 300))
    return None


# --- apt history (via imfile, one line per record field) and dpkg.log --------------------
_APT_KEYS = {
    "Start-Date": "transaction_start",
    "End-Date": "transaction_end",
    "Commandline": "command_line",
    "Requested-By": "requested_by",
    "Error": "error",
}
_APT_OPS = ("Install", "Upgrade", "Remove", "Purge", "Reinstall", "Downgrade")
_DPKG_OP = re.compile(
    r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (install|upgrade|remove|purge|configure|trigproc) "
    r"(\S{1,256}) (\S{1,128}) ?(\S{0,128})$"
)
_DPKG_STATUS = re.compile(
    r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) status (\S{1,32}) (\S{1,256}) (\S{1,128})$"
)
_DPKG_OTHER = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (startup|conffile) (.{0,500})$")


def _packages(spec: str) -> list[str]:
    # "nano:arm64 (7.2-1), libfoo:arm64 (1.0, automatic)" -> ["nano:arm64 7.2-1", ...]
    out: list[str] = []
    for item in spec.split("), "):
        name, _, ver = item.partition(" (")
        ver = ver.rstrip(")").split(",", 1)[0]
        if name:
            out.append(f"{name} {ver}".strip()[:256])
        if len(out) >= MAX_LIST:
            break
    return out


def parse_apt_history(text: str) -> ParseResult | None:
    key, sep, value = text.partition(": ")
    if not sep:
        return None
    if key in _APT_OPS:
        pkgs = _packages(value)
        return parsed(
            "apt", f"package_{key.lower()}", packages=pkgs, package_count=value.count("), ") + 1
        )
    if key in _APT_KEYS:
        if key == "Requested-By":
            user, _, uid = value.partition(" (")
            return parsed("apt", "requested_by", user=cap(user, 64), uid=to_int(uid.rstrip(")")))
        return parsed("apt", _APT_KEYS[key], value=cap(value))
    return None


def parse_dpkg(text: str) -> ParseResult | None:
    if m := _DPKG_OP.match(text):
        return parsed(
            "dpkg",
            f"dpkg_{m.group(2)}",
            time=m.group(1),
            package=m.group(3),
            old_version=m.group(4),
            new_version=m.group(5) or None,
        )
    if m := _DPKG_STATUS.match(text):
        return parsed(
            "dpkg",
            "dpkg_status",
            time=m.group(1),
            state=m.group(2),
            package=m.group(3),
            version=m.group(4),
        )
    if m := _DPKG_OTHER.match(text):
        return parsed("dpkg", f"dpkg_{m.group(2)}", time=m.group(1), detail=cap(m.group(3), 300))
    return None


_SYSLOG_MISSED = re.compile(r"\bsyslog_missed=(\d{1,9})\b")
_WINDOW_MIN = re.compile(r"\bwindow_min=(\d{1,4})\b")
_CFG = re.compile(r"\bcfg=([0-9a-f]{16})\b")
_SEQ = re.compile(r"\bseq=(\d{1,12})\b")


def parse_heartbeat(text: str) -> ParseResult | None:
    """`alive [syslog_missed=N window_min=M] [cfg=HASH seq=N]` or `canary seq=N fac=NAME`.

    Older kits send just `alive`, or no cfg/seq. `cfg` is a hash of the server's
    logging configuration; each heartbeat run also sends a `canary` with the same
    seq on the auth, authpriv and cron facilities, so a filter that drops one of
    them shows up as missing canaries (app.ingest.streams).

    With sender trust (app.ingest.trust) only root can send lines with this tag;
    on servers without it anyone can, so these values are only ever used to raise
    an alert, never to suppress one.
    """
    seq = _SEQ.search(text)
    if text == "canary" or text.startswith("canary "):
        if seq is None:
            return None
        return parsed("heartbeat", "canary", seq=int(seq.group(1)))
    missed = _SYSLOG_MISSED.search(text)
    window = _WINDOW_MIN.search(text)
    cfg = _CFG.search(text)
    action = "lines_lost" if missed and int(missed.group(1)) > 0 else "heartbeat"
    return parsed("heartbeat", action, text=cap(text, 64),
                  syslog_missed=int(missed.group(1)) if missed else None,
                  window_min=int(window.group(1)) if window else None,
                  cfg=cfg.group(1) if cfg else None,
                  seq=int(seq.group(1)) if seq else None)  # fmt: skip


def parse_rsyslogd(text: str) -> ParseResult | None:
    if "] start" in text and text.startswith('[origin software="rsyslogd"'):
        return parsed("rsyslogd", "daemon_start")
    if "] exiting on signal" in text:
        return parsed("rsyslogd", "daemon_stop")
    return parsed("rsyslogd", "daemon_message", text=cap(text, 300))
