"""Kernel log (ufw / nftables packet logs, AppArmor) and auditd records."""

from __future__ import annotations

import re

from app.ingest.parsers.base import MAX_LIST, ParseResult, cap, kv_pairs, parsed, to_int

_UFW = re.compile(r"\[UFW (BLOCK|ALLOW|AUDIT|LIMIT BLOCK|AUDIT INVALID)\] ")
_KERNEL_AUDIT = re.compile(r"audit: type=(\d{1,5}) audit\((\d{1,12}\.\d{1,6}):(\d{1,20})\): ")
_PACKET_KEYS = ("IN", "OUT", "SRC", "DST", "PROTO", "SPT", "DPT", "LEN", "TTL")


def parse_kernel(text: str) -> ParseResult | None:
    text = re.sub(r"^\[\s{0,12}\d{1,10}\.\d{1,9}\] ", "", text, count=1)  # dmesg timestamp
    if "IN=" in text and "SRC=" in text:
        m = _UFW.match(text)
        if m is not None:
            source, verdict = "ufw", m.group(1).lower().replace(" ", "_")
            rest = text[m.end() :]
        else:
            prefix, _, rest = text.partition("IN=")
            rest = "IN=" + rest
            source, verdict = "netfilter", None
            tag = prefix.strip().rstrip(":")
            if tag:
                verdict = tag[:64]
        kv, flags = kv_pairs(rest)
        return parsed(
            "firewall",
            "packet_logged",
            source=source,
            verdict=verdict,
            in_iface=kv.get("IN") or None,
            out_iface=kv.get("OUT") or None,
            src_ip=kv.get("SRC"),
            dst_ip=kv.get("DST"),
            proto=kv.get("PROTO"),
            src_port=to_int(kv.get("SPT")),
            dst_port=to_int(kv.get("DPT")),
            tcp_flags=[f for f in flags if f in {"SYN", "ACK", "FIN", "RST", "PSH", "URG"}] or None,
        )
    if m := _KERNEL_AUDIT.match(text):
        kv, _ = kv_pairs(text[m.end() :])
        if "apparmor" in kv:
            return parsed(
                "kernel",
                f"apparmor_{kv['apparmor'].lower()}",
                profile=kv.get("profile"),
                operation=kv.get("operation"),
                name=kv.get("name"),
                comm=kv.get("comm"),
                pid=to_int(kv.get("pid")),
                requested=kv.get("requested_mask"),
            )
        return parsed("kernel", "audit_record", audit_type=to_int(m.group(1)))
    return None


# --- auditd via the audisp syslog plugin ----------------------------------------------------
_AUDIT = re.compile(
    r"(?:node=(\S{1,253}) )?type=([A-Z_0-9]{1,32}) msg=audit\((\d{1,12}\.\d{1,6}):(\d{1,20})\): "
)
_HEX = re.compile(r"[0-9A-F]{2,}\Z")
_KEEP = {
    "SYSCALL": (
        "syscall",
        "SYSCALL",
        "success",
        "exit",
        "pid",
        "ppid",
        "auid",
        "uid",
        "euid",
        "AUID",
        "UID",
        "EUID",
        "tty",
        "ses",
        "comm",
        "exe",
        "key",
    ),
    "PATH": ("item", "name", "nametype", "mode", "ouid", "OUID"),
    "CWD": ("cwd",),
    "PROCTITLE": ("proctitle",),
}


def _decode_hex(value: str) -> str:
    """auditd hex-encodes values with spaces or special characters."""
    if len(value) % 2 == 0 and _HEX.match(value):
        try:
            return bytes.fromhex(value).decode("utf-8", errors="replace").replace("\x00", " ")
        except ValueError:
            return value
    return value


def parse_auditd(text: str) -> ParseResult | None:
    m = _AUDIT.match(text)
    if m is None:
        return None
    record_type = m.group(2)
    body = text[m.end() :]
    kv, _ = kv_pairs(body)
    fields: dict[str, str | int | bool | list[str] | None] = {
        "record_type": record_type,
        "audit_time": m.group(3),
        "audit_serial": m.group(4),
        "node": m.group(1),
    }
    if record_type == "EXECVE":
        argc = to_int(kv.get("argc")) or 0
        args = [
            cap(_decode_hex(kv.get(f"a{i}", "")), 1024) or "" for i in range(min(argc, MAX_LIST))
        ]
        fields.update(argc=argc, args=args)
    elif record_type in _KEEP:
        for key in _KEEP[record_type]:
            if key in kv:
                value = kv[key]
                fields[key] = _decode_hex(value) if key == "proctitle" else value
        if "key" in fields and fields["key"] == "(null)":
            fields["key"] = None
    elif record_type.startswith(("USER_", "CRED_", "ADD_", "DEL_", "ANOM_")):
        inner = kv.get("msg", "")
        ikv, _ = kv_pairs(inner)
        for key in ("op", "acct", "exe", "hostname", "addr", "terminal", "res", "id"):
            if key in ikv:
                fields[key] = cap(ikv[key])
        for key in ("pid", "uid", "auid"):
            if key in kv:
                fields[key] = kv[key]
    return parsed("auditd", f"audit_{record_type.lower()}", **fields)
