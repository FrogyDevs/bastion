"""Anonymise a recorded capture and split it into one fixture file per log source.

  python scripts/fixtures_anonymize.py capture.log fixtures/linux/debian-12 \\
      --ips "172.18.0.3 172.18.0.1 172.18.0.2 172.18.0.1" --image debian-12

Container IPs become documentation addresses (RFC 5737): the target becomes
192.0.2.10, other addresses 203.0.113.x. Host names are already made up by
the recording script. A manifest.json records provenance and line counts.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
from collections import defaultdict
from pathlib import Path

from app.ingest.syslog import parse_syslog

SOURCES = {
    "sshd": "sshd",
    "sshd-session": "sshd",
    "sudo": "sudo",
    "su": "su",
    "useradd": "accounts",
    "usermod": "accounts",
    "userdel": "accounts",
    "groupadd": "accounts",
    "gpasswd": "accounts",
    "chpasswd": "accounts",
    "passwd": "accounts",
    "chage": "accounts",
    "CRON": "cron",
    "cron": "cron",
    "crontab": "cron",
    "apt-history": "apt",
    "dpkg": "apt",
}
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("capture", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument("--ips", required=True, help="target IP first, then others")
    p.add_argument("--image", required=True)
    args = p.parse_args()

    ips = [ip for ip in args.ips.split() if ip]
    mapping: dict[str, str] = {}
    for ip in ips:
        if ip not in mapping:
            mapping[ip] = "192.0.2.10" if not mapping else f"203.0.113.{len(mapping) + 9}"

    def anonymise(line: str) -> str:
        def repl(m: re.Match[str]) -> str:
            value = m.group(0)
            try:
                addr = ipaddress.ip_address(value)
            except ValueError:
                return value
            if not addr.is_private or addr.is_loopback or addr.is_unspecified:
                return value
            if str(addr) in mapping.values():
                return value
            if str(addr) not in mapping:
                mapping[str(addr)] = f"203.0.113.{len(mapping) + 9}"
            return mapping[str(addr)]

        return _IPV4.sub(repl, line)

    groups: dict[str, list[str]] = defaultdict(list)
    for raw in args.capture.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        line = anonymise(raw)
        app = parse_syslog(line).app_name or ""
        groups[SOURCES.get(app, "other")].append(line)

    args.out.mkdir(parents=True, exist_ok=True)
    for source, lines in sorted(groups.items()):
        (args.out / f"{source}.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    manifest = {
        "image": args.image,
        "provenance": "recorded",
        "how": "scripts/record-fixtures.sh in a throwaway container; test users only",
        "format": "RFC 5424 (RSYSLOG_SyslogProtocol23Format), one message per line",
        "files": {f"{s}.log": len(v) for s, v in sorted(groups.items())},
    }
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"{args.out}: " + ", ".join(f"{s}={len(v)}" for s, v in sorted(groups.items())))


if __name__ == "__main__":
    main()
