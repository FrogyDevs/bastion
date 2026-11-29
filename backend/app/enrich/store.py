"""The local enrichment database: geo/ASN tables and named IP lists.

Layout of the data directory (`ENRICH_DATA_DIR`, written by `enrich import`):

    manifest.json            sources, licenses, dates, row counts
    geo/country.csv[.gz]     DB-IP Lite: ip_start,ip_end,country
    geo/asn.csv[.gz]         DB-IP Lite: ip_start,ip_end,as_number,as_organization
    lists/<name>.txt         one CIDR or address per line (tor_exit, hosting, vpn, known_bad, ...)

Missing files are not an error: the matching lookups return nothing and a
warning is logged once. Nothing here opens a network connection.
"""

from __future__ import annotations

import csv
import gzip
import io
import ipaddress
import json
import logging
import os
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from app.enrich.ranges import IPAddress, RangeTable, fast_ip, networks_table, parse_ip

log = logging.getLogger(__name__)

MANIFEST = "manifest.json"
LIST_NAME_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789_-")
RELOAD_CHECK_S = 300.0
DEFAULT_DATA_DIR = "/var/lib/bastion/enrichment"


# Networks for local use only (not routed on the internet): no geo or list lookup.
# Python's `is_global` also excludes the RFC 5737 documentation ranges, which the
# eval dataset uses as "internet" addresses, so the list is explicit.
LOCAL_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
              "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128",
              "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")
)  # fmt: skip


def is_local(addr: IPAddress) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in n for n in LOCAL_NETS if n.version == addr.version)


@dataclass(frozen=True)
class IpInfo:
    ip: str
    private: bool
    country: str | None = None
    asn: int | None = None
    as_org: str | None = None
    lists: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "private": self.private,
            "country": self.country,
            "asn": self.asn,
            "as_org": self.as_org,
            "lists": list(self.lists),
        }


def _open_text(path: Path) -> Iterator[str]:
    with path.open("rb") as raw:
        stream: BinaryIO = gzip.GzipFile(fileobj=raw) if path.suffix == ".gz" else raw  # type: ignore[assignment]
        with io.TextIOWrapper(stream, encoding="utf-8", errors="replace") as text:
            yield from text


def _first(directory: Path, name: str) -> Path | None:
    for candidate in (directory / f"{name}.gz", directory / name):
        if candidate.is_file():
            return candidate
    return None


@dataclass
class EnrichmentDB:
    data_dir: Path | None = None
    country: RangeTable[str] | None = None
    asn: RangeTable[int] | None = None
    orgs: dict[int, str] = field(default_factory=dict)
    lists: dict[str, RangeTable[bool]] = field(default_factory=dict)
    manifest: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    @classmethod
    def empty(cls) -> EnrichmentDB:
        return cls()

    @classmethod
    def load(cls, data_dir: Path, *, expect_manifest: bool = True) -> EnrichmentDB:
        db = cls(data_dir=data_dir)
        if not data_dir.is_dir():
            db._warn(f"enrichment data directory missing: {data_dir}")
            return db
        try:
            db.manifest = json.loads((data_dir / MANIFEST).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            if expect_manifest:
                db._warn("enrichment manifest missing or invalid")
        country = _first(data_dir / "geo", "country.csv")
        if country:
            db.country = db._load_country(country)
        else:
            db._warn("geo country database missing: countries unavailable")
        asn = _first(data_dir / "geo", "asn.csv")
        if asn:
            db.asn = db._load_asn(asn)
        else:
            db._warn("ASN database missing: ASNs unavailable")
        lists_dir = data_dir / "lists"
        for path in sorted(lists_dir.glob("*.txt")) if lists_dir.is_dir() else []:
            name = path.stem.lower()
            if not set(name) <= LIST_NAME_CHARS or len(name) > 40:
                db._warn(f"ignored list with an invalid name: {path.name}")
                continue
            table, rejected = networks_table(_open_text(path), True)
            if rejected:
                db._warn(f"list {name}: {rejected} invalid lines ignored")
            db.lists[name] = table
        return db

    def _warn(self, message: str) -> None:
        self.warnings.append(message)
        log.warning(message)

    def _load_country(self, path: Path) -> RangeTable[str]:
        table: RangeTable[str] = RangeTable()
        codes: dict[str, str] = {}
        bad = 0
        for row in csv.reader(_open_text(path)):
            if len(row) < 3:
                bad += 1
                continue
            start, end = fast_ip(row[0]), fast_ip(row[1])
            cc = row[2].strip().upper()
            if (
                start is None
                or end is None
                or start[0] != end[0]
                or len(cc) != 2
                or not cc.isalpha()
            ):
                bad += 1
                continue
            try:
                table.add_ints(start[0], start[1], end[1], codes.setdefault(cc, cc))
            except ValueError:
                bad += 1
        if bad:
            self._warn(f"geo country: {bad} invalid rows ignored")
        return table.freeze()

    def _load_asn(self, path: Path) -> RangeTable[int]:
        table: RangeTable[int] = RangeTable()
        numbers: dict[int, int] = {}
        bad = 0
        for row in csv.reader(_open_text(path)):
            if len(row) < 4 or not row[2].strip().isdigit():
                bad += 1
                continue
            start, end = fast_ip(row[0]), fast_ip(row[1])
            if start is None or end is None or start[0] != end[0]:
                bad += 1
                continue
            number = int(row[2])
            try:
                table.add_ints(start[0], start[1], end[1], numbers.setdefault(number, number))
            except ValueError:
                bad += 1
                continue
            if number not in self.orgs:
                self.orgs[number] = row[3].strip()[:120]
        if bad:
            self._warn(f"ASN: {bad} invalid rows ignored")
        return table.freeze()

    # --- lookups ------------------------------------------------------------------------
    def lookup(self, value: str | None) -> IpInfo | None:
        addr = parse_ip(value)
        if addr is None:
            return None
        return self.lookup_addr(addr)

    def lookup_addr(self, addr: IPAddress) -> IpInfo:
        if is_local(addr):
            return IpInfo(ip=str(addr), private=True)
        country = self.country.get(addr) if self.country else None
        asn = self.asn.get(addr) if self.asn else None
        lists = tuple(sorted(n for n, t in self.lists.items() if t.get(addr)))
        return IpInfo(
            ip=str(addr),
            private=False,
            country=None if country == "ZZ" else country,
            asn=asn,
            as_org=self.orgs.get(asn) if asn is not None else None,
            lists=lists,
        )

    def status(self) -> dict[str, Any]:
        return {
            "data_dir": str(self.data_dir) if self.data_dir else None,
            "country_ranges": len(self.country) if self.country else 0,
            "asn_ranges": len(self.asn) if self.asn else 0,
            "lists": {n: len(t) for n, t in sorted(self.lists.items())},
            "imported_at": self.manifest.get("imported_at"),
            "sources": self.manifest.get("sources", {}),
            "warnings": list(self.warnings),
        }


# --- the process-wide instance ---------------------------------------------------------------
_lock = threading.Lock()
_current: EnrichmentDB | None = None
_override: EnrichmentDB | None = None
_checked = 0.0
_stamp: float | None = None


def _manifest_mtime(data_dir: Path) -> float | None:
    try:
        return (data_dir / MANIFEST).stat().st_mtime
    except OSError:
        return None


def current() -> EnrichmentDB:
    """The loaded database for `ENRICH_DATA_DIR`; reloads after `enrich import` (checked every
    five minutes). Tests can install their own with `use()`."""
    global _current, _checked, _stamp
    if _override is not None:
        return _override
    # Read directly (same variable and default as Settings.enrich_data_dir) so that
    # enrichment never depends on the rest of the configuration being present.
    data_dir = Path(os.environ.get("ENRICH_DATA_DIR") or DEFAULT_DATA_DIR)
    with _lock:
        now = time.monotonic()
        if _current is not None and now - _checked < RELOAD_CHECK_S:
            return _current
        _checked = now
        stamp = _manifest_mtime(data_dir)
        if _current is None or stamp != _stamp:
            _current = EnrichmentDB.load(data_dir)
            _stamp = stamp
        return _current


def use(db: EnrichmentDB | None) -> None:
    """Install a database for this process (tests), or `None` to go back to `current()`."""
    global _override
    _override = db
