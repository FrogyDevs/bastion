"""Compact IP range tables with binary search.

IPv4 addresses are stored as 32-bit numbers, IPv6 as their upper 64 bits (the
/64 prefix): geo and ASN data is not more precise than that in practice, and
it keeps a full country table at a few MB.
"""

from __future__ import annotations

import bisect
import ipaddress
import socket
from array import array
from collections.abc import Iterable
from dataclasses import dataclass, field

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def parse_ip(value: str | None) -> IPAddress | None:
    if not value or len(value) > 64:
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def fast_ip(value: str) -> tuple[int, int] | None:
    """(version, integer) of an address, for bulk loading (about 10x faster than
    `ipaddress`). Strict: no leading zeros, no scope ids, no surrounding text."""
    try:
        if ":" in value:
            return 6, int.from_bytes(socket.inet_pton(socket.AF_INET6, value))
        return 4, int.from_bytes(socket.inet_pton(socket.AF_INET, value))
    except (OSError, ValueError):
        return None


def _key(addr: IPAddress) -> int:
    return int(addr) if addr.version == 4 else int(addr) >> 64


@dataclass
class _Family[T]:
    starts: array[int] = field(default_factory=lambda: array("Q"))
    ends: array[int] = field(default_factory=lambda: array("Q"))
    values: list[T] = field(default_factory=list)


class RangeTable[T]:
    """Non-overlapping [start, end] ranges mapping to a value. Build with `add`, then `freeze`."""

    def __init__(self) -> None:
        self._fam: dict[int, _Family[T]] = {4: _Family(), 6: _Family()}
        self._pending: dict[int, list[tuple[int, int, T]]] = {4: [], 6: []}
        self.rows = 0

    def add(self, start: IPAddress, end: IPAddress, value: T) -> None:
        if start.version != end.version or int(end) < int(start):
            raise ValueError("bad range")
        self._pending[start.version].append((_key(start), _key(end), value))
        self.rows += 1

    def add_ints(self, version: int, start: int, end: int, value: T) -> None:
        """Bulk-load path: integers from `fast_ip`."""
        if end < start or version not in (4, 6):
            raise ValueError("bad range")
        if version == 6:
            start, end = start >> 64, end >> 64
        self._pending[version].append((start, end, value))
        self.rows += 1

    def add_network(self, net: ipaddress.IPv4Network | ipaddress.IPv6Network, value: T) -> None:
        self.add(net.network_address, net.broadcast_address, value)

    def freeze(self) -> RangeTable[T]:
        for version, rows in self._pending.items():
            rows.sort(key=lambda r: (r[0], r[1]))
            fam = self._fam[version]
            for start, end, value in rows:
                if fam.ends and start <= fam.ends[-1]:
                    # Overlap (lists may repeat networks): extend the previous range.
                    if end > fam.ends[-1]:
                        fam.ends[-1] = end
                    continue
                fam.starts.append(start)
                fam.ends.append(end)
                fam.values.append(value)
            rows.clear()
        return self

    def get(self, addr: IPAddress) -> T | None:
        fam = self._fam[addr.version]
        k = _key(addr)
        i = bisect.bisect_right(fam.starts, k) - 1
        if i >= 0 and fam.ends[i] >= k:
            return fam.values[i]
        return None

    def __len__(self) -> int:
        return len(self._fam[4].values) + len(self._fam[6].values)


def networks_table[T](lines: Iterable[str], value: T) -> tuple[RangeTable[T], int]:
    """A table from 'CIDR or IP per line, # comments'. Returns the table and rejected lines."""
    table: RangeTable[T] = RangeTable()
    rejected = 0
    for raw in lines:
        text = raw.split("#", 1)[0].strip()
        if not text:
            continue
        try:
            table.add_network(ipaddress.ip_network(text, strict=False), value)
        except ValueError:
            rejected += 1
    return table.freeze(), rejected
