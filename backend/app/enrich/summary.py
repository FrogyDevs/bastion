"""Flags and incident-level merge of alert enrichment (no imports: used by detect)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

# List names that mark an address as notable for triage.
NOTABLE_LISTS = ("known_bad", "tor_exit", "vpn", "hosting")
SECTIONS = ("ips", "users", "servers")


def flags(enrichment: Mapping[str, Any]) -> list[str]:
    out: set[str] = set()
    for info in (enrichment.get("ips") or {}).values():
        out |= {n for n in info.get("lists") or [] if n in NOTABLE_LISTS}
    for u in (enrichment.get("users") or {}).values():
        if u.get("protected"):
            out.add("protected_account")
        if u.get("admin"):
            out.add("admin_account")
    for s in (enrichment.get("servers") or {}).values():
        if s.get("criticality") in ("high", "critical"):
            out.add(f"{s['criticality']}_server")
        if s.get("in_maintenance"):
            out.add("in_maintenance_window")
        if s.get("from_admin_network"):
            out.add("from_admin_network")
    return sorted(out)


def merge(parts: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Incident enrichment: union of its alerts' entries (later alerts win per key)."""
    out: dict[str, dict[str, Any]] = {s: {} for s in SECTIONS}
    seen = False
    for p in parts:
        if not p:
            continue
        seen = True
        for section in SECTIONS:
            out[section].update(p.get(section) or {})
    if not seen:
        return {}
    result: dict[str, Any] = dict(out)
    result["flags"] = flags(result)
    return result
