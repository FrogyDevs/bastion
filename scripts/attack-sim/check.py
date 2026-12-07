"""Compare the alerts Bastion raised in an attack-simulation run with scenarios.tsv.

    python3 scripts/attack-sim/check.py scripts/attack-sim/scenarios.tsv <out dir> [ID ...]

Reads <out>/alerts.tsv, <out>/proposals.tsv and <out>/attackers.tsv written by run.sh.
Prints a Markdown report. Exit 1 when a scenario FAILs (an expected alert is missing,
a forbidden one fired, or a scenario-specific check broke). GAPs (known blind spots)
are reported, not failed.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path


def ts(text: str) -> datetime:
    """Parse psql's timestamptz (2026-12-06 20:54:23.89+00) or ISO 8601 (…T…Z)."""
    text = text.strip().replace("Z", "+00:00").replace(" ", "T", 1)
    if text[-3] in "+-" and text[-3:].lstrip("+-").isdigit():
        text += ":00"
    return datetime.fromisoformat(text)


def rows(path: Path) -> list[list[str]]:
    if not path.exists():
        return []
    return [line.split("\t") for line in path.read_text().splitlines() if line.strip()]


def rules(field: str) -> set[str]:
    return set() if field == "-" else set(field.split(","))


def main() -> int:
    tsv, out, only = Path(sys.argv[1]), Path(sys.argv[2]), set(sys.argv[3:])
    scenarios = [r for r in rows(tsv) if not r[0].startswith("#")]
    attacker = {r[0]: r[1] for r in rows(out / "attackers.tsv")}
    started = {r[0]: ts(r[2]) - timedelta(seconds=2) for r in rows(out / "attackers.tsv")}
    alerts: dict[str, list[dict[str, object]]] = defaultdict(list)
    noise: dict[str, int] = defaultdict(int)  # alerts last updated before the attack began
    by_ip = {ip: sid for sid, ip in attacker.items()}
    for server, rule, sev, title, incident, entities, _first, last in rows(out / "alerts.tsv"):
        # Alerts spanning several servers have no server; the attacker address names the scenario.
        sid = server.split("-")[0].upper()
        if server == "-":
            ents = json.loads(entities)
            ips = [ents.get("src_ip"), *(ents.get("src_ips") or [])]
            sid = next((by_ip[str(ip)] for ip in ips if str(ip) in by_ip), "-")
        if sid in started and ts(last) < started[sid]:
            noise[f"{rule} {title}"] += 1
            continue
        alerts[sid].append(
            {"server": server, "rule": rule, "sev": sev, "title": title,
             "incident": incident, "entities": json.loads(entities)}  # fmt: skip
        )
    proposals = defaultdict(list)
    for server, action, params, status in rows(out / "proposals.tsv"):
        proposals[server.split("-")[0].upper()].append(f"{action} {params} ({status})")

    failed = 0
    table = ["| ID | Technique | Scenario | Result | Fired | Notes |", "|---|---|---|---|---|---|"]
    for sid, _servers, _img, _sil, expect, want, forbid, _settle, technique, title in scenarios:
        if only and sid not in only:
            continue
        got = alerts.get(sid, [])
        fired = {str(a["rule"]) for a in got}
        notes: list[str] = []
        missing, gaps, bad = rules(expect) - fired, rules(want) - fired, rules(forbid) & fired
        if sid not in attacker:
            notes.append("scenario did not run (setup failed)")
        if missing:
            notes.append("missing " + ",".join(sorted(missing)))
        if bad:
            notes.append("fired from forged input: " + ",".join(sorted(bad)))
        notes += extra_checks(sid, got, attacker.get(sid))
        if gaps:
            notes.append("blind to " + ",".join(sorted(gaps)))
        caught = rules(want) & fired
        if caught:
            notes.append("caught anyway: " + ",".join(sorted(caught)))
        if proposals.get(sid):
            notes.append("proposed: " + "; ".join(proposals[sid][:3]))
        fail = sid not in attacker or missing or bad or any(n.startswith("CHECK") for n in notes)
        result = "FAIL" if fail else ("GAP" if gaps else "PASS")
        failed += result == "FAIL"
        fired_txt = ", ".join(f"{a['rule']}/{a['sev']}" for a in got) or "none"
        table.append(f"| {sid} | {technique} | {title} | **{result}** | {fired_txt} | {'; '.join(notes)} |")

    counts = defaultdict(int)
    for line in table[2:]:
        counts[line.split("**")[1]] += 1
    print("# Attack simulation results\n")
    print(", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) + "\n")
    print("\n".join(table))
    if noise:
        print("\n## Alerts raised before any attack (setup and enrollment noise)\n")
        for text, count in sorted(noise.items(), key=lambda kv: -kv[1]):
            print(f"- {count} x {text}")
    return 1 if failed else 0


def extra_checks(sid: str, got: list[dict[str, object]], aip: str | None) -> list[str]:
    """Scenario-specific assertions. A note starting with CHECK fails the scenario."""
    notes: list[str] = []
    if sid in {"A13", "L05"} and aip:
        srcs = {a["entities"].get("src_ip") for a in got if a["rule"] == "R01"}  # type: ignore[union-attr]
        if srcs and srcs != {aip}:
            notes.append(f"CHECK R01 source {sorted(map(str, srcs))} is not the attacker {aip}")
    if sid == "L05":
        blob = json.dumps([[a["title"], a["entities"]] for a in got], ensure_ascii=False)
        if "\x1b" in blob:
            notes.append("CHECK raw escape character stored in an alert")
    if sid == "X01":
        wrong = [a for a in got if a["rule"] == "R01" and str(a["server"]).endswith("-b")]
        if wrong:
            notes.append("CHECK forged lines were attributed to the server they claimed")
    if sid == "K1":
        incidents = {a["incident"] for a in got}
        if len(incidents) > 1:
            notes.append(f"{len(incidents)} incidents for one attack chain")
    if sid == "K2":
        r11 = {a["server"] for a in got if a["rule"] == "R11"}
        if r11 and not all(str(s).endswith("-b") for s in r11):
            notes.append("CHECK R11 not on the server the attacker moved to")
    kinds = {a["entities"].get("kind") for a in got if a["rule"] == "R10"}  # type: ignore[union-attr]
    # F1: forged lines must be reported as forged, not just stay quiet.
    if sid in {"L01", "L02"} and "forged_log" not in kinds:
        notes.append("CHECK forged sshd lines not reported as forged (R10 forged_log)")
    # F2: a filter dropping the auth facilities must show up in the canaries.
    if sid in {"D07", "K4"} and "stream_blocked" not in kinds:
        notes.append("CHECK auth filter not seen by the canaries (R10 stream_blocked)")
    return notes


if __name__ == "__main__":
    sys.exit(main())
