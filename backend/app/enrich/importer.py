"""Install enrichment files into the data directory (`enrich import`).

The operator downloads the files (see `scripts/update-enrichment.sh` and
docs/enrichment.md). This module only validates and copies local files: it
never opens a network connection. The new set is built in a temporary
directory next to the old one and swapped in, so a running worker never sees
a half-written set; the worker reloads within five minutes (manifest mtime).
"""

from __future__ import annotations

import contextlib
import json
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.enrich.store import LIST_NAME_CHARS, MANIFEST, EnrichmentDB

MAX_FILE_BYTES = 512 * 1024 * 1024


class EnrichImportError(ValueError):
    pass


@dataclass
class Source:
    path: Path
    name: str  # where it came from, e.g. "DB-IP IP to Country Lite 2026-11"
    license: str  # e.g. "CC BY 4.0"
    url: str = ""


@dataclass
class ImportPlan:
    country: Source | None = None
    asn: Source | None = None
    lists: dict[str, Source] = field(default_factory=dict)
    keep_existing: bool = True  # files not named in this import stay as they are


def _check(src: Source) -> None:
    if not src.path.is_file():
        raise EnrichImportError(f"not a file: {src.path}")
    if src.path.stat().st_size > MAX_FILE_BYTES:
        raise EnrichImportError(f"file too large: {src.path}")
    if not src.name.strip() or not src.license.strip():
        raise EnrichImportError(f"source name and license are required for {src.path}")


def _suffix(path: Path) -> str:
    return ".csv.gz" if path.name.endswith(".gz") else ".csv"


def run_import(data_dir: Path, plan: ImportPlan, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    for name in plan.lists:
        if not name or not set(name) <= LIST_NAME_CHARS or len(name) > 40:
            raise EnrichImportError(f"invalid list name {name!r}: use a-z, 0-9, _ and -")
    for src in [plan.country, plan.asn, *plan.lists.values()]:
        if src is not None:
            _check(src)

    data_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".enrich-", dir=data_dir.parent))
    try:
        if plan.keep_existing and data_dir.is_dir():
            shutil.copytree(data_dir, staging, dirs_exist_ok=True)
        old: dict[str, Any] = {}
        with contextlib.suppress(OSError, ValueError):
            old = json.loads((staging / MANIFEST).read_text(encoding="utf-8"))
        sources: dict[str, Any] = dict(old.get("sources", {})) if plan.keep_existing else {}
        (staging / "geo").mkdir(exist_ok=True)
        (staging / "lists").mkdir(exist_ok=True)

        def install(src: Source, target_dir: Path, stem: str, key: str) -> None:
            for old_file in target_dir.glob(f"{stem}.csv*"):
                old_file.unlink()
            dest = target_dir / (stem + _suffix(src.path) if stem in ("country", "asn") else stem)
            shutil.copyfile(src.path, dest)
            sources[key] = {
                "name": src.name,
                "license": src.license,
                "url": src.url,
                "file": str(dest.relative_to(staging)),
                "installed_at": now.isoformat(),
            }

        if plan.country:
            install(plan.country, staging / "geo", "country", "geo_country")
        if plan.asn:
            install(plan.asn, staging / "geo", "asn", "geo_asn")
        for name, src in plan.lists.items():
            dest = staging / "lists" / f"{name}.txt"
            shutil.copyfile(src.path, dest)
            sources[f"list:{name}"] = {
                "name": src.name,
                "license": src.license,
                "url": src.url,
                "file": str(dest.relative_to(staging)),
                "installed_at": now.isoformat(),
            }

        # Validate by loading: rejected rows and lines are reported, not fatal.
        db = EnrichmentDB.load(staging, expect_manifest=False)
        status = db.status()
        manifest = {
            "format": 1,
            "imported_at": now.isoformat(),
            "sources": sources,
            "counts": {
                "country_ranges": status["country_ranges"],
                "asn_ranges": status["asn_ranges"],
                "lists": status["lists"],
            },
            "warnings": list(db.warnings),
        }
        if plan.country and not status["country_ranges"]:
            raise EnrichImportError("country file has no valid rows")
        if plan.asn and not status["asn_ranges"]:
            raise EnrichImportError("ASN file has no valid rows")
        (staging / MANIFEST).write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")

        backup = data_dir.with_name(data_dir.name + ".previous")
        shutil.rmtree(backup, ignore_errors=True)
        if data_dir.exists():
            data_dir.rename(backup)
        staging.rename(data_dir)
        shutil.rmtree(backup, ignore_errors=True)
        return manifest
    finally:
        # Only left behind when something failed before the swap.
        shutil.rmtree(staging, ignore_errors=True)
