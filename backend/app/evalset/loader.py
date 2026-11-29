"""Load and validate the scenario dataset."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from app.evalset.schema import Scenario

MANIFEST = "manifest.json"
SCHEMA_FILE = "scenario.schema.json"


@dataclass(frozen=True)
class Dataset:
    version: str
    scenarios: list[Scenario]


def load_scenario(path: Path) -> Scenario:
    return Scenario.model_validate_json(path.read_text(encoding="utf-8"))


def load_dataset(directory: Path) -> Dataset:
    """All `*.json` scenarios in `directory`, checked against its manifest."""
    manifest = json.loads((directory / MANIFEST).read_text(encoding="utf-8"))
    files = sorted(p for p in directory.glob("*.json") if p.name not in (MANIFEST, SCHEMA_FILE))
    scenarios = [load_scenario(p) for p in files]
    for p, s in zip(files, scenarios, strict=True):
        if p.stem != s.id:
            raise ValueError(f"{p.name}: file name must be the scenario id ({s.id})")
    ids = sorted(s.id for s in scenarios)
    if ids != sorted(manifest["scenarios"]):
        raise ValueError("manifest scenario list does not match the files")
    return Dataset(version=str(manifest["dataset_version"]), scenarios=scenarios)
