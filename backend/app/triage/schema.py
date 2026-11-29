"""TriageResult: the versioned output of any triager, stored on the incident."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.detect.base import Severity
from app.respond.playbooks import PLAYBOOKS

TRIAGE_SCHEMA_VERSION: Literal[1] = 1


class EvidenceRef(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["alert", "event"]
    id: int = Field(ge=1)


class TriageResult(BaseModel):
    """Everything the UI shows as "assessment". Any triager returns exactly this.

    `summary` and `details` are plain text built from templates; they may quote
    log content (user names, commands), which the UI must render as text, never
    as markup.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = TRIAGE_SCHEMA_VERSION
    source: Literal["rules", "llm"]
    triager: str = Field(max_length=64)  # name and version, e.g. "rules/1"
    severity: Severity
    summary: str = Field(min_length=1, max_length=2000)
    details: tuple[str, ...] = Field(default=(), max_length=30)
    next_steps: tuple[str, ...] = Field(default=(), max_length=10)
    evidence_refs: tuple[EvidenceRef, ...] = Field(default=(), max_length=200)
    suggested_playbook: str | None = None
    playbook_reason: str | None = Field(default=None, max_length=300)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)  # rules: None
    language: Literal["en", "de"] = "en"

    @field_validator("suggested_playbook")
    @classmethod
    def _known_playbook(cls, v: str | None) -> str | None:
        if v is not None and v not in PLAYBOOKS:
            raise ValueError(f"unknown playbook {v!r}")
        return v

    @field_validator("details", "next_steps")
    @classmethod
    def _line_length(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if any(len(line) > 500 or not line.strip() for line in v):
            raise ValueError("lines must be non-empty and at most 500 characters")
        return v
