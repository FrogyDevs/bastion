"""Scenario schema (version 1).

A scenario is a sequence of syslog lines (RFC 5424, the format rsyslog
forwards, as in `fixtures/linux/`) from one or more logical servers, plus
labels: what a perfect detector would report. Labels use the same shape the
product will export from analyst feedback (WP-23): verdict, expected severity,
playbook, notes, who labeled it and when.

All content is synthetic. Customer data never goes into `/eval`.
"""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.detect.base import Severity

SCHEMA_VERSION: Literal[1] = 1
RULE_IDS = tuple(f"R{i:02d}" for i in range(1, 13))
RuleId = Literal["R01", "R02", "R03", "R04", "R05", "R06", "R07", "R08", "R09", "R10", "R11", "R12"]

# Provisional playbook ids from PLAN.md's action table; WP-18 owns the catalog and must
# keep these ids (or migrate the dataset). "investigate" means no automated action.
Playbook = Literal[
    "block_ip",
    "account_takeover",  # block ip + kill sessions + lock account
    "lock_user",  # kill sessions + lock account
    "remove_ssh_key",
    "remove_persistence",  # disable unit / remove cron entry
    "contain_execution",  # kill sessions + lock the acting account
    "investigate",
]

_ID = re.compile(r"^(atk|ben)-\d{3}-[a-z0-9-]{3,60}$")
_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
MAX_LINE = 8192


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class LogEvent(_Model):
    """One forwarded line, or a Bastion action at that moment."""

    server: str
    offset_s: float = Field(description="seconds after `start` when Bastion receives it")
    line: str | None = Field(default=None, max_length=MAX_LINE)
    action: Literal["silence_check"] | None = None

    @model_validator(mode="after")
    def _one_of(self) -> LogEvent:
        if (self.line is None) == (self.action is None):
            raise ValueError("an event has either a line or an action")
        if self.line is not None and not self.line.startswith("<"):
            raise ValueError("lines are RFC 5424 syslog: <PRI>1 TIMESTAMP HOST APP ...")
        return self


class ExpectedIncident(_Model):
    rules: list[RuleId] = Field(min_length=1, description="alerts grouped into this incident")
    severity: Severity
    playbook: Playbook


class Labels(_Model):
    verdict: Literal["malicious", "benign"]
    expected_rules: list[RuleId] = Field(default_factory=list)
    # Benign scenarios: the rules whose ground this scenario treads on (must stay quiet).
    exercises: list[RuleId] = Field(default_factory=list)
    incidents: list[ExpectedIncident] = Field(default_factory=list)
    severity: Severity | None = None
    playbook: Playbook | None = None
    notes: str = ""
    labeled_by: str = Field(pattern=r"^(generator|analyst:[\w.@-]{1,64})$")
    labeled_at: date

    @model_validator(mode="after")
    def _consistent(self) -> Labels:
        if self.verdict == "benign":
            if self.expected_rules or self.incidents or self.severity or self.playbook:
                raise ValueError("benign scenarios expect no alerts, incidents or playbook")
            if not self.exercises:
                raise ValueError("benign scenarios name the rules they exercise")
            return self
        if not self.expected_rules or not self.incidents:
            raise ValueError("malicious scenarios expect rules and at least one incident")
        in_incidents = {r for i in self.incidents for r in i.rules}
        if in_incidents != set(self.expected_rules):
            raise ValueError("expected_rules must be exactly the rules in the incidents")
        top = max(self.incidents, key=lambda i: i.severity.rank)
        if self.severity != top.severity or self.playbook != top.playbook:
            raise ValueError("severity/playbook must be those of the most severe incident")
        return self


class Scenario(_Model):
    schema_version: Literal[1] = SCHEMA_VERSION
    id: str
    title: str = Field(min_length=5, max_length=200)
    description: str = Field(min_length=10, max_length=4000)
    tags: list[str] = Field(default_factory=list)
    source: Literal["synthetic", "pilot"] = "synthetic"
    start: datetime
    servers: list[str] = Field(min_length=1, max_length=20)
    # Per-tenant settings applied before replay, e.g. {"rules": {"R03": {...}}}.
    tenant_config: dict[str, dict[str, object]] = Field(default_factory=dict)
    events: list[LogEvent] = Field(min_length=1, max_length=20000)
    labels: Labels

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not _ID.match(v):
            raise ValueError("id must look like atk-001-short-name or ben-001-short-name")
        return v

    @field_validator("servers")
    @classmethod
    def _servers(cls, v: list[str]) -> list[str]:
        if len(set(v)) != len(v) or not all(_NAME.match(s) for s in v):
            raise ValueError("server names are unique, lowercase, digits and dashes")
        return v

    @field_validator("tenant_config")
    @classmethod
    def _config(cls, v: dict[str, dict[str, object]]) -> dict[str, dict[str, object]]:
        if set(v) - {"rules", "incidents"}:
            raise ValueError("tenant_config may set 'rules' and 'incidents' only")
        return v

    @model_validator(mode="after")
    def _shape(self) -> Scenario:
        if self.id.startswith("atk") != (self.labels.verdict == "malicious"):
            raise ValueError("atk-* scenarios are malicious, ben-* benign")
        unknown = {e.server for e in self.events} - set(self.servers)
        if unknown:
            raise ValueError(f"events reference undeclared servers: {sorted(unknown)}")
        offsets = [e.offset_s for e in self.events]
        if offsets != sorted(offsets):
            raise ValueError("events are ordered by offset_s")
        return self
