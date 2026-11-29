"""Detection rules, one file per rule. Add new rules to `ALL_RULES`."""

from __future__ import annotations

from app.detect.base import Rule
from app.detect.rules.r00_logging_stopped import LoggingStopped

ALL_RULES: tuple[Rule, ...] = (LoggingStopped(),)
