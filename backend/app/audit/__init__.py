"""Append-only, tamper-evident audit log. See docs/audit-log.md."""

from app.audit.events import EventType
from app.audit.log import Actor, AuditError, ChainStatus, entry_count, record, verify_chain

__all__ = [
    "Actor",
    "AuditError",
    "ChainStatus",
    "EventType",
    "entry_count",
    "record",
    "verify_chain",
]
