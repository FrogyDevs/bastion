"""Audit event types.

Values are dotted `<area>.<action>` strings. Later work packages add their own
members here (and to docs/audit-log.md), e.g. `detection.alert_created`,
`response.proposal_approved`, `response.action_executed`.
"""

from __future__ import annotations

import enum


class EventType(enum.StrEnum):
    # Tenancy and configuration
    TENANT_CREATED = "tenant.created"
    TENANT_UPDATED = "tenant.updated"
    SETTINGS_CHANGED = "settings.changed"

    # Admin accounts
    USER_CREATED = "user.created"
    USER_UPDATED = "user.updated"
    USER_DELETED = "user.deleted"

    # Operations
    RETENTION_RUN = "retention.run"
    AUDIT_CHAIN_VERIFIED = "audit.chain_verified"
