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
    USER_PASSWORD_SET = "user.password_set"  # noqa: S105 - event name; never the password
    USER_TOTP_CHANGED = "user.totp_changed"  # enrolled or removed; never the secret

    # Login (WP-21)
    AUTH_LOGIN = "auth.login"
    AUTH_LOGIN_FAILED = "auth.login_failed"
    AUTH_LOCKED = "auth.locked"
    AUTH_LOGOUT = "auth.logout"
    INCIDENT_FEEDBACK = "incident.feedback"

    # Monitored servers (WP-05)
    SERVER_CREATED = "server.created"
    SERVER_ENROLLMENT_ISSUED = "server.enrollment_issued"
    SERVER_ENROLLED = "server.enrolled"
    SERVER_REVOKED = "server.revoked"
    SERVER_SILENT = "server.silent"
    SERVER_RESUMED = "server.resumed"
    SERVER_CONTEXT_CHANGED = "server.context_changed"

    # Detection (WP-09)
    ALERT_CREATED = "detection.alert_created"
    INCIDENT_CREATED = "incident.created"
    INCIDENT_ALERT_ADDED = "incident.alert_added"
    INCIDENT_ESCALATED = "incident.escalated"
    INCIDENT_STATUS_CHANGED = "incident.status_changed"
    INCIDENT_TRIAGED = "incident.triaged"
    POLICY_DECISION = "policy.decision"
    ACTION_APPROVED = "response.action_approved"
    ACTION_STARTED = "response.action_started"
    ACTION_EXECUTED = "response.action_executed"  # done, noop, dry_run or partial
    ACTION_FAILED = "response.action_failed"
    ACTION_UNDONE = "response.action_undone"
    PROPOSAL_CREATED = "response.proposal_created"
    PROPOSAL_STATUS = "response.proposal_status"  # every state transition, with from and to
    EXECUTOR_KEY_CREATED = "response.executor_key_created"
    SERVER_SSH_CHANGED = "server.ssh_changed"

    # Operations
    RETENTION_RUN = "retention.run"
    AUDIT_CHAIN_VERIFIED = "audit.chain_verified"
    EVAL_EXPORTED = "eval.exported"  # labeled incidents downloaded (counts only)
