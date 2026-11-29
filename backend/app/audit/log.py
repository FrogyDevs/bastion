"""Write and verify the tamper-evident audit log.

Each tenant has its own hash chain. Entry N stores
`hash = sha256(canonical_json(entry fields + previous_hash))` and
`previous_hash = hash of entry N-1` (64 zeros for the first entry), so changing,
removing or reordering any row breaks `verify_chain` from that row on.

Writers take a per-tenant advisory lock for the rest of the transaction, so
concurrent writers for one tenant can't fork the chain.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.audit.events import EventType
from app.core.redaction import redact
from app.core.tenancy import TENANT_OPTION
from app.models import ActorType, AuditEntry

GENESIS_HASH = "0" * 64
MAX_PAYLOAD_BYTES = 64 * 1024


class AuditError(RuntimeError):
    pass


@dataclass(frozen=True)
class Actor:
    type: ActorType
    id: str | None = None

    @classmethod
    def system(cls, component: str | None = None) -> Actor:
        return cls(ActorType.SYSTEM, component)

    @classmethod
    def user(cls, user_id: uuid.UUID | str) -> Actor:
        return cls(ActorType.USER, str(user_id))


@dataclass(frozen=True)
class ChainStatus:
    ok: bool
    entries: int
    broken_at_seq: int | None = None
    reason: str | None = None


def _canonical_payload(payload: Mapping[str, Any] | None) -> Any:
    """Redact, then normalise to plain JSON so stored and hashed data match."""
    if payload is None:
        return {}
    encoded = json.dumps(redact(dict(payload)), default=str, ensure_ascii=False)
    if len(encoded.encode()) > MAX_PAYLOAD_BYTES:
        raise AuditError(f"Audit payload exceeds {MAX_PAYLOAD_BYTES} bytes")
    return json.loads(encoded)


def compute_hash(
    *,
    tenant_id: uuid.UUID,
    seq: int,
    timestamp: datetime,
    actor_type: str,
    actor_id: str | None,
    event_type: str,
    target: str | None,
    payload: Any,
    previous_hash: str,
) -> str:
    material = {
        "tenant_id": str(tenant_id),
        "seq": seq,
        "timestamp": timestamp.astimezone(UTC).isoformat(timespec="microseconds"),
        "actor_type": str(actor_type),
        "actor_id": actor_id,
        "event_type": str(event_type),
        "target": target,
        "payload": payload,
        "previous_hash": previous_hash,
    }
    canonical = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _lock_key(tenant_id: uuid.UUID) -> int:
    return int.from_bytes(tenant_id.bytes[:8], "big", signed=True)


def record(
    session: Session,
    tenant_id: uuid.UUID,
    *,
    actor: Actor,
    event_type: EventType,
    target: str | None = None,
    payload: Mapping[str, Any] | None = None,
) -> AuditEntry:
    """Append one entry to the tenant's audit chain (in the caller's transaction)."""
    if not isinstance(tenant_id, uuid.UUID):
        raise TypeError("tenant_id must be a UUID")
    if not isinstance(event_type, EventType):
        raise TypeError("event_type must be an EventType")

    session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _lock_key(tenant_id)})
    last = session.execute(
        select(AuditEntry.seq, AuditEntry.hash)
        .where(AuditEntry.tenant_id == tenant_id)
        .order_by(AuditEntry.seq.desc())
        .limit(1),
        execution_options={TENANT_OPTION: tenant_id},
    ).one_or_none()
    seq = 1 if last is None else last.seq + 1
    previous_hash = GENESIS_HASH if last is None else last.hash

    clean_payload = _canonical_payload(payload)
    clean_target = redact(target) if target is not None else None
    now = datetime.now(UTC)
    entry = AuditEntry(
        tenant_id=tenant_id,
        seq=seq,
        timestamp=now,
        actor_type=actor.type,
        actor_id=actor.id,
        event_type=event_type.value,
        target=clean_target,
        payload=clean_payload,
        previous_hash=previous_hash,
        hash=compute_hash(
            tenant_id=tenant_id,
            seq=seq,
            timestamp=now,
            actor_type=actor.type.value,
            actor_id=actor.id,
            event_type=event_type.value,
            target=clean_target,
            payload=clean_payload,
            previous_hash=previous_hash,
        ),
    )
    session.add(entry)
    session.flush()
    return entry


def verify_chain(session: Session, tenant_id: uuid.UUID) -> ChainStatus:
    """Recompute the tenant's chain from the stored rows."""
    stmt = (
        select(AuditEntry)
        .where(AuditEntry.tenant_id == tenant_id)
        .order_by(AuditEntry.seq)
        .execution_options(yield_per=500)
    )
    expected_prev = GENESIS_HASH
    count = 0
    for entry in session.scalars(stmt, execution_options={TENANT_OPTION: tenant_id}):
        count += 1
        if entry.seq != count:
            return ChainStatus(False, count, entry.seq, f"expected seq {count}, found {entry.seq}")
        if entry.previous_hash != expected_prev:
            return ChainStatus(False, count, entry.seq, "previous_hash does not match")
        recomputed = compute_hash(
            tenant_id=entry.tenant_id,
            seq=entry.seq,
            timestamp=entry.timestamp,
            actor_type=entry.actor_type.value,
            actor_id=entry.actor_id,
            event_type=entry.event_type,
            target=entry.target,
            payload=entry.payload,
            previous_hash=entry.previous_hash,
        )
        if recomputed != entry.hash:
            return ChainStatus(False, count, entry.seq, "hash mismatch: entry was altered")
        expected_prev = entry.hash
    return ChainStatus(True, count)


def entry_count(session: Session, tenant_id: uuid.UUID) -> int:
    stmt = select(func.count()).select_from(AuditEntry).where(AuditEntry.tenant_id == tenant_id)
    return int(session.scalar(stmt, execution_options={TENANT_OPTION: tenant_id}) or 0)
