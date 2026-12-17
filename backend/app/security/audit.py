"""Append-only audit log helper backed by the database hash-chain function."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session


def append_audit_log(
    session: Session,
    *,
    action: str,
    organization_id: uuid.UUID | None = None,
    actor_id: uuid.UUID | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> uuid.UUID:
    """Insert one audit event; the database computes prev_hash/hash atomically."""
    import json

    result = session.execute(
        text(
            "SELECT audit_append(:org_id, :actor_id, :action, :target_type, :target_id, CAST(:details AS jsonb))"
        ),
        {
            "org_id": str(organization_id) if organization_id else None,
            "actor_id": str(actor_id) if actor_id else None,
            "action": action,
            "target_type": target_type,
            "target_id": target_id[:128] if target_id else None,
            "details": json.dumps(details or {}, sort_keys=True, default=str),
        },
    )
    return uuid.UUID(str(result.scalar_one()))
