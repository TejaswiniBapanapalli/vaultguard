"""Read-only tamper-evident audit trail routes (no PUT/PATCH/DELETE endpoints)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any
from uuid import UUID

import asyncpg
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel

from app.access_control import require_document_manage
from app.auth import AuthenticatedUser, get_current_user, require_admin
from app.db import get_conn, verify_audit_chain

router = APIRouter(prefix="/api/audit", tags=["audit"])


class AuditLogOut(BaseModel):
    """Tamper-evident audit log entry."""

    id: int
    actor_id: UUID | None
    actor_email: str
    action: str
    document_id: UUID | None
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str
    created_at: datetime


class AuditVerifyOut(BaseModel):
    """Result of full SHA-256 hash-chain verification from GENESIS."""

    valid: bool
    total_entries: int
    broken_entry_id: int | None = None


def _row_to_audit_out(row: asyncpg.Record | dict[str, Any]) -> AuditLogOut:
    raw_details = row["details"]
    if raw_details is None:
        details: dict[str, Any] = {}
    elif isinstance(raw_details, str):
        details = json.loads(raw_details)
    else:
        details = dict(raw_details)

    return AuditLogOut(
        id=int(row["id"]),
        actor_id=UUID(str(row["actor_id"])) if row["actor_id"] is not None else None,
        actor_email=row["actor_email"],
        action=row["action"],
        document_id=UUID(str(row["document_id"])) if row["document_id"] is not None else None,
        details=details,
        prev_hash=row["prev_hash"],
        entry_hash=row["entry_hash"],
        created_at=row["created_at"],
    )


@router.get("/documents/{doc_id}", response_model=list[AuditLogOut])
async def get_document_audit_logs(
    doc_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> list[AuditLogOut]:
    """Return chronological audit entries for a document (owner or admin only)."""
    decision = await require_document_manage(conn, doc_id, current_user)
    parsed_doc_id = UUID(str(decision.document["id"]))

    rows = await conn.fetch(
        """
        SELECT id, actor_id, actor_email, action, document_id, details,
               prev_hash, entry_hash, created_at
        FROM audit_logs
        WHERE document_id = $1
        ORDER BY created_at ASC, id ASC
        """,
        parsed_doc_id,
    )
    return [_row_to_audit_out(row) for row in rows]


@router.get(
    "/verify",
    response_model=AuditVerifyOut,
    response_model_exclude_none=True,
)
async def verify_audit_logs(
    _: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> AuditVerifyOut:
    """Recompute the SHA-256 hash chain from GENESIS across all audit_logs rows."""
    result = await verify_audit_chain(conn)
    return AuditVerifyOut(**result)


@router.get("/logs", response_model=list[AuditLogOut])
async def list_recent_audit_logs(
    limit: int = Query(default=50, ge=1, le=500),
    _: AuthenticatedUser = Depends(require_admin),
    conn: asyncpg.Connection = Depends(get_conn),
) -> list[AuditLogOut]:
    """List recent system-wide audit log entries (admin-only)."""
    rows = await conn.fetch(
        """
        SELECT id, actor_id, actor_email, action, document_id, details,
               prev_hash, entry_hash, created_at
        FROM audit_logs
        ORDER BY id DESC
        LIMIT $1
        """,
        limit,
    )
    return [_row_to_audit_out(row) for row in rows]
