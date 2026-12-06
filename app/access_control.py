"""Centralized server-side access control for VaultGuard documents."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal
from uuid import UUID

import asyncpg
from fastapi import HTTPException, status

from app.auth import AuthenticatedUser

AccessLevel = Literal["owner", "admin", "download", "view"]
ContentMode = Literal["view", "download"]


@dataclass(frozen=True, slots=True)
class AccessDecision:
    """Live server-side authorization decision for a document request."""

    document: asyncpg.Record
    access_level: AccessLevel
    can_view: bool
    can_download: bool
    can_manage: bool


def parse_uuid(
    raw_id: UUID | str,
    *,
    not_found_detail: str = "Document not found.",
) -> UUID:
    """Parse a UUID path/argument safely, raising HTTP 404 on invalid UUID format."""
    if isinstance(raw_id, UUID):
        return raw_id
    try:
        return UUID(str(raw_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=not_found_detail,
        ) from exc


async def resolve_document_access(
    conn: asyncpg.Connection,
    doc_id: UUID | str,
    user: AuthenticatedUser,
    *,
    include_data: bool = False,
) -> AccessDecision:
    """Re-query document ownership and document_shares live on every request."""
    parsed_doc_id = parse_uuid(doc_id, not_found_detail="Document not found.")
    data_col = ", d.file_data" if include_data else ""
    row = await conn.fetchrow(
        f"""
        SELECT d.id, d.owner_id, d.title, d.file_name, d.mime_type, d.file_size,
               d.is_deleted, d.created_at, s.permission AS share_permission
               {data_col}
        FROM documents d
        LEFT JOIN document_shares s
               ON s.document_id = d.id AND s.grantee_id = $2
        WHERE d.id = $1
        """,
        parsed_doc_id,
        user.id,
    )
    if row is None or row["is_deleted"]:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found.",
        )

    if UUID(str(row["owner_id"])) == user.id:
        return AccessDecision(
            document=row,
            access_level="owner",
            can_view=True,
            can_download=True,
            can_manage=True,
        )

    if user.role == "admin":
        return AccessDecision(
            document=row,
            access_level="admin",
            can_view=True,
            can_download=True,
            can_manage=True,
        )

    share_permission = row["share_permission"]
    if share_permission == "download":
        return AccessDecision(
            document=row,
            access_level="download",
            can_view=True,
            can_download=True,
            can_manage=False,
        )
    if share_permission == "view":
        return AccessDecision(
            document=row,
            access_level="view",
            can_view=True,
            can_download=False,
            can_manage=False,
        )

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="You do not have permission to access this document.",
    )


async def require_document_manage(
    conn: asyncpg.Connection,
    doc_id: UUID | str,
    user: AuthenticatedUser,
) -> AccessDecision:
    """Ensure the authenticated user is the document owner or an admin."""
    decision = await resolve_document_access(conn, doc_id, user, include_data=False)
    if not decision.can_manage:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the document owner or an admin can manage this document.",
        )
    return decision


async def require_document_content_access(
    conn: asyncpg.Connection,
    doc_id: UUID | str,
    user: AuthenticatedUser,
    *,
    mode: ContentMode,
) -> AccessDecision:
    """Verify live view or download access and load file_data bytes from PostgreSQL."""
    decision = await resolve_document_access(conn, doc_id, user, include_data=True)
    if mode == "view" and not decision.can_view:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to view this document.",
        )
    if mode == "download" and not decision.can_download:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Download permission denied; this document is shared as view-only.",
        )
    return decision
