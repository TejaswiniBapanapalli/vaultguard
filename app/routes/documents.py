"""Protected document vault routes backed by PostgreSQL BYTEA and live access control."""

from __future__ import annotations

import os
import re
from datetime import datetime
from pathlib import PurePosixPath
from typing import Literal
from urllib.parse import quote
from uuid import UUID

import asyncpg
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile, status
from pydantic import BaseModel, ConfigDict, EmailStr

from app.access_control import (
    AccessLevel,
    ContentMode,
    parse_uuid,
    require_document_content_access,
    require_document_manage,
    resolve_document_access,
)
from app.auth import AuthenticatedUser, get_current_user, normalize_email
from app.db import get_conn, record_audit_log

MAX_UPLOAD_BYTES = max(1, int(os.getenv("MAX_UPLOAD_BYTES", str(5 * 1024 * 1024))))
_SAFE_INLINE_TYPES = {
    "application/pdf",
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "text/plain",
}

router = APIRouter(prefix="/api/documents", tags=["documents"])


class DocumentShareItem(BaseModel):
    """Active share grant attached to an owned document."""

    id: UUID
    grantee_id: UUID
    grantee_email: str
    permission: Literal["view", "download"]
    granted_by: UUID
    created_at: datetime


class OwnedDocumentOut(BaseModel):
    """Document owned by the authenticated user, including active shares."""

    id: UUID
    owner_id: UUID
    title: str
    file_name: str
    mime_type: str
    file_size: int
    created_at: datetime
    shares: list[DocumentShareItem]


class SharedDocumentOut(BaseModel):
    """Document shared with the authenticated user."""

    id: UUID
    owner_id: UUID
    owner_email: str
    title: str
    file_name: str
    mime_type: str
    file_size: int
    permission: Literal["view", "download"]
    created_at: datetime


class DocumentListOut(BaseModel):
    """Separated owned and shared-with-me document listings."""

    owned: list[OwnedDocumentOut]
    shared_with_me: list[SharedDocumentOut]


class DocumentDetailOut(BaseModel):
    """Single-document metadata response."""

    id: UUID
    owner_id: UUID
    title: str
    file_name: str
    mime_type: str
    file_size: int
    access_level: AccessLevel
    created_at: datetime


class ShareRequest(BaseModel):
    """Payload to grant or update document access for another user."""

    model_config = ConfigDict(extra="forbid")

    grantee_email: EmailStr
    permission: Literal["view", "download"]


class ShareOut(BaseModel):
    """Share grant metadata."""

    id: UUID
    document_id: UUID
    grantee_id: UUID
    grantee_email: str
    permission: Literal["view", "download"]
    granted_by: UUID
    created_at: datetime


class MessageOut(BaseModel):
    """Simple status response."""

    detail: str


def _sanitize_filename(raw_name: str | None) -> str:
    """Strip directory components and control characters from uploaded filenames."""
    base = PurePosixPath((raw_name or "document.bin").replace("\\", "/")).name
    cleaned = re.sub(r'[\x00-\x1f\x7f"\\]+', "_", base).strip()
    return cleaned or "document.bin"


def _build_content_disposition(disposition: Literal["inline", "attachment"], filename: str) -> str:
    ascii_fallback = filename.encode("ascii", "ignore").decode("ascii").strip() or "document.bin"
    ascii_fallback = ascii_fallback.replace('"', "_")
    encoded = quote(filename, safe="")
    return f'{disposition}; filename="{ascii_fallback}"; filename*=UTF-8\'\'{encoded}'


@router.post("/upload", response_model=OwnedDocumentOut, status_code=status.HTTP_201_CREATED)
async def upload_document(
    file: UploadFile = File(...),
    title: str | None = Form(default=None, max_length=255),
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> OwnedDocumentOut:
    """Store an uploaded file (max 5MB) in PostgreSQL BYTEA with an upload audit log."""
    chunks: list[bytes] = []
    total_size = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total_size += len(chunk)
        if total_size > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"File exceeds maximum allowed size of {MAX_UPLOAD_BYTES} bytes.",
            )
        chunks.append(chunk)

    file_bytes = b"".join(chunks)
    if not file_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    file_name = _sanitize_filename(file.filename)
    if title is None:
        clean_title = file_name
    else:
        clean_title = title.strip()
        if not clean_title:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Document title cannot be blank.",
            )

    mime_type = (file.content_type or "application/octet-stream").split(";")[0].strip().lower()

    async with conn.transaction():
        doc_row = await conn.fetchrow(
            """
            INSERT INTO documents (owner_id, title, file_name, mime_type, file_size, file_data)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING id, owner_id, title, file_name, mime_type, file_size, created_at
            """,
            current_user.id,
            clean_title,
            file_name,
            mime_type,
            len(file_bytes),
            file_bytes,
        )
        doc_id = UUID(str(doc_row["id"]))
        await record_audit_log(
            conn,
            actor_id=current_user.id,
            actor_email=current_user.email,
            action="upload",
            document_id=doc_id,
            details={"file_name": file_name, "file_size": len(file_bytes), "mime_type": mime_type},
        )

    return OwnedDocumentOut(
        id=doc_id,
        owner_id=UUID(str(doc_row["owner_id"])),
        title=doc_row["title"],
        file_name=doc_row["file_name"],
        mime_type=doc_row["mime_type"],
        file_size=doc_row["file_size"],
        created_at=doc_row["created_at"],
        shares=[],
    )


@router.get("", response_model=DocumentListOut)
async def list_documents(
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> DocumentListOut:
    """Return owned documents (with active shares) and documents shared with the user."""
    owned_rows = await conn.fetch(
        """
        SELECT id, owner_id, title, file_name, mime_type, file_size, created_at
        FROM documents
        WHERE owner_id = $1 AND is_deleted = FALSE
        ORDER BY created_at DESC
        """,
        current_user.id,
    )

    owned_ids = [row["id"] for row in owned_rows]
    shares_by_doc: dict[UUID, list[DocumentShareItem]] = {}
    if owned_ids:
        share_rows = await conn.fetch(
            """
            SELECT s.id, s.document_id, s.grantee_id, u.email AS grantee_email,
                   s.permission, s.granted_by, s.created_at
            FROM document_shares s
            JOIN users u ON u.id = s.grantee_id
            WHERE s.document_id = ANY($1::uuid[])
            ORDER BY s.created_at ASC
            """,
            owned_ids,
        )
        for s_row in share_rows:
            doc_uuid = UUID(str(s_row["document_id"]))
            shares_by_doc.setdefault(doc_uuid, []).append(
                DocumentShareItem(
                    id=UUID(str(s_row["id"])),
                    grantee_id=UUID(str(s_row["grantee_id"])),
                    grantee_email=s_row["grantee_email"],
                    permission=s_row["permission"],
                    granted_by=UUID(str(s_row["granted_by"])),
                    created_at=s_row["created_at"],
                )
            )

    owned_docs = [
        OwnedDocumentOut(
            id=UUID(str(row["id"])),
            owner_id=UUID(str(row["owner_id"])),
            title=row["title"],
            file_name=row["file_name"],
            mime_type=row["mime_type"],
            file_size=row["file_size"],
            created_at=row["created_at"],
            shares=shares_by_doc.get(UUID(str(row["id"])), []),
        )
        for row in owned_rows
    ]

    shared_rows = await conn.fetch(
        """
        SELECT d.id, d.owner_id, owner.email AS owner_email, d.title, d.file_name,
               d.mime_type, d.file_size, s.permission, d.created_at
        FROM document_shares s
        JOIN documents d ON d.id = s.document_id
        JOIN users owner ON owner.id = d.owner_id
        WHERE s.grantee_id = $1
          AND d.is_deleted = FALSE
        ORDER BY d.created_at DESC
        """,
        current_user.id,
    )
    shared_docs = [
        SharedDocumentOut(
            id=UUID(str(row["id"])),
            owner_id=UUID(str(row["owner_id"])),
            owner_email=row["owner_email"],
            title=row["title"],
            file_name=row["file_name"],
            mime_type=row["mime_type"],
            file_size=row["file_size"],
            permission=row["permission"],
            created_at=row["created_at"],
        )
        for row in shared_rows
    ]

    return DocumentListOut(owned=owned_docs, shared_with_me=shared_docs)


@router.get("/{doc_id}", response_model=DocumentDetailOut)
async def get_document_metadata(
    doc_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> DocumentDetailOut:
    """Return metadata for a document after live access verification."""
    decision = await resolve_document_access(conn, doc_id, current_user, include_data=False)
    row = decision.document
    return DocumentDetailOut(
        id=UUID(str(row["id"])),
        owner_id=UUID(str(row["owner_id"])),
        title=row["title"],
        file_name=row["file_name"],
        mime_type=row["mime_type"],
        file_size=row["file_size"],
        access_level=decision.access_level,
        created_at=row["created_at"],
    )


@router.get("/{doc_id}/content")
async def stream_document_content(
    doc_id: str,
    mode: ContentMode = Query(default="view"),
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> Response:
    """Re-verify ownership/shares live and stream document bytes from PostgreSQL."""
    decision = await require_document_content_access(conn, doc_id, current_user, mode=mode)
    row = decision.document
    parsed_doc_id = UUID(str(row["id"]))

    disposition: Literal["inline", "attachment"] = "attachment" if mode == "download" else "inline"
    stored_mime = row["mime_type"]
    response_mime = (
        stored_mime
        if (mode == "view" and stored_mime in _SAFE_INLINE_TYPES)
        else "application/octet-stream"
    )

    await record_audit_log(
        conn,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action=mode,
        document_id=parsed_doc_id,
        details={"access_level": decision.access_level},
    )

    headers = {
        "Content-Disposition": _build_content_disposition(disposition, row["file_name"]),
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    return Response(content=bytes(row["file_data"]), media_type=response_mime, headers=headers)


@router.post("/{doc_id}/shares", response_model=ShareOut, status_code=status.HTTP_201_CREATED)
async def share_document(
    doc_id: str,
    payload: ShareRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> ShareOut:
    """Grant or update view/download permission for another user (owner or admin only)."""
    decision = await require_document_manage(conn, doc_id, current_user)
    doc_row = decision.document
    parsed_doc_id = UUID(str(doc_row["id"]))

    grantee_email = normalize_email(payload.grantee_email)
    if grantee_email == normalize_email(current_user.email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot share a document with yourself.",
        )

    grantee = await conn.fetchrow(
        "SELECT id, email FROM users WHERE email = $1",
        grantee_email,
    )
    if grantee is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Grantee user not found.",
        )

    grantee_id = UUID(str(grantee["id"]))
    if grantee_id == UUID(str(doc_row["owner_id"])):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot share a document with its owner.",
        )

    async with conn.transaction():
        share_row = await conn.fetchrow(
            """
            INSERT INTO document_shares (document_id, grantee_id, permission, granted_by)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (document_id, grantee_id)
            DO UPDATE SET permission = EXCLUDED.permission,
                          granted_by = EXCLUDED.granted_by
            RETURNING id, document_id, grantee_id, permission, granted_by, created_at
            """,
            parsed_doc_id,
            grantee_id,
            payload.permission,
            current_user.id,
        )
        await record_audit_log(
            conn,
            actor_id=current_user.id,
            actor_email=current_user.email,
            action="share",
            document_id=parsed_doc_id,
            details={
                "grantee_id": str(grantee_id),
                "grantee_email": grantee["email"],
                "permission": payload.permission,
            },
        )

    return ShareOut(
        id=UUID(str(share_row["id"])),
        document_id=UUID(str(share_row["document_id"])),
        grantee_id=UUID(str(share_row["grantee_id"])),
        grantee_email=grantee["email"],
        permission=share_row["permission"],
        granted_by=UUID(str(share_row["granted_by"])),
        created_at=share_row["created_at"],
    )


@router.delete("/{doc_id}/shares/{grantee_id}", response_model=MessageOut)
async def revoke_share(
    doc_id: str,
    grantee_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> MessageOut:
    """Immediately revoke a user's share on a document (owner or admin only)."""
    decision = await require_document_manage(conn, doc_id, current_user)
    parsed_doc_id = UUID(str(decision.document["id"]))
    parsed_grantee_id = parse_uuid(grantee_id, not_found_detail="Share not found.")

    async with conn.transaction():
        deleted_row = await conn.fetchrow(
            """
            DELETE FROM document_shares
            WHERE document_id = $1 AND grantee_id = $2
            RETURNING id, permission
            """,
            parsed_doc_id,
            parsed_grantee_id,
        )
        if deleted_row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Share not found.",
            )
        await record_audit_log(
            conn,
            actor_id=current_user.id,
            actor_email=current_user.email,
            action="revoke",
            document_id=parsed_doc_id,
            details={
                "grantee_id": str(parsed_grantee_id),
                "previous_permission": deleted_row["permission"],
            },
        )

    return MessageOut(detail="Share revoked.")


@router.delete("/{doc_id}", response_model=MessageOut)
async def delete_document(
    doc_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> MessageOut:
    """Soft-delete a document and log deletion in the same transaction (owner or admin only)."""
    decision = await require_document_manage(conn, doc_id, current_user)
    parsed_doc_id = UUID(str(decision.document["id"]))

    async with conn.transaction():
        await conn.execute(
            "UPDATE documents SET is_deleted = TRUE WHERE id = $1 AND is_deleted = FALSE",
            parsed_doc_id,
        )
        await record_audit_log(
            conn,
            actor_id=current_user.id,
            actor_email=current_user.email,
            action="delete",
            document_id=parsed_doc_id,
        )

    return MessageOut(detail="Document deleted.")
