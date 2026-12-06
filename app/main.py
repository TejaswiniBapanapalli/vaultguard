"""VaultGuard FastAPI application entrypoint and protected document vault routes."""

from __future__ import annotations

import json
import os
import re
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import PurePosixPath
from typing import Any, Literal
from urllib.parse import quote
from uuid import UUID

import asyncpg
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from pydantic import BaseModel, ConfigDict, EmailStr

from app.auth import AuthenticatedUser, get_current_user, normalize_email, require_admin
from app.auth import router as auth_router
from app.db import close_pool, get_conn, init_pool, record_audit_log, verify_audit_chain

MAX_UPLOAD_BYTES = max(1, int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024))))
_SAFE_INLINE_TYPES = {
    "application/pdf",
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "text/plain",
}


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize and cleanly tear down the PostgreSQL connection pool."""
    await init_pool()
    try:
        yield
    finally:
        await close_pool()


app = FastAPI(
    title="VaultGuard",
    description="Secure document vault with server-side sessions and tamper-evident audit logs.",
    version="1.0.0",
    lifespan=lifespan,
)

# Note: VaultGuard intentionally does NOT mount StaticFiles or serve any public upload folder.
app.include_router(auth_router)


@app.middleware("http")
async def add_security_headers(request: Request, call_next) -> Response:
    """Attach baseline security headers to all HTTP responses."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


class DocumentOut(BaseModel):
    """Document metadata representation (binary contents are never embedded)."""

    id: UUID
    owner_id: UUID
    title: str
    file_name: str
    mime_type: str
    file_size: int
    access_level: Literal["owner", "admin", "view", "download"]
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
    """Result of full hash-chain integrity verification."""

    valid: bool
    checked_entries: int
    first_broken_id: int | None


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


async def _get_accessible_document(
    conn: asyncpg.Connection,
    document_id: UUID,
    user: AuthenticatedUser,
    *,
    include_data: bool = False,
) -> tuple[asyncpg.Record, Literal["owner", "admin", "view", "download"]]:
    """Fetch a non-deleted document and verify the user's server-side access level."""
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
        document_id,
        user.id,
    )
    if row is None or row["is_deleted"]:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found.",
        )

    if UUID(str(row["owner_id"])) == user.id:
        return row, "owner"
    if row["share_permission"] in ("view", "download"):
        return row, row["share_permission"]
    if user.role == "admin":
        return row, "admin"

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="You do not have permission to access this document.",
    )


@app.get("/health")
async def health_check(conn: asyncpg.Connection = Depends(get_conn)) -> dict[str, str]:
    """Verify application and PostgreSQL readiness."""
    await conn.fetchval("SELECT 1")
    return {"status": "ok"}


@app.post("/api/documents", response_model=DocumentOut, status_code=status.HTTP_201_CREATED)
async def upload_document(
    title: str = Form(..., min_length=1, max_length=255),
    file: UploadFile = File(...),
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> DocumentOut:
    """Store an uploaded file directly inside PostgreSQL BYTEA (never on public disk)."""
    chunks: list[bytes] = []
    total_size = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total_size += len(chunk)
        if total_size > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"File exceeds maximum allowed size of {MAX_UPLOAD_BYTES} bytes.",
            )
        chunks.append(chunk)

    file_bytes = b"".join(chunks)
    if not file_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    clean_title = title.strip()
    if not clean_title:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Document title cannot be blank.",
        )

    file_name = _sanitize_filename(file.filename)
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
            action="document.upload",
            document_id=doc_id,
            details={"file_name": file_name, "file_size": len(file_bytes), "mime_type": mime_type},
        )

    return DocumentOut(
        id=doc_id,
        owner_id=UUID(str(doc_row["owner_id"])),
        title=doc_row["title"],
        file_name=doc_row["file_name"],
        mime_type=doc_row["mime_type"],
        file_size=doc_row["file_size"],
        access_level="owner",
        created_at=doc_row["created_at"],
    )


@app.get("/api/documents", response_model=list[DocumentOut])
async def list_documents(
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> list[DocumentOut]:
    """List active documents owned by or shared with the authenticated user."""
    rows = await conn.fetch(
        """
        SELECT d.id, d.owner_id, d.title, d.file_name, d.mime_type, d.file_size, d.created_at,
               CASE
                   WHEN d.owner_id = $1 THEN 'owner'
                   ELSE s.permission
               END AS access_level
        FROM documents d
        LEFT JOIN document_shares s
               ON s.document_id = d.id AND s.grantee_id = $1
        WHERE d.is_deleted = FALSE
          AND (d.owner_id = $1 OR s.grantee_id = $1)
        ORDER BY d.created_at DESC
        """,
        current_user.id,
    )
    return [
        DocumentOut(
            id=UUID(str(row["id"])),
            owner_id=UUID(str(row["owner_id"])),
            title=row["title"],
            file_name=row["file_name"],
            mime_type=row["mime_type"],
            file_size=row["file_size"],
            access_level=row["access_level"],
            created_at=row["created_at"],
        )
        for row in rows
    ]


@app.get("/api/documents/{document_id}", response_model=DocumentOut)
async def get_document_metadata(
    document_id: UUID,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> DocumentOut:
    """Return metadata for a document the authenticated user can access."""
    row, access_level = await _get_accessible_document(conn, document_id, current_user)
    return DocumentOut(
        id=UUID(str(row["id"])),
        owner_id=UUID(str(row["owner_id"])),
        title=row["title"],
        file_name=row["file_name"],
        mime_type=row["mime_type"],
        file_size=row["file_size"],
        access_level=access_level,
        created_at=row["created_at"],
    )


@app.get("/api/documents/{document_id}/content")
async def stream_document_content(
    document_id: UUID,
    download: bool = Query(default=False),
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> Response:
    """Stream document bytes from PostgreSQL after enforcing share permissions."""
    row, access_level = await _get_accessible_document(
        conn, document_id, current_user, include_data=True
    )

    if download and access_level == "view":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your share permission only allows viewing, not downloading.",
        )

    disposition: Literal["inline", "attachment"] = "attachment" if download else "inline"
    stored_mime = row["mime_type"]
    response_mime = (
        stored_mime
        if (not download and stored_mime in _SAFE_INLINE_TYPES)
        else "application/octet-stream"
    )

    await record_audit_log(
        conn,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="document.download" if download else "document.view",
        document_id=document_id,
        details={"access_level": access_level},
    )

    headers = {
        "Content-Disposition": _build_content_disposition(disposition, row["file_name"]),
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "X-Content-Type-Options": "nosniff",
    }
    return Response(content=bytes(row["file_data"]), media_type=response_mime, headers=headers)


@app.post(
    "/api/documents/{document_id}/shares",
    response_model=ShareOut,
    status_code=status.HTTP_201_CREATED,
)
async def share_document(
    document_id: UUID,
    payload: ShareRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> ShareOut:
    """Grant or update view/download access on a document for another user."""
    doc_row, access_level = await _get_accessible_document(conn, document_id, current_user)
    if access_level not in ("owner", "admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the document owner or an admin can share this document.",
        )

    grantee_email = normalize_email(payload.grantee_email)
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
            document_id,
            grantee_id,
            payload.permission,
            current_user.id,
        )
        await record_audit_log(
            conn,
            actor_id=current_user.id,
            actor_email=current_user.email,
            action="document.share",
            document_id=document_id,
            details={"grantee_email": grantee["email"], "permission": payload.permission},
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


@app.delete("/api/documents/{document_id}", status_code=status.HTTP_200_OK)
async def delete_document(
    document_id: UUID,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> dict[str, str]:
    """Soft-delete a document (owner or admin only)."""
    _, access_level = await _get_accessible_document(conn, document_id, current_user)
    if access_level not in ("owner", "admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the document owner or an admin can delete this document.",
        )

    async with conn.transaction():
        await conn.execute(
            "UPDATE documents SET is_deleted = TRUE WHERE id = $1",
            document_id,
        )
        await record_audit_log(
            conn,
            actor_id=current_user.id,
            actor_email=current_user.email,
            action="document.delete",
            document_id=document_id,
        )

    return {"detail": "Document deleted."}


@app.get("/api/audit-logs", response_model=list[AuditLogOut])
async def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=500),
    _: AuthenticatedUser = Depends(require_admin),
    conn: asyncpg.Connection = Depends(get_conn),
) -> list[AuditLogOut]:
    """List recent audit log entries (admin-only)."""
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
    results: list[AuditLogOut] = []
    for row in rows:
        raw_details = row["details"]
        details = json.loads(raw_details) if isinstance(raw_details, str) else dict(raw_details)
        results.append(
            AuditLogOut(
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
        )
    return results


@app.get("/api/audit-logs/verify", response_model=AuditVerifyOut)
async def verify_audit_logs(
    _: AuthenticatedUser = Depends(require_admin),
    conn: asyncpg.Connection = Depends(get_conn),
) -> AuditVerifyOut:
    """Verify integrity of the entire audit log hash chain (admin-only)."""
    valid, checked, broken_id = await verify_audit_chain(conn)
    return AuditVerifyOut(
        valid=valid,
        checked_entries=checked,
        first_broken_id=broken_id,
    )
