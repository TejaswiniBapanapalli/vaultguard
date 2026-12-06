"""VaultGuard FastAPI application entrypoint."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any
from uuid import UUID

import asyncpg
from fastapi import Depends, FastAPI, Query, Request, Response
from pydantic import BaseModel

from app.auth import AuthenticatedUser, require_admin
from app.auth import router as auth_router
from app.db import close_pool, get_conn, init_pool, verify_audit_chain
from app.routes.documents import router as documents_router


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
app.include_router(documents_router)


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


@app.get("/health")
async def health_check(conn: asyncpg.Connection = Depends(get_conn)) -> dict[str, str]:
    """Verify application and PostgreSQL readiness."""
    await conn.fetchval("SELECT 1")
    return {"status": "ok"}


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
