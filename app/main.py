"""VaultGuard FastAPI application entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

import asyncpg
from fastapi import Depends, FastAPI, Request, Response
from fastapi.responses import FileResponse

from app.auth import router as auth_router
from app.db import apply_schema, close_pool, get_conn, init_pool
from app.routes.audit import router as audit_router
from app.routes.documents import router as documents_router


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize the PostgreSQL pool, apply schema idempotently, and tear down cleanly."""
    await init_pool()
    try:
        await apply_schema()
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
app.include_router(audit_router)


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


_STATIC_DIR = Path(__file__).resolve().parent / "static"
_INDEX_HTML_PATH = _STATIC_DIR / "index.html"
_VAULT_BG_PATH = _STATIC_DIR / "vault-bg.png"


@app.get("/", include_in_schema=False)
@app.get("/login", include_in_schema=False)
@app.get("/signup", include_in_schema=False)
async def serve_index() -> FileResponse:
    """Serve the VaultGuard web interface (uploaded files are never stored in static/)."""
    return FileResponse(_INDEX_HTML_PATH, media_type="text/html")


@app.get("/static/vault-bg.png", include_in_schema=False)
async def serve_vault_background() -> FileResponse:
    """Serve the static UI background artwork (user uploads are never stored here)."""
    return FileResponse(_VAULT_BG_PATH, media_type="image/png")


@app.get("/health")
async def health_check(conn: asyncpg.Connection = Depends(get_conn)) -> dict[str, str]:
    """Verify application and PostgreSQL readiness."""
    await conn.fetchval("SELECT 1")
    return {"status": "ok"}
