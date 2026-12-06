"""Database connection pool management and tamper-evident audit logging."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import asyncpg
from dotenv import load_dotenv

load_dotenv()

GENESIS_HASH = "GENESIS"
_AUDIT_LOCK_KEY = 748291045
_SCHEMA_LOCK_KEY = 748291046
DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "db" / "schema.sql"

_pool: asyncpg.Pool | None = None


def get_database_url() -> str:
    """Return the configured PostgreSQL connection string."""
    database_url = os.getenv("DATABASE_URL", "").strip()
    if not database_url:
        raise RuntimeError(
            "DATABASE_URL environment variable is not set. "
            "Copy .env.example to .env and configure PostgreSQL."
        )
    return database_url


async def init_pool() -> asyncpg.Pool:
    """Initialize the shared asyncpg connection pool."""
    global _pool
    if _pool is None:
        _pool = await asyncpg.create_pool(
            dsn=get_database_url(),
            min_size=int(os.getenv("DB_POOL_MIN", "1")),
            max_size=int(os.getenv("DB_POOL_MAX", "10")),
        )
    return _pool


async def close_pool() -> None:
    """Close the shared asyncpg connection pool."""
    global _pool
    if _pool is not None:
        await _pool.close()
        _pool = None


async def apply_schema(schema_path: Path | None = None) -> None:
    """Apply db/schema.sql idempotently under an advisory transaction lock."""
    path = schema_path or DEFAULT_SCHEMA_PATH
    schema_sql = path.read_text(encoding="utf-8")
    pool = get_pool()
    async with pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock($1)", _SCHEMA_LOCK_KEY)
            await conn.execute(schema_sql)


def get_pool() -> asyncpg.Pool:
    """Return the active asyncpg pool or raise if uninitialized."""
    if _pool is None:
        raise RuntimeError("Database pool has not been initialized.")
    return _pool


async def get_conn() -> AsyncIterator[asyncpg.Connection]:
    """FastAPI dependency that yields a pooled PostgreSQL connection."""
    pool = get_pool()
    async with pool.acquire() as conn:
        yield conn


def normalize_utc_iso(value: datetime | str) -> str:
    """Normalize a datetime or ISO string to a microsecond-precision UTC ISO-8601 string."""
    dt = datetime.fromisoformat(value) if isinstance(value, str) else value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat(timespec="microseconds")


def compute_audit_hash(
    *,
    prev_hash: str,
    actor_id: UUID | str | None,
    actor_email: str,
    action: str,
    document_id: UUID | str | None,
    details: dict[str, Any] | str | None,
    created_at: datetime | str,
) -> str:
    """Compute a deterministic SHA-256 hash chaining this entry to prev_hash."""
    if details is None:
        normalized_details: dict[str, Any] = {}
    elif isinstance(details, str):
        normalized_details = json.loads(details)
    else:
        normalized_details = dict(details)

    canonical_payload = json.dumps(
        {
            "prev_hash": prev_hash,
            "actor_id": str(actor_id) if actor_id is not None else None,
            "actor_email": actor_email,
            "action": action,
            "document_id": str(document_id) if document_id is not None else None,
            "details": normalized_details,
            "created_at": normalize_utc_iso(created_at),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()


async def record_audit_log(
    conn: asyncpg.Connection,
    *,
    actor_id: UUID | None,
    actor_email: str,
    action: str,
    document_id: UUID | None = None,
    details: dict[str, Any] | None = None,
) -> asyncpg.Record:
    """Append a hash-chained audit entry using a transaction-scoped advisory lock."""
    clean_details = details or {}
    created_at = datetime.now(timezone.utc)

    async with conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock($1)", _AUDIT_LOCK_KEY)
        prev_hash = await conn.fetchval(
            "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
        )
        if not prev_hash:
            prev_hash = GENESIS_HASH

        entry_hash = compute_audit_hash(
            prev_hash=prev_hash,
            actor_id=actor_id,
            actor_email=actor_email,
            action=action,
            document_id=document_id,
            details=clean_details,
            created_at=created_at,
        )

        return await conn.fetchrow(
            """
            INSERT INTO audit_logs (
                actor_id,
                actor_email,
                action,
                document_id,
                details,
                prev_hash,
                entry_hash,
                created_at
            )
            VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8)
            RETURNING id, actor_id, actor_email, action, document_id, details,
                      prev_hash, entry_hash, created_at
            """,
            actor_id,
            actor_email,
            action,
            document_id,
            json.dumps(clean_details, sort_keys=True),
            prev_hash,
            entry_hash,
            created_at,
        )


async def verify_audit_chain(conn: asyncpg.Connection) -> dict[str, Any]:
    """Recompute the SHA-256 hash chain from GENESIS across all audit_logs rows."""
    rows = await conn.fetch(
        """
        SELECT id, actor_id, actor_email, action, document_id, details,
               prev_hash, entry_hash, created_at
        FROM audit_logs
        ORDER BY id ASC
        """
    )

    expected_prev = GENESIS_HASH
    for row in rows:
        expected_entry = compute_audit_hash(
            prev_hash=expected_prev,
            actor_id=row["actor_id"],
            actor_email=row["actor_email"],
            action=row["action"],
            document_id=row["document_id"],
            details=row["details"],
            created_at=row["created_at"],
        )
        if row["prev_hash"] != expected_prev or row["entry_hash"] != expected_entry:
            return {
                "valid": False,
                "total_entries": len(rows),
                "broken_entry_id": int(row["id"]),
            }
        expected_prev = row["entry_hash"]

    return {
        "valid": True,
        "total_entries": len(rows),
        "broken_entry_id": None,
    }
