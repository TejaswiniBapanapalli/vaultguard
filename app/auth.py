"""Authentication, bcrypt password hashing, and server-side session management."""

from __future__ import annotations

import asyncio
import hashlib
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID

import asyncpg
import bcrypt
from fastapi import APIRouter, Cookie, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.db import get_conn, record_audit_log

SESSION_COOKIE_NAME = os.getenv("SESSION_COOKIE_NAME", "vaultguard_session")
SESSION_TTL_HOURS = max(1, int(os.getenv("SESSION_TTL_HOURS", "24")))
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").strip().lower() in {"1", "true", "yes"}
BCRYPT_ROUNDS = max(4, int(os.getenv("BCRYPT_ROUNDS", "12")))

# Precomputed dummy hash used to keep login timing uniform when an email is unknown.
_DUMMY_PASSWORD_HASH = bcrypt.hashpw(
    b"vaultguard-timing-pad-secret",
    bcrypt.gensalt(rounds=BCRYPT_ROUNDS),
).decode("utf-8")

router = APIRouter(prefix="/api/auth", tags=["auth"])


class SignupRequest(BaseModel):
    """Client payload for account registration (server enforces role='user')."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=8, max_length=72)

    @field_validator("password")
    @classmethod
    def validate_password_bytes(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password must not exceed 72 UTF-8 bytes.")
        return value


class LoginRequest(BaseModel):
    """Client payload for password login."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    """Public user representation derived strictly from server-side state."""

    id: UUID
    email: str
    role: str
    created_at: datetime


class MessageOut(BaseModel):
    """Simple status message response."""

    detail: str


@dataclass(frozen=True, slots=True)
class AuthenticatedUser:
    """Verified user identity resolved from a server-side session record."""

    id: UUID
    email: str
    role: str
    created_at: datetime
    session_id: UUID


def normalize_email(email: str) -> str:
    """Normalize an email address to trimmed lowercase."""
    return email.strip().lower()


def _hash_password_sync(password: str) -> str:
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > 72:
        raise ValueError("Password must not exceed 72 UTF-8 bytes.")
    salt = bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    return bcrypt.hashpw(password_bytes, salt).decode("utf-8")


def _verify_password_sync(password: str, password_hash: str) -> bool:
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > 72:
        return False
    return bcrypt.checkpw(password_bytes, password_hash.encode("utf-8"))


async def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt in a worker thread."""
    return await asyncio.to_thread(_hash_password_sync, password)


async def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    return await asyncio.to_thread(_verify_password_sync, password, password_hash)


def hash_session_token(raw_token: str) -> str:
    """Compute SHA-256 digest of an opaque session token for server-side storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


async def create_session(conn: asyncpg.Connection, user_id: UUID) -> str:
    """Create a new server-side session row and return the raw opaque token."""
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_session_token(raw_token)
    expires_at = datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)

    await conn.execute(
        """
        INSERT INTO sessions (token_hash, user_id, expires_at)
        VALUES ($1, $2, $3)
        """,
        token_hash,
        user_id,
        expires_at,
    )
    return raw_token


def set_session_cookie(response: Response, raw_token: str) -> None:
    """Attach the opaque session token in an HttpOnly cookie."""
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=SESSION_TTL_HOURS * 3600,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    """Clear the session cookie from the client."""
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
    )


async def get_current_user(
    session_token: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    conn: asyncpg.Connection = Depends(get_conn),
) -> AuthenticatedUser:
    """Resolve the current user strictly from the server-side session store."""
    if not session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    token_hash = hash_session_token(session_token)
    row = await conn.fetchrow(
        """
        SELECT u.id, u.email, u.role, u.created_at, s.id AS session_id
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = $1
          AND s.expires_at > NOW()
        """,
        token_hash,
    )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session.",
        )

    return AuthenticatedUser(
        id=UUID(str(row["id"])),
        email=row["email"],
        role=row["role"],
        created_at=row["created_at"],
        session_id=UUID(str(row["session_id"])),
    )


async def require_admin(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> AuthenticatedUser:
    """Ensure the authenticated user has the server-side 'admin' role."""
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return current_user


@router.post("/signup", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def signup(
    payload: SignupRequest,
    response: Response,
    conn: asyncpg.Connection = Depends(get_conn),
) -> UserOut:
    """Register a new user with role='user', hash password, and start a session."""
    email = normalize_email(payload.email)
    password_hash = await hash_password(payload.password)

    try:
        async with conn.transaction():
            user_row = await conn.fetchrow(
                """
                INSERT INTO users (email, password_hash, role)
                VALUES ($1, $2, 'user')
                RETURNING id, email, role, created_at
                """,
                email,
                password_hash,
            )
            user_id = UUID(str(user_row["id"]))
            raw_token = await create_session(conn, user_id)
            await record_audit_log(
                conn,
                actor_id=user_id,
                actor_email=user_row["email"],
                action="auth.signup",
                details={"role": user_row["role"]},
            )
    except asyncpg.UniqueViolationError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        ) from exc

    set_session_cookie(response, raw_token)
    return UserOut(
        id=user_id,
        email=user_row["email"],
        role=user_row["role"],
        created_at=user_row["created_at"],
    )


@router.post("/login", response_model=UserOut)
async def login(
    payload: LoginRequest,
    response: Response,
    conn: asyncpg.Connection = Depends(get_conn),
) -> UserOut:
    """Authenticate credentials against bcrypt hash and issue a server-side session."""
    email = normalize_email(payload.email)
    user_row = await conn.fetchrow(
        """
        SELECT id, email, password_hash, role, created_at
        FROM users
        WHERE email = $1
        """,
        email,
    )

    stored_hash = user_row["password_hash"] if user_row is not None else _DUMMY_PASSWORD_HASH
    password_valid = await verify_password(payload.password, stored_hash)

    if user_row is None or not password_valid:
        await record_audit_log(
            conn,
            actor_id=UUID(str(user_row["id"])) if user_row is not None else None,
            actor_email=email,
            action="auth.login_failed",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    user_id = UUID(str(user_row["id"]))
    async with conn.transaction():
        raw_token = await create_session(conn, user_id)
        await record_audit_log(
            conn,
            actor_id=user_id,
            actor_email=user_row["email"],
            action="auth.login",
        )

    set_session_cookie(response, raw_token)
    return UserOut(
        id=user_id,
        email=user_row["email"],
        role=user_row["role"],
        created_at=user_row["created_at"],
    )


@router.post("/logout", response_model=MessageOut)
async def logout(
    response: Response,
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: asyncpg.Connection = Depends(get_conn),
) -> MessageOut:
    """Revoke the current server-side session and clear the session cookie."""
    async with conn.transaction():
        await conn.execute(
            """
            DELETE FROM sessions
            WHERE id = $1 AND user_id = $2
            """,
            current_user.session_id,
            current_user.id,
        )
        await record_audit_log(
            conn,
            actor_id=current_user.id,
            actor_email=current_user.email,
            action="auth.logout",
        )

    clear_session_cookie(response)
    return MessageOut(detail="Logged out.")


@router.get("/me", response_model=UserOut)
async def get_me(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> UserOut:
    """Return the authenticated user's profile from server-side session state."""
    return UserOut(
        id=current_user.id,
        email=current_user.email,
        role=current_user.role,
        created_at=current_user.created_at,
    )
