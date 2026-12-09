"""Unit tests for VaultGuard server-side access control and document routes."""

from __future__ import annotations

import io
import unittest
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from fastapi import HTTPException, UploadFile
from pydantic import ValidationError
from starlette.datastructures import Headers

import app.main
from app.access_control import (
    require_document_content_access,
    require_document_manage,
    resolve_document_access,
)
from app.auth import AuthenticatedUser, SignupRequest, get_current_user
from app.db import GENESIS_HASH
from app.routes.audit import get_document_audit_logs, verify_audit_logs
from app.routes.documents import (
    MAX_UPLOAD_BYTES,
    ShareRequest,
    delete_document,
    list_documents,
    revoke_share,
    share_document,
    stream_document_content,
    upload_document,
)


class _FakeTransaction:
    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakePostgresConn:
    """Minimal in-memory PostgreSQL simulation for document & audit queries."""

    def __init__(self, users: dict[UUID, dict]) -> None:
        self.users = users
        self.documents: dict[UUID, dict] = {}
        self.shares: dict[tuple[UUID, UUID], dict] = {}
        self.audit_logs: list[dict] = []
        self._audit_seq = 0
        self.transaction_count = 0

    @asynccontextmanager
    async def transaction(self):
        self.transaction_count += 1
        yield _FakeTransaction()

    async def execute(self, query: str, *args):
        q = " ".join(query.split())
        if q.startswith("SELECT pg_advisory_xact_lock"):
            return "SELECT 1"
        if q.startswith("UPDATE documents SET is_deleted = TRUE WHERE id = $1"):
            doc_id = args[0]
            if doc_id in self.documents and not self.documents[doc_id]["is_deleted"]:
                self.documents[doc_id]["is_deleted"] = True
            return "UPDATE 1"
        raise AssertionError(f"Unexpected execute query: {q}")

    async def fetchval(self, query: str, *args):
        q = " ".join(query.split())
        if q == "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1":
            return self.audit_logs[-1]["entry_hash"] if self.audit_logs else None
        raise AssertionError(f"Unexpected fetchval query: {q}")

    async def fetchrow(self, query: str, *args):
        q = " ".join(query.split())
        if "FROM sessions s JOIN users u ON u.id = s.user_id" in q:
            return None

        if "FROM documents d LEFT JOIN document_shares s" in q:
            doc_id, user_id = args[0], args[1]
            doc = self.documents.get(doc_id)
            if doc is None:
                return None
            share = self.shares.get((doc_id, user_id))
            record = dict(doc)
            record["share_permission"] = share["permission"] if share else None
            return record

        if q.startswith("INSERT INTO documents"):
            owner_id, title, file_name, mime_type, file_size, file_data = args
            doc_id = uuid4()
            row = {
                "id": doc_id,
                "owner_id": owner_id,
                "title": title,
                "file_name": file_name,
                "mime_type": mime_type,
                "file_size": file_size,
                "file_data": file_data,
                "is_deleted": False,
                "created_at": datetime.now(timezone.utc),
            }
            self.documents[doc_id] = row
            return dict(row)

        if q.startswith("INSERT INTO audit_logs"):
            (
                actor_id,
                actor_email,
                action,
                document_id,
                details,
                prev_hash,
                entry_hash,
                created_at,
            ) = args
            self._audit_seq += 1
            entry = {
                "id": self._audit_seq,
                "actor_id": actor_id,
                "actor_email": actor_email,
                "action": action,
                "document_id": document_id,
                "details": details,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            }
            self.audit_logs.append(entry)
            return dict(entry)

        if q == "SELECT id, email FROM users WHERE email = $1":
            email = args[0]
            for user in self.users.values():
                if user["email"] == email:
                    return {"id": user["id"], "email": user["email"]}
            return None

        if q.startswith("INSERT INTO document_shares"):
            doc_id, grantee_id, permission, granted_by = args
            existing = self.shares.get((doc_id, grantee_id))
            share_id = existing["id"] if existing else uuid4()
            created_at = existing["created_at"] if existing else datetime.now(timezone.utc)
            row = {
                "id": share_id,
                "document_id": doc_id,
                "grantee_id": grantee_id,
                "permission": permission,
                "granted_by": granted_by,
                "created_at": created_at,
            }
            self.shares[(doc_id, grantee_id)] = row
            return dict(row)

        if q.startswith("DELETE FROM document_shares WHERE document_id = $1 AND grantee_id = $2"):
            doc_id, grantee_id = args
            removed = self.shares.pop((doc_id, grantee_id), None)
            if removed is None:
                return None
            return {"id": removed["id"], "permission": removed["permission"]}

        raise AssertionError(f"Unexpected fetchrow query: {q}")

    async def fetch(self, query: str, *args):
        q = " ".join(query.split())
        if "FROM documents WHERE owner_id = $1 AND is_deleted = FALSE" in q:
            owner_id = args[0]
            return [
                dict(doc)
                for doc in self.documents.values()
                if doc["owner_id"] == owner_id and not doc["is_deleted"]
            ]

        if "FROM document_shares s JOIN users u ON u.id = s.grantee_id" in q:
            doc_ids = set(args[0])
            rows = []
            for share in self.shares.values():
                if share["document_id"] in doc_ids:
                    grantee = self.users[share["grantee_id"]]
                    rows.append({**share, "grantee_email": grantee["email"]})
            return rows

        if "FROM document_shares s JOIN documents d ON d.id = s.document_id" in q:
            grantee_id = args[0]
            rows = []
            for (doc_id, g_id), share in self.shares.items():
                if g_id == grantee_id:
                    doc = self.documents[doc_id]
                    if not doc["is_deleted"]:
                        owner = self.users[doc["owner_id"]]
                        rows.append(
                            {
                                **doc,
                                "owner_email": owner["email"],
                                "permission": share["permission"],
                            }
                        )
            return rows

        if "FROM audit_logs WHERE document_id = $1 ORDER BY created_at ASC, id ASC" in q:
            doc_id = args[0]
            return sorted(
                [dict(row) for row in self.audit_logs if row["document_id"] == doc_id],
                key=lambda row: (row["created_at"], row["id"]),
            )

        if "FROM audit_logs ORDER BY id ASC" in q:
            return sorted([dict(row) for row in self.audit_logs], key=lambda row: row["id"])

        raise AssertionError(f"Unexpected fetch query: {q}")


def _make_upload(filename: str, content: bytes, content_type: str = "application/pdf") -> UploadFile:
    return UploadFile(
        file=io.BytesIO(content),
        filename=filename,
        headers=Headers({"content-type": content_type}),
    )


class TestDocumentsAndAccessControl(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        now = datetime.now(timezone.utc)
        self.owner = AuthenticatedUser(
            id=uuid4(),
            email="owner@example.com",
            role="user",
            created_at=now,
            session_id=uuid4(),
        )
        self.viewer = AuthenticatedUser(
            id=uuid4(),
            email="viewer@example.com",
            role="user",
            created_at=now,
            session_id=uuid4(),
        )
        self.outsider = AuthenticatedUser(
            id=uuid4(),
            email="outsider@example.com",
            role="user",
            created_at=now,
            session_id=uuid4(),
        )
        self.admin = AuthenticatedUser(
            id=uuid4(),
            email="admin@example.com",
            role="admin",
            created_at=now,
            session_id=uuid4(),
        )
        self.conn = FakePostgresConn(
            {
                u.id: {"id": u.id, "email": u.email, "role": u.role}
                for u in (self.owner, self.viewer, self.outsider, self.admin)
            }
        )

    async def test_unauthenticated_rejected_with_401(self) -> None:
        with self.assertRaises(HTTPException) as ctx:
            await get_current_user(session_token=None, conn=self.conn)
        self.assertEqual(ctx.exception.status_code, 401)

    async def test_upload_max_size_and_private_default(self) -> None:
        oversized = _make_upload("big.bin", b"x" * (MAX_UPLOAD_BYTES + 1))
        with self.assertRaises(HTTPException) as ctx:
            await upload_document(file=oversized, title="Too Big", current_user=self.owner, conn=self.conn)
        self.assertEqual(ctx.exception.status_code, 413)

        upload = _make_upload("../secret.pdf", b"%PDF-1.4 secret")
        doc = await upload_document(file=upload, title="Secret", current_user=self.owner, conn=self.conn)
        self.assertEqual(doc.file_name, "secret.pdf")
        self.assertEqual(doc.shares, [])
        self.assertEqual(self.conn.audit_logs[-1]["action"], "upload")

        # Outsider has no access (403)
        with self.assertRaises(HTTPException) as deny:
            await resolve_document_access(self.conn, doc.id, self.outsider)
        self.assertEqual(deny.exception.status_code, 403)

    async def test_share_view_vs_download_revoke_and_delete(self) -> None:
        doc = await upload_document(
            file=_make_upload("report.pdf", b"%PDF-1.4 report"),
            title="Report",
            current_user=self.owner,
            conn=self.conn,
        )

        # Non-owner cannot share (403)
        with self.assertRaises(HTTPException) as non_owner_share:
            await share_document(
                doc_id=doc.id,
                payload=ShareRequest(grantee_email=self.outsider.email, permission="view"),
                current_user=self.viewer,
                conn=self.conn,
            )
        self.assertEqual(non_owner_share.exception.status_code, 403)

        # Owner grants view-only share
        share = await share_document(
            doc_id=doc.id,
            payload=ShareRequest(grantee_email=self.viewer.email, permission="view"),
            current_user=self.owner,
            conn=self.conn,
        )
        self.assertEqual(share.permission, "view")
        self.assertEqual(self.conn.audit_logs[-1]["action"], "share")

        # Listing separates owned vs shared_with_me
        owner_listing = await list_documents(current_user=self.owner, conn=self.conn)
        self.assertEqual(len(owner_listing.owned), 1)
        self.assertEqual(len(owner_listing.owned[0].shares), 1)
        self.assertEqual(owner_listing.shared_with_me, [])

        viewer_listing = await list_documents(current_user=self.viewer, conn=self.conn)
        self.assertEqual(viewer_listing.owned, [])
        self.assertEqual(len(viewer_listing.shared_with_me), 1)
        self.assertEqual(viewer_listing.shared_with_me[0].permission, "view")

        # View succeeds with inline Content-Disposition and logs 'view'
        view_resp = await stream_document_content(
            doc_id=doc.id, mode="view", current_user=self.viewer, conn=self.conn
        )
        self.assertTrue(view_resp.headers["Content-Disposition"].startswith("inline;"))
        self.assertEqual(self.conn.audit_logs[-1]["action"], "view")

        # Download with view-only permission is rejected with 403
        with self.assertRaises(HTTPException) as dl_denied:
            await stream_document_content(
                doc_id=doc.id, mode="download", current_user=self.viewer, conn=self.conn
            )
        self.assertEqual(dl_denied.exception.status_code, 403)

        # Upgrade share to download -> download succeeds with attachment and logs 'download'
        await share_document(
            doc_id=doc.id,
            payload=ShareRequest(grantee_email=self.viewer.email, permission="download"),
            current_user=self.owner,
            conn=self.conn,
        )
        dl_resp = await stream_document_content(
            doc_id=doc.id, mode="download", current_user=self.viewer, conn=self.conn
        )
        self.assertTrue(dl_resp.headers["Content-Disposition"].startswith("attachment;"))
        self.assertEqual(self.conn.audit_logs[-1]["action"], "download")

        # Non-owner cannot revoke or delete (403)
        with self.assertRaises(HTTPException) as bad_revoke:
            await revoke_share(
                doc_id=doc.id, grantee_id=self.viewer.id, current_user=self.viewer, conn=self.conn
            )
        self.assertEqual(bad_revoke.exception.status_code, 403)

        with self.assertRaises(HTTPException) as bad_delete:
            await delete_document(doc_id=doc.id, current_user=self.viewer, conn=self.conn)
        self.assertEqual(bad_delete.exception.status_code, 403)

        # Owner revokes share -> immediate 403 on next request
        await revoke_share(
            doc_id=doc.id, grantee_id=self.viewer.id, current_user=self.owner, conn=self.conn
        )
        self.assertEqual(self.conn.audit_logs[-1]["action"], "revoke")
        with self.assertRaises(HTTPException) as post_revoke:
            await stream_document_content(
                doc_id=doc.id, mode="view", current_user=self.viewer, conn=self.conn
            )
        self.assertEqual(post_revoke.exception.status_code, 403)

        # Admin can manage / delete -> 404 after soft delete
        await delete_document(doc_id=doc.id, current_user=self.admin, conn=self.conn)
        self.assertEqual(self.conn.audit_logs[-1]["action"], "delete")
        with self.assertRaises(HTTPException) as deleted_err:
            await require_document_content_access(
                self.conn, doc.id, self.owner, mode="view"
            )
        self.assertEqual(deleted_err.exception.status_code, 404)
        with self.assertRaises(HTTPException) as manage_deleted:
            await require_document_manage(self.conn, doc.id, self.owner)
        self.assertEqual(manage_deleted.exception.status_code, 404)

    async def test_invalid_uuid_returns_404_and_self_share_returns_400(self) -> None:
        with self.assertRaises(HTTPException) as bad_access:
            await resolve_document_access(self.conn, "not-a-valid-uuid", self.owner)
        self.assertEqual(bad_access.exception.status_code, 404)

        with self.assertRaises(HTTPException) as bad_stream:
            await stream_document_content(
                doc_id="invalid-uuid", mode="view", current_user=self.owner, conn=self.conn
            )
        self.assertEqual(bad_stream.exception.status_code, 404)

        with self.assertRaises(HTTPException) as bad_audit:
            await get_document_audit_logs(
                doc_id="invalid-uuid", current_user=self.owner, conn=self.conn
            )
        self.assertEqual(bad_audit.exception.status_code, 404)

        doc = await upload_document(
            file=_make_upload("notes.txt", b"hello"),
            title="Notes",
            current_user=self.owner,
            conn=self.conn,
        )
        with self.assertRaises(HTTPException) as bad_grantee:
            await revoke_share(
                doc_id=str(doc.id),
                grantee_id="not-a-uuid",
                current_user=self.owner,
                conn=self.conn,
            )
        self.assertEqual(bad_grantee.exception.status_code, 404)

        with self.assertRaises(HTTPException) as self_share:
            await share_document(
                doc_id=str(doc.id),
                payload=ShareRequest(grantee_email="OWNER@example.com", permission="view"),
                current_user=self.owner,
                conn=self.conn,
            )
        self.assertEqual(self_share.exception.status_code, 400)

    async def test_audit_access_verification_and_tamper_detection(self) -> None:
        doc = await upload_document(
            file=_make_upload("audit.pdf", b"%PDF-1.4 audit"),
            title="Audit Doc",
            current_user=self.owner,
            conn=self.conn,
        )
        await share_document(
            doc_id=str(doc.id),
            payload=ShareRequest(grantee_email=self.viewer.email, permission="download"),
            current_user=self.owner,
            conn=self.conn,
        )
        await stream_document_content(
            doc_id=str(doc.id), mode="view", current_user=self.viewer, conn=self.conn
        )
        await stream_document_content(
            doc_id=str(doc.id), mode="download", current_user=self.viewer, conn=self.conn
        )

        # Non-owners (both shared grantee and outsider) are rejected with 403
        for non_owner in (self.viewer, self.outsider):
            with self.assertRaises(HTTPException) as denied:
                await get_document_audit_logs(
                    doc_id=str(doc.id), current_user=non_owner, conn=self.conn
                )
            self.assertEqual(denied.exception.status_code, 403)

        # Owner and admin receive chronological entries for this document
        owner_logs = await get_document_audit_logs(
            doc_id=str(doc.id), current_user=self.owner, conn=self.conn
        )
        admin_logs = await get_document_audit_logs(
            doc_id=str(doc.id), current_user=self.admin, conn=self.conn
        )
        self.assertEqual([e.action for e in owner_logs], ["upload", "share", "view", "download"])
        self.assertEqual([e.id for e in admin_logs], [e.id for e in owner_logs])
        self.assertEqual(self.conn.audit_logs[0]["prev_hash"], GENESIS_HASH)

        # Simulate non-UTC timezone representation returned from DB -> still verifies valid
        ist_offset = timezone(timedelta(hours=5, minutes=30))
        self.conn.audit_logs[1]["created_at"] = self.conn.audit_logs[1]["created_at"].astimezone(
            ist_offset
        )

        verified = await verify_audit_logs(_=self.owner, conn=self.conn)
        self.assertTrue(verified.valid)
        self.assertEqual(verified.total_entries, 4)
        self.assertIsNone(verified.broken_entry_id)

        # Tamper with row #2 in the database -> exact broken_entry_id detected
        tampered_id = self.conn.audit_logs[1]["id"]
        self.conn.audit_logs[1]["action"] = "tampered_action"
        tampered = await verify_audit_logs(_=self.owner, conn=self.conn)
        self.assertFalse(tampered.valid)
        self.assertEqual(tampered.total_entries, 4)
        self.assertEqual(tampered.broken_entry_id, tampered_id)

        # Confirm NO PUT, PATCH, or DELETE routes exist for /api/audit*
        spec = app.main.app.openapi()
        for path, methods in spec["paths"].items():
            if path.startswith("/api/audit"):
                self.assertEqual(set(methods.keys()), {"get"})

    async def test_malicious_inline_html_svg_neutralized(self) -> None:
        for fname, ctype, payload in (
            ("evil.html", "text/html", b"<script>alert(1)</script>"),
            ("evil.svg", "image/svg+xml", b"<svg onload='alert(1)'></svg>"),
        ):
            doc = await upload_document(
                file=_make_upload(fname, payload, content_type=ctype),
                title=fname,
                current_user=self.owner,
                conn=self.conn,
            )
            resp = await stream_document_content(
                doc_id=str(doc.id), mode="view", current_user=self.owner, conn=self.conn
            )
            self.assertEqual(resp.media_type, "application/octet-stream")
            self.assertEqual(resp.headers["X-Content-Type-Options"], "nosniff")
            self.assertEqual(resp.headers["Content-Security-Policy"], "default-src 'none'; sandbox")

    async def test_forged_session_and_role_escalation_blocked(self) -> None:
        with self.assertRaises(HTTPException) as bad_cookie:
            await get_current_user(session_token="forged-or-expired-token", conn=self.conn)
        self.assertEqual(bad_cookie.exception.status_code, 401)

        with self.assertRaises(ValidationError):
            SignupRequest(email="attacker@example.com", password="StrongPassword123", role="admin")

        with self.assertRaises(HTTPException) as missing_doc:
            await resolve_document_access(self.conn, uuid4(), self.owner)
        self.assertEqual(missing_doc.exception.status_code, 404)

    async def test_root_and_auth_pages_serve_index_without_breaking_api(self) -> None:
        resp = await app.main.serve_index()
        self.assertEqual(resp.media_type, "text/html")
        self.assertTrue(str(resp.path).endswith("index.html"))

        spa_paths = {
            getattr(route, "path", None)
            for route in app.main.app.routes
            if getattr(route, "endpoint", None) is app.main.serve_index
        }
        self.assertEqual(spa_paths, {"/", "/login", "/signup"})

        bg_resp = await app.main.serve_vault_background()
        self.assertEqual(bg_resp.media_type, "image/png")
        self.assertTrue(app.main._VAULT_BG_PATH.is_file())
        self.assertGreater(app.main._VAULT_BG_PATH.stat().st_size, 0)

        html = app.main._INDEX_HTML_PATH.read_text(encoding="utf-8")
        for marker in (
            'id="loginCard"',
            'id="signupCard"',
            'id="signupConfirmPassword"',
            'id="goToSignupBtn"',
            'id="goToLoginBtn"',
            'id="vaultDropzone"',
            'id="fileFingerprintPreview"',
            'id="docSearchInput"',
            'class="pw-toggle-btn"',
            "url('/static/vault-bg.png')",
            "crypto.subtle.digest",
            "Server-Enforced RBAC",
            "SHA-256 Append-Only Audit",
            "Don't have an account?",
            "Already have an account?",
        ):
            self.assertIn(marker, html)
        self.assertNotIn("innerHTML", html)

        api_paths = set(app.main.app.openapi()["paths"].keys())
        self.assertIn("/api/auth/login", api_paths)
        self.assertIn("/api/documents/upload", api_paths)
        self.assertIn("/api/audit/verify", api_paths)

    async def test_startup_lifespan_applies_schema_idempotently(self) -> None:
        executed: list[str] = []
        lifecycle: list[str] = []

        class _FakeSchemaConn:
            @asynccontextmanager
            async def transaction(self):
                yield _FakeTransaction()

            async def execute(self, sql: str, *args):
                executed.append(sql)
                return "OK"

        class _FakePool:
            @asynccontextmanager
            async def acquire(self):
                yield _FakeSchemaConn()

        async def _fake_init_pool():
            lifecycle.append("init_pool")
            return _FakePool()

        async def _fake_close_pool():
            lifecycle.append("close_pool")

        orig_init = app.main.init_pool
        orig_close = app.main.close_pool
        orig_get_pool = app.db.get_pool
        try:
            app.main.init_pool = _fake_init_pool
            app.main.close_pool = _fake_close_pool
            app.db.get_pool = lambda: _FakePool()

            async with app.main.lifespan(app.main.app):
                lifecycle.append("running")

            self.assertEqual(lifecycle, ["init_pool", "running", "close_pool"])
            self.assertEqual(len(executed), 2)
            self.assertIn("pg_advisory_xact_lock", executed[0])
            self.assertIn("CREATE TABLE IF NOT EXISTS users", executed[1])
            self.assertIn("CREATE TABLE IF NOT EXISTS audit_logs", executed[1])
        finally:
            app.main.init_pool = orig_init
            app.main.close_pool = orig_close
            app.db.get_pool = orig_get_pool



if __name__ == "__main__":
    unittest.main()
