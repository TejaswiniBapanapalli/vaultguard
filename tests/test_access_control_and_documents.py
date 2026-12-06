"""Unit tests for VaultGuard server-side access control and document routes."""

from __future__ import annotations

import io
import unittest
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import HTTPException, UploadFile
from starlette.datastructures import Headers

from app.access_control import (
    require_document_content_access,
    require_document_manage,
    resolve_document_access,
)
from app.auth import AuthenticatedUser, get_current_user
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


if __name__ == "__main__":
    unittest.main()
