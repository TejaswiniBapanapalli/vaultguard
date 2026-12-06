"""Optional live PostgreSQL end-to-end integration test for VaultGuard.

Automatically skipped when DATABASE_URL is not set.
Run directly when .env has a live PostgreSQL DATABASE_URL:
    python tests/test_live_integration.py
"""

from __future__ import annotations

import http.cookiejar
import json
import os
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from uuid import uuid4

from dotenv import load_dotenv

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

load_dotenv(_PROJECT_ROOT / ".env")
_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _HttpClient:
    """Cookie-aware stdlib HTTP client for end-to-end ASGI server testing."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict | None = None,
        multipart: tuple[dict[str, str], tuple[str, str, bytes, str]] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        headers: dict[str, str] = {}
        data: bytes | None = None

        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif multipart is not None:
            fields, (field_name, filename, file_bytes, content_type) = multipart
            boundary = f"----VaultGuardBoundary{uuid4().hex}"
            parts: list[bytes] = []
            for key, val in fields.items():
                parts.append(
                    (
                        f"--{boundary}\r\n"
                        f'Content-Disposition: form-data; name="{key}"\r\n\r\n'
                        f"{val}\r\n"
                    ).encode("utf-8")
                )
            parts.append(
                (
                    f"--{boundary}\r\n"
                    f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
                    f"Content-Type: {content_type}\r\n\r\n"
                ).encode("utf-8")
                + file_bytes
                + b"\r\n"
                + f"--{boundary}--\r\n".encode("utf-8")
            )
            data = b"".join(parts)
            headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"

        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with self.opener.open(req, timeout=15) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, resp_headers, resp.read()
        except urllib.error.HTTPError as exc:
            resp_headers = {k.lower(): v for k, v in exc.headers.items()}
            body = exc.read()
            exc.close()
            return exc.code, resp_headers, body

    def json_request(self, method: str, path: str, **kwargs) -> tuple[int, dict[str, str], dict | list]:
        status_code, headers, body = self.request(method, path, **kwargs)
        return status_code, headers, json.loads(body.decode("utf-8"))


@unittest.skipUnless(
    bool(_DATABASE_URL),
    "DATABASE_URL is not configured; skipping live PostgreSQL integration test.",
)
class TestLivePostgreSQLIntegration(unittest.TestCase):
    """End-to-end verification against a live PostgreSQL instance via HTTP."""

    @classmethod
    def setUpClass(cls) -> None:
        import uvicorn
        from app.main import app

        port = _find_free_port()
        cls.base_url = f"http://127.0.0.1:{port}"
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
        cls.server = uvicorn.Server(config)
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()

        deadline = time.monotonic() + 15.0
        probe = _HttpClient(cls.base_url)
        while time.monotonic() < deadline:
            if not cls.thread.is_alive():
                raise RuntimeError(
                    "VaultGuard server exited during startup; verify DATABASE_URL and network access."
                )
            try:
                status_code, _, _ = probe.request("GET", "/health")
                if status_code == 200:
                    return
            except Exception:
                time.sleep(0.1)
        raise RuntimeError("VaultGuard server failed to become healthy within 15 seconds.")

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "server"):
            cls.server.should_exit = True
        if hasattr(cls, "thread"):
            cls.thread.join(timeout=10)

    def test_end_to_end_live_flow(self) -> None:
        owner_client = _HttpClient(self.base_url)
        colleague_client = _HttpClient(self.base_url)
        anon_client = _HttpClient(self.base_url)

        suffix = uuid4().hex[:10]
        owner_email = f"owner_{suffix}@example.com"
        colleague_email = f"colleague_{suffix}@example.com"
        password = "VaultGuard!StrongPassword123"

        # 1. Signup owner & colleague
        code, _, owner_user = owner_client.json_request(
            "POST", "/api/auth/signup", json_body={"email": owner_email, "password": password}
        )
        self.assertEqual(code, 201)
        self.assertEqual(owner_user["email"], owner_email)
        self.assertEqual(owner_user["role"], "user")

        code, _, colleague_user = colleague_client.json_request(
            "POST", "/api/auth/signup", json_body={"email": colleague_email, "password": password}
        )
        self.assertEqual(code, 201)

        # 2. Logout and login again
        code, _, _ = owner_client.json_request("POST", "/api/auth/logout")
        self.assertEqual(code, 200)
        code, _, _ = owner_client.json_request("GET", "/api/auth/me")
        self.assertEqual(code, 401)
        code, _, logged_in = owner_client.json_request(
            "POST", "/api/auth/login", json_body={"email": owner_email, "password": password}
        )
        self.assertEqual(code, 200)
        self.assertEqual(logged_in["id"], owner_user["id"])

        # 3. Upload document privately
        payload_bytes = b"VaultGuard live PostgreSQL integration payload.\n"
        code, _, uploaded = owner_client.json_request(
            "POST",
            "/api/documents/upload",
            multipart=(
                {"title": "Live Integration Doc"},
                ("file", "live-doc.txt", payload_bytes, "text/plain"),
            ),
        )
        self.assertEqual(code, 201)
        doc_id = uploaded["id"]

        # Unauthenticated & unshared access rejected
        code, _, _ = anon_client.request("GET", f"/api/documents/{doc_id}/content?mode=view")
        self.assertEqual(code, 401)
        code, _, _ = colleague_client.request("GET", f"/api/documents/{doc_id}/content?mode=view")
        self.assertEqual(code, 403)

        # 4. Share as 'view' -> view works (inline), download rejected (403)
        code, _, share = owner_client.json_request(
            "POST",
            f"/api/documents/{doc_id}/shares",
            json_body={"grantee_email": colleague_email, "permission": "view"},
        )
        self.assertEqual(code, 201)
        self.assertEqual(share["permission"], "view")

        code, headers, body = colleague_client.request(
            "GET", f"/api/documents/{doc_id}/content?mode=view"
        )
        self.assertEqual(code, 200)
        self.assertEqual(body, payload_bytes)
        self.assertTrue(headers.get("content-disposition", "").startswith("inline;"))

        code, _, _ = colleague_client.request(
            "GET", f"/api/documents/{doc_id}/content?mode=download"
        )
        self.assertEqual(code, 403)

        # 5. Upgrade to 'download' -> download works (attachment)
        code, _, share = owner_client.json_request(
            "POST",
            f"/api/documents/{doc_id}/shares",
            json_body={"grantee_email": colleague_email, "permission": "download"},
        )
        self.assertEqual(code, 201)
        self.assertEqual(share["permission"], "download")

        code, headers, body = colleague_client.request(
            "GET", f"/api/documents/{doc_id}/content?mode=download"
        )
        self.assertEqual(code, 200)
        self.assertEqual(body, payload_bytes)
        self.assertTrue(headers.get("content-disposition", "").startswith("attachment;"))

        # 6. Immediate revocation -> colleague immediately gets 403
        code, _, _ = owner_client.json_request(
            "DELETE", f"/api/documents/{doc_id}/shares/{colleague_user['id']}"
        )
        self.assertEqual(code, 200)

        code, _, _ = colleague_client.request(
            "GET", f"/api/documents/{doc_id}/content?mode=view"
        )
        self.assertEqual(code, 403)

        # 7. Owner audit retrieval (chronological) & non-owner 403
        code, _, _ = colleague_client.json_request("GET", f"/api/audit/documents/{doc_id}")
        self.assertEqual(code, 403)

        code, _, audit_entries = owner_client.json_request(
            "GET", f"/api/audit/documents/{doc_id}"
        )
        self.assertEqual(code, 200)
        self.assertEqual(
            [entry["action"] for entry in audit_entries],
            ["upload", "share", "view", "share", "download", "revoke"],
        )

        # 8. Verify full hash chain from GENESIS against live PostgreSQL
        code, _, verify_result = owner_client.json_request("GET", "/api/audit/verify")
        self.assertEqual(code, 200)
        self.assertTrue(verify_result["valid"])
        self.assertGreaterEqual(verify_result["total_entries"], 6)


if __name__ == "__main__":
    unittest.main(verbosity=2)
