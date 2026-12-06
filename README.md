# VaultGuard

FastAPI + PostgreSQL secure document vault with server-side sessions, `bcrypt` password hashing, `BYTEA` database file storage, and tamper-evident hash-chained audit logs.

## Structure

- `db/schema.sql` — PostgreSQL schema (`users`, `sessions`, `documents`, `document_shares`, `audit_logs`) using `gen_random_uuid()`
- `app/db.py` — `asyncpg` connection pool and SHA-256 hash-chained audit logging
- `app/auth.py` — `bcrypt` password hashing, PostgreSQL-backed sessions, and `/api/auth/*` endpoints
- `app/main.py` — FastAPI application, security headers, and authenticated document/audit endpoints
- `requirements.txt` — Python dependencies
- `.env.example` — Environment configuration template

## Setup

1. Create a virtual environment and install dependencies:

   ```powershell
   # On Windows, if `python` triggers the Microsoft Store alias, use the full Python 3.14 path:
   & "$env:LOCALAPPDATA\Python\pythoncore-3.14-64\python.exe" -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. Create a PostgreSQL database and apply the schema:

   ```bash
   psql "$DATABASE_URL" -f db/schema.sql
   ```

3. Copy `.env.example` to `.env` and update `DATABASE_URL` (and set `COOKIE_SECURE=true` behind HTTPS in production).

4. Start the server:

   ```powershell
   python -m uvicorn app.main:app --reload
   ```
