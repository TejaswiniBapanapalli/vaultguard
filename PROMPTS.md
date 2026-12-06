# PROMPTS.md - AI Usage & Verification Log

## Entry 1 - 2026-12-06 | Commit: 19532ff
- **What I asked:** Scaffolded the FastAPI + PostgreSQL project structure with UUID primary keys, server-side sessions, bcrypt hashing, and hash-chained audit logs.
- **What the AI produced:** Generated the PostgreSQL schema, asyncpg pool with pg_advisory_xact_lock, HttpOnly cookie session storage, and placeholder document/audit routes in main.py.
- **What was wrong with it:** The generated main.py restricted audit log access to admins only instead of allowing document owners to read logs for their own files, and bundled unreviewed routes into the initial commit.
- **What I did instead:** Separated routing into dedicated modules, planned owner + admin authorization for document audit logs, and excluded .env and __pycache__ via .gitignore.

## Entry 2 - 2026-12-06 | Commit: <NEW_SHA>
- **What I asked:** Refactored document endpoints into app/access_control.py and app/routes/documents.py with live DB permission checks, 5MB upload limit, view/download enforcement, and immediate revocation.
- **What the AI produced:** Implemented resolve_document_access, require_document_manage, require_document_content_access, transactional audit logging, and unit tests.
- **What was wrong with it:** Passing a malformed non-UUID string for doc_id could trigger a 500 database UUID cast error instead of a clean 404, and serving inline files without restrictive CSP headers risks stored XSS if an HTML/SVG file is viewed.
- **What I did instead:** Verified UUID validation and strict content headers so invalid document IDs return 404 cleanly and inline previews cannot execute scripts in the app origin.
