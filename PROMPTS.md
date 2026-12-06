# PROMPTS.md - AI Usage & Verification Log

## Entry 1 - 2026-12-06 | Commit: 19532ff
- **What I asked:** Scaffolded the FastAPI + PostgreSQL project structure with UUID primary keys, server-side sessions, bcrypt hashing, and hash-chained audit logs.
- **What the AI produced:** Generated the PostgreSQL schema, asyncpg pool with pg_advisory_xact_lock, HttpOnly cookie session storage, and placeholder document/audit routes in main.py.
- **What was wrong with it:** The generated main.py restricted audit log access to admins only instead of allowing document owners to read logs for their own files, and bundled unreviewed routes into the initial commit.
- **What I did instead:** Separated routing into dedicated modules, planned owner + admin authorization for document audit logs, and excluded .env and __pycache__ via .gitignore.
