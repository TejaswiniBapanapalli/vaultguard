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

## Entry 3 - 2026-12-06 | Commit: <SHA3>
- **What I asked:** Refactored audit routes into app/routes/audit.py, enforced 404 on malformed UUIDs and 400 on self-sharing, added owner/admin document audit log reading, and verified SHA-256 hash chaining with normalized UTC timestamps.
- **What the AI produced:** Added parse_uuid, self-share checks, GET /api/audit/documents/{doc_id}, GET /api/audit/verify returning broken_entry_id on tampering, normalize_utc_iso with microsecond precision, and 5 passing tests.
- **What was wrong with it:** Timestamp formatting differences across database timezone offsets can cause hash verification mismatches if not normalized consistently, and malformed UUID path parameters could otherwise trigger 422/500 instead of clean 404 responses.
- **What I did instead:** Standardized UTC microsecond timestamp normalization inside compute_audit_hash, verified non-owner 403 and tamper detection tests, and confirmed no PUT/PATCH/DELETE routes exist on audit logs.

## Entry 4 - 2026-12-06 | Commit: <SHA4>
- **What I asked:** Built a responsive web interface at / (app/static/index.html) for auth, upload, sharing, instant revocation, view/download actions, per-document audit logs, and chain verification, plus THREATS.md covering threats, mitigations, and tests.
- **What the AI produced:** Added GET / serving index.html with safe DOM .textContent rendering, disabled download buttons for view-only shares, audit chain verification display, THREATS.md covering 7 threat categories, and 3 new unit tests (8 tests passing).
- **What was wrong with it:** Inline file previews in browsers can execute active HTML/SVG scripts if served without safe handling/headers, and UI permission hiding alone must never replace server-side authorization.
- **What I did instead:** Added tests verifying neutralized inline HTML/SVG preview handling, forged session/role escalation rejection, and / serving index.html without interfering with /api/* routes.

## Entry 4 - 2026-12-06 | Commit: <SHA4>
- **What I asked:** Built a responsive web interface at / (app/static/index.html) for auth, upload, sharing, instant revocation, view/download actions, per-document audit logs, and chain verification, plus THREATS.md covering threats, mitigations, and tests.
- **What the AI produced:** Added GET / serving index.html with safe DOM .textContent rendering, disabled download buttons for view-only shares, audit chain verification display, THREATS.md covering 7 threat categories, and 3 new unit tests (8 tests passing).
- **What was wrong with it:** Inline file previews in browsers can execute active HTML/SVG scripts if served without safe handling/headers, and UI permission hiding alone must never replace server-side authorization.
- **What I did instead:** Added tests verifying neutralized inline HTML/SVG preview handling, forged session/role escalation rejection, and / serving index.html without interfering with /api/* routes.

## Entry 5 - 2026-12-06 | Commit: <SHA5>
- **What I asked:** Added idempotent startup schema execution in app/main.py using db/schema.sql and created tests/test_live_integration.py to verify signup, login, upload, view/download permissions, immediate revocation, owner audit logs, and hash chain verification against live PostgreSQL.
- **What the AI produced:** Implemented apply_schema() with pg_advisory_xact_lock in app/db.py, called it in FastAPI lifespan after init_pool(), added startup ordering unit test, and verified test_end_to_end_live_flow against Neon PostgreSQL.
- **What was wrong with it:** Running live integration tests inside an offline sandbox fails with DNS/network errors if not skipped cleanly when offline, and unclosed HTTP error responses can trigger Python 3.14 ResourceWarnings.
- **What I did instead:** Verified live end-to-end execution against real PostgreSQL, added fail-fast startup handling and explicit HTTPError cleanup, and confirmed all unit and live integration checks pass.

## Entry 6 - 2026-12-06 | Commit: <SHA6>
- **What I asked:** Separated Sign In and Sign Up into distinct views (/login and /signup) instead of side-by-side and polished the VaultGuard dashboard UI while preserving all backend APIs and security checks.
- **What the AI produced:** Added GET /login and GET /signup routes in app/main.py serving index.html, split #loginCard and #signupCard with pushState/popstate routing and confirm-password validation, upgraded the dashboard with overview stats and a slide-over audit drawer, and updated unit tests (9/9 passing).
- **What was wrong with it:** Direct /login and /signup navigation would 404 without explicit SPA routes, and mismatched passwords should be caught client-side before calling the signup endpoint.
- **What I did instead:** Verified SPA routing and confirm-password checks in the updated frontend and unit test suite, then committed and pushed the changes.

## Entry 7 - 2026-12-09 | Commit: <NEW_SHA>
- **What I asked:** Separated login and signup views, upgraded the VaultGuard UI, and added dark cybersecurity vault background artwork (app/static/vault-bg.png) while keeping all backend routes, authorization checks, and tests intact.
- **What the AI produced:** Updated app/main.py routes, app/static/index.html views and background layer, and unit tests, with app/static/vault-bg.png saved in static assets.
- **What was wrong with it:** Needed browser hard-refresh verification so cached assets did not hide the new UI and background layer.
- **What I did instead:** Verified unit tests, checked the rendered UI in the browser, and pushed the commit to the private GitHub repository.

## Entry 7 - 2026-12-09 | Commit: <SHA7>
- **What I asked:** Upgraded VaultGuard UI with a dark obsidian glassmorphism design, cyan-emerald accents, and background artwork while keeping all backend routes, authorization rules, and tests intact.
- **What the AI produced:** Updated app/static/index.html styling and surface variables along with supporting app/main.py, test, and static asset updates.
- **What was wrong with it:** The title contained a character-encoding artifact (GÇö) and needed unit test + hard-refresh browser verification.
- **What I did instead:** Fixed the title encoding to UTF-8, verified all 9 unit tests pass, checked the rendered page in the browser, and pushed to the private GitHub repository.

## Entry 7 - 2026-12-09 | Commit: <SHA7>
- **What I asked:** Styled VaultGuard login, signup, and dashboard views with a dark obsidian glassmorphism theme, background artwork, live SHA-256 preview, and audit drawer while keeping security checks and tests intact.
- **What the AI produced:** Updated app/static/index.html and supporting files, then aligned the dropzone id (vaultDropzone) with existing test assertions.
- **What was wrong with it:** The initial dropzone id did not match the existing test marker, causing a test failure until updated.
- **What I did instead:** Updated the dropzone id, verified all unit tests pass, logged this entry, and pushed to the private GitHub repository.

## Entry 8 - 2026-12-09 | Commit: <SHA8>
- **What I asked:** Refined the VaultGuard UI layout and verified document sharing, view-only vs download access, revocation, and the SHA-256 audit trail while keeping backend security and tests intact.
- **What the AI produced:** Updated app/static/index.html and verified all 9 unit tests plus browser sharing and audit workflows.
- **What was wrong with it:** Needed browser verification and a new PROMPTS.md log entry tied to the latest commit before pushing.
- **What I did instead:** Ran unit tests, verified the UI and sharing flow in the browser, logged Entry 8, and pushed to the private GitHub repository.
