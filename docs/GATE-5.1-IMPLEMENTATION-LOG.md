# Gate 5.1 — Implementation Log and Exit Review

**Status:** Implemented locally; PostgreSQL runtime still requires an environment with Docker/PostgreSQL.

## Implemented

1. Repository bootstrap, package metadata, environment template, Dockerfile, and Compose file.
2. SQLAlchemy model baseline and explicit Alembic initial migration.
3. Roles and permissions: ADMIN, ANALYST, AUDITOR.
4. Argon2id password hashing.
5. Opaque server-side sessions; only token hashes are persisted.
6. HttpOnly session cookie, CSRF header token, logout revocation, and session expiry.
7. Persistent login throttling buckets stored in PostgreSQL (hashed IP and IP/username subjects).
8. RBAC plus object-level scope access checks.
9. Scope target canonicalization for IP, CIDR, hostname, domain, and URL.
10. Scope validation, admin activation, separate approver from creator, immutable snapshot and SHA-256 snapshot hash.
11. Audit events for authentication, authorization denial, CSRF denial, scope creation, reads, validation, activation, revocation, and membership checks.
12. PostgreSQL triggers for append-only audit/job event records and immutable scope snapshot rows.
13. Foundation tables for Assessment, AssessmentConfig, Job, JobEvent, and OutboxEvent.
14. Standardized API error envelope with request ID and sanitized validation details.
15. Row-level locking for scope approval/revocation transitions to reduce concurrent state-transition races.
16. Login Origin / Fetch Metadata checks to reject cross-origin browser login attempts.
17. Request IDs are normalized as UUIDs; malformed caller-supplied IDs are replaced.

## Tests performed in this build environment

- Python syntax compilation: PASS.
- Automated tests: 28 passed (latest local run).
- Coverage run: 28 passed; 84% statement coverage.
- Alembic upgrade on SQLite compatibility database: PASS.
- Alembic downgrade and re-upgrade on SQLite compatibility database: PASS.
- Alembic model/schema drift check (`alembic check`): PASS; no new upgrade operations detected.
- SQLAlchemy metadata creation and API integration tests: PASS.
- CI workflow added to run the pinned project environment, tests, and Alembic SQLite migration smoke test.

## Not verified here

- A live PostgreSQL 17 server was not available in this environment.
- Docker/Compose could not be started here.
- PostgreSQL-specific mutation triggers have not been exercised against a live PostgreSQL server.
- Exact pinned production dependency versions were not installed in this build environment; tests ran against the preinstalled compatible versions. The pinned targets are recorded in `pyproject.toml`.
- Ruff and mypy were not run because the packages could not be fetched in this environment.

## Explicit non-goals for Gate 5.1

- No Nmap, Nuclei, or ZAP execution.
- No Worker or tool sandbox.
- No DNS resolution/pinning or Network Egress Enforcement.
- No policy decision engine beyond the first RBAC/scope controls.
- No full assessment orchestration or findings/evidence pipeline yet.

## Gate 5.1 Exit Criteria

The current deliverable passes the local test suite and SQLite migration lifecycle. Gate 5.1 is not considered fully validated on its target database until PostgreSQL startup, migration, trigger behavior, seed, and API smoke tests are run in the user's environment.


## Gate 5.1.2 — Post-review correction

- Removed the API's use of the PostgreSQL bootstrap/superuser connection.
- Added separate `cf_bootstrap`, `cf_migrator`, and `cf_app` roles.
- Moved Alembic and RBAC seeding to the migration role.
- Removed runtime write permissions to role/permission definition tables.
- Added a PostgreSQL trigger/role/privilege verifier and local PowerShell/Bash validation scripts.
- Added a PostgreSQL 17 integration job to GitHub Actions.
- Changed the Compose data volume to `cyberfusion_pgdata_v2` so an old local volume is preserved rather than silently reused.
- Re-ran compileall, 28 unit/API tests, and the SQLite Alembic lifecycle successfully.
- Live PostgreSQL and Docker Compose execution remain unverified in the build environment because Docker and PostgreSQL tooling are not installed there.
