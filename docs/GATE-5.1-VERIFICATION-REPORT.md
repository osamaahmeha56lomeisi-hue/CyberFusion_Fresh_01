# CyberFusion Gate 5.1 — Verification Report

**Verification date:** 2026-11-05  
**Status:** Local verification passed; target PostgreSQL runtime verification remains outstanding.

## Delivered capabilities

- Repository bootstrap and package configuration.
- FastAPI application skeleton and structured error responses.
- SQLAlchemy models and Alembic initial migration.
- PostgreSQL connection configuration and local Compose definition.
- Argon2id password hashing and server-side opaque session cookies.
- CSRF header validation and cross-origin login checks.
- RBAC roles: ADMIN, ANALYST, AUDITOR.
- Object-level scope access checks.
- Scope target canonicalization and logical membership checks for IP, CIDR, hostname, domain, and URL.
- Two-person scope activation, immutable snapshot records, SHA-256 snapshot hashes, and row-level locking for state transitions.
- Server-side audit events and PostgreSQL append-only / immutable-record triggers.
- Foundation schema for Assessments, Jobs, Job Events, and Outbox Events.
- GitHub Actions workflow for automated tests and SQLite Alembic migration lifecycle.

## Checks executed in this environment

| Check | Result |
|---|---|
| Python syntax compilation (`compileall`) | PASS |
| Automated test suite | PASS — 28 tests |
| Statement coverage | 84.26% |
| Coverage threshold | PASS — minimum 80% |
| Alembic SQLite upgrade | PASS |
| Alembic SQLite downgrade | PASS |
| Alembic SQLite re-upgrade | PASS |
| Alembic metadata/schema drift check (`alembic check`) | PASS — no new upgrade operations detected |

## Runtime versions used for the local test run

- Python 3.13.5
- FastAPI 0.128.2
- SQLAlchemy 2.0.50
- Pydantic 2.13.5
- Alembic 1.18.4
- argon2-cffi 25.1.0
- pytest 9.0.2
- pytest-cov 7.0.0
- httpx 0.28.1

The intended exact core dependency pins are recorded in `pyproject.toml`. The pinned FastAPI, SQLAlchemy, Pydantic, and Alembic versions were not installed in this local build environment; therefore the test result above is evidence for the installed versions listed here, not a claim that the exact pinned set has already been exercised.

## Checks not executed

- Live PostgreSQL 17 startup and migration.
- PostgreSQL-specific append-only and immutable-record trigger behavior.
- Docker / Docker Compose build and runtime.
- Ruff lint and Mypy static typing checks.
- CI workflow execution on GitHub Actions.

These checks require Docker/PostgreSQL or package/network access not available in this build environment. The GitHub Actions workflow is committed as automation configuration but has not been run remotely here.

## Explicit limitations of Gate 5.1

- Nmap, Nuclei, and OWASP ZAP are not connected or executed.
- No Worker Supervisor or ephemeral Tool Sandbox exists yet.
- No DNS resolution pinning or network egress enforcement exists yet.
- The Scope Engine provides logical target validation/membership only; it does not authorize execution.
- The full Policy Decision Point and Assessment execution lifecycle are not implemented yet.
- No normalized Observation/Evidence/Finding pipeline or Correlation Engine exists yet.
- No Risk Engine or AI analysis pipeline exists yet.

## Gate 5.1 acceptance decision

Gate 5.1 is accepted as a local implementation slice for repository bootstrap, database model baseline, authentication, RBAC, audit foundation, and logical Scope management.

It is **not** accepted as proof of production security, live PostgreSQL compatibility, network-scope enforcement, or tool-execution readiness. Those must be verified and implemented in the subsequent gates before any scanning worker is enabled.


## Gate 5.1.2 security correction

A follow-up review found that Gate 5.1.1 Compose used the PostgreSQL bootstrap account as the API database identity. Gate 5.1.2 replaces that with three distinct roles: `cf_bootstrap`, `cf_migrator`, and `cf_app`. The API receives only `cf_app`; migrations and RBAC seeding use `cf_migrator`. A dedicated PostgreSQL verifier and CI integration job were added. Live PostgreSQL/Docker verification is still pending until CI or the user's local environment runs it successfully. See `GATE-5.1.2-VERIFICATION-STATUS.md`.
