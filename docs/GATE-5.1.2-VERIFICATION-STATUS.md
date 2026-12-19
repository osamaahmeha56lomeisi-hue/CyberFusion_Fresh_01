# CyberFusion Gate 5.1.2 — Verification Status

**Purpose:** Security correction and target-PostgreSQL qualification package for Gate 5.1.

## Important correction from Gate 5.1.1

The prior Compose file used the PostgreSQL image's `POSTGRES_USER` (`cyberfusion`) as the application connection. The image initializes this account as a database bootstrap superuser. Running the API with that account violated the Gate 4 least-privilege requirement.

Gate 5.1.2 corrects this by separating:

- `cf_bootstrap`: initialization only.
- `cf_migrator`: non-superuser schema owner used for Alembic and RBAC seeding.
- `cf_app`: non-superuser runtime role used by the API.

The API does not receive bootstrap or migration credentials. The runtime role cannot create schema objects, mutate append-only tables, or change role/permission definitions. The migration service seeds RBAC before applying runtime grants.

## Checks actually executed in the build environment

- `python -m compileall -q app migrations tests scripts`: PASS.
- `PYTHONPATH=. pytest -q`: 28 passed.
- SQLite Alembic upgrade: PASS.
- SQLite Alembic schema drift check: PASS.
- SQLite Alembic downgrade: PASS.
- SQLite Alembic re-upgrade: PASS.

These checks ran against the packages preinstalled in the build environment, not the exact pinned versions in `pyproject.toml`.

## Checks not executed here

The build environment does not have Docker, Docker Compose, `psql`, or a PostgreSQL server. Therefore the following have not been executed locally here:

- Postgres 17 container initialization and role creation.
- Alembic migrations using `cf_migrator` against live PostgreSQL.
- Runtime API DB connection using `cf_app`.
- PostgreSQL append-only trigger rejection test.
- Runtime privilege checks.
- Docker Compose build and startup.

A PostgreSQL integration job has been added to GitHub Actions, and `scripts/validate-gate51.ps1` / `scripts/validate-gate51.sh` are provided for local verification. The gate remains pending until at least one of those PostgreSQL paths passes.

## Acceptance status

- Source compilation and unit tests: PASS.
- SQLite migration lifecycle: PASS.
- PostgreSQL runtime qualification: PENDING USER/CI EXECUTION.
- Docker Compose runtime: PENDING USER/CI EXECUTION.
- Tool execution: NOT IMPLEMENTED and must remain disabled.

Gate 5.1.2 is a corrected source candidate, not a claim of fully verified production security.
