# Gate 5.1.2 — PostgreSQL Runtime Qualification

## Why this patch exists

Gate 5.1.1 had local SQLite tests, but PostgreSQL-specific migration triggers and database privileges had not yet been exercised. A security review also found that the original Compose configuration used the `POSTGRES_USER` bootstrap role as the API database account. The official PostgreSQL image creates that initialization role as a superuser. This is not acceptable for the application runtime.

## Corrected database roles

- `cf_bootstrap`: PostgreSQL image initialization only; not used by API or worker.
- `cf_migrator`: owns `public` schema and performs Alembic migrations; not a superuser and not used by API requests.
- `cf_app`: API runtime role; not a superuser, cannot create objects in `public`, cannot update/delete append-only records, and has only the required table privileges.

The Postgres initialization script creates the roles on a fresh volume. The Compose volume was versioned to `cyberfusion_pgdata_fresh01` so that an older development volume is not silently reused with the new role assumptions. Existing volumes are preserved; do not run `docker compose down -v` unless you deliberately intend to delete local database data.

## Migration separation

`DATABASE_URL` is the runtime connection. `MIGRATION_DATABASE_URL` is used by Alembic and the permission-grant command. The API service receives only the runtime URL. The `migrate` service receives both and runs migrations before API startup.

## Required local verification

1. Copy `.env.example` to `.env`.
2. Generate three different secrets with `python -c "import secrets; print(secrets.token_hex(32))"` and set the bootstrap, migrator, and app password variables.
3. Run `scripts/validate-gate51.ps1` on Windows PowerShell or `bash scripts/validate-gate51.sh` on Linux/macOS.
4. Review the JSON output from `scripts/verify_postgres.py` in the migrate service logs.
5. Create the first admin interactively using `docker compose exec api python -m app.cli create-admin`.
6. Never send `.env`, passwords, session cookies, or tokens to anyone.

## Checks performed by the PostgreSQL verifier

- PostgreSQL major version is 17 or later.
- Required tables exist.
- Immutable-record triggers exist and are enabled.
- `FOR UPDATE SKIP LOCKED` query syntax is accepted by PostgreSQL.
- The migration role is `cf_migrator`, is not superuser, and can create migration objects in `public`.
- The runtime role is `cf_app`, is not superuser, cannot create objects in `public`, and cannot update/delete audit, job-event, or scope-snapshot records.
- The audit immutability trigger rejects an UPDATE attempt. The probe runs in a rolled-back transaction and leaves no test record behind.

## Limits

Passing this validation verifies database initialization, migration, selected grants, and selected PostgreSQL trigger behavior. It does not prove production security, worker isolation, DNS pinning, network egress enforcement, or permission correctness for future modules. Those require their own gates and tests.
