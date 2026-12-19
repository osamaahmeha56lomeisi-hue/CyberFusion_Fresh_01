# CyberFusion Gate 5.3.1 — Permission Hotfix Release Notes

## Release scope

Gate 5.3 adds the authenticated Worker Supervisor and execution-manifest preparation pipeline on top of the user-verified Gate 5.2.2 baseline.

- Dedicated non-superuser PostgreSQL login: `cf_worker`.
- Worker registry stores only a SHA-256 digest of the worker token.
- Registration allowlist currently accepts `INTERNAL_NOOP` only.
- PostgreSQL-backed job claiming with `FOR UPDATE SKIP LOCKED` and fenced leases (`lease_token`, monotonically increasing `lease_generation`).
- Expired-lease recovery is constrained by the active worker registration's allowed job types.
- Approved scope snapshot is revalidated before manifest creation.
- Canonical execution manifest is stored with a SHA-256 content digest and protected against update/delete in PostgreSQL.
- Manifest metadata is exposed through an assessment-authorized API endpoint; the full internal manifest payload is not returned by this endpoint.
- Worker database grants are limited to required tables and columns; it cannot update its own status or token hash, mutate append-only records, or execute DDL.

## Safety boundary

This release is preparation-only. It accepts only an allowlisted `INTERNAL_NOOP` job, writes a manifest, and moves the job to `NEEDS_REVIEW`. It does not invoke Nmap, Nuclei, OWASP ZAP, shell commands, or external network operations. Tool execution remains disabled until Gate 5.4 implements and verifies sandbox isolation and network-egress enforcement.

## Verification performed in the source-build environment

- Python compilation: PASS.
- Automated tests: 56 passed.
- App test coverage: 80.39%.
- Alembic SQLite upgrade to `0003_worker_manifests`: PASS.
- Alembic schema drift check: no new operations detected.
- Alembic downgrade to `0002_policy_decisions` and re-upgrade to head: PASS.
- PostgreSQL init shell script syntax (`bash -n`): PASS.
- Docker Compose YAML parsing: PASS.

## Not verified in the source-build environment

Docker Engine, Docker Compose runtime, PostgreSQL 17, PostgreSQL role grants and trigger behavior, Windows PowerShell execution, and the actual worker container were not available in this build environment. The included installer and verifier are intended to execute those checks on the user's Windows 10 + Docker Desktop environment. Those results must be recorded only after the user runs them.


## Gate 5.3.1 hotfix

The PostgreSQL worker role was missing `SELECT` on `scope_snapshot_targets`.
`ScopeSnapshot.targets` is configured with SQLAlchemy `selectin` loading, so loading an approved snapshot also queries this child table. The worker therefore failed with `psycopg.errors.InsufficientPrivilege`.

This hotfix adds an explicit PostgreSQL grant in Alembic revision `0004_worker_snapshot_target_read` and includes the same table in `command_ensure_worker_role_grants`. The grant is read-only and limited to this immutable snapshot child table.

The installer now creates a fresh assessment/job after the migration and before its one-shot worker pass. This avoids trying to reuse the previous Gate 5.3 test job, whose single allowed attempt was consumed by the permission failure.
