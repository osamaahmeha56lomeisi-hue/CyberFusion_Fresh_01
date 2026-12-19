# Gate 5.2.2 — Assessment Lifecycle and Persistent Internal Job Queue

## Status
Implemented in source and covered by automated API tests in this package. PostgreSQL runtime qualification on the user's Docker environment remains to be confirmed after the package is installed.

## Implemented
- Assessment creation is bound to an ACTIVE scope and its latest verified immutable ScopeSnapshot.
- Snapshot integrity is checked by recalculating SHA-256 over canonical JSON before creating, validating, approving, or enqueueing.
- Assessment lifecycle: `DRAFT -> VALIDATED -> APPROVED -> QUEUED`; cancellation is supported before worker execution.
- Assessment approval requires a different user from the creator.
- Assessments are listed/read under owner or cross-owner RBAC permissions.
- An approved assessment can enqueue only the code-allowlisted `INTERNAL_NOOP` job. Client input cannot select a tool or arbitrary handler.
- PostgreSQL-backed `jobs`, `job_events`, and `outbox_events` records are written transactionally with assessment status and audit records.
- Idempotency key prevents duplicate logical enqueue for the same assessment request.
- Queue persistence does not start a worker. No tool execution, network scanning, worker claim, or external network access is enabled in this gate.

## API
- `POST /api/v1/assessments`
- `GET /api/v1/assessments`
- `GET /api/v1/assessments/{assessment_id}`
- `POST /api/v1/assessments/{assessment_id}/validate`
- `POST /api/v1/assessments/{assessment_id}/approve`
- `POST /api/v1/assessments/{assessment_id}/enqueue`
- `GET /api/v1/assessments/{assessment_id}/jobs`
- `POST /api/v1/assessments/{assessment_id}/cancel`

## Role permissions
- ADMIN: all assessment/job permissions.
- ANALYST: create/read/validate/cancel own assessments and enqueue approved internal jobs for own assessments.
- AUDITOR: read any assessment.

## Deliberate boundary
This gate persists internal queue work only. Worker supervisor, leasing, `SKIP LOCKED` concurrent claim, fencing tokens, and preparation-only execution manifests are implemented in Gate 5.3. Tool sandboxing and network-egress enforcement remain Gate 5.4. The Gate 5.3 worker still does not execute the queued `INTERNAL_NOOP` row; it prepares an immutable manifest and holds the job at `NEEDS_REVIEW`.

## Verification performed during source build
- `python -m compileall -q app tests`: PASS.
- `python -m pytest -q --cov=app --cov-report=term --cov-fail-under=80`: 50 passed; 82.63% total coverage.
- `alembic upgrade head` against a temporary SQLite database: PASS.
- `alembic check` against the upgraded temporary SQLite database: no schema drift detected.
- Docker/PostgreSQL 17 runtime integration: not run in the source-build environment; it must be confirmed on the user's Docker Desktop environment after deployment.

## Deployment to the existing Fresh_01 workspace
The package contains no `.env` file and no database data. Merge the source files into the existing `CyberFusion_Fresh_01` directory, preserving its `.env` and Docker volume. Then rebuild/reseed the migration service and recreate the API as shown in the delivery instructions. Do not run `docker compose down -v`.
