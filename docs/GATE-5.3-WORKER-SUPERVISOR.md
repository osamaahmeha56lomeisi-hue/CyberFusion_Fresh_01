# Gate 5.3 — Worker Supervisor and Execution Manifest

## Scope and safety boundary

Gate 5.3 adds an authenticated worker identity, least-privilege PostgreSQL login, fenced job leases, queue claiming with PostgreSQL `FOR UPDATE SKIP LOCKED`, expired-lease recovery, and immutable execution manifests.

**This gate is preparation-only.** The registered worker is allowed to process `INTERNAL_NOOP` queue rows solely to validate the authorization and manifest pipeline. It does not execute Nmap, Nuclei, OWASP ZAP, shell commands, arbitrary handlers, or external network operations. Each accepted job is moved to `NEEDS_REVIEW` after its manifest is prepared. The manifest explicitly records `tool_execution_enabled=false`, `external_network_access=false`, empty `allowed_tools`, empty `allowed_destinations`, and `sandbox_required_before_execution=true`.

Actual tool execution remains disabled until Gate 5.4 has completed the sandbox and network-egress enforcement implementation and verification.

**Important network-boundary clarification:** the current Compose worker joins the default Compose bridge network so it can reach PostgreSQL. The Gate 5.3 manifest's `external_network_access=false` is a policy/manifest value, not an OS- or network-layer egress control. The worker code path does not initiate external requests, but the container is not yet proven or configured as network-isolated. Do not treat this as an enforced egress deny. Gate 5.4 must implement and test destination-restricted egress, DNS pinning, and sandbox network boundaries before any tool execution is enabled.

## New persistence model

- `worker_registrations`: worker ID, SHA-256 token digest, allowed internal job types, status, and last-seen timestamp. Authorization reads take a row lock so revocation or token rotation is serialized with claims, recovery, and manifest preparation. The token itself is never stored.
- `jobs.lease_generation`: monotonically increasing fencing generation.
- `jobs.lease_token`: unguessable per-claim lease token.
- `execution_manifests`: append-only manifest record bound to the job attempt, assessment, and immutable approved scope snapshot.

PostgreSQL protects `execution_manifests` with an immutable trigger. The dedicated `cf_worker` database login receives only the tables and columns needed to claim jobs, update lease-related job state, append job/audit/policy/outbox events, read the approved assessment/scope snapshot, and append/read manifests. It cannot create objects, administer roles, update/delete manifests, or mutate audit/policy/job-event history.

## Claim and prepare flow

1. Authenticate worker ID and token against the active registration (constant-time hash comparison).
2. Re-authenticate and lock the current worker registration, then recover only expired jobs in its current allowlist. A stale worker's lease token is cleared; the next successful claim advances the fencing generation. Jobs move to `RETRY_WAIT` or `FAILED` according to the attempt bound.
3. Claim one eligible `QUEUED`/`RETRY_WAIT` internal job under a database row lock (`SKIP LOCKED` on PostgreSQL).
4. Record the PDP decision for `job.claim`.
5. Increment attempt and lease generation, assign a random lease token, and set lease expiry.
6. Re-read job, assessment, scope, and snapshot; verify current status, matching snapshot IDs, and canonical SHA-256 snapshot integrity.
7. Build canonical JSON manifest and store its SHA-256 digest.
8. Verify that the worker still owns the unexpired lease and current fencing generation before finalizing. The worker registration row is locked during each authorization-sensitive transaction so concurrent revocation or token rotation cannot race the operation.
9. Move the job to `NEEDS_REVIEW`, clear lease credentials, and append `JobEvent`, `OutboxEvent`, and audit record.

A stale worker cannot complete preparation after its lease expires or is superseded because finalization checks the worker ID, lease UUID, lease generation, job state, and lease expiry under row lock. Registration revocation and token rotation are serialized against the same authorization-sensitive operations.

## New runtime interface

- Worker container (optional Compose profile `worker`).
- `python -m app.worker.main --once` prepares one queued internal manifest and exits.
- `python -m app.worker.main` runs the supervisor polling loop.
- `GET /api/v1/assessments/{assessment_id}/manifests` returns manifest metadata and server-side hash-integrity status to a user allowed to read that assessment.
- `scripts/verify-gate53.ps1` verifies that a job is `NEEDS_REVIEW`, its manifest hash is valid, it references the approved snapshot, and tool/network execution remain disabled.

## Environment additions

- `DB_WORKER_PASSWORD`: random 64-character hex DB password for the dedicated `cf_worker` login.
- `CYBERFUSION_WORKER_ID`: registered worker identifier.
- `CYBERFUSION_WORKER_TOKEN`: random worker authentication token (stored hashed in PostgreSQL).

The PowerShell installer validates the worker process exit code and parses its JSON result. It fails unless the worker returns `NEEDS_REVIEW`, a valid manifest hash, a manifest ID, and `execution_enabled=false`; a zero exit code with `NO_WORK` is not accepted as a successful deployment check.

`WORKER_DATABASE_URL` is assembled inside Compose and is not stored with a plaintext password in the source package.

## Verification performed in CI

- Python compilation: PASS.
- Unit suite and SQLite migration lifecycle: 58 passed, 1 PostgreSQL-only test skipped in the SQLite job; total coverage 80.40%.
- PostgreSQL 17 runtime qualification: PASS, including dedicated cf_worker grants, least-privilege checks, immutable audit/policy triggers, and two-connection SKIP LOCKED contention.
- PostgreSQL worker integration: PASS. Two independent worker sessions contend for one job; exactly one claims it, then the winner completes manifest preparation through the cf_worker database login. The test verifies the manifest hash, NEEDS_REVIEW state, append-only audit event, and transactional outbox event.
- PostgreSQL Alembic schema drift check: PASS (No new upgrade operations detected).
- The SQLite job skips the PostgreSQL-only integration test because it has no PostgreSQL connection URLs; the separate PostgreSQL CI job runs that test explicitly.
- Docker Compose worker runtime qualification: PASS. CI starts PostgreSQL, applies migrations and grants, starts the API, creates an independently approved `INTERNAL_NOOP` assessment through the API, starts the long-running Compose worker, confirms its database session is `cf_worker`, and verifies the persisted `NEEDS_REVIEW` job, manifest SHA-256, append-only audit record, and transactional outbox record. The worker container remains running after processing.
- Windows PowerShell qualification: PASS on `windows-latest` for native PowerShell parsing and installer wiring (configured API port and both verification scripts). This is not a full Docker Desktop installation on the user's target Windows machine; that environment-specific deployment check remains outstanding.
