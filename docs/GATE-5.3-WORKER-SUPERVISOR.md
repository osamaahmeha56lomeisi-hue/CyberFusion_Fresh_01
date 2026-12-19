# Gate 5.3 — Worker Supervisor and Execution Manifest

## Scope and safety boundary

Gate 5.3 adds an authenticated worker identity, least-privilege PostgreSQL login, fenced job leases, queue claiming with PostgreSQL `FOR UPDATE SKIP LOCKED`, expired-lease recovery, and immutable execution manifests.

**This gate is preparation-only.** The registered worker is allowed to process `INTERNAL_NOOP` queue rows solely to validate the authorization and manifest pipeline. It does not execute Nmap, Nuclei, OWASP ZAP, shell commands, arbitrary handlers, or external network operations. Each accepted job is moved to `NEEDS_REVIEW` after its manifest is prepared. The manifest explicitly records `tool_execution_enabled=false`, `external_network_access=false`, empty `allowed_tools`, empty `allowed_destinations`, and `sandbox_required_before_execution=true`.

Actual tool execution remains disabled until Gate 5.4 has completed the sandbox and network-egress enforcement implementation and verification.

## New persistence model

- `worker_registrations`: worker ID, SHA-256 token digest, allowed internal job types, status, and last-seen timestamp. The token itself is never stored.
- `jobs.lease_generation`: monotonically increasing fencing generation.
- `jobs.lease_token`: unguessable per-claim lease token.
- `execution_manifests`: append-only manifest record bound to the job attempt, assessment, and immutable approved scope snapshot.

PostgreSQL protects `execution_manifests` with an immutable trigger. The dedicated `cf_worker` database login receives only the tables and columns needed to claim jobs, update lease-related job state, append job/audit/policy/outbox events, read the approved assessment/scope snapshot, and append/read manifests. It cannot create objects, administer roles, update/delete manifests, or mutate audit/policy/job-event history.

## Claim and prepare flow

1. Authenticate worker ID and token against the active registration (constant-time hash comparison).
2. Recover expired leases. A stale worker's lease token is cleared and fencing generation remains incremented; jobs are moved to `RETRY_WAIT` or `FAILED` according to the attempt bound.
3. Claim one eligible `QUEUED`/`RETRY_WAIT` internal job under a database row lock (`SKIP LOCKED` on PostgreSQL).
4. Record the PDP decision for `job.claim`.
5. Increment attempt and lease generation, assign a random lease token, and set lease expiry.
6. Re-read job, assessment, scope, and snapshot; verify current status, matching snapshot IDs, and canonical SHA-256 snapshot integrity.
7. Build canonical JSON manifest and store its SHA-256 digest.
8. Verify that the worker still owns the unexpired lease and current fencing generation before finalizing.
9. Move the job to `NEEDS_REVIEW`, clear lease credentials, and append `JobEvent`, `OutboxEvent`, and audit record.

A stale worker cannot complete the preparation after its lease expires or is superseded because the finalization step checks the worker ID, lease UUID, lease generation, job state, and lease expiry under row lock.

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

`WORKER_DATABASE_URL` is assembled inside Compose and is not stored with a plaintext password in the source package.

## Verification performed in the source build

- Python compilation: PASS.
- Automated tests: 56 passed.
- App coverage: at least 80%.
- SQLite Alembic upgrade through revision `0003_worker_manifests`: PASS.
- Alembic schema drift check after upgrade: no new operations detected.
- Worker tests cover token rejection, claim and manifest preparation, hash integrity, duplicate prevention, unsupported-handler quarantine, snapshot mismatch quarantine, and expired-lease recovery.
- PostgreSQL 17 runtime, real `cf_worker` grants, concurrent `SKIP LOCKED` behavior, Docker worker-container operation, and Windows PowerShell installation remain to be verified on the user's Docker Desktop environment. They are not represented as tested here.
