# Project Baseline — Fresh Isolated Runtime

- Product identity remains: CyberFusion.
- Source baseline: CyberFusion Fresh_01 with incremental releases through Gate 5.3.
- This package isolates Compose naming, database name, host ports and named volume.
- It intentionally does not delete or modify any previous CyberFusion project folder or Docker volume.
- The `cf_bootstrap`, `cf_migrator`, and `cf_app` database roles are retained because the application expects these least-privilege identities. Their credentials are newly generated for the new, isolated PostgreSQL cluster.
- PostgreSQL still listens on port 5432 inside its container. Host port mapping is 55432 by default.
- API listens on 8000 inside its container. Host port mapping is 18080 by default.
- Tools remain disabled until worker isolation and network egress controls are implemented and tested.


## Current engineering baseline — Gate 5.2.2

- Gate 5.2.1 Scope/PDP/Audit runtime checks have been reported successful by the user: login/session, active scope, two-person scope approval, audit event presence, SHA-256 field shape, and actor identity mapping.
- Gate 5.2.2 source now implements assessment lifecycle and persistent internal job enqueue.
- Assessment API is bound to ACTIVE scope and a locally re-hashed approved ScopeSnapshot.
- Only `INTERNAL_NOOP` may be enqueued. There is no worker execution or security-tool invocation in this gate.
- Schema reuses existing `assessments`, `assessment_configs`, `jobs`, `job_events`, and `outbox_events` tables from the Gate 5.1 foundation; no new database migration is required for Gate 5.2.2. RBAC permission rows are added by the existing migration seeding step.


## Current engineering baseline — Gate 5.3

- Gate 5.2.2 runtime verification was reported PASS by the user: PostgreSQL 17.12 healthy, migration `Exited (0)`, API ready, assessment lifecycle, independent assessment approval, persistent internal job, and idempotency replay.
- Gate 5.3 source adds `worker_registrations`, fenced leases (`lease_generation` + `lease_token`), `execution_manifests`, a dedicated `cf_worker` login, worker supervisor, and manifest read API. Worker recovery is restricted to job types permitted by the active worker registration; worker heartbeat updates are limited to `last_seen_at` and `updated_at`.
- The worker is preparation-only and accepts only `INTERNAL_NOOP`. It verifies the approved snapshot and prepares an immutable manifest; the resulting job is `NEEDS_REVIEW`. No tools or external network operations execute in Gate 5.3.
- Gate 5.4 remains required before any security-tool execution: isolated tool sandbox, constrained network egress, bounded runtime/resources, and hardened execution authorization.
- Source tests: 56 passed; total app coverage 80.39%. SQLite Alembic upgrade and schema drift check passed. Docker/PostgreSQL 17 worker runtime was not available in the source-build environment and remains to be confirmed on the user's Windows Docker Desktop environment.
