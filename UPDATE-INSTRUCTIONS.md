# CyberFusion Gate 5.2.2 — Safe Source Update

This package is a source update for the existing `CyberFusion_Fresh_01` workspace.

## Safety guarantees
- The archive does not contain `.env`, Docker volumes, database files, or user passwords.
- No database reset is required.
- Gate 5.2.2 reuses the existing `assessments`, `assessment_configs`, `jobs`, `job_events`, and `outbox_events` tables.
- New RBAC permission rows are applied by the existing `migrate` service's `seed-rbac` command.
- Security tools and external scanning remain disabled. Only a queued `INTERNAL_NOOP` job can be created; no worker executes it in this gate.

## Apply on Windows PowerShell
1. Extract the ZIP directly into the existing `CyberFusion_Fresh_01` folder, choosing **Replace files** when Windows asks. The existing `.env` is not in the ZIP, so it will remain untouched.
2. Open PowerShell in that project folder and run:

```powershell
docker compose build migrate api
docker compose up -d --force-recreate migrate
docker compose logs --no-color --tail=100 migrate
docker compose up -d --force-recreate api
docker compose ps -a
Invoke-RestMethod http://127.0.0.1:18080/health/ready
```

Expected migration service result: `Exited (0)`. Expected database: `Up (healthy)`. Expected API: `Up`, and readiness returns `ready`.

3. Run the supplied end-to-end verification script:

```powershell
.\scripts\verify-gate522.ps1
```

It uses the already-active scope ID from the current Fresh_01 environment by default. It prompts for both account passwords securely. It creates a new Assessment, validates it, checks that its creator cannot approve it, approves it using the second administrator, enqueues one `INTERNAL_NOOP` job, retries with the same idempotency key, and verifies that only one job exists.

## Do not
- Do not delete the named Docker volume.
- Do not run `docker compose down -v`.
- Do not send `.env`, passwords, session cookies, CSRF tokens, or snapshot hashes in chat.
