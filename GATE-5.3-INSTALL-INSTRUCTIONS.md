# CyberFusion Gate 5.3 — Install Instructions

Apply this release on the existing `CyberFusion_Fresh_01` workspace. It is an incremental source update; it does not recreate the database or remove the existing named volume.

## One-command installation (Windows PowerShell)

1. Extract the source ZIP into the existing `CyberFusion_Fresh_01` folder and replace matching source files. Do not replace or delete `.env`.
2. Open PowerShell in the project folder and run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\scripts\Install-Gate53.ps1
```

The script adds only missing worker secrets to `.env`, reads the configured `API_HOST_PORT`, recreates only the PostgreSQL container so its environment receives the worker DB password (the named volume is preserved), creates or updates the non-superuser `cf_worker` login using the bootstrap DB account, builds the services, applies the Alembic migration, configures grants/registration, and waits for API readiness. It then runs the interactive Gate 5.2.2 approval flow, starts one preparation-only worker pass, validates the structured worker result, verifies the persisted manifest through the API, and starts the long-running `worker` Compose service. It confirms that the worker container remains running and emitted its preparation-only startup banner.

Before reporting success, the installer parses the worker's structured JSON result and requires `NEEDS_REVIEW`, a valid manifest hash, a manifest ID, and `execution_enabled=false`. A worker process that exits successfully with `NO_WORK` is treated as a failed verification.

The script never runs `docker compose down -v` and never issues a database reset.

## Verify

```powershell
.\scripts\verify-gate53.ps1
```

Expected assertions include:
- worker claimed an authorized `INTERNAL_NOOP` job;
- job is held at `NEEDS_REVIEW` after manifest preparation;
- manifest hash is verified server-side;
- manifest references the approved scope snapshot;
- tool execution is disabled;
- external network access is disabled.

## Important

`NEEDS_REVIEW` means the manifest is prepared and held. It does not mean that a security scan has run or that the assessment is complete. Gate 5.4 must implement and validate the tool sandbox and network-egress restrictions before any connector can execute.

Keep `.env` private. Never send `DB_WORKER_PASSWORD`, `CYBERFUSION_WORKER_TOKEN`, session cookies, or CSRF tokens in chat. Do not delete the Docker volume.


## Gate 5.3.1 Permission Hotfix

If the earlier Gate 5.3 worker failed with `permission denied for table scope_snapshot_targets`, use this hotfix source package. It does not require deleting or recreating the PostgreSQL volume. The new Alembic revision grants `SELECT` on that immutable child table to `cf_worker`; the installer then creates a fresh internal verification job and runs the worker once.
