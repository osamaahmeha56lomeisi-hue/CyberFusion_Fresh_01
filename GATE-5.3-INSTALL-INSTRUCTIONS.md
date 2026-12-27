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

The installer runs `verify-gate53.ps1` automatically after the one-shot worker pass. To repeat the API-side check independently:

```powershell
.\scripts\verify-gate53.ps1 -BaseUrl http://127.0.0.1:18080
```

The script accepts `-BaseUrl`; use the configured `API_HOST_PORT` if it differs from `18080`. Expected assertions include:

- the exact job created by the installer is an authorized `INTERNAL_NOOP` job in `NEEDS_REVIEW`;
- the exact manifest ID returned by the worker is found through the API;
- the server verifies the manifest SHA-256 hash;
- the manifest references the approved scope snapshot and its SHA-256 hash;
- `tool_execution_enabled=false`;
- the manifest records `external_network_access=false`. This is a manifest/policy value, not OS- or network-layer egress isolation; Gate 5.4 must enforce that boundary.

The Gate 5.2.2 stage prompts for the configured owner and independent approver credentials. Enter them locally in PowerShell; do not send passwords or tokens in chat.

## Important

`NEEDS_REVIEW` means the manifest is prepared and held. It does not mean that a security scan has run or that the assessment is complete. Gate 5.4 must implement and validate the tool sandbox and network-egress restrictions before any connector can execute.

Keep `.env` private. Never send `DB_WORKER_PASSWORD`, `CYBERFUSION_WORKER_TOKEN`, session cookies, or CSRF tokens in chat. Do not delete the Docker volume.


## Gate 5.3.1 Permission Hotfix

If the earlier Gate 5.3 worker failed with `permission denied for table scope_snapshot_targets`, use this hotfix source package. It does not require deleting or recreating the PostgreSQL volume. The new Alembic revision grants `SELECT` on that immutable child table to `cf_worker`; the installer then creates a fresh internal verification job and runs the worker once.
