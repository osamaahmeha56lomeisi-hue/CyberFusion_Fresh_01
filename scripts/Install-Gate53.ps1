$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)

function New-HexSecret {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 32
        $rng.GetBytes($bytes)
        return ([BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant())
    }
    finally { $rng.Dispose() }
}

function Set-EnvValueIfMissing {
    param([string]$Key, [string]$Value)
    $raw = Get-Content -LiteralPath '.env' -Raw
    if ($raw -notmatch "(?m)^$([regex]::Escape($Key))=") {
        Add-Content -LiteralPath '.env' -Value "$Key=$Value" -Encoding ASCII
    }
}

if (-not (Test-Path -LiteralPath '.env')) {
    throw 'The existing .env file was not found. Run this script only from the configured CyberFusion_Fresh_01 workspace.'
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw 'Docker CLI was not found.' }
docker info | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Docker Engine is not running.' }

Write-Host 'CyberFusion Gate 5.3 installer — Worker Supervisor & Execution Manifest' -ForegroundColor Cyan

Set-EnvValueIfMissing -Key 'DB_WORKER_PASSWORD' -Value (New-HexSecret)
Set-EnvValueIfMissing -Key 'CYBERFUSION_WORKER_TOKEN' -Value (New-HexSecret)
Set-EnvValueIfMissing -Key 'CYBERFUSION_WORKER_ID' -Value 'cyberfusion-worker-01'

$envText = Get-Content -LiteralPath '.env' -Raw
foreach ($key in @('DB_WORKER_PASSWORD', 'CYBERFUSION_WORKER_TOKEN')) {
    $match = [regex]::Match($envText, "(?m)^$key=([0-9a-fA-F]{64})\s*$")
    if (-not $match.Success) { throw "$key must be a 64-character hexadecimal secret in .env." }
}

Write-Host '[1/7] Validate Docker Compose configuration...' -ForegroundColor Cyan
docker compose config --quiet
if ($LASTEXITCODE -ne 0) { throw 'docker compose config failed.' }

Write-Host '[2/7] Recreate only the PostgreSQL container to load the new worker DB secret. The existing named volume is preserved...' -ForegroundColor Cyan
docker compose up -d --force-recreate db
if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL container recreation failed. The named volume was not removed.' }
$dbReady = $false
for ($i = 0; $i -lt 60; $i++) {
    docker compose exec -T db sh -lc 'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"' *> $null
    if ($LASTEXITCODE -eq 0) { $dbReady = $true; break }
    Start-Sleep -Seconds 2
}
if (-not $dbReady) { throw 'PostgreSQL did not become ready after container recreation.' }

Write-Host '[3/7] Create/update the dedicated least-privilege cf_worker database role...' -ForegroundColor Cyan
$sql = @'
DO $worker_role$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cf_worker') THEN
        CREATE ROLE cf_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
    END IF;
END
$worker_role$;
ALTER ROLE cf_worker WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'worker_password';
GRANT CONNECT ON DATABASE :"db_name" TO cf_worker;
'@
$sql | docker compose exec -T db sh -lc 'psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set=worker_password="$DB_WORKER_PASSWORD" --set=db_name="$POSTGRES_DB"'
if ($LASTEXITCODE -ne 0) { throw 'Could not create the cf_worker database role. No database volume was deleted.' }

Write-Host '[4/7] Build the migration, API, and isolated worker images...' -ForegroundColor Cyan
docker compose build migrate api worker
if ($LASTEXITCODE -ne 0) { throw 'Docker image build failed.' }

Write-Host '[5/7] Apply Gate 5.3 migration, runtime grants, worker registry, and PostgreSQL verification...' -ForegroundColor Cyan
docker compose up -d --force-recreate migrate
if ($LASTEXITCODE -ne 0) { throw 'Migration service failed to start.' }
$migrateId = [string](docker compose ps -aq migrate | Select-Object -First 1)
$migrateId = $migrateId.Trim()
if (-not $migrateId) { throw 'Migration container could not be located.' }
$migrationFinished = $false
$migrationExitCode = -1
for ($i = 0; $i -lt 120; $i++) {
    $stateText = docker inspect --format '{{.State.Status}}|{{.State.ExitCode}}' $migrateId
    if ($stateText -match '^exited\|(\d+)$') {
        $migrationExitCode = [int]$Matches[1]
        $migrationFinished = $true
        break
    }
    Start-Sleep -Seconds 2
}
docker compose logs --no-color --tail=200 migrate
docker compose ps -a
if (-not $migrationFinished -or $migrationExitCode -ne 0) {
    throw 'Migration/worker-role verification did not finish with exit code 0. Review migrate logs above.'
}

Write-Host '[6/7] Recreate API on the Gate 5.3 source...' -ForegroundColor Cyan
docker compose up -d --force-recreate api
if ($LASTEXITCODE -ne 0) { throw 'API recreation failed.' }
$ready = $false
for ($i = 0; $i -lt 45; $i++) {
    try {
        $health = Invoke-RestMethod -Uri 'http://127.0.0.1:18080/health/ready' -TimeoutSec 3
        if ($health.status -eq 'ready' -and $health.database -eq 'available') { $ready = $true; break }
    }
    catch { Start-Sleep -Seconds 2 }
}
if (-not $ready) { docker compose logs --no-color --tail=120 api; throw 'API did not become ready.' }

Write-Host '[7/8] Create a fresh approved INTERNAL_NOOP job for the Gate 5.3 worker test...' -ForegroundColor Cyan
& .\scripts\verify-gate522.ps1
# Any PowerShell exception from the verifier propagates because ErrorActionPreference is Stop.

Write-Host '[8/8] Run one preparation-only worker pass...' -ForegroundColor Cyan
docker compose --profile worker run --rm --no-deps worker python -m app.worker.main --once
if ($LASTEXITCODE -ne 0) { throw 'Gate 5.3 worker run failed. Review worker output above.' }

docker compose ps -a
Write-Host 'SUCCESS: Gate 5.3.1 permission hotfix installed. The worker can prepare manifests only; no tools or network operations were executed.' -ForegroundColor Green
Write-Host 'Next verification: .\scripts\verify-gate53.ps1' -ForegroundColor Cyan
Write-Host 'Do not run docker compose down -v. The existing PostgreSQL volume was preserved.' -ForegroundColor Yellow
