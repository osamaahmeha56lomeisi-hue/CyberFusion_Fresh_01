$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function New-HexSecret {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 32
        $rng.GetBytes($bytes)
        return ([BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant())
    }
    finally {
        $rng.Dispose()
    }
}

function Assert-PortAvailable {
    param([int]$Port, [string]$Name)
    $listeners = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
    if ($listeners.Count -gt 0) {
        $owners = $listeners | Select-Object -ExpandProperty OwningProcess -Unique
        throw "Port $Port ($Name) is already listening. Stop the conflicting service or choose a different host port in .env before continuing."
    }
}

Set-Location -LiteralPath $PSScriptRoot
Write-Host 'CyberFusion Fresh Environment — isolated bootstrap' -ForegroundColor Cyan

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker CLI not found. Start/install Docker Desktop, reopen PowerShell, then rerun this script.'
}
docker info | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Docker Engine is not ready. Wait until Docker Desktop shows Engine running.' }
docker compose version | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Docker Compose is unavailable.' }

if (-not (Test-Path -LiteralPath '.env')) {
    $bootstrap = New-HexSecret
    $migrator = New-HexSecret
    $app = New-HexSecret
    $worker = New-HexSecret
    $workerToken = New-HexSecret
    while ($migrator -eq $bootstrap) { $migrator = New-HexSecret }
    while ($app -eq $bootstrap -or $app -eq $migrator) { $app = New-HexSecret }
    while ($worker -eq $bootstrap -or $worker -eq $migrator -or $worker -eq $app) { $worker = New-HexSecret }
    while ($workerToken -eq $bootstrap -or $workerToken -eq $migrator -or $workerToken -eq $app -or $workerToken -eq $worker) { $workerToken = New-HexSecret }
    $envContent = @"
COMPOSE_PROJECT_NAME=cyberfusion_fresh01
POSTGRES_DB_NAME=cyberfusion_fresh01
POSTGRES_HOST_PORT=55432
API_HOST_PORT=18080
APP_ENV=development
APP_NAME=CyberFusion
POSTGRES_BOOTSTRAP_PASSWORD=$bootstrap
DB_MIGRATOR_PASSWORD=$migrator
DB_APP_PASSWORD=$app
DB_WORKER_PASSWORD=$worker
CYBERFUSION_WORKER_ID=cyberfusion-worker-01
CYBERFUSION_WORKER_TOKEN=$workerToken
DATABASE_URL=postgresql+psycopg://cf_app:$app@127.0.0.1:55432/cyberfusion_fresh01
MIGRATION_DATABASE_URL=postgresql+psycopg://cf_migrator:$migrator@127.0.0.1:55432/cyberfusion_fresh01
SESSION_COOKIE_NAME=cf_session
SESSION_COOKIE_SECURE=false
SESSION_COOKIE_SAMESITE=lax
SESSION_TTL_MINUTES=30
CSRF_HEADER_NAME=X-CSRF-Token
LOG_LEVEL=INFO
"@
    Set-Content -LiteralPath '.env' -Value $envContent -Encoding ASCII
    Write-Host 'Created a new local .env with five independent random secrets. Secret values were not displayed.' -ForegroundColor Green
}
else {
    Write-Host 'Using the existing .env in this new project folder.' -ForegroundColor Yellow
    $existingEnv = Get-Content -LiteralPath '.env' -Raw
    if ($existingEnv -notmatch '(?m)^DB_WORKER_PASSWORD=') {
        Add-Content -LiteralPath '.env' -Value "DB_WORKER_PASSWORD=$(New-HexSecret)" -Encoding ASCII
    }
    if ($existingEnv -notmatch '(?m)^CYBERFUSION_WORKER_TOKEN=') {
        Add-Content -LiteralPath '.env' -Value "CYBERFUSION_WORKER_TOKEN=$(New-HexSecret)" -Encoding ASCII
    }
    if ($existingEnv -notmatch '(?m)^CYBERFUSION_WORKER_ID=') {
        Add-Content -LiteralPath '.env' -Value 'CYBERFUSION_WORKER_ID=cyberfusion-worker-01' -Encoding ASCII
    }
}

# Validate secret shape without printing or exposing any secret values.
$envText = Get-Content -LiteralPath '.env' -Raw
$secretValues = @()
foreach ($key in @('POSTGRES_BOOTSTRAP_PASSWORD', 'DB_MIGRATOR_PASSWORD', 'DB_APP_PASSWORD', 'DB_WORKER_PASSWORD')) {
    $secretMatch = [regex]::Match($envText, "(?m)^$key=([0-9a-fA-F]{64})\s*$")
    if (-not $secretMatch.Success) { throw "$key must be a 64-character hexadecimal value in .env." }
    $secretValues += $secretMatch.Groups[1].Value
}
if (@($secretValues | Select-Object -Unique).Count -ne 4) {
    throw 'The bootstrap, migrator, app, and worker database passwords must be four different secrets.'
}
$workerTokenMatch = [regex]::Match($envText, '(?m)^CYBERFUSION_WORKER_TOKEN=([0-9a-fA-F]{64})\s*$')
if (-not $workerTokenMatch.Success) { throw 'CYBERFUSION_WORKER_TOKEN must be a 64-character hexadecimal value in .env.' }

# Read only the non-secret port values from .env.
$pgMatch = [regex]::Match($envText, '(?m)^POSTGRES_HOST_PORT=(\d+)\s*$')
$apiMatch = [regex]::Match($envText, '(?m)^API_HOST_PORT=(\d+)\s*$')
if (-not $pgMatch.Success -or -not $apiMatch.Success) { throw 'POSTGRES_HOST_PORT and API_HOST_PORT must be set in .env.' }
$pgPort = [int]$pgMatch.Groups[1].Value
$apiPort = [int]$apiMatch.Groups[1].Value
if ($pgPort -lt 1024 -or $pgPort -gt 65535 -or $apiPort -lt 1024 -or $apiPort -gt 65535) {
    throw 'Choose host ports between 1024 and 65535.'
}
if ($pgPort -eq $apiPort) { throw 'PostgreSQL and API host ports must be different.' }
Assert-PortAvailable -Port $pgPort -Name 'PostgreSQL'
Assert-PortAvailable -Port $apiPort -Name 'API'

Write-Host '[1/5] Validate Compose configuration...' -ForegroundColor Cyan
docker compose config --quiet
if ($LASTEXITCODE -ne 0) { throw 'docker compose config failed. Review .env and docker-compose.yml.' }

Write-Host '[2/5] Build and start the isolated database, migration, and API services...' -ForegroundColor Cyan
docker compose up -d --build db migrate api
if ($LASTEXITCODE -ne 0) {
    docker compose ps -a
    docker compose logs --no-color --tail=120 db migrate api
    throw 'Compose startup failed. Review the service logs above.'
}

Write-Host '[3/5] Wait for API readiness...' -ForegroundColor Cyan
$ready = $false
$healthUrl = "http://127.0.0.1:$apiPort/health/ready"
for ($i = 0; $i -lt 90; $i++) {
    try {
        $response = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 3
        if ($response.status -eq 'ready' -and $response.database -eq 'available') {
            $ready = $true
            break
        }
    }
    catch { Start-Sleep -Seconds 2 }
}
if (-not $ready) {
    docker compose ps -a
    docker compose logs --no-color --tail=200 db migrate api
    throw 'API readiness did not become healthy. Do not delete the volume; collect the log output for diagnosis.'
}

Write-Host '[4/5] Check Alembic schema drift...' -ForegroundColor Cyan
docker compose run --rm migrate alembic check
if ($LASTEXITCODE -ne 0) {
    docker compose logs --no-color --tail=160 db migrate api
    throw 'Alembic schema check failed.'
}

Write-Host '[5/5] Final container status...' -ForegroundColor Cyan
docker compose ps -a
Write-Host "SUCCESS: API is ready at $healthUrl" -ForegroundColor Green
Write-Host "API docs: http://127.0.0.1:$apiPort/docs" -ForegroundColor Green
Write-Host 'Next: create the administrator with: docker compose exec api python -m app.cli create-admin' -ForegroundColor Cyan
Write-Host 'Keep .env private. Do not run docker compose down -v unless you intentionally want to erase this new database.' -ForegroundColor Yellow
