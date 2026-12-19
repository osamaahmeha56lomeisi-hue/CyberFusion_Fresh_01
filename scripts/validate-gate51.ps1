$ErrorActionPreference = 'Stop'

function Invoke-Docker {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$DockerArgs)
    & docker @DockerArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Docker command failed (exit $LASTEXITCODE): docker $($DockerArgs -join ' ')"
    }
}

Write-Host 'CyberFusion Gate 5.1.2 — PostgreSQL runtime verification' -ForegroundColor Cyan

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker CLI was not found. Install/start Docker Desktop, then reopen PowerShell.'
}
Invoke-Docker info | Out-Null
Invoke-Docker compose version | Out-Null

if (-not (Test-Path '.env')) {
    Copy-Item '.env.example' '.env'
    throw 'Created .env from .env.example. Generate three different 64-character hex secrets, update .env, then rerun this script.'
}

$envText = Get-Content '.env' -Raw
$secretValues = @()
foreach ($key in @('POSTGRES_BOOTSTRAP_PASSWORD', 'DB_MIGRATOR_PASSWORD', 'DB_APP_PASSWORD')) {
    $match = [regex]::Match($envText, "(?m)^$key=([0-9a-fA-F]{64})\s*$")
    if (-not $match.Success) { throw "$key must be a 64-character hexadecimal secret in .env." }
    $secretValues += $match.Groups[1].Value
}
if (@($secretValues | Select-Object -Unique).Count -ne 3) {
    throw 'The bootstrap, migrator, and app passwords must be three different secrets.'
}

Write-Host '[1/7] Validating Compose configuration...'
Invoke-Docker compose config --quiet

Write-Host '[2/7] Building and starting PostgreSQL, migration, and API services...'
Invoke-Docker compose up -d --build db migrate api

Write-Host '[3/7] Waiting for API readiness...'
$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    try {
        $response = Invoke-RestMethod -Uri 'http://127.0.0.1:18080/health/ready' -TimeoutSec 3
        if ($response.status -eq 'ready' -and $response.database -eq 'available') {
            $ready = $true
            break
        }
    } catch { Start-Sleep -Seconds 2 }
}
if (-not $ready) {
    Invoke-Docker compose ps
    Invoke-Docker compose logs --tail 100 db migrate api
    throw 'API readiness check failed. Review the logs above and send them for diagnosis.'
}

Write-Host '[4/7] Running Alembic schema drift check with the migration role...'
Invoke-Docker compose run --rm migrate alembic check

Write-Host '[5/7] RBAC is seeded by the migration service with the migration role.'
Write-Host '[6/7] Showing service status...'
Invoke-Docker compose ps

Write-Host '[7/7] PostgreSQL verification completed.' -ForegroundColor Green
Write-Host 'Create the first administrator manually with:'
Write-Host '  docker compose exec api python -m app.cli create-admin'
Write-Host 'Do not share passwords, cookies, tokens, or the .env file.' -ForegroundColor Yellow
