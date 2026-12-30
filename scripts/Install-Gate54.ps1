$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)

function Invoke-Docker {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$DockerArgs)
    & docker @DockerArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Docker command failed: docker $($DockerArgs -join ' ')"
    }
}

if (-not (Test-Path -LiteralPath '.env')) {
    throw 'The existing .env file was not found. Gate 5.4 must reuse the configured workspace.'
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker CLI was not found.'
}
Invoke-Docker info | Out-Null

Write-Host 'CyberFusion Gate 5.4 — Worker isolation deployment' -ForegroundColor Cyan
Write-Host 'This procedure preserves the existing PostgreSQL named volume and does not run security tools.' -ForegroundColor Yellow

Write-Host '[1/6] Validate the Compose model...' -ForegroundColor Cyan
Invoke-Docker compose config --quiet

Write-Host '[2/6] Stop the previous worker before changing its network...' -ForegroundColor Cyan
Invoke-Docker compose --profile worker stop worker

Write-Host '[3/6] Recreate only PostgreSQL so it joins the dedicated worker network...' -ForegroundColor Cyan
Write-Host 'The database container will restart; its named volume is not removed.' -ForegroundColor Yellow
Invoke-Docker compose up -d --force-recreate db

$dbReady = $false
for ($i = 0; $i -lt 60; $i++) {
    $dbId = [string](docker compose ps -q db | Select-Object -First 1)
    if ($dbId) {
        $dbState = [string](docker inspect --format '{{.State.Health.Status}}' $dbId)
        if ($LASTEXITCODE -eq 0 -and $dbState.Trim() -eq 'healthy') {
            $dbReady = $true
            break
        }
    }
    Start-Sleep -Seconds 2
}
if (-not $dbReady) {
    docker compose logs --no-color --tail=100 db
    throw 'PostgreSQL did not become healthy. Worker was not started.'
}

Write-Host '[4/6] Recreate the worker with the isolated network and runtime restrictions...' -ForegroundColor Cyan
Invoke-Docker compose --profile worker up -d --no-deps --force-recreate worker

$workerId = [string](docker compose --profile worker ps -q worker | Select-Object -First 1)
if (-not $workerId) { throw 'Worker container could not be located.' }
$inspectText = [string](docker inspect $workerId)
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the worker container.' }
$worker = @($inspectText | ConvertFrom-Json)[0]
$projectName = if ($env:COMPOSE_PROJECT_NAME) { $env:COMPOSE_PROJECT_NAME } else { 'cyberfusion_fresh01' }
$isolatedNetwork = "${projectName}_worker_isolated"
$attachedNetworks = @($worker.NetworkSettings.Networks.PSObject.Properties.Name)
if ($attachedNetworks.Count -ne 1 -or $attachedNetworks[0] -ne $isolatedNetwork) {
    throw "Worker must be attached only to '$isolatedNetwork'. Found: $($attachedNetworks -join ', ')"
}

$networkText = [string](docker network inspect $isolatedNetwork)
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the worker isolation network.' }
$network = @($networkText | ConvertFrom-Json)[0]
if ($network.Internal -ne $true) { throw 'Worker network is not marked Internal.' }

$hostConfig = $worker.HostConfig
if ($hostConfig.ReadonlyRootfs -ne $true) { throw 'Worker root filesystem is not read-only.' }
if (@($hostConfig.CapDrop) -notcontains 'ALL') { throw 'Worker capabilities were not all dropped.' }
if (@($hostConfig.SecurityOpt) -notcontains 'no-new-privileges:true') {
    throw 'Worker no-new-privileges security option is missing.'
}
if ($hostConfig.PidsLimit -ne 128) { throw 'Worker PID limit is not 128.' }
if ($hostConfig.Memory -ne 536870912) { throw 'Worker memory limit is not 512 MiB.' }
if ($hostConfig.NanoCpus -ne 1000000000) { throw 'Worker CPU limit is not 1.0 CPU.' }

Write-Host '[5/6] Verify database reachability and deny direct public TCP egress...' -ForegroundColor Cyan
$probe = @'
import socket
socket.create_connection(("db", 5432), timeout=3).close()
print("PASS_DB_CONNECTIVITY")
forbidden = []
for host in ("1.1.1.1", "9.9.9.9"):
    try:
        socket.create_connection((host, 443), timeout=3).close()
        forbidden.append(host)
    except OSError:
        pass
if forbidden:
    raise SystemExit("External TCP egress unexpectedly succeeded: " + ",".join(forbidden))
print("PASS_EXTERNAL_EGRESS_BLOCKED")
try:
    socket.getaddrinfo("example.com", 443)
except socket.gaierror:
    print("PASS_PUBLIC_DNS_BLOCKED")
else:
    raise SystemExit("Public DNS resolution unexpectedly succeeded")
'@
Invoke-Docker compose --profile worker exec -T worker python -c $probe

Write-Host '[6/6] Verify the worker remains running in preparation-only mode...' -ForegroundColor Cyan
$workerState = [string](docker inspect --format '{{.State.Status}}' $workerId)
if ($LASTEXITCODE -ne 0 -or $workerState.Trim() -ne 'running') {
    throw 'Worker is not running.'
}
$logs = [string](docker compose --profile worker logs --no-color --tail=80 worker)
if ($LASTEXITCODE -ne 0 -or $logs -notmatch 'Worker supervisor started; preparation-only mode') {
    throw 'Worker preparation-only startup banner was not found.'
}

docker compose ps -a
Write-Host 'PASS: Worker is attached only to the internal Docker network.' -ForegroundColor Green
Write-Host 'PASS: Worker can reach PostgreSQL but public TCP egress probes are blocked.' -ForegroundColor Green
Write-Host 'PASS: Read-only rootfs, dropped capabilities, no-new-privileges, and resource limits verified.' -ForegroundColor Green
Write-Host 'GATE 5.4 ISOLATION DEPLOYMENT: PASS' -ForegroundColor Green
Write-Host 'No Nmap, Nuclei, ZAP, or other security tool was executed.' -ForegroundColor Green
