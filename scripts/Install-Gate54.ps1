$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)

function Invoke-Docker {
    # Use PowerShell's automatic $args collection instead of parameter binding.
    # This reliably accepts native CLI argument lists such as: compose up -d db.
    $DockerArgs = @($args)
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

Write-Host '[1/7] Validate the Compose model and resolve the actual isolated network name...' -ForegroundColor Cyan
Invoke-Docker compose config --quiet
$configText = [string](docker compose config --format json)
if ($LASTEXITCODE -ne 0) { throw 'Could not resolve the rendered Docker Compose model.' }
$composeModel = $configText | ConvertFrom-Json
$isolatedNetwork = [string]$composeModel.networks.worker_isolated.name
if ([string]::IsNullOrWhiteSpace($isolatedNetwork)) {
    throw 'The rendered Compose model does not expose the worker_isolated network name.'
}

Write-Host '[2/7] Confirm the existing migration service completed successfully...' -ForegroundColor Cyan
# Do not use $LASTEXITCODE after a PowerShell pipeline: the pipeline can leave
# a stale/-1 native exit code even when Compose returned a valid container ID.
$migrateOutput = @(docker compose ps -a -q migrate 2>&1)
$migrateId = [string]($migrateOutput | Where-Object { "$_".Trim() } | Select-Object -First 1)
$migrateId = $migrateId.Trim()
if ([string]::IsNullOrWhiteSpace($migrateId)) {
    throw "The migration container lookup returned no ID. Compose output: $($migrateOutput -join ' ')"
}
$migrateInspectOutput = @(docker inspect $migrateId 2>&1)
$migrateText = [string]($migrateInspectOutput -join [Environment]::NewLine)
try {
    $migrateContainer = @($migrateText | ConvertFrom-Json -ErrorAction Stop)[0]
}
catch {
    throw "Could not parse migration container inspection for ID '$migrateId'. Docker output: $migrateText"
}
if ($migrateContainer.Config.Labels.'com.docker.compose.project' -ne $composeModel.name -or
    $migrateContainer.Config.Labels.'com.docker.compose.service' -ne 'migrate') {
    throw 'The inspected container is not the migration service for the active Compose project.'
}
if ($migrateContainer.State.Status -ne 'exited' -or $migrateContainer.State.ExitCode -ne 0) {
    throw "Migration service must be exited with code 0. Found status '$($migrateContainer.State.Status)' and exit code '$($migrateContainer.State.ExitCode)'."
}
Write-Host 'PASS: Existing migration service exited successfully (0).' -ForegroundColor Green

Write-Host '[3/7] Ensure the previous worker is stopped before changing its network...' -ForegroundColor Cyan
# Compose v5.0.2 may hang on "compose stop" after the container has already
# exited. Inspect the exact service container and skip the stop when it is not
# running; use the Docker Engine directly only when a stop is actually needed.
$workerLookup = @(docker compose --profile worker ps -a -q worker 2>&1)
$previousWorkerId = [string]($workerLookup | Where-Object { "$_".Trim() } | Select-Object -First 1)
if ([string]::IsNullOrWhiteSpace($previousWorkerId)) {
    Write-Host 'No existing worker container found; continuing to controlled deployment.' -ForegroundColor Yellow
}
else {
    $previousWorkerId = $previousWorkerId.Trim()
    $previousWorkerInspect = @(docker inspect $previousWorkerId 2>&1)
    $previousWorkerText = [string]($previousWorkerInspect -join [Environment]::NewLine)
    try {
        $previousWorker = @($previousWorkerText | ConvertFrom-Json -ErrorAction Stop)[0]
    }
    catch {
        throw "Could not inspect the existing worker '$previousWorkerId'. Docker output: $previousWorkerText"
    }
    if ($previousWorker.State.Status -eq 'running') {
        & docker stop --time 10 $previousWorkerId
        if ($LASTEXITCODE -ne 0) {
            throw "Docker Engine could not stop the existing worker '$previousWorkerId'."
        }
        Write-Host 'PASS: Existing worker stopped through Docker Engine.' -ForegroundColor Green
    }
    else {
        Write-Host "PASS: Existing worker is already '$($previousWorker.State.Status)'; no stop command is needed." -ForegroundColor Green
    }
}

Write-Host '[4/7] Recreate only PostgreSQL so it joins the dedicated worker network...' -ForegroundColor Cyan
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

Write-Host '[5/7] Recreate the worker with the isolated network and runtime restrictions...' -ForegroundColor Cyan
Invoke-Docker compose --ansi never --progress plain --profile worker up -d --no-deps --force-recreate worker

$workerId = [string](docker compose --profile worker ps -q worker | Select-Object -First 1)
if (-not $workerId) { throw 'Worker container could not be located.' }
$inspectText = [string](docker inspect $workerId)
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the worker container.' }
$worker = @($inspectText | ConvertFrom-Json)[0]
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

Write-Host '[6/7] Verify database reachability and deny direct public TCP egress...' -ForegroundColor Cyan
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
$probeEncoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($probe))
# Pass only an ASCII base64 payload through the Windows native-argument boundary.
# This avoids PowerShell stripping Python string quotes from a multiline -c script.
$probeRunner = "import base64; exec(compile(base64.b64decode('$probeEncoded'), '<gate54-probe>', 'exec'))"
Invoke-Docker compose --profile worker exec -T worker python -c $probeRunner

Write-Host '[7/7] Verify the worker remains running in preparation-only mode...' -ForegroundColor Cyan
# The worker process can take a few seconds to emit its startup banner after
# Compose reports the container as running. Poll the container directly rather
# than treating an immediate, empty log read as a deployment failure.
$preparationBannerFound = $false
for ($i = 0; $i -lt 30; $i++) {
    $workerState = [string](docker inspect --format '{{.State.Status}}' $workerId)
    if ($LASTEXITCODE -ne 0 -or $workerState.Trim() -ne 'running') {
        throw "Worker stopped before preparation-only verification. Current state: '$($workerState.Trim())'."
    }
    $logs = [string](docker logs --tail 80 $workerId 2>&1)
    if ($LASTEXITCODE -eq 0 -and $logs -match 'Worker supervisor started; preparation-only mode; tools and network execution disabled') {
        $preparationBannerFound = $true
        break
    }
    Start-Sleep -Seconds 2
}
if (-not $preparationBannerFound) {
    throw 'Worker remained running but the preparation-only startup banner was not observed within 60 seconds.'
}

docker compose ps -a
Write-Host 'PASS: Worker is attached only to the rendered internal Docker network.' -ForegroundColor Green
Write-Host 'PASS: Existing migrations completed successfully before worker deployment.' -ForegroundColor Green
Write-Host 'PASS: Worker can reach PostgreSQL but public TCP egress probes are blocked.' -ForegroundColor Green
Write-Host 'PASS: Read-only rootfs, dropped capabilities, no-new-privileges, and resource limits verified.' -ForegroundColor Green
Write-Host 'GATE 5.4 ISOLATION DEPLOYMENT: PASS' -ForegroundColor Green
Write-Host 'No Nmap, Nuclei, ZAP, or other security tool was executed.' -ForegroundColor Green
