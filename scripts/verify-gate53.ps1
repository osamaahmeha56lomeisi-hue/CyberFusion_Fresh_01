param(
    [string]$BaseUrl = 'http://127.0.0.1:18080',
    [string]$OwnerUsername = 'osama_alomaisi',
    [Parameter(Mandatory)][string]$AssessmentId,
    [Parameter(Mandatory)][string]$JobId,
    [Parameter(Mandatory)][string]$ManifestId
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

foreach ($entry in @(
    @{ Name = 'AssessmentId'; Value = $AssessmentId },
    @{ Name = 'JobId'; Value = $JobId },
    @{ Name = 'ManifestId'; Value = $ManifestId }
)) {
    $parsed = [guid]::Empty
    if (-not [guid]::TryParse($entry.Value, [ref]$parsed)) {
        throw "$($entry.Name) must be a valid UUID."
    }
}

function Connect-CF {
    param([string]$Username)
    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $secure = Read-Host "Password for $Username" -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        $body = @{ username = $Username; password = $plain } | ConvertTo-Json
        $login = Invoke-RestMethod -Uri "$BaseUrl/api/v1/auth/login" -Method POST `
            -ContentType 'application/json' -Body $body -WebSession $session
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        $secure.Dispose()
        Remove-Variable plain, body -ErrorAction SilentlyContinue
    }
    return [PSCustomObject]@{ Session = $session; User = $login.user }
}

Write-Host 'CyberFusion Gate 5.3 — Direct Worker & Manifest Verification' -ForegroundColor Cyan
$identity = Connect-CF -Username $OwnerUsername
$assessmentPath = [guid]::Parse($AssessmentId).ToString()
$jobPath = [guid]::Parse($JobId).ToString()
$manifestPath = [guid]::Parse($ManifestId).ToString()

$jobs = @(Invoke-RestMethod -Uri "$BaseUrl/api/v1/assessments/$assessmentPath/jobs" `
    -Method GET -WebSession $identity.Session)
$job = $jobs | Where-Object { [string]$_.id -eq $jobPath } | Select-Object -First 1
if (-not $job) { throw "Job '$jobPath' was not found under assessment '$assessmentPath'." }
if ($job.job_type -ne 'INTERNAL_NOOP' -or $job.status -ne 'NEEDS_REVIEW') {
    throw 'Job must be INTERNAL_NOOP in NEEDS_REVIEW state.'
}

$manifests = @(Invoke-RestMethod -Uri "$BaseUrl/api/v1/assessments/$assessmentPath/manifests" `
    -Method GET -WebSession $identity.Session)
$m = $manifests | Where-Object {
    [string]$_.id -eq $manifestPath -and [string]$_.job_id -eq $jobPath
} | Select-Object -First 1
if (-not $m) { throw "Manifest '$manifestPath' was not found for job '$jobPath'." }

if (-not $m.manifest_hash_valid) { throw 'Execution manifest hash verification failed.' }
if ($m.tool_execution_enabled -ne $false -or $m.external_network_access -ne $false) {
    throw 'Safety invariant failed: tools and manifest-level external network access must remain disabled.'
}
if ($m.job_type -ne 'INTERNAL_NOOP' -or $m.handler_name -ne 'internal.noop') {
    throw 'Unexpected job type or handler in execution manifest.'
}
if ([string]$m.scope_snapshot_hash -notmatch '^[a-fA-F0-9]{64}$') {
    throw 'Manifest does not reference a valid SHA-256 scope snapshot hash.'
}

Write-Host 'PASS: Explicit assessment, job, and manifest UUIDs validated.' -ForegroundColor Green
Write-Host 'PASS: Job is INTERNAL_NOOP and NEEDS_REVIEW.' -ForegroundColor Green
Write-Host 'PASS: Manifest hash verified by the API.' -ForegroundColor Green
Write-Host 'PASS: Manifest is bound to a valid scope snapshot hash.' -ForegroundColor Green
Write-Host 'PASS: Tool execution remains disabled.' -ForegroundColor Green
Write-Host 'PASS: Manifest-level external network access remains disabled; OS/network egress enforcement is deferred to Gate 5.4.' -ForegroundColor Green
Write-Host "Assessment ID: $assessmentPath"
Write-Host "Job ID: $jobPath"
Write-Host "Manifest ID: $manifestPath"
Write-Host "Worker ID: $($m.worker_id)"
Write-Host "Manifest SHA-256 length: $($m.manifest_hash.Length)"
Write-Host 'GATE 5.3 VERIFICATION: PASS' -ForegroundColor Green
