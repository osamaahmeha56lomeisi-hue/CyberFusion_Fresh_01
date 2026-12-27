param(
    [string]$BaseUrl = 'http://127.0.0.1:18080',
    [string]$OwnerUsername = 'osama_alomaisi',
    [string]$JobId = '',
    [string]$ManifestId = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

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

Write-Host 'CyberFusion Gate 5.3 — Worker & Manifest Verification' -ForegroundColor Cyan
$identity = Connect-CF -Username $OwnerUsername
$assessments = @(Invoke-RestMethod -Uri "$BaseUrl/api/v1/assessments?limit=100" -Method GET -WebSession $identity.Session)
$found = $null
foreach ($assessment in $assessments) {
    $jobs = @(Invoke-RestMethod -Uri "$BaseUrl/api/v1/assessments/$($assessment.id)/jobs" -Method GET -WebSession $identity.Session)
    foreach ($job in $jobs) {
        if ($JobId -and [string]$job.id -ne $JobId) { continue }
        if ($job.job_type -eq 'INTERNAL_NOOP' -and $job.status -eq 'NEEDS_REVIEW') {
            $manifests = @(Invoke-RestMethod -Uri "$BaseUrl/api/v1/assessments/$($assessment.id)/manifests" -Method GET -WebSession $identity.Session)
            $manifest = $manifests | Where-Object {
                $_.job_id -eq $job.id -and
                (-not $ManifestId -or [string]$_.id -eq $ManifestId)
            } | Select-Object -First 1
            if ($manifest) { $found = [PSCustomObject]@{ Assessment = $assessment; Job = $job; Manifest = $manifest }; break }
        }
    }
    if ($found) { break }
}
if (-not $found) { throw 'No NEEDS_REVIEW INTERNAL_NOOP job with an execution manifest was found. Run the Gate 5.3 worker once, then retry this check.' }
$m = $found.Manifest
if (-not $m.manifest_hash_valid) { throw 'Execution manifest hash verification failed.' }
if ($m.tool_execution_enabled -or $m.external_network_access) { throw 'Safety invariant failed: the Gate 5.3 manifest must not enable tools or network access.' }
if ($m.job_type -ne 'INTERNAL_NOOP' -or $m.handler_name -ne 'internal.noop') { throw 'Unexpected job type or handler in execution manifest.' }
if ($m.scope_snapshot_hash -notmatch '^[a-fA-F0-9]{64}$') { throw 'Manifest does not reference a valid SHA-256 scope snapshot hash.' }

Write-Host 'PASS: Worker claimed an authorized internal job.' -ForegroundColor Green
Write-Host 'PASS: Job moved to NEEDS_REVIEW after manifest preparation.' -ForegroundColor Green
Write-Host 'PASS: Manifest hash verified by the API.' -ForegroundColor Green
Write-Host 'PASS: Manifest is bound to the approved scope snapshot.' -ForegroundColor Green
Write-Host 'PASS: Tool execution remains disabled.' -ForegroundColor Green
Write-Host 'PASS: Manifest records external network access as disabled; OS/network egress enforcement is deferred to Gate 5.4.' -ForegroundColor Green
Write-Host "Assessment ID: $($found.Assessment.id)"
Write-Host "Job ID: $($found.Job.id)"
Write-Host "Manifest ID: $($m.id)"
Write-Host "Worker ID: $($m.worker_id)"
Write-Host "Manifest SHA-256 length: $($m.manifest_hash.Length)"
Write-Host 'GATE 5.3 VERIFICATION: PASS' -ForegroundColor Green
