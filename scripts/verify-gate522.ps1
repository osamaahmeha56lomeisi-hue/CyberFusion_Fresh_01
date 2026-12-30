param(
    [string]$BaseUrl = 'http://127.0.0.1:18080',
    [string]$ScopeId = '88631718-fe5e-40e6-a59f-837c3a29bb35',
    [string]$OwnerUsername = 'osama_alomaisi',
    [string]$ApproverUsername = 'yahya_ahmed'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Connect-CyberFusion {
    param([Parameter(Mandatory)][string]$Username)

    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $securePassword = Read-Host "Password for $Username" -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
    try {
        $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        $body = @{ username = $Username; password = $plainPassword } | ConvertTo-Json
        $login = Invoke-RestMethod -Uri "$BaseUrl/api/v1/auth/login" -Method POST `
            -ContentType 'application/json' -Body $body -WebSession $session
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        $securePassword.Dispose()
        Remove-Variable plainPassword, body -ErrorAction SilentlyContinue
    }
    if (-not $login.csrf_token) { throw "Login failed for $Username" }
    [PSCustomObject]@{ Session = $session; Csrf = $login.csrf_token; User = $login.user }
}

function Invoke-CFPost {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][object]$Body,
        [Parameter(Mandatory)][object]$Identity
    )
    $json = $Body | ConvertTo-Json -Depth 8
    Invoke-RestMethod -Uri $Uri -Method POST -ContentType 'application/json' `
        -Headers @{ 'X-CSRF-Token' = $Identity.Csrf } -Body $json -WebSession $Identity.Session
}

Write-Host 'CyberFusion Gate 5.2.2 — Assessment Lifecycle Verification' -ForegroundColor Cyan

$owner = Connect-CyberFusion -Username $OwnerUsername
$approver = Connect-CyberFusion -Username $ApproverUsername
Write-Host "Owner authenticated: $($owner.User.username)" -ForegroundColor Green
Write-Host "Approver authenticated: $($approver.User.username)" -ForegroundColor Green

$scope = Invoke-RestMethod -Uri "$BaseUrl/api/v1/scopes/$ScopeId" -Method GET -WebSession $owner.Session
if ($scope.status -ne 'ACTIVE') { throw "Scope must be ACTIVE. Current status: $($scope.status)" }
if ([string]$scope.owner_id -ne [string]$owner.User.id) {
    throw 'The configured owner account is not the owner of the selected scope.'
}
Write-Host 'PASS: Existing approved scope and owner verified.' -ForegroundColor Green

$assessment = Invoke-CFPost -Uri "$BaseUrl/api/v1/assessments" -Identity $owner -Body @{
    scope_id = $ScopeId
    objective = 'Verify the authorized assessment lifecycle and persistent internal job queue.'
}
if ($assessment.status -ne 'DRAFT' -or -not $assessment.scope_snapshot_id) {
    throw 'Assessment creation did not return DRAFT with an immutable scope snapshot.'
}
Write-Host "PASS: Assessment created: $($assessment.id)" -ForegroundColor Green

$validation = Invoke-CFPost -Uri "$BaseUrl/api/v1/assessments/$($assessment.id)/validate" `
    -Identity $owner -Body @{}
if (-not $validation.valid -or $validation.status -ne 'VALIDATED' -or -not $validation.snapshot_verified) {
    throw 'Assessment validation or snapshot verification failed.'
}
Write-Host 'PASS: Assessment validated and snapshot verified.' -ForegroundColor Green

# Verify that the creator cannot approve their own assessment.
$selfApprovalDenied = $false
try {
    $null = Invoke-CFPost -Uri "$BaseUrl/api/v1/assessments/$($assessment.id)/approve" `
        -Identity $owner -Body @{}
}
catch {
    $code = 0
    if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
        $code = [int]$_.Exception.Response.StatusCode
    }
    if ($code -eq 403) { $selfApprovalDenied = $true } else { throw }
}
if (-not $selfApprovalDenied) { throw 'Assessment self-approval was not denied.' }
Write-Host 'PASS: Assessment creator self-approval denied.' -ForegroundColor Green

$approval = Invoke-CFPost -Uri "$BaseUrl/api/v1/assessments/$($assessment.id)/approve" `
    -Identity $approver -Body @{}
if ($approval.status -ne 'APPROVED' -or [string]$approval.approved_by -ne [string]$approver.User.id) {
    throw 'Independent assessment approval verification failed.'
}
Write-Host 'PASS: Independent approver approved the assessment.' -ForegroundColor Green

$idempotencyKey = "cf522-$([guid]::NewGuid().ToString('N'))"
$enqueueBody = @{ idempotency_key = $idempotencyKey }
$queued = Invoke-CFPost -Uri "$BaseUrl/api/v1/assessments/$($assessment.id)/enqueue" `
    -Identity $owner -Body $enqueueBody
if ($queued.assessment_status -ne 'QUEUED' -or $queued.job.status -ne 'QUEUED' `
    -or $queued.job.job_type -ne 'INTERNAL_NOOP' -or $queued.idempotent_replay) {
    throw 'Internal job was not persisted in the expected QUEUED state.'
}
Write-Host "PASS: Internal job persisted: $($queued.job.id)" -ForegroundColor Green

$replay = Invoke-CFPost -Uri "$BaseUrl/api/v1/assessments/$($assessment.id)/enqueue" `
    -Identity $owner -Body $enqueueBody
if (-not $replay.idempotent_replay -or $replay.job.id -ne $queued.job.id) {
    throw 'Idempotency replay did not return the original job.'
}
Write-Host 'PASS: Idempotency prevented duplicate job creation.' -ForegroundColor Green

$jobs = Invoke-RestMethod -Uri "$BaseUrl/api/v1/assessments/$($assessment.id)/jobs" `
    -Method GET -WebSession $owner.Session
if (@($jobs).Count -ne 1) { throw 'Expected exactly one persisted job for this assessment.' }

Write-Host ''
Write-Host 'GATE 5.2.2 VERIFICATION: PASS' -ForegroundColor Green
Write-Host "Assessment ID: $($assessment.id)"
Write-Host "Job ID: $($queued.job.id)"
Write-Host 'Job Type: INTERNAL_NOOP'
Write-Host 'Job State: QUEUED (not executed; workers/tools remain disabled in Gate 5.2.2)'

[PSCustomObject]@{
    AssessmentId = [string]$assessment.id
    JobId = [string]$queued.job.id
}
