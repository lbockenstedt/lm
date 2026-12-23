param(
    [Parameter(Mandatory = $true)] [uri] $Hub,
    [Parameter(Mandatory = $true)] [string] $Tenant,
    [Parameter(Mandatory = $true)] [string] $DocumentPath,
    [Parameter(Mandatory = $true)] [string] $FolderName,
    [Parameter(Mandatory = $true)] [string] $StagingDirectory,
    [Parameter(Mandatory = $true)] [pscredential] $LmCredential,
    [Parameter(Mandatory = $true)] [securestring] $DocumentPassword,
    [ValidateRange(0, 100000)] [int] $MaxRemovals = 10
)

$ErrorActionPreference = 'Stop'
# Describe a failure without its message, which can hold a response body or a credential.
function Get-SafeReason($ErrorRecord) {
    $exception = $ErrorRecord.Exception
    # The staging script's own throws are fixed text and say what an administrator must fix.
    if ($exception -is [System.Management.Automation.RuntimeException] -and
        $exception.WasThrownFromThrowStatement -and
        $ErrorRecord.InvocationInfo.ScriptName -eq $stageScript) {
        return $exception.Message
    }
    if ($null -ne $exception.Response -and $null -ne $exception.Response.StatusCode) {
        return "HTTP status $([int] $exception.Response.StatusCode)."
    }
    $names = @($exception.GetType().Name, $exception.GetBaseException().GetType().Name) |
        Select-Object -Unique
    return "Error type: $($names -join ', ')."
}
if (-not $Hub.IsAbsoluteUri -or $Hub.Scheme -cne 'https' -or
    $Hub.UserInfo -or $Hub.Query -or $Hub.Fragment -or $Hub.AbsolutePath -ne '/') {
    throw 'Hub must be an HTTPS origin without a path, user information, query or fragment.'
}
if ([string]::IsNullOrWhiteSpace($Tenant) -or $Tenant -cne $Tenant.Trim()) {
    throw 'An exact tenant ID is required.'
}
$stageScript = Join-Path $PSScriptRoot 'royal-inventory-stage.ps1'
$origin = $Hub.GetLeftPart([UriPartial]::Authority)
$loggedIn = $false
$phase = 'LM sign-in'
$failure = $null
$staged = $null
try {
    $body = @{
        username = $LmCredential.UserName
        password = $LmCredential.GetNetworkCredential().Password
    } | ConvertTo-Json -Compress
    $null = Invoke-RestMethod -Uri "$origin/auth/login" -Method Post -Body $body `
        -ContentType 'application/json' -SessionVariable session -MaximumRedirection 0 -TimeoutSec 30
    Remove-Variable body
    $loggedIn = $true
    $phase = 'LM inventory retrieval'
    $encodedTenant = [Uri]::EscapeDataString($Tenant)
    $inventory = Invoke-RestMethod -Uri "$origin/api/royal/document-inventory?tenant=$encodedTenant" `
        -Method Get -WebSession $session -MaximumRedirection 0 -TimeoutSec 30
    $phase = 'document staging'
    $staged = & $stageScript -Tenant $Tenant -Inventory $inventory `
        -DocumentPath $DocumentPath -FolderName $FolderName -StagingDirectory $StagingDirectory `
        -DocumentPassword $DocumentPassword -MaxRemovals $MaxRemovals
}
catch {
    $failure = "Royal $phase failed; the shared document was not changed. $(Get-SafeReason $_)"
}
finally {
    if ($loggedIn) {
        try {
            $null = Invoke-RestMethod -Uri "$origin/auth/logout" -Method Post -WebSession $session `
                -MaximumRedirection 0 -TimeoutSec 30
        }
        catch {
            # Add to an earlier failure; replacing it would hide the real cause.
            $failure = "$failure LM logout failed; the session will expire. $(Get-SafeReason $_)".Trim()
        }
    }
}
if ($failure) { throw $failure }
if ($null -ne $staged) { Write-Output $staged }
