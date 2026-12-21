param(
    [Parameter(Mandatory = $true)] [uri] $Hub,
    [Parameter(Mandatory = $true)] [string] $Tenant,
    [Parameter(Mandatory = $true)] [string] $DocumentPath,
    [Parameter(Mandatory = $true)] [string] $FolderName,
    [Parameter(Mandatory = $true)] [string] $StagingDirectory,
    [Parameter(Mandatory = $true)] [pscredential] $LmCredential,
    [Parameter(Mandatory = $true)] [securestring] $DocumentPassword
)

$ErrorActionPreference = 'Stop'
if (-not $Hub.IsAbsoluteUri -or $Hub.Scheme -cne 'https' -or
    $Hub.UserInfo -or $Hub.Query -or $Hub.Fragment -or $Hub.AbsolutePath -ne '/') {
    throw 'Hub must be an HTTPS origin without a path, user information, query or fragment.'
}
if ([string]::IsNullOrWhiteSpace($Tenant) -or $Tenant -cne $Tenant.Trim()) {
    throw 'An exact tenant ID is required.'
}
$origin = $Hub.GetLeftPart([UriPartial]::Authority)
$loggedIn = $false
$phase = 'LM sign-in'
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
    & "$PSScriptRoot/royal-inventory-stage.ps1" -Tenant $Tenant -Inventory $inventory `
        -DocumentPath $DocumentPath -FolderName $FolderName -StagingDirectory $StagingDirectory `
        -DocumentPassword $DocumentPassword
}
catch {
    throw "Royal $phase failed; the shared document was not changed."
}
finally {
    if ($loggedIn) {
        try {
            $null = Invoke-RestMethod -Uri "$origin/auth/logout" -Method Post -WebSession $session `
                -MaximumRedirection 0 -TimeoutSec 30
        }
        catch {
            throw 'LM logout failed; the session will expire.'
        }
    }
}
