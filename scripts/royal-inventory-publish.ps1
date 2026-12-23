param(
    [Parameter(Mandatory = $true)] [uri] $Hub,
    [Parameter(Mandatory = $true)] [string] $Tenant,
    [Parameter(Mandatory = $true)] [string] $DocumentPath,
    [Parameter(Mandatory = $true)] [string] $FolderName,
    [Parameter(Mandatory = $true)] [string] $StagingDirectory,
    [Parameter(Mandatory = $true)] [pscredential] $LmCredential,
    [Parameter(Mandatory = $true)] [securestring] $DocumentPassword,
    [ValidateRange(0, 100000)] [int] $MaxRemovals = 10,
    [switch] $SingleWriterConfirmed
)

$ErrorActionPreference = 'Stop'
if (-not $SingleWriterConfirmed) {
    throw 'Publication requires a document that only this sync is allowed to edit.'
}
$source = (Resolve-Path -LiteralPath $DocumentPath).ProviderPath
$staging = (Resolve-Path -LiteralPath $StagingDirectory).ProviderPath
$lockPath = "$source.lm-sync.lock"
try {
    $lock = [System.IO.File]::Open($lockPath, [System.IO.FileMode]::OpenOrCreate,
        [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
}
catch {
    throw 'Cannot acquire the document sync lock; another sync may be running.'
}
try {
    $originalHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    $copy = & "$PSScriptRoot/royal-inventory-fetch.ps1" -Hub $Hub -Tenant $Tenant `
        -DocumentPath $source -FolderName $FolderName -StagingDirectory $staging `
        -LmCredential $LmCredential -DocumentPassword $DocumentPassword -MaxRemovals $MaxRemovals
    if ($null -eq $copy) {
        if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -cne $originalHash) {
            throw 'The source document changed during sync; nothing was published.'
        }
        Write-Output ([pscustomobject]@{ Status = 'unchanged'; Backup = $null })
        return
    }
    if ($copy -isnot [string] -or -not [System.IO.File]::Exists($copy)) {
        throw 'Staging did not return a valid document; nothing was published.'
    }
    $copyHash = (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash
    $backup = Join-Path $staging ("royal-backup-" + [Guid]::NewGuid().ToString('N') + '.rtsz')
    if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -cne $originalHash) {
        throw 'The source document changed during sync; nothing was published.'
    }
    try {
        [System.IO.File]::Replace($copy, $source, $backup, $false)
    }
    catch {
        throw "Document replacement failed. Check source, staged file '$copy', and backup '$backup' before recovery."
    }
    if (-not [System.IO.File]::Exists($backup) -or
        (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash -cne $originalHash -or
        (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -cne $copyHash) {
        throw "Publication verification failed. Check source and backup '$backup' before recovery."
    }
    Write-Output ([pscustomobject]@{ Status = 'published'; Backup = $backup })
}
finally {
    $lock.Dispose()
}
