param(
    [Parameter(Mandatory = $true)] [uri] $Hub,
    [Parameter(Mandatory = $true)] [string] $Tenant,
    [Parameter(Mandatory = $true)] [string] $DocumentPath,
    [Parameter(Mandatory = $true)] [string] $FolderName,
    [Parameter(Mandatory = $true)] [string] $StagingDirectory,
    [Parameter(Mandatory = $true)] [string] $VaultName,
    [Parameter(Mandatory = $true)] [string] $LmCredentialName,
    [Parameter(Mandatory = $true)] [string] $DocumentPasswordName,
    [ValidateRange(0, 100000)] [int] $MaxRemovals = 10,
    [switch] $SingleWriterConfirmed
)

$ErrorActionPreference = 'Stop'
if (-not $SingleWriterConfirmed) {
    throw 'Publication requires a document that only this sync is allowed to edit.'
}
Import-Module Microsoft.PowerShell.SecretManagement -ErrorAction Stop
$credential = Get-Secret -Vault $VaultName -Name $LmCredentialName -ErrorAction Stop
$password = Get-Secret -Vault $VaultName -Name $DocumentPasswordName -ErrorAction Stop
if ($credential -isnot [pscredential] -or $password -isnot [securestring]) {
    throw 'The vault must return an LM PSCredential and a document SecureString.'
}
& "$PSScriptRoot/royal-inventory-publish.ps1" -Hub $Hub -Tenant $Tenant `
    -DocumentPath $DocumentPath -FolderName $FolderName -StagingDirectory $StagingDirectory `
    -LmCredential $credential -DocumentPassword $password `
    -MaxRemovals $MaxRemovals -SingleWriterConfirmed
