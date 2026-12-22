param(
    [Parameter(Mandatory = $true)] [string] $Tenant,
    [Parameter(Mandatory = $true)] [string] $DocumentPath,
    [Parameter(Mandatory = $true)] [string] $FolderName,
    [Parameter(Mandatory = $true)] [string] $StagingDirectory,
    [Parameter(Mandatory = $true)] [object] $Inventory,
    [Parameter(Mandatory = $true)] [securestring] $DocumentPassword
)

$ErrorActionPreference = 'Stop'
Import-Module RoyalDocument.PowerShell -ErrorAction Stop

if ([string]::IsNullOrWhiteSpace($Tenant) -or $Tenant -cne $Tenant.Trim()) {
    throw 'An exact tenant ID is required.'
}
if ($null -eq $inventory -or $inventory.tenant -isnot [string] -or
    $inventory.tenant -cne $Tenant -or
    $inventory.inventory_enabled -isnot [bool] -or -not $inventory.inventory_enabled -or
    $inventory.devices -isnot [array]) {
    throw 'Inventory is invalid, disabled, or belongs to a different tenant.'
}

$prefix = "lm:${Tenant}:"
$devices = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
foreach ($device in $inventory.devices) {
    if ($null -eq $device -or $device.id -isnot [string] -or
        -not $device.id.StartsWith($prefix, [StringComparison]::Ordinal) -or
        $device.id.Length -le $prefix.Length -or $device.id -match '[\x00-\x1f\x7f]' -or
        $device.name -isnot [string] -or [string]::IsNullOrWhiteSpace($device.name) -or
        $device.name -match '[\x00-\x1f\x7f]' -or $device.address -isnot [string] -or
        [Uri]::CheckHostName($device.address) -eq [UriHostNameType]::Unknown -or
        $devices.ContainsKey($device.id)) {
        throw 'Inventory contains an invalid or duplicate device.'
    }
    $devices.Add($device.id, $device)
}

$source = (Resolve-Path -LiteralPath $DocumentPath).ProviderPath
$staging = (Resolve-Path -LiteralPath $StagingDirectory).ProviderPath
$store = New-RoyalStore -UserName 'LM inventory'
$document = Open-RoyalDocument -Store $store -FileName $source -Password $DocumentPassword
try {
    if ([string]::IsNullOrWhiteSpace($document.PasswordHash)) {
        throw 'A password-protected document is required for staging.'
    }
    $folders = @(Get-RoyalObject -Folder $document -Type RoyalFolder |
        Where-Object { $_.Name -ceq $FolderName })
    if ($folders.Count -ne 1) { throw 'The target folder must exist exactly once.' }
    $folder = $folders[0]
    $existing = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($connection in @(Get-RoyalObject -Folder $document -Type RoyalSSHConnection)) {
        $id = $connection.ExternalID
        if ($id -isnot [string] -or -not $id.StartsWith($prefix, [StringComparison]::Ordinal)) {
            continue
        }
        if ($connection.ParentID -ne $folder.ID -or $existing.ContainsKey($id) -or
            -not $devices.ContainsKey($id)) {
            throw 'A managed connection is misplaced, duplicated, or absent from inventory; no document was saved.'
        }
        $existing.Add($id, $connection)
    }
    $changed = $false
    foreach ($id in $devices.Keys) {
        $device = $devices[$id]
        if ($existing.ContainsKey($id)) {
            $connection = $existing[$id]
        } else {
            $connection = New-RoyalObject -Folder $folder -Type RoyalSSHConnection -Name $device.name
            Set-RoyalObjectValue -Object $connection -Property 'ExternalID' -Value $id | Out-Null
            Set-RoyalObjectValue -Object $connection -Property 'CredentialMode' -Value 1 | Out-Null
            Set-RoyalObjectValue -Object $connection -Property 'SecureGatewayFromParent' -Value $true | Out-Null
            $changed = $true
        }
        if ($connection.Name -cne $device.name) {
            Set-RoyalObjectValue -Object $connection -Property 'Name' -Value $device.name | Out-Null
            $changed = $true
        }
        if ($connection.URI -cne $device.address) {
            Set-RoyalObjectValue -Object $connection -Property 'URI' -Value $device.address | Out-Null
            $changed = $true
        }
    }
    if ($changed) {
        $output = Join-Path $staging ("royal-inventory-" + [Guid]::NewGuid().ToString('N') + '.rtsz')
        Out-RoyalDocument -Document $document -FileName $output
        $verifyStore = New-RoyalStore -UserName 'LM inventory verification'
        $verified = Open-RoyalDocument -Store $verifyStore -FileName $output -Password $DocumentPassword
        try {
            if ([string]::IsNullOrWhiteSpace($verified.PasswordHash)) {
                throw 'Staged document is not password-protected.'
            }
            $savedFolders = @(Get-RoyalObject -Folder $verified -Type RoyalFolder |
                Where-Object { $_.Name -ceq $FolderName })
            if ($savedFolders.Count -ne 1) {
                throw 'Staged document folder verification failed.'
            }
            $saved = @(Get-RoyalObject -Folder $verified -Type RoyalSSHConnection)
            foreach ($id in $devices.Keys) {
                $matches = @($saved | Where-Object { $_.ExternalID -ceq $id })
                if ($matches.Count -ne 1 -or $matches[0].Name -cne $devices[$id].name -or
                    $matches[0].URI -cne $devices[$id].address -or
                    $matches[0].ParentID -ne $savedFolders[0].ID) {
                    throw 'Staged document verification failed.'
                }
            }
        }
        finally {
            Close-RoyalDocument -Document $verified -Force
        }
        Write-Output $output
    }
}
finally {
    Close-RoyalDocument -Document $document -Force
}
