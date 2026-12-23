param(
    [Parameter(Mandatory = $true)] [string] $Tenant,
    [Parameter(Mandatory = $true)] [string] $DocumentPath,
    [Parameter(Mandatory = $true)] [string] $FolderName,
    [Parameter(Mandatory = $true)] [string] $StagingDirectory,
    [Parameter(Mandatory = $true)] [object] $Inventory,
    [Parameter(Mandatory = $true)] [securestring] $DocumentPassword,
    [ValidateRange(0, 100000)] [int] $MaxRemovals = 10
)

$ErrorActionPreference = 'Stop'
Import-Module RoyalDocument.PowerShell -ErrorAction Stop | Out-Null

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
# Devices LM still has but cannot export now; their connections are left alone.
$unavailable = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($id in @($inventory.unavailable | Where-Object { $null -ne $_ })) {
    if ($id -isnot [string] -or -not $id.StartsWith($prefix, [StringComparison]::Ordinal) -or
        $devices.ContainsKey($id) -or -not $unavailable.Add($id)) {
        throw 'Inventory contains an invalid unavailable device.'
    }
}
# An older hub, or one with a damaged device list, cannot confirm a removal.
$canRemove = $inventory.complete -is [bool] -and $inventory.complete -and
    $inventory.unavailable -is [array]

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
    # IDs to remove, with the name to report.
    $removed = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $kept = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($connection in @(Get-RoyalObject -Folder $document -Type RoyalSSHConnection)) {
        $kept.Add([string] $connection.ID) | Out-Null
        $id = $connection.ExternalID
        if ($id -isnot [string] -or -not $id.StartsWith($prefix, [StringComparison]::Ordinal)) {
            continue
        }
        if ($connection.ParentID -ne $folder.ID -or $existing.ContainsKey($id)) {
            throw 'A managed connection is misplaced or duplicated; no document was saved.'
        }
        $existing.Add($id, $connection)
        if (-not $devices.ContainsKey($id) -and -not $unavailable.Contains($id)) {
            $removed.Add($id, [string] $connection.Name)
        }
    }
    # A connection an administrator already put in the document trashcan stays
    # readable there, so it goes under the same rules.
    foreach ($connection in @(Get-RoyalObject -Folder $document -Type RoyalSSHConnection -IncludeTrashcan)) {
        $id = [string] $connection.ExternalID
        if ($id.StartsWith($prefix, [StringComparison]::Ordinal) -and -not $removed.ContainsKey($id) -and
            -not $devices.ContainsKey($id) -and -not $unavailable.Contains($id)) {
            $removed.Add($id, [string] $connection.Name)
        }
    }
    if ($removed.Count -gt 0) {
        # Check every limit before the first removal: a failed load must not empty a document.
        if (-not $canRemove) {
            throw 'Managed connections are absent from inventory, but LM did not confirm their removal; no document was saved.'
        }
        if ($devices.Count -eq 0) {
            throw 'LM returned no devices for a document with managed connections; no document was saved.'
        }
        # Count connections, not IDs: trashed copies can share an ID.
        $removals = @(Get-RoyalObject -Folder $document -Type RoyalSSHConnection -IncludeTrashcan |
            Where-Object { $removed.ContainsKey([string] $_.ExternalID) }).Count
        if ($removals -gt $MaxRemovals) {
            throw "Inventory would remove $removals connections; the limit is $MaxRemovals. No document was saved."
        }
    }
    $changed = $removed.Count -gt 0
    foreach ($id in $removed.Keys) {
        if ($existing.ContainsKey($id)) { $kept.Remove([string] $existing[$id].ID) | Out-Null }
        # -Force bypasses the trashcan. Trashed copies with the same ID go too.
        @(Get-RoyalObject -Folder $document -Type RoyalSSHConnection -IncludeTrashcan) |
            Where-Object { $_.ExternalID -ceq $id } |
            ForEach-Object { Remove-RoyalObject -Object $_ -Force -Confirm:$false | Out-Null }
        Write-Warning "Removed connection '$($removed[$id])' from the staged copy: its device is no longer in this tenant's LM inventory."
    }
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
        # A cmdlet that writes to the pipeline would corrupt the returned path.
        Out-RoyalDocument -Document $document -FileName $output | Out-Null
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
            foreach ($connection in $saved) { $kept.Remove([string] $connection.ID) | Out-Null }
            if ($kept.Count -ne 0) { throw 'Staged document lost a connection that should remain.' }
            $all = @(Get-RoyalObject -Folder $verified -Type RoyalSSHConnection -IncludeTrashcan)
            if (@($all | Where-Object { $removed.ContainsKey([string] $_.ExternalID) }).Count -ne 0) {
                throw 'Staged document still contains a removed connection.'
            }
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
            Close-RoyalDocument -Document $verified -Force | Out-Null
        }
        Write-Output $output
    }
}
finally {
    Close-RoyalDocument -Document $document -Force | Out-Null
}
