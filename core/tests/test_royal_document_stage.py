"""Exercise the staged Royal document writer with an installed PowerShell module."""

import json
import os
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

PWSH = os.environ.get("TEST_PWSH") or shutil.which("pwsh")
MODULES = os.environ.get("TEST_ROYAL_MODULES")
SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "royal-inventory-stage.ps1"


@pytest.mark.skipif(not PWSH or not MODULES, reason="RoyalDocument PowerShell module unavailable")
def test_staged_update_preserves_password_and_unmanaged_objects(tmp_path):
    """Only update managed connections in a new encrypted copy."""
    env = {
        **os.environ,
        "PSModulePath": MODULES + os.pathsep + os.environ.get("PSModulePath", ""),
        "TEST_DIR": str(tmp_path),
        "STAGE_SCRIPT": str(SCRIPT),
    }
    script = r"""
$ErrorActionPreference = 'Stop'
Import-Module RoyalDocument.PowerShell
$password = ConvertTo-SecureString 'fixture-only-password' -AsPlainText -Force
$source = Join-Path $env:TEST_DIR 'source.rtsz'
$store = New-RoyalStore -UserName 'fixture'
$doc = New-RoyalDocument -Store $store -Name 'fixture' -FileName $source -Password $password
$folder = New-RoyalObject -Folder $doc -Type RoyalFolder -Name 'LM inventory'
$unmanaged = New-RoyalObject -Folder $folder -Type RoyalSSHConnection -Name 'Manual'
Set-RoyalObjectValue -Object $unmanaged -Property URI -Value '192.0.2.9' | Out-Null
$existing = New-RoyalObject -Folder $folder -Type RoyalSSHConnection -Name 'Old name'
Set-RoyalObjectValue -Object $existing -Property ExternalID -Value 'lm:acme:old' | Out-Null
Set-RoyalObjectValue -Object $existing -Property URI -Value '192.0.2.1' | Out-Null
Out-RoyalDocument -Document $doc -FileName $source
Close-RoyalDocument -Document $doc -Force
$before = (Get-FileHash $source).Hash
$inventory = [pscustomobject]@{ tenant='acme'; inventory_enabled=$true; devices=@(
    [pscustomobject]@{id='lm:acme:old'; name='Renamed'; address='192.0.2.2'},
    [pscustomobject]@{id='lm:acme:new'; name='New'; address='192.0.2.3'}
) }
$copy = & $env:STAGE_SCRIPT -Tenant acme -DocumentPath $source -FolderName 'LM inventory' `
    -StagingDirectory $env:TEST_DIR -Inventory $inventory -DocumentPassword $password
if ((Get-FileHash $source).Hash -ne $before) { throw 'Source was modified.' }
$doc = Open-RoyalDocument -Store $store -FileName $copy -Password $password
$connections = @(Get-RoyalObject -Folder $doc -Type RoyalSSHConnection)
if ($connections.Count -ne 3) { throw 'Wrong connection count.' }
$old = @($connections | Where-Object ExternalID -eq 'lm:acme:old')[0]
$new = @($connections | Where-Object ExternalID -eq 'lm:acme:new')[0]
$manual = @($connections | Where-Object Name -eq 'Manual')[0]
if ($old.Name -ne 'Renamed' -or $old.URI -ne '192.0.2.2' -or
    $new.URI -ne '192.0.2.3' -or $new.CredentialMode -ne 1 -or
    -not $new.SecureGatewayFromParent -or
    $manual.URI -ne '192.0.2.9') { throw 'Incorrect document contents.' }
Close-RoyalDocument -Document $doc -Force
$wrong = ConvertTo-SecureString 'wrong-fixture-password' -AsPlainText -Force
$rejected = $false
try { $doc = Open-RoyalDocument -Store $store -FileName $copy -Password $wrong }
catch { $rejected = $true }
if (-not $rejected) { throw 'Staged copy lost password protection.' }
$again = & $env:STAGE_SCRIPT -Tenant acme -DocumentPath $copy -FolderName 'LM inventory' `
    -StagingDirectory $env:TEST_DIR -Inventory $inventory -DocumentPassword $password
if ($null -ne $again) {
    throw 'An unchanged document should not produce a staged copy.'
}
foreach ($bad in @(
    [pscustomobject]@{tenant='other'; inventory_enabled=$true; devices=@()},
    [pscustomobject]@{tenant='acme'; inventory_enabled=$false; devices=@()},
    [pscustomobject]@{tenant='acme'; inventory_enabled='true'; devices=@()},
    [pscustomobject]@{tenant='acme'; inventory_enabled=$true; devices=@()},
    [pscustomobject]@{tenant='acme'; inventory_enabled=$true; devices=@(
        [pscustomobject]@{id='lm:other:device'; name='bad'; address='192.0.2.4'})},
    [pscustomobject]@{tenant='acme'; inventory_enabled=$true; devices=@(
        [pscustomobject]@{id='lm:acme:old'; name='bad'; address='https://invalid/'})},
    [pscustomobject]@{tenant='acme'; inventory_enabled=$true; devices=@(
        [pscustomobject]@{id='lm:acme:old'; name='first'; address='192.0.2.1'},
        [pscustomobject]@{id='lm:acme:old'; name='second'; address='192.0.2.2'})}
)) {
    $count = @(Get-ChildItem -LiteralPath $env:TEST_DIR -Filter 'royal-inventory-*.rtsz').Count
    $rejected = $false
    try { & $env:STAGE_SCRIPT -Tenant acme -DocumentPath $source -FolderName 'LM inventory' `
        -StagingDirectory $env:TEST_DIR -Inventory $bad -DocumentPassword $password }
    catch { $rejected = $true }
    if (-not $rejected -or @(Get-ChildItem -LiteralPath $env:TEST_DIR -Filter 'royal-inventory-*.rtsz').Count -ne $count) {
        throw 'Invalid inventory must not produce a staged document.'
    }
}
$unprotected = Join-Path $env:TEST_DIR 'unprotected.rtsz'
$plainDoc = New-RoyalDocument -Store $store -Name 'unprotected' -FileName $unprotected
$null = New-RoyalObject -Folder $plainDoc -Type RoyalFolder -Name 'LM inventory'
Out-RoyalDocument -Document $plainDoc -FileName $unprotected
Close-RoyalDocument -Document $plainDoc -Force
$rejected = $false
try { & $env:STAGE_SCRIPT -Tenant acme -DocumentPath $unprotected -FolderName 'LM inventory' `
    -StagingDirectory $env:TEST_DIR -Inventory $inventory -DocumentPassword $password }
catch { $rejected = $true }
if (-not $rejected) { throw 'Unprotected source document was accepted.' }
"""
    result = subprocess.run(
        [PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, env=env, timeout=90, check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(not PWSH or not MODULES, reason="RoyalDocument PowerShell module unavailable")
def test_fetch_uses_https_session_and_fails_closed(tmp_path):
    """Fetch one tenant over an authenticated session and never publish the source."""
    env = {
        **os.environ,
        "PSModulePath": MODULES + os.pathsep + os.environ.get("PSModulePath", ""),
        "TEST_DIR": str(tmp_path),
        "FETCH_SCRIPT": str(SCRIPT.with_name("royal-inventory-fetch.ps1")),
    }
    script = r"""
$ErrorActionPreference = 'Stop'
Import-Module RoyalDocument.PowerShell
$password = ConvertTo-SecureString 'fixture-only-password' -AsPlainText -Force
$credential = [pscredential]::new('fixture-user', $password)
$source = Join-Path $env:TEST_DIR 'source.rtsz'
$store = New-RoyalStore -UserName 'fixture'
$doc = New-RoyalDocument -Store $store -Name 'fixture' -FileName $source -Password $password
$null = New-RoyalObject -Folder $doc -Type RoyalFolder -Name 'LM inventory'
Out-RoyalDocument -Document $doc -FileName $source
Close-RoyalDocument -Document $doc -Force
$global:royalFixtureCalls = @()
$global:royalFixtureFailFetch = $false
$global:royalFixtureFailLogout = $false
function Invoke-RestMethod {
    param($Uri, $Method, $Body, $ContentType, $SessionVariable, $WebSession, $MaximumRedirection, $TimeoutSec)
    if ($MaximumRedirection -ne 0 -or $TimeoutSec -ne 30) { throw 'Unsafe request parameters.' }
    $global:royalFixtureCalls += "$Method $Uri"
    if ($Uri -eq 'https://hub.example/auth/login') {
        $login = $Body | ConvertFrom-Json
        if ($login.username -ne 'fixture-user' -or $login.password -ne 'fixture-only-password') {
            throw 'Wrong login data.'
        }
        Set-Variable -Name $SessionVariable -Scope 1 -Value 'fixture-session'
        return @{}
    }
    if ($WebSession -ne 'fixture-session') { throw 'Missing authenticated session.' }
    if ($Uri -eq 'https://hub.example/api/royal/document-inventory?tenant=acme') {
        if ($global:royalFixtureFailFetch) { throw 'Synthetic fetch failure.' }
        return [pscustomobject]@{tenant='acme'; inventory_enabled=$true; devices=@(
            [pscustomobject]@{id='lm:acme:one'; name='Switch'; address='192.0.2.1'})}
    }
    if ($Uri -eq 'https://hub.example/auth/logout') {
        if ($global:royalFixtureFailLogout) { throw 'Synthetic logout failure.' }
        return @{}
    }
    throw 'Unexpected request.'
}
$before = (Get-FileHash $source).Hash
$copy = & $env:FETCH_SCRIPT -Hub 'https://hub.example' -Tenant acme -DocumentPath $source `
    -FolderName 'LM inventory' -StagingDirectory $env:TEST_DIR `
    -LmCredential $credential -DocumentPassword $password
if (-not (Test-Path -LiteralPath $copy) -or (Get-FileHash $source).Hash -ne $before) {
    throw 'Expected a separate copy.'
}
if ($global:royalFixtureCalls.Count -ne 3 -or $global:royalFixtureCalls[0] -ne 'Post https://hub.example/auth/login' -or
    $global:royalFixtureCalls[2] -ne 'Post https://hub.example/auth/logout') { throw 'Unexpected request sequence.' }
$global:royalFixtureCalls = @()
$rejected = $false
try {
    & $env:FETCH_SCRIPT -Hub 'http://hub.example' -Tenant acme -DocumentPath $source `
        -FolderName 'LM inventory' -StagingDirectory $env:TEST_DIR `
        -LmCredential $credential -DocumentPassword $password
} catch { $rejected = $true }
if (-not $rejected -or $global:royalFixtureCalls.Count -ne 0) { throw 'Insecure hub URL was accepted.' }
$global:royalFixtureCalls = @()
$global:royalFixtureFailFetch = $true
$rejected = $false
try {
    & $env:FETCH_SCRIPT -Hub 'https://hub.example' -Tenant acme -DocumentPath $source `
        -FolderName 'LM inventory' -StagingDirectory $env:TEST_DIR `
        -LmCredential $credential -DocumentPassword $password
} catch { $rejected = $true }
if (-not $rejected -or $global:royalFixtureCalls.Count -ne 3 -or
    $global:royalFixtureCalls[2] -ne 'Post https://hub.example/auth/logout') {
    throw 'Failed inventory retrieval did not close the session.'
}
$global:royalFixtureFailFetch = $false
$global:royalFixtureFailLogout = $true
$rejected = $false
try {
    & $env:FETCH_SCRIPT -Hub 'https://hub.example' -Tenant acme -DocumentPath $source `
        -FolderName 'LM inventory' -StagingDirectory $env:TEST_DIR `
        -LmCredential $credential -DocumentPassword $password
} catch { $rejected = $true }
if (-not $rejected) { throw 'Logout failure was not reported.' }
"""
    result = subprocess.run(
        [PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, env=env, timeout=90, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "fixture-only-password" not in result.stdout + result.stderr


@pytest.mark.skipif(not PWSH or not MODULES, reason="RoyalDocument PowerShell module unavailable")
def test_single_writer_publication_and_recovery_guards(tmp_path):
    """Publish a verified encrypted copy, serialize jobs and reject changed sources."""
    env = {
        **os.environ,
        "PSModulePath": MODULES + os.pathsep + os.environ.get("PSModulePath", ""),
        "TEST_DIR": str(tmp_path),
        "PUBLISH_SCRIPT": str(SCRIPT.with_name("royal-inventory-publish.ps1")),
    }
    script = r"""
$ErrorActionPreference = 'Stop'
Import-Module RoyalDocument.PowerShell
$password = ConvertTo-SecureString 'fixture-only-password' -AsPlainText -Force
$credential = [pscredential]::new('fixture-user', $password)
$source = Join-Path $env:TEST_DIR 'source.rtsz'
$store = New-RoyalStore -UserName 'fixture'
$doc = New-RoyalDocument -Store $store -Name 'fixture' -FileName $source -Password $password
$folder = New-RoyalObject -Folder $doc -Type RoyalFolder -Name 'LM inventory'
$manual = New-RoyalObject -Folder $folder -Type RoyalSSHConnection -Name 'Manual'
Set-RoyalObjectValue -Object $manual -Property URI -Value '192.0.2.9' | Out-Null
Out-RoyalDocument -Document $doc -FileName $source
Close-RoyalDocument -Document $doc -Force
$global:deviceName = 'Switch'
$global:changeSourceOnLogout = $false
$global:deleteStagedAfterHash = $false
function Invoke-RestMethod {
    param($Uri, $Method, $Body, $ContentType, $SessionVariable, $WebSession, $MaximumRedirection, $TimeoutSec)
    if ($Uri -eq 'https://hub.example/auth/login') {
        Set-Variable -Name $SessionVariable -Scope 1 -Value 'fixture-session'
        return @{}
    }
    if ($Uri -eq 'https://hub.example/api/royal/document-inventory?tenant=acme') {
        return [pscustomobject]@{tenant='acme'; inventory_enabled=$true; devices=@(
            [pscustomobject]@{id='lm:acme:one'; name=$global:deviceName; address='192.0.2.1'})}
    }
    if ($Uri -eq 'https://hub.example/auth/logout') {
        if ($global:changeSourceOnLogout) {
            [System.IO.File]::AppendAllText($source, 'external writer')
        }
        return @{}
    }
    throw 'Unexpected request.'
}
function Get-FileHash {
    param($LiteralPath, $Algorithm)
    $result = Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $LiteralPath -Algorithm $Algorithm
    if ($global:deleteStagedAfterHash -and (Split-Path -Leaf $LiteralPath) -like 'royal-inventory-*.rtsz') {
        Remove-Item -LiteralPath $LiteralPath
    }
    return $result
}
$argsForPublish = @{
    Hub='https://hub.example'; Tenant='acme'; DocumentPath=$source; FolderName='LM inventory';
    StagingDirectory=$env:TEST_DIR; LmCredential=$credential; DocumentPassword=$password
}
$originalHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
$rejected = $false
try { & $env:PUBLISH_SCRIPT @argsForPublish } catch { $rejected = $true }
if (-not $rejected -or (Test-Path -LiteralPath "$source.lm-sync.lock")) {
    throw 'Publication without a sole-writer confirmation was allowed.'
}
$result = & $env:PUBLISH_SCRIPT @argsForPublish -SingleWriterConfirmed
if ($result.Status -ne 'published' -or -not (Test-Path -LiteralPath $result.Backup) -or
    (Get-FileHash -LiteralPath $result.Backup -Algorithm SHA256).Hash -ne $originalHash) {
    throw 'Publication or original backup failed.'
}
$doc = Open-RoyalDocument -Store $store -FileName $source -Password $password
$objects = @(Get-RoyalObject -Folder $doc -Type RoyalSSHConnection)
if ($objects.Count -ne 2 -or @($objects | Where-Object Name -eq 'Manual').Count -ne 1 -or
    @($objects | Where-Object ExternalID -eq 'lm:acme:one').Count -ne 1) {
    throw 'Published document content is incorrect.'
}
Close-RoyalDocument -Document $doc -Force
$publishedHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
$unchanged = & $env:PUBLISH_SCRIPT @argsForPublish -SingleWriterConfirmed
if ($unchanged.Status -ne 'unchanged' -or $null -ne $unchanged.Backup -or
    (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne $publishedHash -or
    @(Get-ChildItem -LiteralPath $env:TEST_DIR -Filter 'royal-backup-*.rtsz').Count -ne 1) {
    throw 'Unchanged inventory must not replace the document or create another backup.'
}
$held = [System.IO.File]::Open("$source.lm-sync.lock", [System.IO.FileMode]::Open,
    [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
try {
    $rejected = $false
    try { & $env:PUBLISH_SCRIPT @argsForPublish -SingleWriterConfirmed } catch { $rejected = $true }
    if (-not $rejected) { throw 'Overlapping sync acquired the lock.' }
} finally { $held.Dispose() }
$global:deviceName = 'Updated'
$global:changeSourceOnLogout = $true
$rejected = $false
try { & $env:PUBLISH_SCRIPT @argsForPublish -SingleWriterConfirmed } catch { $rejected = $true }
if (-not $rejected -or (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -eq $publishedHash -or
    @(Get-ChildItem -LiteralPath $env:TEST_DIR -Filter 'royal-backup-*.rtsz').Count -ne 1) {
    throw 'The changed source was not preserved.'
}
# Restore only the synthetic fixture before testing an independent replacement failure.
[System.IO.File]::Copy($result.Backup, $source, $true)
$global:changeSourceOnLogout = $false
$global:deleteStagedAfterHash = $true
$beforeFailure = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
$rejected = $false
try { & $env:PUBLISH_SCRIPT @argsForPublish -SingleWriterConfirmed } catch { $rejected = $true }
if (-not $rejected -or (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne $beforeFailure -or
    -not (Test-Path -LiteralPath $result.Backup)) {
    throw 'Replacement failure damaged the source or existing backup.'
}
"""
    result = subprocess.run(
        [PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, env=env, timeout=90, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "fixture-only-password" not in result.stdout + result.stderr


@pytest.mark.skipif(not PWSH or not MODULES, reason="RoyalDocument PowerShell module unavailable")
def test_nightly_requires_typed_vault_secrets(tmp_path):
    """Resolve secrets at runtime without accepting plaintext or publishing on failure."""
    env = {
        **os.environ,
        "PSModulePath": str(tmp_path / "modules") + os.pathsep + MODULES + os.pathsep
        + os.environ.get("PSModulePath", ""),
        "TEST_DIR": str(tmp_path),
        "NIGHTLY_SCRIPT": str(SCRIPT.with_name("royal-inventory-nightly.ps1")),
    }
    script = r"""
$ErrorActionPreference = 'Stop'
$moduleDir = Join-Path $env:TEST_DIR 'modules/Microsoft.PowerShell.SecretManagement'
$null = New-Item -ItemType Directory -Path $moduleDir -Force
@'
function Get-Secret {
    param($Vault, $Name)
    if ($Vault -ne 'fixture-vault') { throw 'Unexpected vault.' }
    $password = ConvertTo-SecureString 'fixture-only-password' -AsPlainText -Force
    if ($Name -eq 'lm-login') { return [pscredential]::new('fixture-user', $password) }
    if ($Name -eq 'document-password') {
        if ($global:plainSecret) { return 'fixture-only-password' }
        return $password
    }
    throw 'Missing secret.'
}
Export-ModuleMember -Function Get-Secret
'@ | Set-Content -LiteralPath (Join-Path $moduleDir 'Microsoft.PowerShell.SecretManagement.psm1')
Import-Module RoyalDocument.PowerShell
$password = ConvertTo-SecureString 'fixture-only-password' -AsPlainText -Force
$source = Join-Path $env:TEST_DIR 'source.rtsz'
$store = New-RoyalStore -UserName 'fixture'
$doc = New-RoyalDocument -Store $store -Name 'fixture' -FileName $source -Password $password
$null = New-RoyalObject -Folder $doc -Type RoyalFolder -Name 'LM inventory'
Out-RoyalDocument -Document $doc -FileName $source
Close-RoyalDocument -Document $doc -Force
function Invoke-RestMethod {
    param($Uri, $Method, $Body, $ContentType, $SessionVariable, $WebSession, $MaximumRedirection, $TimeoutSec)
    if ($Uri -eq 'https://hub.example/auth/login') {
        Set-Variable -Name $SessionVariable -Scope 1 -Value 'fixture-session'
        return @{}
    }
    if ($Uri -eq 'https://hub.example/api/royal/document-inventory?tenant=acme') {
        return [pscustomobject]@{tenant='acme'; inventory_enabled=$true; devices=@(
            [pscustomobject]@{id='lm:acme:one'; name='Switch'; address='192.0.2.1'})}
    }
    if ($Uri -eq 'https://hub.example/auth/logout') { return @{} }
    throw 'Unexpected request.'
}
$nightlyArgs = @{
    Hub='https://hub.example'; Tenant='acme'; DocumentPath=$source; FolderName='LM inventory';
    StagingDirectory=$env:TEST_DIR; VaultName='fixture-vault'; LmCredentialName='lm-login';
    DocumentPasswordName='document-password'
}
$before = (Get-FileHash -LiteralPath $source).Hash
$global:plainSecret = $true
$rejected = $false
try { & $env:NIGHTLY_SCRIPT @nightlyArgs -SingleWriterConfirmed } catch { $rejected = $true }
if (-not $rejected -or (Get-FileHash -LiteralPath $source).Hash -ne $before) {
    throw 'A plaintext vault secret was accepted.'
}
$global:plainSecret = $false
$result = & $env:NIGHTLY_SCRIPT @nightlyArgs -SingleWriterConfirmed
if ($result.Status -ne 'published' -or -not (Test-Path -LiteralPath $result.Backup)) {
    throw 'Nightly publication failed.'
}
"""
    result = subprocess.run(
        [PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, env=env, timeout=90, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "fixture-only-password" not in result.stdout + result.stderr


@pytest.mark.skipif(not PWSH, reason="PowerShell unavailable")
def test_sync_lock_blocks_another_process_and_is_released_on_exit(tmp_path):
    """Keep cooperating jobs from publishing concurrently, even across processes."""
    source = tmp_path / "source.rtsz"
    source.write_bytes(b"fixture")
    env = {
        **os.environ,
        "TEST_DIR": str(tmp_path),
        "PUBLISH_SCRIPT": str(SCRIPT.with_name("royal-inventory-publish.ps1")),
    }
    holder_script = r"""
$path = Join-Path $env:TEST_DIR 'source.rtsz.lm-sync.lock'
$lock = [System.IO.File]::Open($path, [System.IO.FileMode]::OpenOrCreate,
    [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
[Console]::WriteLine('READY')
[Console]::Out.Flush()
Start-Sleep -Seconds 30
$lock.Dispose()
"""
    holder = subprocess.Popen(
        [PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", holder_script],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
    )
    try:
        assert holder.stdout.readline().strip() == "READY"
        script = r"""
$password = ConvertTo-SecureString 'fixture-only-password' -AsPlainText -Force
$credential = [pscredential]::new('fixture-user', $password)
try {
    & $env:PUBLISH_SCRIPT -Hub 'https://hub.example' -Tenant acme `
        -DocumentPath (Join-Path $env:TEST_DIR 'source.rtsz') -FolderName 'LM inventory' `
        -StagingDirectory $env:TEST_DIR -LmCredential $credential -DocumentPassword $password `
        -SingleWriterConfirmed
    throw 'Lock unexpectedly acquired.'
} catch {
    if ($_.Exception.Message -notlike '*Cannot acquire the document sync lock*') {
        [Console]::Error.WriteLine($_.Exception.Message)
        [Console]::Error.Flush()
        exit 1
    }
}
exit 0
"""
        result = subprocess.run(
            [PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, env=env, timeout=15, check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert source.read_bytes() == b"fixture"
    finally:
        holder.terminate()
        holder.communicate(timeout=10)
    reopen = r"""
$path = Join-Path $env:TEST_DIR 'source.rtsz.lm-sync.lock'
$lock = [System.IO.File]::Open($path, [System.IO.FileMode]::Open,
    [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
$lock.Dispose()
"""
    result = subprocess.run(
        [PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", reopen],
        capture_output=True, text=True, env=env, timeout=15, check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(
    not PWSH or not MODULES or not shutil.which("openssl") or os.name == "nt",
    reason="PowerShell, RoyalDocument and OpenSSL on Unix required",
)
def test_fetch_rejects_untrusted_tls_certificate(tmp_path):
    """An untrusted TLS endpoint must never receive the LM credentials."""
    cert = tmp_path / "certificate.pem"
    key = tmp_path / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, capture_output=True)
    calls = []

    class Handler(BaseHTTPRequestHandler):
        """Minimal fake LM, using synthetic data and a session cookie."""

        def log_message(self, _format, *args):
            """Keep HTTP request data out of test output."""

        def reply(self, body, cookie=False):
            """Write one JSON response."""
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if cookie:
                self.send_header("Set-Cookie", "lm_session=fixture; Path=/; Secure")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            """Accept the fixture login and log out its session."""
            calls.append(self.path)
            if self.path == "/auth/login":
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if body != {"username": "fixture-user", "password": "fixture-password"}:
                    self.send_error(401)
                    return
                self.reply({}, cookie=True)
            elif self.path == "/auth/logout" and "lm_session=fixture" in self.headers.get("Cookie", ""):
                self.reply({})
            else:
                self.send_error(403)

        def do_GET(self):
            """Return only the authorized tenant's synthetic inventory."""
            calls.append(self.path)
            if (self.path != "/api/royal/document-inventory?tenant=acme"
                    or "lm_session=fixture" not in self.headers.get("Cookie", "")):
                self.send_error(403)
                return
            self.reply({"tenant": "acme", "inventory_enabled": True, "devices": [
                {"id": "lm:acme:one", "name": "Switch", "address": "192.0.2.1"},
            ]})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        env = {
            **os.environ,
            "PSModulePath": MODULES + os.pathsep + os.environ.get("PSModulePath", ""),
            "NO_PROXY": "localhost,127.0.0.1",
            "TEST_DIR": str(tmp_path),
            "HUB_URL": f"https://localhost:{server.server_port}",
            "FETCH_SCRIPT": str(SCRIPT.with_name("royal-inventory-fetch.ps1")),
        }
        script = r"""
$ErrorActionPreference = 'Stop'
Import-Module RoyalDocument.PowerShell
$password = ConvertTo-SecureString 'fixture-password' -AsPlainText -Force
$credential = [pscredential]::new('fixture-user', $password)
$source = Join-Path $env:TEST_DIR 'source.rtsz'
$store = New-RoyalStore -UserName 'fixture'
$doc = New-RoyalDocument -Store $store -Name 'fixture' -FileName $source -Password $password
$null = New-RoyalObject -Folder $doc -Type RoyalFolder -Name 'LM inventory'
Out-RoyalDocument -Document $doc -FileName $source
Close-RoyalDocument -Document $doc -Force
$copy = & $env:FETCH_SCRIPT -Hub $env:HUB_URL -Tenant acme -DocumentPath $source `
    -FolderName 'LM inventory' -StagingDirectory $env:TEST_DIR `
    -LmCredential $credential -DocumentPassword $password
$doc = Open-RoyalDocument -Store $store -FileName $copy -Password $password
$items = @(Get-RoyalObject -Folder $doc -Type RoyalSSHConnection)
if ($items.Count -ne 1 -or $items[0].URI -ne '192.0.2.1') { throw 'Incorrect staged inventory.' }
Close-RoyalDocument -Document $doc -Force
"""
        result = subprocess.run(
            [PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, env=env, timeout=90, check=False,
        )
        assert result.returncode != 0
        assert "LM sign-in failed" in result.stderr
        assert "fixture-password" not in result.stdout + result.stderr
        assert calls == []
        assert not list(tmp_path.glob("royal-inventory-*.rtsz"))
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=10)
