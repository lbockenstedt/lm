---
summary: "Design and progress log for syncing LM-discovered network devices and credentials into RoyalApps Royal TS documents on a Windows Royal Server."
keywords: [royal, royalts, royal server, rtsz, export, nw_devices, credentials, design]
---

# Royal TS SSH broker

Royal receives connection metadata, not device passwords or vault references.
The tenant-bound proxy retrieves a device login only after a tenant operator
approves the specific SSH challenge in LM. Royal TS/TSX interoperability and
the production deployment have not yet been verified.

## Nightly document sync prototype

This separate, **not production-ready** option retrieves one tenant's secret-free
inventory and updates a password-protected `.rtsz` document. A local fixture
test opened, updated and reopened a password-protected document. The actual
Royal document, Windows server and Royal Server document store have not been
tested. Do not schedule or use this against production until those checks pass.

An administrator can enable document inventory separately from the SSH broker
in Network Devices → Royal SSH. It defaults off and does not start the broker.
The `GET /api/royal/document-inventory?tenant=<tenant-id>` endpoint requires
the existing tenant and Network Devices read authorization. Disabled inventory
returns an explicit false flag and no devices; the sync rejects it.

The sync must be the **only writer** of its document. Royal merge-mode saves lost
an edit in a local concurrent-writer fixture. Enforce the single-writer rule with
permissions and configure all sync jobs to use the same document path. The lock
serializes cooperating syncs, not Royal clients or other writers; the source
hash check cannot prevent an external edit between the check and replacement.
Readers may need to reload the document; Royal Server caching and any document
store database or API interaction are unverified. Do not replace a
Royal Server-managed file directly without verifying the supported update method.

`scripts/royal-inventory-nightly.ps1` uses a preconfigured
`Microsoft.PowerShell.SecretManagement` vault registered for the scheduled-task
identity. It reads an LM login as a `PSCredential` and the Royal document
password as a `SecureString`; the vault must be usable without an interactive
unlock. The script calls `royal-inventory-publish.ps1`, which signs in to LM over
verified HTTPS, stages and reopens the document, then signs out before
publication. The endpoint URL must be a bare HTTPS origin, and the tools server
must trust its certificate. Use a separate document and authorized LM account
per tenant. A login that requires an interactive challenge cannot run unattended.
Never put passwords in task arguments, scripts, output or logs.

The staging and backup directory must already exist, be restricted to the sync
account and authorized recovery administrators, and be on the document's volume.
Protect the source document and persistent `<document>.lm-sync.lock` file too;
do not remove or replace the lock file while jobs may run. For each changed
inventory the publisher checks the source hash, uses `File.Replace` with a
uniquely named backup, and verifies the published and backup hashes. Unchanged
inventory does not replace the document. Backups and failed staged copies are
retained for an administrator to manage; monitor disk space and apply an
approved retention policy. The lock is not a substitute for restricting writers.

If staging, login, logout or the source-change check fails, the sync does not
publish. A filesystem replacement error can leave the original under the backup
name; inspect the source, staged file and backup paths reported in the error
before restoring anything. Test replacement, ACLs, backup recovery and reader
reload behavior on the actual Windows filesystem with a disposable copy.
Same-volume replacement, ACL preservation and locking on SMB or other remote
filesystems are not established by the local tests.

After validation, a Windows Task Scheduler action can run the following
noninteractive command as the vault-enabled account. Replace the placeholders;
the secret *names* are not secret values. This example does not install a task.

```powershell
powershell.exe -NoProfile -NonInteractive -File "C:\LM\scripts\royal-inventory-nightly.ps1" `
  -Hub "https://lm.example" -Tenant "<tenant-id>" -DocumentPath "<document-path>" `
  -FolderName "<existing-folder>" -StagingDirectory "<restricted-directory>" `
  -VaultName "<vault-name>" -LmCredentialName "<lm-secret-name>" `
  -DocumentPasswordName "<document-secret-name>" -SingleWriterConfirmed
```

The target folder must already exist exactly once. New connections inherit its
credentials and Secure Gateway settings; existing connection credentials are
preserved. Configure those settings in Royal and verify gateway-to-device
reachability separately. Duplicate IDs and invalid inventory stop staging.

A managed connection whose device is missing from inventory is handled by what
LM can confirm. The inventory response carries `unavailable`, the devices of this
tenant that LM still has but cannot export (a duplicate ID, or no name or
address), and `complete`, which is false when LM's device list is missing or
damaged. Neither field names another tenant's devices.

| Missing device | Sync result |
| :--- | :--- |
| Deleted from LM, moved to another tenant, left without a tenant or excluded from Royal | The connection is removed, along with any copy in the document trashcan, and its name is written as a warning |
| Listed in `unavailable` | The connection is left as it is |
| `complete` is false, or an older hub sends neither field | Staging stops; the document is not changed |
| LM returns no exportable devices at all, and a connection would be removed | Staging stops; the document is not changed |
| More removals than `-MaxRemovals` (default 10, counting trashed copies; 0 never removes) | Staging stops; the document is not changed |

These stops apply only when a connection would be removed. Otherwise, an older hub or
an incomplete inventory still adds and updates the devices it does list.

**Last device.** When a tenant's last exportable device is deleted, its connection
stays and every sync stops with `LM returned no devices`. This is deliberate: an
empty answer never deletes anything (fleet rule 4.5), even when `complete` is true.
Remove that connection by hand in Royal TS and empty the document trashcan, because
a trashed copy counts too. The sync also recovers once the tenant has an exportable
device again.

After a planned bulk removal, run the job once with a higher `-MaxRemovals`.
Connections that the sync does not manage, and those of other tenants, are never
removed. Backups keep removed connections until they are deleted. A device that is
deleted and added again gets a new ID, so its connection is recreated and loses any
settings made on the old one.

A failed run names the phase (sign-in, inventory retrieval, document staging or
logout) and its cause: an HTTP status, an exception type, or the staging script's
own reason. Response bodies and exception messages are left out because they can
contain credentials.

The `Royal PowerShell` workflow runs the synthetic document tests on macOS with a
pinned RoyalDocument module when the sync scripts or their tests change, and
fails if they are skipped. It does not test Linux, Windows, a Royal
Server or its document store.

**Not production-ready:** record reuse and active-session transfer fencing are
not yet resolved, and the gateway adapter has not been tested with Royal.

## Setup and connection

1. Deploy an approved **proxy** role assigned to a dedicated tenant. Existing
   proxy installations need the updated proxy requirements, including
   `asyncssh>=2.25`; if the listener cannot start, redeploy or update the proxy
   dependencies and check its status.
2. Connect directly to the hub over HTTPS. In Network Devices → Royal SSH, a
   global administrator selects the tenant, enables the broker, and supplies
   the gateway adapter address, proxy listen IP/port, gateway source CIDRs,
   gateway client CA and approved client certificates, and explicit OpenSSH
   `known_hosts` public keys for devices. Verify these independently before
   saving. Wildcard host keys and `/0` gateway ranges are not accepted.
   The global administrator must also approve each exact device ID, address
   and vault reference in the JSON bindings list, for example
   `[{"device_id":"switch-1","address":"switch.example","vault_credential":{"bucket":"tenant-id","name":"login"}}]`.
   Add each user's SSH public-key fingerprint and exact LM user ID to the
   approved clients list, for example
   `[{"fingerprint":"SHA256:PUBLIC_KEY_FINGERPRINT","user_id":"operator"}]`.
   The key must be configured in Royal and kept private by its user. A global
   administrator must inspect the current records, then explicitly confirm every
   device ID and client fingerprint on each enabled settings save. Inspections
   expire after two minutes and must be repeated after a restart or record change.
3. Run `proxy/royal_gateway_tunnel.py` on the gateway with its client certificate
   and private key, the proxy's trusted TLS CA/certificate, the proxy address
   and port, and its certificate's DNS name or IP. The adapter listens only on
   gateway loopback. Set the adapter address to `127.0.0.1` and its listen port
   to the configured port; Royal must connect through its Secure Gateway. The
   Secure Gateway must still authenticate its users and protect gateway-local
   access. Provision and verify both sides' certificates through a trusted
   channel; never upload the gateway private key to LM.
   ```sh
   python3 royal_gateway_tunnel.py --proxy-host PROXY --proxy-port 2222 \
     --proxy-name PROXY_TLS_NAME --proxy-ca proxy-ca.pem \
     --client-cert gateway-cert.pem --client-key gateway-key.pem --listen-port 2222
   ```
4. Use **Check proxy status** to obtain the public SSH host fingerprint.
   Verify the fingerprint through a trusted channel and configure Royal to
   reject mismatches. An unverified proxy host key allows an attacker to relay
   a challenge to an operator.
5. An authorized Network Devices user can fetch
   `/api/royal/rjson?tenant=<tenant-id>` using an LM session or an existing
   scoped API token. Configure Royal's dynamic folder to retrieve that rJSON
   and inherit a separately configured Secure Gateway. The export contains
   gateway adapter addresses and device/key selectors as SSH usernames; it contains no device
   credentials. `GET /api/royal/export` remains a metadata-only inventory API.
6. Connect to an entry using the registered SSH key. In the terminal, copy the code.
   While signed in as a tenant-selected Network Devices write user, open
   Network Devices → Royal SSH, inspect the code, verify the displayed tenant,
   device and proxy, then approve. Only approve a code from your own session.
   The proxy validates the device host key before it sends the vault login.

The device must be explicitly assigned to that tenant and have a
`vault_credential` whose bucket is exactly the tenant ID. Its vault entry must
contain a password and a username (or the device record must supply the
username). Devices with duplicate IDs, excluded devices, shared/unassigned
proxies, missing logins, and non-pinned device host keys fail closed.

Approvals and settings writes require a direct HTTPS browser session: forwarded
headers or an edge-proxy path are rejected because upstream TLS verification
is not guaranteed. A successful approval means the proxy accepted the login;
the device SSH connection can still fail. Active SSH sessions close on proxy
reconfiguration or hub disconnect, but are not automatically terminated when
an LM user logs out. Certificate rotation also closes active Royal sessions
and restarts the listener. Pending approvals expire after 90 seconds. AsyncSSH
packet-level debug logs are suppressed in the proxy process to prevent logging
passwords. The proxy host key is persisted under its data directory.

Shutdown waits a limited time (about 20 seconds) for a gateway connection that
is still being set up, then cancels it. If a connection cannot be confirmed
closed, the proxy reports the shutdown as failed and does not start a new
listener. The next configuration push or hub disconnect tries again, so a
connection that closes late does not need a proxy restart.

## Historical design — superseded

The following earlier proposal is retained as historical context only. Its
credential-export, grouping, sync script, badges, and identity-matching plans do
not describe the SSH broker or the current rJSON endpoint. In particular,
credentials must **not** be exported to Royal.

## 1. Decisions (locked)

| # | Decision | Why |
|---|---|---|
| 1 | **LM never writes `.rtsz`.** A PowerShell script on the Royal Windows server pulls from LM and writes the document with RoyalApps' `RoyalDocument.PowerShell` module. | `.rtsz` is a closed format; the module is the only supported writer. Keeps pwsh/.NET off the hub (dependency rule). LM spokes are Linux-only. |
| 2 | **Opt-in is a flag on the whole tenant:** `royal_sync.enabled`. | Not every tenant uses Royal. |
| 3 | **The script picks tenants by name** from its own JSON config, then asks LM whether each tenant has Royal sync enabled. | Different tenants use different Royal servers/documents. LM holds no Royal server/document config. |
| 4 | **Grouping is explicit, not inferred:** `site`, `location`, `role` on the device (local JSON override → NetBox → name-pattern *suggestion only*). | The mock sync (§5) found 0 of 34 devices with real grouping data. |
| 5 | **Identity = serial → MAC → hostname → IP**, tenant-scoped and lower-cased. | Matches the identity used across NetBox/LM, with the guards in §3. |
| 6 | **One Royal connection per physical device**, deduped with the hub's `nw_hardware_primaries` (`core/src/nw_discovery_sync.py:60`). | The scan stores one row per SVI IP (e.g. CRSW1 has 8 rows). |

## 2. Tenant flag and export API

Tenant record (free-form dict, `StateManager.update_tenant`, `core/src/state/manager.py:701`):

```json
"royal_sync": {"enabled": true, "include_passwords": false,
               "last_pull_at": 0, "last_pull_by": "", "last_pull_devices": 0}
```

- Set by a Global Admin, or by a tenant admin for their own tenant. The tenant list shows a "Royal sync" badge with the last pull time and device count, using the usual stale-ageing colours.
- An optional `royal_exclude: true` on an nw device record keeps it out of the export.

`GET /api/royal/export?tenant=<tenant name>` (read-only):

1. Resolve the name case-insensitively. An unknown name, or a tenant the caller can't access, returns **404**, so tenant names aren't leaked.
2. If `royal_sync.enabled` isn't set, return `200 {"tenant": ..., "royal_sync": false}`. The script skips the tenant and leaves the document untouched.
3. Otherwise return device metadata; deduplication and pull tracking are not yet implemented.
4. Never include passwords, API keys, or vault references.

**Auth:** one LM service user per Royal server (e.g. `svc-royal-<server>`), assigned only to the tenants that server syncs. It uses the existing API refresh tokens (`core/src/api_tokens.py`), so tenant isolation comes from existing access rules and no new token type is needed.

## 3. Device identity

The existing code doesn't use a single identity order:

- NetBox dedupe: `serial → mac → nw_device_id → ip → hostname` (`netbox/src/netbox_dedupe.py:4`).
- LM hub: serial, else short hostname + object_type. **MAC is excluded** because VSX peers share a system MAC (`core/src/nw_discovery_sync.py:60-71`).

Royal uses **serial → MAC → hostname → IP**, with two guards:

- **MAC counts only if no other device in the tenant has it**, so VSX pairs never merge.
- **Hostname comes before IP**, because the scan stores one row per SVI IP.

The export sends a stable `uid` plus every alias. The script matches an existing Royal object by ExternalID **or any alias** (stored in a custom property), then rewrites ExternalID to `lm:<tenant>:<uid>`. A device first seen by IP that later reports a serial is therefore updated in place, not re-created.

Serial, MAC and hostname come from poll data (`cache/nw_data.json` `info`), not from the stored device record.

## 4. Royal document layout

```
LM Discovered/
  <Tenant>/                 credential objects live here (one per vault credential)
    <Site>/<Location>/<Role>/
      <device name>         URI = FQDN if known, else mgmt IP
    _Unsorted/              devices with no site/location (never hidden)
```

- The description and custom properties hold: object_type, model, all IPs, `uid`, aliases, LM id.
- Connections reference credentials by ID (`CredentialMode` = by ID).
- The script only adds, updates or removes objects whose ExternalID starts with `lm:`. Hand-made Royal entries are never touched. A tenant whose sync is turned off is skipped, not deleted.
- Concurrency: the save rewrites the whole document. Run the script off-hours or use a dedicated LM-only document.

## 5. Mock sync on live LM-HUB data (2026-11-02, read-only, in memory)

Inputs: `system.json` (nw_devices, cred_vault metadata), `tenants.json`, `cache/nw_data.json`, and the warm cache (`nb_netbox_devices`, `nb_devices`, `nb_netbox_ips`, `netsvc_dhcp_list_res`).

**Ready**
- The 51 device rows dedupe to **34 physical devices**.
- UIDs: 32 serial, 1 MAC (MM-01), 1 IP (172.16.1.203).
- Tenant name lookup works (DEFAULT / DXP / LRB).
- All 5 vault credentials are in `hub` mode, so passwords *can* be exported, which is why the `include_passwords` guard matters.

**Gaps (of 34 devices)**

| Gap | Count | Detail |
|---|---|---|
| No location | 34 | `NETBOX_GET_DEVICES` returns no `location` (`netbox/src/netbox_dcim.py:202-214`), and rack is empty. |
| Placeholder site | 33 | NetBox site is "Discovered" (or the device is missing from NetBox). Only OLKS-MGMTSW = Olathe. |
| Placeholder role | 34 | Every NetBox role is "Discovered". |
| Not in NetBox | 6 | AZ13-LFSW-1-1, AZ16-LFSW-1-1, AZ3-SPSW-1-2, AZ4-LFSW-1-2, AZ5-LFSW-1-1, 172.16.1.203. |
| No DNS name | 16 | The whole DXP AZ fleet, RSVBE-INET-2, 172.16.1.203. |
| Short DNS name only | 15 of 18 | Only CRSW1/2 and MM-01 have FQDNs. A short name depends on the client's DNS suffix. |
| SNMP-only | 11 | SSPLM TORs. Their credential is the SNMP string, not a login. |
| Never polled | 1 | 172.16.1.203: no serial, MAC or hostname, and its name is an IP. |

NetBox data quality (side finding): 1121 device rows but only 743 unique, including case-variant duplicates (e.g. BO-BOMM-ACSW01 / BO-BOMm-ACSW01). 1084 rows have site "Discovered".

## 6. Next steps (in order)

1. **Grouping fields:** add `site`, `location`, `role` to nw device records, editable via API/UI, with NetBox fill-in when NetBox holds real values.
2. **NetBox:** add `location` to `NETBOX_GET_DEVICES`. Push the 6 missing devices. Replace the "Discovered" placeholders.
3. **`login_credential`** for SNMP-only devices, or exclude them from Royal.
4. **DNS:** prefer an FQDN for the URI. Resolve the missing names from DNS/DHCP, falling back to the IP.
5. **Tenant `royal_sync` flag** and badge.
6. **`GET /api/royal/export`** reusing `nw_hardware_primaries` and the §3 identity rules, with tests.
7. **PowerShell sync script** plus its JSON config (hub, token file, document, tenant names), using `RoyalDocument.PowerShell`.

## 7. References

- RoyalDocument.PowerShell: https://docs.royalapps.com/r2023/scripting/document/cmdlet-reference/index.html
- Credentials sample: https://docs.royalapps.com/r2023/scripting/document/samples/working-with-credentials.html
- Royal Server Document Store module: https://docs.royalapps.com/products/royalserver/scripting/module-reference/module-document-store.html
- Dynamic Folder JSON (alternative, not chosen): https://docs.royalapps.com/r2023/scripting/rjson/json-schema.html
