---
summary: "Hub-side encrypted store for the secrets modules need — DNS-01 credentials for Let's Encrypt, the Hurricane Electric DDNS key, serial-console logins, and generic API…"
keywords: [api_token, apikey, automation_get, cred_vault, credential, credentials, ddns_key, lm, net_services, password, passwords, secrets, token, vault]
---

# Credential Vault

Hub-side encrypted store for the secrets modules need — DNS-01 credentials for
Let's Encrypt, the Hurricane Electric DDNS key, serial-console logins, and
generic API keys/tokens. Secrets are **encrypted at rest** (Azure Key Vault when
configured, otherwise a Fernet-encrypted blob in hub state) and, critically, are
**never sent to the browser**: a module stores only a `{bucket, name}` reference
and the hub resolves the plaintext unattended at use-time. Canonical code:
`core/src/cred_vault.py` (engine) and `core/src/routes/cred_vault.py` (routes).

LM-issued LLM API keys are different: the new key is shown once to its owner.
Only its hash is stored, in the configured cloud vault or Fernet-encrypted on
the hub when no cloud vault is enabled. No human vault passphrase is needed.
See [LLM API keys](llm.md#openai-chat-adapter-for-copilot-cli) for recovery.

## Concepts

The tenant **Compliance** menu also reports credential history and API-key age
for LabManager, Aruba Central and Mist. External key dates are declared by the
tenant administrator, not inferred from vault updates; provider-side rotation
is not implemented. See [Compliance](compliance.md).

**Compliance → Accounts** uses automation-readable GreenLake identity credentials
from the selected tenant's vault. Choose **Login (password or OAuth2)**, check **OAuth2 account (ClearPass / GreenLake)**, enter **Client ID**, **Client secret**, and **GreenLake workspace ID**, and select **Automation-readable**. The resulting secret contains `client_id`, `client_secret` and `workspace_id`. A personal client ID alone is not an access token; **API key / token** requires a generated, current GreenLake access token. The Accounts page accepts references
only. Multiple instances have separate audit policies and shared tenant protections.
Credential changes require fresh audit/approval before workspace removal.

**Compliance → API Credentials** reuses these connections without exposing key
values. Inventory needs **Workspace View**; deletion needs **Workspace Delete**
and identifiable `client_id`, `client_secret`, `workspace_id` credentials for
every Accounts connection in the tenant. Opaque tokens or unavailable credentials
block deletion because LM cannot identify all Accounts connection clients.
Save protected integrations separately from protected user accounts. Deletion
requires one named confirmation and a fresh inventory; uncertain outcomes remain
pending, never automatically retried. There is no automatic age-based key
cleanup, key generation/reset/rotation, or Classic token deletion. See
[Compliance](compliance.md) for scope limitations and history reconciliation.

### Random password generator

Add/Edit login secrets and rotation staging offer **Generate password**: default
24 characters, upper/lowercase, numbers and specials. Choose 8–128 characters
and toggle numbers/specials. Every selected class is included using secure
system randomness. It fills the masked password field only; Save/Stage is still
required. It neither creates provider API keys nor resets devices.

### Editing descriptions

Use **Description** in an entry's table row to edit only its descriptive text; an empty description clears it. The stable name, underlying value, retained versions and existing references stay intact.
Original creation/update dates and verified rotation dates remain unchanged. Description edits have separate time/actor metadata and require the bucket passphrase.

## Tenant credential rotation

An assigned **tenant administrator** can expand **Credential rotation** in their
tenant's vault bucket, set a period of 1–3,650 days, and enable the compliance
policy (disabled by default, with a suggested 90-day period). This is not a
system-wide policy; Global Admin vault access does not grant this operation.

Select an existing automation-readable credential and stage a new password or
API credential with the bucket pass-phrase. Staging creates a separate encrypted
vault version, preserves the old credential, and does **not** change a device.
Enrolled credentials and their versions cannot be overwritten, moved or deleted
through ordinary vault actions. Changing the account identity is not rotation.

The report lists tenant-owned module records referencing these credentials.
**Check SSH** uses the owning tenant's NW spoke and tries at most the newest and
the target's last verified or inventory-referenced recovery password, with a five-minute cooldown and mandatory
`LM_NW_KNOWN_HOSTS` host-key pinning. SSH keys/agents cannot satisfy the check.
An authenticated older version is non-compliant, even when age enforcement is disabled. Timeouts, unsupported commands,
unknown history and evidence older than a day are unknown, not proof of a bad
password. A verified transition from an older to a newer version records the
last verified rotation; repeated checks do not reset that date. The new verified
reference is saved and re-pushed to NW so subsequent polling uses it.

The period determines the next due date and overdue status. Vault `updated_at`
is never used as device-change evidence. The report and counts contain no secret
values. API credentials can be staged and reported, but provider-specific checks
and scheduled automatic changes are not implemented. **Reset password** supports
explicit resets on SSH-managed AOS-CX accounts and named AOS-S managers, with verified login, saved-state
checks and recovery using retained versions; see [Compliance](compliance.md).

API: `GET /tenant/cred-vault/rotation?bucket=`, and POST
`/tenant/cred-vault/rotation/policy`, `/rotation/stage`, `/rotation/check`, `/rotation/apply`.
These operations require an assigned tenant-admin role and an exact live tenant
bucket. Report reads perform no device calls. Current-password selection also permits a writable Global Admin in the active tenant.

### Following Current Password in NW and Console

A Global Admin can select a password in the active tenant's bucket under **Current tenant password**, using that bucket's pass-phrase. Only that tenant's automation-readable passwords appear, and the selected vault entry carries a **Current Password** badge. NW scan credentials using Current Password resolve the selection on their next scan. Connected NW device and Console bindings are not refreshed by this action; a tenant admin must re-save the selection to refresh them.

A tenant admin can select **Current Password** instead of a named vault entry in
NW device/scan credentials and Console's credential-source control. The binding
follows the latest staged version of the selected tenant password, so rotation
does not require selecting the account again in each module. Switching to a
different current group also refreshes these bindings; clear them back to named
credentials before clearing the tenant's current-password designation.

NW retains each configured device/scan username and requires an owning-tenant
NW spoke. Ancillary enable, API-token and SNMP fields are supplied only when the
selected current entry carries them; old inline secrets are not used as fallback.
Use a named entry for a separate API/SNMP credential.
While a module uses this password source, stage only password changes in its
selected group; keep separately rotating API/SNMP credentials in named entries.
Console uses the current vault login's username and password, ignores the named/shared account sweep in
this mode, and requires a nonempty username. Neither mode renames a device account
or resets its password.
In Console's account list, **Use all** and **Save selection** switch back to
named-account mode.

Saving a source or staging a new version refreshes the affected tenant's modules.
Saved-but-pending delivery is reported separately; disconnected agents resolve
the latest source on reconnect or their next seed. Agents can retain previously
delivered configuration while delivery is pending. An unavailable current source
never resolves to a retained, named, shared or inline credential instead.
Pending results distinguish no matching connected agent from incomplete delivery;
neither means that a device accepted the password.
Configuration delivery is not evidence that a device password changed: use the
verified rotation report and current-password scan evidence described above.
NW polling may fail after staging until the affected devices accept the new password.

API: POST `/api/console/credentials/selection` accepts
`{"source":"current_password","tenant":"<tenant>"}`. Explicit `"source":"named"`
without `selected` preserves the named selection; `selected: null` clears it.
Legacy requests without `source` retain their existing selection semantics.
Malformed JSON and non-object bodies return HTTP 400 without clearing the selection.
The NW vault reference is
`{"bucket":"<tenant>","source":"current_password"}`. Source/report responses
contain no password values. Description edits use
POST `/tenant/cred-vault/secret/description` with bucket, name, description and PSK.

### Buckets — one per tenant + the Global-Admin slot
Each **bucket** holds one tenant's secrets. A tenant-admin can reach only their
own tenant buckets; a **Global Admin** can reach every tenant bucket **plus** the
special `__admin__` slot ("Global Admin slot") for cross-tenant / infrastructure
credentials (e.g. the shared Hurricane Electric credential, the shared console login). `__admin__` is
excluded from tenant-admin reach. (`cred_vault.py:1-15, 62-68`;
`routes/cred_vault.py:68-83`.)

A bucket is listed for **every** tenant — including `default` (the DEFAULT
tenant), which is a real tenant that owns real spokes. It used to be hidden as a
"system" bucket, which meant a Global Admin could not store a credential for the
DEFAULT tenant at all, so no scan-credential set could be built for it and an
`nw` agent bound to `default` had nothing to scan with.

A bucket that matches **no** tenant and is not `__admin__` is reported as
**orphaned** (`is_orphan`) and labelled as such in the UI. Orphans only exist
because they hold secrets (e.g. a bucket created by typing a free-text name like
`admin`); nothing tenant-scoped can ever reference one, and a tenant-admin can
never reach it. Do not confuse an orphan named `admin` with the real Global
Admin slot, which is `__admin__`.

An orphan can be cleared up: a Global Admin gets a banner offering **Move a
secret out…** (rescue the credential into a bucket something can actually
reference) and **Delete this bucket**. See *Rescuing and removing an orphaned
bucket* below.

An orphan whose id differs from a tenant's only by case or surrounding spaces
(`ACME` next to `acme`) also blocks that tenant's vault logins for `nw` scans:
the hub can't tell which bucket is the tenant's, so it offers neither and
refuses a scan that needs them (see [nw.md](nw.md), Troubleshooting). Moving
the secrets into the tenant's bucket and deleting the orphan fixes it.

Two independent gates protect a secret:
- **Reach** (role) — which buckets you can see at all.
- **Pass-phrase / PSK** (knowledge) — whether you can *decrypt* an interactive
  secret. (`cred_vault.py:17-23`.)

### Secret modes — `psk` vs `hub` (automation-readable)
Every secret is stored in one of two modes (`cred_vault.py:24-35`):

| Mode | Encryption | Who can read it |
| :--- | :--- | :--- |
| `psk` (default, strongest) | key derived from the bucket **pass-phrase** via scrypt | interactive reveal only, with the PSK — **no** unattended access |
| `hub` (automation-readable) | the hub's **Fernet** key | the hub resolves it unattended via `automation_get`; interactive reveal still needs the PSK |

Modules that must resolve a secret without a human present (LE issuance, HE.NET
pushes, console auto-login) require **`hub`** mode — the add-secret form forces
and locks it for those types.

### Storage backend — Azure Key Vault or local Fernet
The hub picks the backend per `_vault_available(hub)` (true when a Key Vault
`vault_url` is configured, `cred_vault.py:140-147`):
- **Azure Key Vault** when configured — ciphertext lives in Key Vault
  (`_store_put/_get/_del` via the `key_vault` REST broker).
- **Local fallback** otherwise — ciphertext lives in hub-state `blobs`.

Either way the value is Fernet-encrypted before it leaves the hub
(`cred_vault.py:157-184`). Key Vault config env: `LM_KEYVAULT_URL`,
`LM_KEYVAULT_CLIENT_ID` (`core/src/security/credential_store.py:94-96, 165-183`).

## Secret types & value shapes

The add-secret form (`WebUI/main.js:4486-4625`) supports:

| Type | Value shape | Used by |
| :--- | :--- | :--- |
| `login` | `{username, password}` or OAuth `{client_id, client_secret}` with `workspace_id` for GreenLake | logins, ClearPass, GreenLake |
| `apikey` | `{apikey}` | generic |
| `apipair` (API key + secret) | `{api_key, api_secret}` — always automation-readable | firewalls (e.g. OPNsense) |
| `token` | `{token}` | generic |
| `dns` (DNS) | `he-login`: `{provider, he_username, he_password}`; others: `{provider, dns_creds}` (INI) | LE DNS-01 issuance (and shared with HE.NET) |
| `henet` | `{ddns_key}` | HE.NET (and shared with LE) |
| `console` | `{credentials: [{username, password}]}` | Console |
| `generic` | `{[key]: value}` | anything |

`dns` providers: `he-login`, `cloudflare`, `rfc2136`, `route53`
(`WebUI/main.js:20939-20953`). A secret's non-secret `fields` metadata (the list
of value keys) is what pickers use to recognize, e.g., a Hurricane Electric
credential.

## HTTP API (`/tenant/cred-vault/*`)

All routes are tenant-admin / Global-Admin only at the middleware layer
(`routes/cred_vault.py:1-17`). Pass-phrase-guarded routes are wrapped by
`_guard` (maps domain errors → HTTP 400/503/502).

| Method + path | Purpose | PSK? |
| :--- | :--- | :--- |
| `GET /tenant/cred-vault/buckets` | list reachable buckets + PSK status + counts (GA sees all + `__admin__`) | no |
| `GET /tenant/cred-vault/secrets?bucket=` | list secrets in one bucket (names + metadata, no values) | no |
| `GET /tenant/cred-vault/automation-secrets[?type=]` | list only `hub`-mode secrets across reachable buckets — the **picker source** for module references | no |
| `POST /tenant/cred-vault/psk` | set/rotate a bucket pass-phrase (rekeys `psk`-mode secrets) | — |
| `POST /tenant/cred-vault/reset-psk` | **Global Admin only** — last-resort reset of a lost/corrupted pass-phrase, no old pass-phrase required | — |
| `POST /tenant/cred-vault/secret` | create/update a secret (`value` object, `mode`, `type`, `description`) | ✔ |
| `POST /tenant/cred-vault/reveal` | reveal plaintext (response is `no-store`) | ✔ |
| `POST /tenant/cred-vault/delete` | delete a secret | ✔ |
| `POST /tenant/cred-vault/move-secret` | **Global Admin only** — move one secret to another bucket (metadata re-point, no copy) | only for `psk`-mode |
| `POST /tenant/cred-vault/delete-bucket` | **Global Admin only** — delete a bucket outright; refuses `__admin__` and live-tenant buckets | — |

The `automation-secrets` endpoint is the key to the "store once, resolve
unattended" pattern: it returns hub-mode secrets across **every** reachable
bucket **including** the `__admin__` slot, with no pass-phrase — so a module
picker sees automation keys a per-bucket PSK-gated listing would hide.

## How modules consume vault secrets

Hub [cloud LLM profiles](llm.md) require a reference in the profile tenant's
Vault bucket. The hub resolves the API key at dispatch; it is not pushed to
workers or stored inline.

The pattern: the module stores just a `{bucket, name}` reference; a server-side
resolver calls `cred_vault.automation_get(hub, bucket, name)` at use-time and
injects the plaintext into the outbound command. The browser never sees the
value.

- **Let's Encrypt (le)** — DNS-01 credentials are added in the vault (not the old
  LE form). Resolve: `_le_resolve_vault_dns_cred()`
  (`core/src/routes/net_services.py:487-541`); the tenant's chosen ref persists in
  `global_config["le_vault_dns_creds"]` (`net_services.py:543-555`) and re-syncs to
  the spoke on reconnect (`core/src/le_cache.py:103-161`). See [le.md](le.md).
- **HE.NET (henet)** — `_henet_resolve_account_login()`
  (`core/src/routes/net_services.py`) resolves the assigned ref (the tenant's own
  slot, else the global slot) to the HE.NET account login (email + password) for
  the hub-side web writes and Import; the scheduled re-sync picks the same slot
  with `henet_sync.cred_ref_for_scope()`. The global assignment persists in
  `global_config["henet"]["vault_credential"]` and a tenant's in
  `global_config["henet"]["tenant_credentials"]`, via `GET/POST/DELETE
  /api/henet/credential`. **One Hurricane Electric credential serves both LE and
  HE.NET** — the picker accepts `henet` DDNS-key secrets *and* shared `dns`
  Hurricane-Electric secrets, and saving one checks that it holds a usable key
  or password (`_henet_extract_ddns_key`). Writes and Import need the account
  login, so a bare DDNS key is refused there with a 422. See [henet.md](henet.md).
- **Console** — `_console_load_credentials_resolved()`
  (`core/src/routes/console.py:451-465`) prefers the `__admin__` slot secret
  `console-auto-credentials` (`type=console`, `mode=hub`); `POST
  /api/console/credentials/to-vault` migrates existing creds into the vault
  (`console.py:1107-1136`). See [console.md](console.md).
- **ClearPass Network Devices (RADIUS/TACACS)** — a `radius` secret
  ("RADIUS / TACACS shared secret", fields `radius_secret` / `tacacs_secret`,
  mode forced to hub) in a tenant's bucket makes the endpoint sync register
  every tenant subnet as a ClearPass Network Device with those secrets
  (`endpoint_sync.sync_tenant_nads`). See [cppm.md](cppm.md).
- **Module connections (NAC / network devices / IPAM / firewalls)** — a saved
  connection instance may carry a `vault_credential` `{bucket, name}` reference
  instead of an inline secret. `core/src/instance_vault.py` (`SECRET_FIELDS`)
  maps each product's secret fields to the vault-secret aliases: **ClearPass**
  (`nac_instances`) → `client_secret` / `user` / `password`; **network devices**
  (`nw_devices`) → `password` / `enable_secret` / `api_token` / `snmp_community`;
  **NetBox/IPAM** (`ipam_instances`) → `api_token`; **SNMPv3 firewalls**
  use a dedicated tenant API pair (key = authentication passphrase, secret = privacy passphrase, each at least 8 characters). The hub resolves these only for validation and live read-only requests to the selected local LM Agent. **OPNsense firewalls**
  (`firewalls`) → `api_key` / `api_secret` (an "API key + secret" secret,
  or a "Login" secret whose `username`/`password` alias onto them); **TrueNAS**
  (`truenas_appliances`) → `api_key`; **Active Directory connections**
  (`ad_connections`) → `bind_password`, and a `username` in the secret
  replaces the typed `bind_user`. On save the inline secret is stripped and the ref
  validated; at push time `instance_vault.overlay()` fills the field(s) the
  resolved secret carries before the config reaches the spoke — this covers the
  add/update routes (`routes/firewall.py`, `routes/tenant_devices.py`) AND the
  spoke-reconnect re-push (`main.py`'s `module_key == 'opn'` branch), so a
  vault-backed firewall still authenticates after an hourly self-update
  restart. See [cppm.md](cppm.md) and [netbox.md](netbox.md).

**Vault enabled → secrets come only from the vault.** Once a cloud vault is
available (`cred_vault._vault_available`), `validate_ref` rejects inline
secrets for every product above, and **firewalls must carry a
`vault_credential`** (`instance_vault.VAULT_REQUIRED`). The Add/Edit device and
instance forms match: `automation-secrets` returns `vault_available`, and when
it is true the secret inputs are hidden (and not sent), and the firewall form
requires a vault pick (`_fillVaultCredSelect(..., {inputIds, required})`).
Active Directory connections are **vault-only** (`instance_vault.VAULT_ONLY`):
their bind password is refused inline even when no cloud vault is set up, so
it is never stored in `global_config` or returned by the list route. The
secret must sit in the connection's own tenant bucket (not another tenant's,
not the `__admin__` slot). The Setup list returns the credential by name
only, with `bind_password_set`; the bucket stays on the hub. See
[ldap.md](ldap.md#active-directory-read-only).

## WebUI

The **Credential Vault** appears in the left nav for tenant-admins / admins
(`_credVaultNavHtml()`, `WebUI/main.js:3033`). The screen (`loadCredVault()`,
`WebUI/main.js:4329+`) lists buckets and their secrets; **+ Add secret**
(`_cvAddSecretModal` → `_cvRenderAddFields` / `_cvDnsRenderFields` →
`_cvDoAddSecret`) picks a type and (for automation types) forces `hub` mode;
**Reveal** (`_cvRevealModal`) prompts for the bucket pass-phrase.

For an orphaned bucket a Global Admin also sees an amber banner with
`_cvMoveSecretModal()` and `_cvDeleteBucketModal()`. The move modal hides the
pass-phrase fields entirely when the selected secret is `hub`-mode, since none
is needed; the delete modal names every secret that would be destroyed and
requires a tick-box before it will do so.

## Gotchas

- **An unreadable vault looks exactly like an empty one.** `automation_list_by_type`
  is a best-effort scan: per-secret failures are skipped so one bad record can't
  break a sweep. That made a *backend-wide* fault (expired Key Vault credentials,
  an unreachable vault, a broken OIDC client assertion) indistinguishable from
  "no secrets are configured" — every consumer just saw an empty list. Failures are
  now logged per record, plus a single `vault: ALL N automation-readable secret(s)
  of type … failed to decrypt` error when nothing at all could be read. If a
  feature reports no credentials while the Credential Library clearly lists them,
  check the hub log for that line before hunting in the UI.
- **Never pass a shared `httpx.AsyncClient` into a helper that owns it.** The vault
  reuses one client across a concurrent `asyncio.gather` fetch. Helpers must borrow
  it via `http_client.shared_client(http, timeout)`; the old
  `async with (http or httpx.AsyncClient(...))` form re-enters the caller's client
  (`RuntimeError: Cannot open a client instance more than once`) and would close a
  client it doesn't own. A test guards the whole `core/src` tree against the pattern
  returning.

- **`psk`-mode secrets can't be resolved unattended** — a module that needs a
  credential (LE/HE.NET/console) must have it stored in **`hub`** mode. The
  add-secret form forces this for those types.
- **The picker only shows `hub`-mode secrets** (`automation-secrets`). A secret
  saved in `psk` mode won't appear as an assignable module credential.
- **Infra credentials belong in `__admin__`** — only a Global Admin can reach
  that slot; it's where cross-tenant keys (HE.NET DDNS, shared console login)
  live so they aren't tied to one tenant bucket.
- **Rotating a bucket PSK rekeys only `psk`-mode secrets** — `hub`-mode secrets
  are encrypted with the hub key, not the PSK (`cred_vault.py:223-255`).
- **A lost pass-phrase is recoverable, as a last resort.** `POST /psk` can only
  *rotate*, because it verifies the old pass-phrase first; a forgotten one used
  to brick the bucket through the UI forever. A **Global Admin** can now
  `POST /tenant/cred-vault/reset-psk` (surfaced as "Lost the current
  pass-phrase? Reset it" in the set/change modal). The blast radius is exactly
  the `psk`-mode secrets:
  - `hub`-mode secrets are keyed on the hub Fernet key, **not** the
    pass-phrase, so they survive a reset untouched and keep serving automation.
    A bucket holding only `hub`-mode secrets resets with **zero** data loss.
  - `psk`-mode secrets are already undecryptable once the pass-phrase is lost,
    so they can only be discarded — which the endpoint refuses unless
    `confirm_destroy` is sent. Those credentials must then be re-entered.

  The reset is audit-logged with the acting account. A non-Global-Admin gets a
  404, not a 403, so the door isn't advertised.
- **Moving a secret does not copy it.** The at-rest blob name is a random id,
  not derived from the bucket, so `move-secret` re-points metadata rather than
  writing a second copy and deleting the first — the credential never exists in
  two buckets at once and is never briefly missing. `hub`-mode secrets are keyed
  on the hub Fernet key, so no pass-phrase is needed for either side;
  `psk`-mode secrets are keyed on the **source** bucket, so both `psk` and
  `to_psk` must be supplied and the value is re-encrypted under the
  destination's key. A move refuses to overwrite a same-named secret in the
  destination.
- **A bucket could be created but never removed.** `list_buckets` derives from
  the pass-phrase records UNION the secret records, so a bucket created by
  typing a free-text name lingered in every Global Admin's picker forever —
  inviting credentials to be stored somewhere no tenant-scoped code can
  reference. `delete-bucket` removes it, and:
  - always refuses `__admin__`, which is load-bearing infrastructure
    (IPAM/NetBox and the HE.NET + Let's Encrypt DNS credentials resolve
    through it);
  - refuses any bucket that belongs to a **live tenant** — those follow the
    tenant lifecycle; delete the tenant instead;
  - refuses to destroy leftover secrets unless `confirm_destroy` is sent, and
    deletes their backing blobs when it does, so nothing is left alive in Key
    Vault after the operator is told it was destroyed.

### Rescuing and removing an orphaned bucket

If the pass-phrase is also lost, none of this is blocked as long as the secrets
are `hub`-mode:

1. **Reset the pass-phrase** (`reset-psk`) — loses nothing if every secret is
   `hub`-mode.
2. **Move each secret out** (`move-secret`) into a bucket that matches a real
   tenant, or into `shared` if it is genuinely cross-tenant.
3. **Delete the bucket** (`delete-bucket`).
4. If the credential was meant for scanning, build an `nw` scan-credential set
   referencing it so the tenant's agent can finally use it.
LLM cloud overflow profiles are Vault-only. In **LLM → Settings**, select an automation-readable API credential from the profile's tenant or Shared bucket. Lab Manager stores the reference and resolves the key only when dispatching an eligible public PR summary.

# Console Direct Port Access

Enabling DPA requires an automation-readable vault secret with a `password` of at
least eight characters. Select a secret in the console server's tenant bucket
(the Global Admin bucket for shared or unassigned servers). The console stores
only a password hash; saving DPA settings reapplies the current vault password.
Telnet DPA remains unauthenticated.
