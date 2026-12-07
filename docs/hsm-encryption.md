# HSM envelope encryption

This optional hub feature wraps existing Fernet data-encryption keys (DEKs)
with a non-exportable key-encryption key (KEK). It changes key custody, not the
Fernet ciphertext format, spoke protocol or PSK-derived Credential Vault mode.
It is **off by default**. Enabling it requires a planned, owner-approved custody
cutover; publishing the code does not enable it.

The initial adapter supports existing **RSA-HSM keys of at least 3072 bits** in
Key Vault or Managed HSM, using managed identity. Software RSA keys, exportable
keys, release-policy keys, disabled keys and unversioned references are refused.
Other providers require a separate key-operation adapter; the secret-value
Credential Vault provider is not used as a substitute.

## What this protects

The KEK stays in the HSM. The hub stores a wrapped current DEK and wrapped
previous DEKs in a versioned JSON keyring. It unwraps them at startup and uses
Fernet locally, without a provider request for every data operation.

The DEKs and application plaintext still exist in hub memory. Guest root or a
compromised authorized process can capture them or misuse the unwrap identity.
This is not attestation, a confidential-computing boundary or protection against
root inside the running guest. Python does not provide guaranteed key-memory
zeroization.

Wrapping an existing key **does not undo earlier exposure**. Previously exported
keys, vault secrets and historical backups remain usable. Activation does not
delete those records, change retention or erase copies. Review and retire those
copies through separately authorized operations before claiming protection
against theft of those copies.

## Installation and permissions

Install optional dependencies using `install_all.sh --hsm-support`. This installs
`core/requirements-hsm.txt` with the core dependency constraints; it does not
create a cloud key, assign an identity or enable HSM custody. A reinstall that
finds HSM boot configuration installs the dependencies automatically and never
generates a raw Fernet fallback.

Provisioning and service/SKU selection remain external owner decisions. Obtain a
current provider quote and verify regional availability, identity connectivity,
recovery and deletion protection before cutover. No live HSM or account pricing
has been validated by the offline tests.

The hub identity requires metadata **GET and unwrap** for every retained exact
key version. Activation/rewrapping also needs the ability to wrap; RSA wrapping
may run locally using the public key after metadata retrieval. Unwrap requires
the service. Do not grant secret-value read, key creation, deletion, policy
administration or unrestricted vault access merely for this feature.

The default is the VM's system-assigned managed identity. For a user-assigned
identity, initial installation may set `LM_HSM_CLIENT_ID` in the boot environment.
There is no developer/CLI credential-chain fallback.

## Enable or rewrap from the WebUI

Open **Setup -> Key Vault -> HSM key custody** as a writable, interactive Global
Admin. API tokens, impersonation, tenant admins and read-only sessions cannot
use these controls.

1. Supply the existing KEK's exact versioned HTTPS key reference.
2. Select **Test HSM**. A disposable DEK is wrapped and unwrapped; no
   configuration or data is changed.
3. Select **Activate HSM custody**, or **Rewrap with this key** when already
   enabled. Confirm the restart dependency and old-copy warning.
4. Download the **recovery keyring** and keep it off-box, separately from
   encrypted archives. Refresh any stored minimum bootstrap bundle.
5. At a planned maintenance time, restart using the existing hub restart
   control, then verify login, state, spokes and recovery access.

Activation verifies that critical existing stores decrypt with the current or
previous strong keys. A plaintext/legacy critical store blocks activation
instead of silently stranding it; complete its existing migration first.
The first activation also checks nested ciphertext in live state and top-level
local stores, including compressed API-token snapshots and the mailbox. A
legacy-key dependency or a scan limit blocks publication without changing data.
Derived tenant shards/cache files and backup/history directories are excluded.

Remote hub-key ciphertext cannot be verified in this initial phase. First
activation is conservatively refused while cloud-backed hub-mode Credential
Vault records, hub-generated secret records or API-token snapshots are present,
even when those remote values already use a strong key. There is no override;
retain existing custody until an approved migration makes those stores locally
verifiable or a future remote-verification feature is available. PSK-mode
credentials are unaffected. KEK rewrap on an already-HSM hub removes no decrypt
key and does not impose this first-activation eligibility check.

All current/previous DEKs must successfully wrap and unwrap before publication.
Activation leaves the DEKs and ciphertext unchanged, preserving in-flight OIDC
cookies, and does not restart the hub automatically.

The atomic boot-config update removes `LM_FERNET_KEY`,
`LM_FERNET_KEY_PREVIOUS` and `LM_FERNET_KEY_KV_SECRET` assignments from the hub's
own `.env`; other settings are retained. External service environment overrides
must also be removed before restart. A boot with both HSM configuration and a
nonempty raw-key/secret-value source fails closed.

The keyring includes purpose, hub-context and chain-slot bindings inside each
RSA-OAEP-256 payload. Trusted boot configuration pins its complete canonical
JSON digest. The generated non-secret settings are `LM_HSM_KEYRING`,
`LM_HSM_CONTEXT` and `LM_HSM_KEYRING_SHA256`. Protect the boot configuration and
keyring against unauthorized writes. They are not a defense against an attacker
who controls the guest's boot configuration.

## Outages, rotation and rollback

An already running hub continues using its in-memory DEKs during a service
outage. A new process needs all designated key versions and cannot start if
metadata validation, unwrap, bindings or keyring validation fail. There is no
raw-key, secret-value, machine-ID or plaintext fallback in HSM mode.

Revoking identity access prevents future unwraps; it cannot erase DEKs already
obtained by a running process.

**KEK rotation** uses **Rewrap with this key** and leaves DEKs/ciphertext
unchanged. Retain the old KEK versions while any retained recovery bundle needs
them. **DEK rotation is different:** it requires an inventory and migration of
all encrypted stores, nested/cloud-backed tokens and backups. This first HSM
release does not implement that migration. The existing env-only rotation tool
refuses HSM installations, even with its Key Vault override flag, rather than
printing raw DEKs or producing unreadable state.

Do not roll back an activated installation to a version without HSM support or
disable HSM by restoring a raw-key fallback. Before activation, a code rollback
is ordinary because the feature is off. After activation, any custody downgrade
requires a separate authorized migration/recovery plan.

## Disaster recovery

HSM-mode minimum bootstrap bundles contain `hsm_keyring`, **not** `fernet_key`.
The raw-key push operation is refused. The existing encrypted self-backup
archives still use the same DEK, so the recovery keyring must be available
separately; keeping it only inside an encrypted archive is insufficient.

During initial recovery installation on an empty replacement hub:

1. Restore the downloaded wrapped keyring to an owner-only file and grant the
   replacement managed identity access to its retained key versions.
2. Seed the installer's `.env` with its absolute `LM_HSM_KEYRING` path,
   `LM_HSM_CONTEXT` from the document, and `LM_HSM_KEYRING_SHA256` computed as
   SHA-256 of `json.dumps(document, sort_keys=True, separators=(",", ":")).encode()`.
   Include `LM_HSM_CLIENT_ID` if required. Do not seed any raw Fernet source.
3. Run the initial installer. It preserves HSM custody, installs its optional
   dependencies and bootstraps encrypted state under the recovered DEK.
4. Restore the minimum bundle through the existing WebUI and continue the
   full-backup recovery procedure. The destination must already use the same
   hub context and DEK chain; mismatches are rejected before state changes.

An existing unrelated hub cannot import another hub's HSM bootstrap bundle as
an implicit key switch. Never overwrite live state or delete key versions
without an approved recovery plan. Prove restoration in a disposable
environment before relying on HSM custody.

## API

All endpoints are interactive Global-Admin-only under the existing setup gate.
Writes require same-origin HTTPS JSON, explicit activation confirmation, and
session reauthorization after provider work. Provider and disk work run off the
event loop.

| Method | Path | Purpose |
|---|---|---|
| GET | `/setup/key-vault/hsm` | Active custody metadata, no plaintext DEKs |
| POST | `/setup/key-vault/hsm/test` | Disposable wrap/unwrap; `provider`, `key_id` |
| POST | `/setup/key-vault/hsm/activate` | Same fields plus `confirm: "activate-hsm"` |
| GET | `/setup/key-vault/hsm/recovery` | Download wrapped recovery JSON |

Supported provider identifier: `azure-key-vault`.
