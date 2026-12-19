---
summary: "Tenant-scoped firewall-policy evidence and credential/API-key age reporting."
keywords: [compliance, pfsense, firewall, ports, api_keys, rotation]
---

# Compliance

**Compliance** in the left menu reports evidence for the selected tenant.
Tenant administrators see their own tenant's report. Global administrators can
read a selected tenant's report, but cannot initiate SSH audits on its devices.
This first iteration does not change firewall policies or rotate provider API
keys. The separate Credential Vault action can explicitly reset an existing
local account on an SSH-managed AOS-CX switch or a named AOS-S manager using its
staged password.

## pfSense firewall audits

Add a **pfSense Firewall** in device inventory. Assign it to the tenant's NW
agent and select a username/password credential in that tenant's Credential
Vault. Existing fleet push and reconnect flows resolve the credential for NW;
no plaintext password is stored in the inventory or sent to this page.

**Audit now** contacts that NW agent. It uses password-only SSH with a pinned
host key from the agent's `LM_NW_KNOWN_HOSTS` file, reads `/conf/config.xml`, and
attempts read-only `pfctl` queries for the active filter and NAT rules, including
anchors. The account needs permissions to read those sources. There is no
configuration edit, service reload, arbitrary-command input or authentication
fallback. Attempts have a five-minute cooldown.

NW parses the configuration in memory and sends only projected JSON evidence:
configured rule order, interface/direction, pass/block action, protocol and IP
version, source/destination addresses and ports, static alias expansions,
disabled/floating/quick/logging flags, schedules, gateways and explicit NAT
translations. Raw XML, user password hashes and private-key sections are not
retained or returned. Input and expanded evidence are size-limited.

**View policies** opens cached rules and NAT mappings. A page load or
**Refresh report** never contacts a firewall. Successful evidence is persisted
across hub restarts. A failed collection keeps the last successful evidence as
historical but marks the current audit **Unknown**. Evidence older than 24 hours
is also Unknown; a cached label appears after five minutes. Missing active
ruleset permissions produce partial evidence, not a complete audit.

Firewall policy compliance is **Not assessed** until tenant criteria are
defined. Configured pass rules are not proof of an Internet-reachable or
listening service. Dynamic aliases, effective rule precedence, interface
groups, automatic rules/NAT, schedule evaluation and full packet-flow
simulation are not resolved. Runtime reads record collection status, line
counts and hashes, not an evaluated exposure map. IPv4/IPv6 settings and
unresolved inputs remain visible rather than being silently guessed.

## API-key age

Register **LabManager**, **Aruba Central** or **Mist** keys with an existing
tenant vault reference, a human label, the current key's issue/last-rotation
date and optional expiry. The form accepts metadata only, never a key value.
Re-saving the same provider/vault reference updates its tracked dates.

External dates are **tenant-admin reported**, not provider-verified.
An unknown issue date stays Unknown; a vault edit does not reset key age.
The report shows age in days, expiry and a due date using the tenant's
Credential Vault rotation period. With the period disabled, due enforcement
is disabled; recorded expiry still reports expired keys. This is rotation
planning evidence, not proof that a provider accepts a key.

The current caller's tenant-bound **LM LLM API keys** are included automatically
from LM's hash-only token metadata, with LM-issued dates. Other users' keys,
other tenants' keys and multi-tenant token families are not automatically
attributed to this tenant. Other LM keys can be registered through a vault
reference. No Aruba Central or Mist API call is made to discover or change keys.

## Credential rotation evidence

The page also displays the existing tenant Credential Vault report: current,
non-compliant, overdue, unknown and policy-disabled targets, last verified
change and next due date. Configure the period, stage encrypted versions and
run bounded SSH checks in **Credential Vault → Credential rotation**.
Staging does not reset a device password. **Reset password** is available only
for a supported SSH-managed Aruba switch with a staged newest and previous password.
The adapter keeps the existing account/group, requires a pinned SSH host and
disabled SSH debug logging and local-only SSH authentication. CX accepts distinct
1–32 printable-ASCII passwords. AOS-S accepts 1–64 printable-ASCII characters
without spaces and requires an explicitly configured manager username and
`include-credentials` already enabled in both running and startup configuration.
The adapter never enables that storage policy, renames a manager or changes an
operator/AAA account. AOS-S uses `password manager user-name <USERNAME>` prompts
and `write memory`; CX uses its local-user prompts and configuration-copy command.
It checks the running/startup baseline before changing anything, prompts for
the new password without putting it into CLI command syntax, verifies a fresh
new-password login, and saves only a password-only configuration difference.
Other unsaved/concurrent changes block the operation. Failed operations attempt
to restore and verify the previous password; inconclusive outcomes require
manual recovery using the retained vault versions and remain Unknown.
Repeated latest-password requests do not reassign the password or reset its age.
The generic `NW_RUN_CONFIG` method and resets on other device families remain
unsupported. There is no scheduled automatic reset.

## After the initial release

Support for passwords governed by **Aruba Central configuration management and
templates** is queued after this release. Do not use the direct-reset adapter
for those targets: Central can overwrite a local change. That follow-up must
update the controlling configuration and verify convergence on the devices,
not merely change their local passwords.

## API

- `GET /tenant/compliance?tenant=<selected tenant>`: cached report and metadata.
- `POST /tenant/compliance/audit`: `{tenant, device_id}`; explicit read-only NW collection.
- `POST /tenant/compliance/keys`: `{tenant, provider, name, vault_name, issued_at, expires_at}`.

Dates are UTC epoch seconds or `null`. Collection and key-metadata writes
require an owning, non-read-only tenant administrator.
