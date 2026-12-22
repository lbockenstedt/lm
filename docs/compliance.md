---
summary: "Tenant-scoped firewall-policy evidence and credential/API-key age reporting."
keywords: [compliance, pfsense, firewall, ports, api_keys, rotation]
---

# Compliance

**Compliance** in the left menu reports evidence for the selected tenant.
Tenant administrators see their own tenant's report. Writable Global administrators
can read and manage the active tenant's Compliance settings, accounts and API
credentials and initiate SSH audits on its devices.
The Overview tab does not change firewall policies or rotate provider API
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
Newer NW agents also report whether each runtime query was attempted and a
fixed reason when unavailable; older agents omit those optional diagnostics.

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

External dates are **administrator-reported**, not provider-verified.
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

Select **Current tenant password** in the tenant's Credential Vault rotation panel and supply the bucket pass-phrase. LM snapshots the chosen password as an immutable version; selecting or clearing it never changes a device password or deletes retained recovery versions. Staging another password in that group makes its latest version the current selection.
Selection enrolls the original vault entry in managed rotation: ordinary vault editing/deletion remains guarded even after clearing selection; use **Rotation** to change it. Proof requires the tenant's own NW spoke, so shared-spoke discoveries remain Unknown. Proof-enabled scans disable keyboard-interactive authentication and may not identify interactive-only devices; clearing selection restores legacy scan authentication.
**NW scan password evidence** appears in Compliance and the vault. Normal NW scans mark a device Current only after pinned, password-only SSH authenticates the inventory account and SSH endpoint with that password; another authenticated password is Non-compliant. SNMP, unpinned/key logins, older agents, ambiguous results, failed scans, changed device identities and evidence older than 24 hours are Unknown. Scan evidence does not establish the last password-change date.

The page also displays the existing tenant Credential Vault report: current,
non-compliant, overdue, unknown and policy-disabled targets, last verified
change and next due date. Configure the period, stage encrypted versions and
run bounded SSH checks in **Credential Vault → Credential rotation**.
An initial **Check** enrolls the credential for recovery even when authentication fails.
The retained credential/version is then protected from ordinary vault edits and deletion.
Use **Stage** to supply a new immutable version, then **Check** or an explicitly supported
**Reset password** to verify the target; a failed check never establishes rotation age.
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

## Accounts: GreenLake / Central workspace access

Open **Compliance → Accounts** for the selected tenant. Tenant administrators
can add multiple named instances using automation-readable credentials already
stored in their own Credential Vault. Writable Global administrators can manage
the active tenant's policies and accounts; read-only users can only read reports.
The global Setup configuration API excludes these tenant policies and rejects
attempts to replace them; account-removal approval must use the tenant-only routes.

In Credential Vault, choose **Login (password or OAuth2)**, check **OAuth2 account (ClearPass / GreenLake)**, enter the personal API client's **Client ID**, **Client secret**, and **GreenLake workspace ID**, and select **Automation-readable**. A client ID is not a bearer token. The **API key / token** type is only for an already generated, current GreenLake identity access token; it cannot renew itself.
Stored credentials may also use `client_id`, `client_secret`, and `workspace_id`. Paired `api_key` / `api_secret`
fields are also accepted for workspace OAuth when `workspace_id` is present.
The workspace ID accepts either 32 hexadecimal characters without hyphens or a hyphenated UUID; OAuth token requests always use compact hexadecimal IDs. Create the personal API client for the **GreenLake Cloud Platform** service. Central Classic monitoring tokens are
not interchangeable with GreenLake identity authorization. The credential
needs **User view all** permission for complete audits and permission to remove
workspace users for purge; verify these permissions on the intended workspace.
Never paste a token into the Accounts page.

**Remove instance** removes the selected LM connection, policy, cached report and local removal history after named confirmation. It never deletes the vault secret, GreenLake users or API keys. Pending vendor removals block it; saved protections must remain on another instance when other connections exist. It waits for in-flight work and stops future scheduled work for the removed connection.
Historical account names remain protected while their stable account ID is selected. On connection removal, names are retained on a sibling already protecting that ID; otherwise removal is blocked. Deselecting the ID explicitly removes its historical names. Removal also clears API-credential inventory and makes remaining inventory require a fresh audit when its connection bindings change.

New instances are **audit only**. **Audit now** reads all bounded pages of users
and GreenLake's reported `lastLogin`, without removing anyone. Reports render
from the persisted tenant cache; refreshing the page does not query GreenLake.
Successful audits run daily; failed collections are retried on a five-minute
floor. Manual audits also have a five-minute cooldown. The identity API defines
its pagination offset as pages to skip. Inconsistent or incomplete pagination,
more than 10,000 users, authentication failures and unsupported credentials
block removal rather than silently treating a partial list as complete.

Select and save **protected accounts**, especially essential administrators,
break-glass accounts, automation identities and the API credential owner.
Use the **Protected** checkbox beside each account, then **Save policy**;
the checkbox alone does not save the protection. When no operation is running,
a checked, disabled checkbox means another instance protects that account.
Protection matches the account ID or case-insensitive username, survives
renames/recreation, and applies across every account-audit instance in this
tenant. Accounts absent from a later audit retain their saved protection.
Changing protections cannot cancel a vendor removal already submitted.

The default inactivity period is **90 days**; the tenant administrator can set
1–3,650 days. Exactly the configured period is eligible. Missing, malformed,
timezone-less or implausibly future login dates are **Unknown**, never removal
candidates. `lastLogin` is GreenLake's reported login timestamp, not proof of
all Central activity or API-key usage. Confirm that this signal covers your
organization's login paths before enabling automatic purge.

Enabling automatic purge requires a complete audit less than five minutes old,
at least one protected account, and explicit approval for future workspace
removals. Credential changes invalidate removal approval; a new audit and
approval are required. Adding protections without widening an already approved
policy is allowed without another fresh audit. Disabling purge remains possible
even if its vault credential is unavailable. The approval checkbox reflects
the saved, current approval; changing the policy clears it and requires the
tenant administrator to confirm again before saving an enabled policy.

**Removal affects membership in the selected GreenLake workspace and all its
applications, not just Central. It does not delete the global HPE identity.**
An account unused for the configured period must request access again after
removal; LM does not automatically re-invite it.

Scheduled removal runs serial bounded batches of at most 100 accounts on a
five-minute floor. **Purge named batch now** submits only the displayed eligible
names under the saved, enabled policy. Before each removal LM rechecks current
membership, identity, last login, protections and policy. It durably journals
intent before DELETE and verifies membership disappearance afterward. DELETE
is never retried. A timeout or accepted-but-unverified removal stays **pending**
and the account becomes Unknown, not successful or eligible for another
automatic DELETE. A later complete audit can resolve an absent membership;
if it remains present, investigate the vendor outcome before taking action
outside this initial release. Unstarted rows are **not_attempted**, distinct
from uncertain removals. Removal history records the initiating policy/admin,
timestamp and individual outcome.

Cached evidence older than five minutes is labeled cached; failed, changed or
24-hour-old sources are Unknown. Protected accounts remain protected even when
evidence is unavailable. No live accounts were removed during development.

## After the initial release

Support for passwords governed by **Aruba Central configuration management and
templates** is queued after this release. Do not use the direct-reset adapter
for those targets: Central can overwrite a local change. That follow-up must
update the controlling configuration and verify convergence on the devices,
not merely change their local passwords.

## GreenLake API credentials

**Compliance → API Credentials** reuses the vault-linked connections configured
in **Accounts**. Page opening and **Refresh report** read cached metadata only;
**Inventory now** explicitly collects credentials. A background read-only cycle
refreshes inventory daily. GreenLake returns credentials visible to the selected
connection, not necessarily every user's keys. Creation and update dates are
metadata, not evidence of last use. There is no automatic age-based deletion.

Failed background inventories retain warm rows and back off for 5, 10, 20 minutes and so on, capped at 24 hours; connection changes do not bypass an active backoff. **Inventory now** can retry earlier after the existing five-minute minimum interval. Successful inventory or deletion inventory clears the retry state. Reports distinguish never-run, stale, failed, changed-connection and wrong-workspace evidence, and retain pending history even when its credential is missing from the current list.
Reports distinguish inventory failures from deletion failures; older or unrecognized
failure origins are labeled as an unspecified credential operation failure.
Every failure still blocks deletion until a fresh successful inventory.
Invalid retry metadata is ignored safely: inventory/background validation
diagnoses it, but repeated report reads neither repeat warnings nor change state.

The connection needs GreenLake **Workspace View** permission for inventory and
**Workspace Delete** for deletion. A GreenLake 403 during inventory is reported
as a provider denial; check the client's workspace scope and permissions.
To permit deletion, every Accounts connection
in this tenant must have available, identifiable workspace OAuth credentials
(`client_id`, `client_secret`, `workspace_id`). Opaque bearer tokens support
read-only inventory but cannot identify the automation clients that must be
protected. Keys associated with a different workspace are not deletable; this
release does not add MSP tenant filtering.

Save critical integrations under **Protected API credentials**. Protections
match credential ID or client ID, apply across this tenant's connections and
survive renames or temporarily missing rows. Identifiable Accounts connection
clients are protected automatically; protect other integrations explicitly.
These protections are separate from protected
user accounts: reliable ownership mapping is not available.
Unsaved protection edits disable inventory and deletion; reverting to the saved selections restores controls and clears old deletion consent.

Deletion is manual, one named credential at a time, with explicit confirmation
that dependent integrations may stop. It requires a complete inventory no more
than five minutes old, unchanged vault credentials, and a fresh provider check.
A durable intent is saved before sending the single DELETE request. Confirmed
absence from the same connection's credential inventory records deletion;
token invalidation timing is not proven by that check.

A failure before sending DELETE is `not_attempted`; a connection change after
durable intent retains its specific connection-change explanation.
A DELETE HTTP 404 remains `pending`: absence versus scope/visibility is not
established by that response. LM retains the cached row and its inventory
timestamp, makes no removal claim and never repeats DELETE. A later separate,
complete inventory can reconcile absence under the same source client and workspace.
If an operation and its final history write both fail, the explicitly captured
operation error retains its original cause and reports the secondary save failure.
A successful operation whose final save fails reports the storage failure,
not an unrelated exception from its caller; cancellation remains cancellation.

Inspect **Deletion history** after every attempt. A definite provider rejection
is recorded as `rejected`; an uncertain request or failed verification remains
`pending` and blocks retry through every connection in this tenant. A later
complete inventory can reconcile absence only under the same source client and
workspace. No request is automatically retried. This feature neither creates,
resets nor rotates keys, and does not manage Classic Central tokens.

## API

- `GET /tenant/compliance?tenant=<selected tenant>`: cached report and metadata.
- `POST /tenant/compliance/audit`: `{tenant, device_id}`; explicit read-only NW collection.
- `POST /tenant/compliance/keys`: `{tenant, provider, name, vault_name, issued_at, expires_at}`.
- `GET /tenant/compliance/accounts?tenant=<selected tenant>`: cached account reports.
- `POST /tenant/compliance/accounts/instances`: `{tenant, name, vault_credential: {bucket, name}}`.
- `POST /tenant/compliance/accounts/instances/remove`: `{tenant, instance_id, instance_name, confirm_remove: true}`; local connection removal only.
- `POST /tenant/compliance/accounts/policy`: `{tenant, instance_id, period_days, protected_ids, auto_purge, confirm_workspace_removal}`.
- `POST /tenant/compliance/accounts/audit`: `{tenant, instance_id}`; read-only collection.
- `POST /tenant/compliance/accounts/purge`: `{tenant, instance_id, user_ids}`; named approved batch.
- `GET /tenant/compliance/credentials?tenant=<selected tenant>`: cached credential reports.
- `POST /tenant/compliance/credentials/audit`: `{tenant, instance_id}`; read-only inventory.
- `POST /tenant/compliance/credentials/protection`: `{tenant, instance_id, protected_ids}`.
- `POST /tenant/cred-vault/rotation/current`: `{bucket, name, psk}`; immutable password selection for normal NW scan reporting by a tenant admin or a Global Admin in the active tenant; an empty name clears the selection.
- `POST /tenant/compliance/credentials/delete`: `{tenant, instance_id, credential_id, credential_name, confirm_integration_impact: true}`; one explicitly confirmed credential.

Dates are UTC epoch seconds or `null`. Writes and audits require a non-read-only
owning tenant administrator or Global administrator in the active tenant.
