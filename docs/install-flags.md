---
summary: "Consolidated reference for every installer and its flags across the LM system."
keywords: [agent, deploy, flags, hub, install, install_agent, install_all, install_production, installer, installers, lm, lm_cs_agent_listener, setup, spoke]
---

# Install Flags Reference

Consolidated reference for every installer and its flags across the LM system. Canonical copy in `lm/docs/`. See [architecture-topology.md](architecture-topology.md) and [environment-variables.md](environment-variables.md).

## Common spoke flags (most spoke installers)

| Flag | Meaning |
|---|---|
| `--hub <url>` | Hub WebSocket URL (often optional/`auto` → discover) |
| `--id <id>` / `--name <id>` | Spoke ID. Unified default is the **agent** id `agent-<hostname>` (one agent hosting all module roles); the per-module `<hostname>-spoke` / `<hostname>-spoke-1` default is the **legacy/standalone** path |
| `--secret <s>` | Spoke first secret (omit → pending-negotiation, await admin approval) |
| `--hub-secret <s>` | Hub root secret for mutual auth |
| `--tls-verify` | Enable hub TLS cert verification (sets `LM_HUB_TLS_VERIFY=1` + `LM_HUB_CA_CERT`) |
| `--tls-ca-cert <path>` | CA cert path (required by standalone installers when `--tls-verify`) |
| `--all-prereqs` | No-op (hub-compat placeholder) |

## lm (hub)

### `install_all.sh` — hub + one co-located agent (all modules as roles)
`--reinstall` (reinstall over existing), `--reset-secrets` (wipe spoke/hub secrets), `--reset-users` (wipe user accounts), `--exclude <csv>` (skip module roles — `cs,pxmx,opnsense,cppm,netbox,ldap,dns,dhcp,nw,le`), `--hub-only` (install **just the hub** — no co-located module roles; equivalent to excluding every module), `--tls-verify` (optional `--tls-ca-cert <path>`; defaults CA to the hub's own `$TLS_CERT`), `--no-setup-token` (leave the first-run `/auth/setup` open — dev/loopback only).

**Unified agent-spoke model:** installs ONE agent (`agent-<hostname>`) that hosts every module as a **role** — it maps each module → its `_ROLE_MAP` role and runs a single `install_agent.sh --id agent-<hostname> --roles <csv> --loopback`, instead of ten dedicated `*-spoke-1` installs. `--loopback` marks the agent co-located with the hub (hub owns `:443`): the pxmx role's agent-host listener binds `127.0.0.1:8443` (hub `/ws/agent` byte-proxies) and the cs role's `:443` listener is suppressed. Only the **agent id** is pre-approved; each role sub-spoke `{agent}-{role}` auto-approves via the parent. Connection config (NetBox URL/token, OPNsense host/key, …) now comes from the **hub push** (configure it in the WebUI), not a per-module `.env`; the NetBox *application* remains a separate install.

### `install_menu.sh` — interactive bootstrap (single master installer)
One entry point that drives every other installer. Top menu:
- **`1) Hub`** — spoke checklist → `install_all.sh --exclude <unselected>`.
- **`2) Agent`** — role-capable leaf → `agent/install_agent.sh`. Prompts `--hub` (default `auto`), `--id`, first secret, hub root secret, "Verify hub TLS certificate?", clone-only, then a **module-role checklist** (defaults to none = bare agent that loads roles later; toggle to pre-load) mapped to `--roles <csv>` via the same `MODULE_ROLE` map as `install_all.sh` (`cs→simulation, pxmx→proxmox, opnsense, cppm, netbox, ldap, dns, dhcp, henet, nw→network, le`). Selecting `cs`/simulation makes this box host the client-sim `/ws/agent` listener (`install_agent.sh` sets `LM_CS_AGENT_LISTENER=1` for a non-colocated simulation role).
- **`3) Proxmox Host Agent`** — installs/uninstalls the pxmx **node-agent** (separate `pxmx` repo, driven via curl of `pxmx/agent/install_agent.sh`); prompts the spoke IP (`--spoke-ip`, blank → auto-discover). This node-agent reports to a spoke hosting a `/ws/agent` listener (a pxmx-role spoke, or a simulation-role box with its listener enabled).
- **`4) Uninstall`** → `uninstall.sh` (guarded master teardown).

Env `LM_BRANCH` (default `main`). Re-exes as root via sudo; re-execs from a temp file with stdin on `/dev/tty` for the `curl | bash` one-liner (the legacy `generic_agent` leaf was removed — the Agent path uses the BaseSpoke-based agent).

### `agent/install_agent.sh` — the unified installer (every node is an agent)
`--hub` (optional; omit/`auto` → auto-discover), `--id` (default `agent-<hostname>`), `--secret`, `--hub-secret`, `--role <one>` / `--roles <csv>` (of `dns|dhcp|network|netbox|opnsense|ldap|simulation|cppm|proxmox|le|console|statuspage|proxy|truenas`), `--loopback` (agent is **co-located with the hub** — pxmx role binds `127.0.0.1:8443`, cs role `:443` listener suppressed; standalone omits it → listeners on `:443`), `--clone` (clone-only; id derives from hostname at runtime), `--reset-identity` (on a re-install, do not carry over the secrets or `INSTALL_UUID`: the old mTLS client cert/key are deleted (a spoke the hub already bound stays refused as `cert-required` until an admin clicks **Reprovision Cert** on its row in Setup → Spokes & Agents, or calls `POST /api/mtls/reprovision`), a fresh `INSTALL_UUID` is minted and, with no `--secret`, the hub provisions a new secret; `LOADED_ROLES` is kept. The hub keys approval by `--id`, so the same id shows as a "reimaged" spoke and stays approved; use a new `--id`, or remove the spoke in the hub first, to onboard it as a new pending spoke), `--tls-verify`/`--tls-ca-cert`.

Roles persist in `.env` `LOADED_ROLES` (durable across self-update restarts); on boot the agent spawns one `RoleConnection` sub-spoke `{agent}-{role}` per role (module_type = the role's, parent-auto-approved). `_install_role` clones the role's sibling repo + installs deps, and for `dns`/`dhcp`/`simulation`/`proxmox` runs the role's OS bootstrapping — `simulation`/`proxmox` invoke their installer's idempotent `--infra-only` (cs Kea/NIC + agent-listener cert; pxmx agent-host). Role-conditional runtime env (`LM_CS_AGENT_LISTENER`, `LM_TLS_CERT/KEY`, `LM_PXMX_AGENT_LOOPBACK`/`PORT`) is written to the agent `.env` and inherited by the in-process sub-spokes. The dedicated per-module `install_<module>.sh` scripts are superseded by this (kept only for their `--infra-only` host prep + standalone/legacy use).

### Other lm installers
`install_production.sh` (one-liner wrapper — curls `install_all.sh` from `main` and execs it; args pass through, so `install_production.sh --hub-only` works), `prep_for_imaging.sh`, `start_all.sh`, `sync_secrets.sh`, `verify_auth.sh`. The hub installs via `install_all.sh` (or `install_all.sh --hub-only` for the hub alone); every module onboards as a remote spoke/role via `agent/install_agent.sh` (see § pxmx/cs/… below for the module-repo installers the role loader invokes for host prep); the WebUI ships in the checkout at `/opt/lm/WebUI` and is served directly by the hub; and the systemd `lm.service` unit runs the hub.

## pxmx

### `install_pxmx.sh`
`--hub`, `--id`/`--name`, `--secret`, `--hub-secret`, `--tls-verify` (+ `--tls-ca-cert`; **required** on standalone), `--loopback` (opt-in co-located/all-in-one mode — **passed only by `install_all.sh`**; default is standalone `agent → spoke → hub`), `--all-prereqs` (no-op). IDs default `<hostname>-spoke`. See [pxmx.md "Agent listener modes"](pxmx.md).

### `agent/install_agent.sh`
`--spoke-ip` (preferred; auto-determines the WS URL), `--spoke-url` (advanced full-URL pin), `--id`, `--secret`. **Standalone spoke: `--spoke-ip <spoke>` is REQUIRED (just the IP; the agent auto-determines the rest)** (a standalone spoke does not broadcast `_lm-hub` mDNS, so the agent cannot auto-discover it). Auto-discovery (`--spoke-ip`/`--spoke-url` absent) applies only on the loopback/all-in-one path, where the agent discovers the **hub** and dials `wss://<hub>:443/ws/agent`.

## cs

### `lm-spoke/install_cs.sh`
`--hub`, `--id`/`--name`, `--secret`, `--hub-secret`, `--dhcp-iface`, `--no-dhcp`, `--tls-verify` (+ `--tls-ca-cert`, **required**), `--admin-token` (deprecated no-op), `--all-prereqs` (no-op). Stale `CS_API_PORT=8000` auto-migrated to 8080. `control_plane.py` CLI also accepts `--port`, `--host`, `--standalone`, `--onboarding-psk`, `--tenant-id-hint`.

### `installers/install-lxc.sh` (webui-spoke legacy)
`--branch`, `--port`, `--admin-password`, `--hub-url`, `--hub-tenant`, `--hub-psk`, `--reinstall`, `--force`.

## le

### `install_le.sh`
`--hub`, `--id`/`--name`, `--secret`, `--hub-secret`, `--tls-verify` (+ `--tls-ca-cert <path>`), `--all-prereqs` (no-op). Default `SPOKE_ID=le-<hostname>`, `HUB_URL=auto` (mDNS/DNS auto-discovery — same as every other LM spoke; pass `--hub <url>` to pin).

## netbox

### `install.sh`
`--hub`, `--id`/`--name`, `--secret`, `--hub-secret`, `--netbox-url`, `--netbox-token`, `--db-pass`, `--superuser`, `--superpass`, `--supermail`, `--netbox-version`, `--spoke-only` (skip full app — wire up the LM spoke only), `--infra-only` (inverse of `--spoke-only`: install the NetBox *application* but SKIP the LM spoke unit — used by the agent's `netbox-server` deploy role; **mutually exclusive** with `--spoke-only`), `--all-prereqs` (no-op), `--admin-token` (deprecated). Installs NetBox v4.2+, provisions custom fields, injects `CUSTOM_VALIDATORS`, registers the API token with the hub.

## opnsense

### `install_opnsense.sh`
`--hub`, `--id`/`--name`, `--secret`, `--hub-secret`, `--all-prereqs` (no-op). Keeps default PSK `lm-secret` for zero-touch.

## nw

### `install_nw.sh`
`--hub`, `--id`/`--name`, `--secret`, `--hub-secret`, `--all-prereqs` (no-op). Equals-attached `--id=…` form (values starting with `-` don't trip argparse). Clears `SPOKE_SECRET` to `""` when unset (zero-touch pending).

## ldap

### `install_ldap.sh`
`--hub`, `--id`/`--name`, `--secret`, `--hub-secret`, `--all-prereqs` (no-op). Only passes `--secret`/`--hub-secret` when non-empty (avoid argparse abort).

## cppm

### `install.sh`
`--hub`, `--id`/`--name`, `--secret`, `--hub-secret`, `--all-prereqs` (no-op). Keeps default PSK `lm-secret` for zero-touch.

## dhcp / dns

**No install scripts** in these repos (minimal/stub-style). Deployed via the agent-spoke role loader or a manual unit. Host prep + cluster-worker deployment live in the `lm` repo's `dns/install_dns.sh` / `dhcp/install_dhcp.sh`.

### `lm/dns/install_dns.sh`
`--hub`, `--id`, `--secret`, `--infra-only` (Unbound server only, no `lm-dns` spoke unit — the `dns` role manages it), and the cluster-worker trio `--member-id` / `--coordinator` / `--worker-secret` (all three required together; imply `--infra-only`). The worker trio also lays down the `lm-dns-worker` unit that dials the managing DNS module's `/ws/agent` listener (default port 8769) so this resolver is driven as one member of a cluster. `--coordinator` accepts a bare host (`10.0.1.9` → `wss://10.0.1.9:8769/ws/agent`); a remote `ws://` URL is **refused** because the worker PSK is sent in the handshake. `--ca-cert <coordinator cert>` is **required** on a worker — verification is mandatory on this leg. The coordinator install creates `/etc/lm-dns` + `/var/lib/lm-dns` + `/etc/lm-dns/tls` owned by `svc_lm` and mints a self-signed listener certificate (`--tls-cert`/`--tls-key`/`--tls-san` override it).

### `lm/dhcp/install_dhcp.sh`
`--hub`, `--id`, `--secret`, `--infra-only` (Kea server only), the HA-worker trio `--member-id` / `--coordinator` / `--worker-secret` (all three required together; imply `--infra-only`), plus `--ca-cert` (**required**), `--ha-user` / `--ha-password` / `--ha-ca` / `--ha-cert` / `--ha-key` (all **required** for an HA member) / `--ha-port` (default 8002) / `--ha-peer <ip>` (repeatable), and `--stand-down` to leave a pair.

The node-local `kea-ctrl-agent` stays **loopback-only on 8001** — it is unauthenticated, so exposing it would publish `config-set` to the network. HA peer traffic goes to kea-dhcp4's own HA listener on `--ha-port` speaking **HTTPS with mutual certificate verification** (the old separate `kea-ha-agent` unit is retired and removed); the basic-auth credentials ride inside that session, and the port is firewalled to the `--ha-peer` addresses with **persistent** nft/iptables rules. The hook libraries come from **kea-common** and the multiarch hook dir is resolved on the node. The `lm-dhcp-worker` unit dials the DHCP module's listener (default port 8770, `wss://` only). The coordinator install creates `/etc/lm-dhcp` + `/var/lib/lm-dhcp` + `/etc/lm-dhcp/tls` owned by `svc_lm`. Unloading the `dhcp-server` deploy role also stops `lm-dhcp-worker` (and any legacy `kea-ha-agent`).

## ab

### `install.sh`
None (curl|bash; stdin to `/dev/null`).

### `install_github.sh` (legacy)
`--spoke-url`, `--id`, `--secret`, `--hub-secret`, `--clone-only`.

## Notes

- **`--tls-verify` is the only TLS opt-in.** No flag = verify off (encrypt, no auth). See [architecture-topology.md](architecture-topology.md) § TLS trust model.
- **Standalone vs co-located:** `install_all.sh` (co-located) defaults the CA to the hub's own cert; standalone installers (pxmx, cs) **require** `--tls-ca-cert`.
- **No-secret = pending:** omitting `--secret` is a valid first-install state — the spoke connects unauthenticated and shows up pending in the WebUI until approved (or matches a hub PSK).
## Tenant-prefixed node-agent ids

A Proxmox node agent reports its hostname as its agent id until it is assigned to a tenant. Once the hub sees it in a tenant (the shared tenant always prefixes as `SHARED`) it sends `SET_AGENT_ID` through the spoke relay and the agent reconnects as `<TENANT>-<base id>` (for example `LRB-pxmx-cs-svr-02`); the choice is stored in the agent's `.env` as `AGENT_ID_ASSIGNED` and survives a re-install, but not `--reset-identity` or a pinned `--id`. A tenant change re-prefixes from the remembered base id. Older agents answer "Unknown command" and keep their id.

If a second machine reports an id that a live agent (seen in the last 2 minutes) already holds under a different `INSTALL_UUID`, the hub drops its frames (one rate-limited `agent_id_collision` event per hour) and, once the newcomer is in a tenant, renames it (`agent_renamed` event). An unassigned colliding machine (no tenant at all) stays blocked until it is assigned or re-installed with a unique `--id`.

After a rename the hub removes registry rows left under the agent's old or new name (matched ignoring case) that have no live connection, no session key and were never seen. The Spoke registry table shows every name in upper case.
