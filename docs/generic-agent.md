---
summary: "The agent-spoke — a spoke of the hub that, on LOADROLE, clones a sibling repo and swaps in a real spoke class."
keywords: [agent, agent_spoke, behaviors, dhcp, dns, generic, install_agent, lm, load_role, loaded_roles, loadrole, module_type, pxmx, role]
---

# Agent (lm/agent)

The **agent-spoke** — a spoke of the hub that, on `LOAD_ROLE`, clones a sibling repo and swaps in a real spoke class. Not a separate repo — lives under `lm/agent/`.

> **The legacy `generic_agent/` leaf was removed** (commit `3ddda2c` — "delete the legacy protocol-incompatible generic_agent leaf"). It could not adopt a session key or handle the current mutual-auth protocol. Everything below describes the current **agent-spoke** (`agent/src/agent_spoke.py::GenericAgent`, a `BaseSpoke` subclass); `install_menu.sh`'s "Agent" path now runs `agent/install_agent.sh`, not the deleted leaf.

## Role & module_type

- `agent/src/agent_spoke.py::GenericAgent` — a spoke of the hub that, on `LOAD_ROLE`, clones a sibling repo and swaps in a real spoke class. Its base connection registers `module_type="agent"`; each loaded role opens a separate sub-spoke connection under the role's real `module_type`.

## What it does

`AGENT_FIREWALL_SNMP` runs on the selected tenant’s base LM Agent without loading a role. The hub sends one management IPv4 address, UDP port, SNMPv3 username and vault-resolved authentication and privacy passphrases over the agent connection. The agent returns `SUCCESS` with identity, uptime and interface rows or `ERROR` without raw device diagnostics. See [Firewalls](opnsense.md).

The agent is what you install on every managed node — one systemd unit per box
(`lm-agent`, spoke id `agent-<hostname>`). It handles base commands such as firewall telemetry;
it becomes a management spoke or server only when the hub tells it to **load a role**.
DNS and DHCP management roles are separate from their server roles; load both
when management and the resolver/Kea service intentionally share one box.
You manage agents and their roles from the WebUI under **Setup → Agents**: that page
lists every connected agent, lets you Load Role / Unload Role, and shows each hosted
role's live status.

## Entrypoints

- **Agent-spoke:** `agent/src/control_plane.py` (argparse entrypoint). systemd unit `lm-agent` (built by `agent/install_agent.sh`), `--hub` (optional; omit/`auto` → auto-discover via mDNS/DNS), `--id` (default `agent-<hostname>`), `--secret`, `--hub-secret`, `--role <one>`/`--roles <csv>`, `--loopback`, `--clone`, `--tls-verify`/`--tls-ca-cert`.

## Ports

- Agent-spoke: none served; dials the hub over `wss://127.0.0.1:443/ws/spoke` (same-box, verify-off) or `wss://<hub>:443/ws/spoke` (remote).

## Environment variables

`LM_HUB_TLS_VERIFY`, `LM_HUB_CA_CERT` (client TLS verify), `STARTUP_ROLE` (agent-spoke default role), `LM_ONBOARDING_PSK`, `LM_TENANT_ID_HINT`.

## Install flags

- `agent/install_agent.sh`: `--hub` (optional; omit/`auto` → auto-discover), `--id` (default `agent-<hostname>`), `--secret`, `--hub-secret`, `--role <one>` / `--roles <csv>` (merged + de-duplicated; roles: `dns|dhcp|network|netbox|opnsense|ldap|simulation|cppm|proxmox|le|console|statuspage|proxy|truenas`), `--loopback` (co-located with hub), `--clone` (stage + enable but leave stopped), `--reset-identity` (re-install with a fresh install UUID and no carried-over secrets; roles kept; a new `--id` is needed to register as a new spoke), `--tls-verify` (+ optional `--tls-ca-cert`). Roles persist in `.env` `LOADED_ROLES`. See [install-flags.md](install-flags.md) for the full canonical flag list.

## Key commands / handlers

- **Agent-spoke `_ROLE_MAP`** (15 hosted roles — rel_path, class, module_type, repo):
  - `dns` → `dns/src/dns_spoke.py::DNSSpoke` (`dns`, in-repo)
  - `henet` → `henet/src/henet_spoke.py::HENetSpoke` (`henet`, in-repo) — manages dns.he.net records (dynamic DNS) for public-facing hostnames.
  - `dhcp` → `dhcp/src/dhcp_spoke.py::DHCPSpoke` (`dhcp`, in-repo)
  - `console` → `console/src/console_spoke.py::ConsoleSpoke` (`console`, in-repo)
  - `statuspage` → `statuspage/src/statuspage_spoke.py::StatusPageSpoke` (`statuspage`, in-repo) — one-tenant public status page; serves its own HTTPS page (fastapi/uvicorn), hub pushes the tenant's redacted `STATUS_SNAPSHOT`.
  - `proxy` → `proxy/src/proxy_spoke.py::ProxySpoke` (`proxy`, in-repo) — per-tenant edge WebUI reverse proxy; terminates its own TLS listener with `CERT_NONE` (no client-cert prompt for browsers) and forwards HTTP/WebSocket traffic to the hub over its own spoke mTLS client cert. See [edge-proxy-role.md](edge-proxy-role.md).
  - `llm` → `agent/src/llm_spoke.py::LlmSpoke` (`llm`, in-repo) — runs CPU inference one job at a time using a dedicated, pre-provisioned Ollama service. See [LLM workers](llm.md).
  - `network` → `nw/src/nw_spoke.py::NwSpoke` (`nw`, `lbockenstedt/nw.git`)
  - `netbox` → `netbox/src/netbox_spoke.py::NetboxSpoke` (`ipam`, `lbockenstedt/netbox.git`)
  - `opnsense` → `opnsense/src/opn_spoke.py::OpnSpoke` (`firewall`, `lbockenstedt/opnsense.git`)
  - `ldap` → `ldap/src/ldap_spoke.py::LdapSpoke` (`directory`, `lbockenstedt/ldap.git`)
  - `simulation` → `cs/lm-spoke/src/cs_spoke.py::CSSpoke` (`simulation`, `lbockenstedt/cs.git`)
  - `cppm` → `cppm/src/spoke.py::CPPMSpoke` (`nac`, `lbockenstedt/cppm.git`)
  - `proxmox` → `pxmx/src/proxmox_spoke.py::ProxmoxSpoke` (`hypervisor`, `lbockenstedt/pxmx.git`)
  - `le` → `le/src/le_spoke.py::LESpoke` (`certificates`, `lbockenstedt/le.git`)
  - `truenas` → `truenas/src/truenas_spoke.py::TruenasSpoke` (`storage`, `lbockenstedt/truenas.git`) — manages/reports on TrueNAS appliances over the official WebSocket JSON-RPC client (`truenas_api_client`); pools, datasets, shares (SMB/NFS), disks, alerts, services, capacity + gated writes (create/delete datasets, create shares, snapshots, scrubs). Mirrors `nw` (fleet-poll spoke + cache twin) and `le` (per-tenant API-key store).
  - `syslog` → `syslog/src/syslog_spoke.py::SyslogSpoke` (`logging`, `lbockenstedt/syslog.git`) — manages one rsyslog collector (24 h local store, drop rules, forwarding to the tenant archive) and answers the hub's `SYSLOG_*` queries. The hub loads it automatically after `syslog-collector` deploys. See [syslog.md](syslog.md).
  - Syslog deploy roles (module_type `agent`, installer from `lbockenstedt/syslog`): `syslog-collector` (`install_syslog_collector.sh --infra-only` → rsyslog listening on UDP/TCP 514 and TLS 6514; the hub then loads the `syslog` role on the same agent) and `syslog-graylog` (`install_syslog_graylog.sh --infra-only` → Graylog + OpenSearch + MongoDB, the tenant's optional long-term archive, syslog input TCP+TLS 1514, API/UI 9000). Hub-issued TLS PEMs go to `/etc/lm-syslog/tls/`, and the two Graylog passwords to 0600 files in `/etc/lm-syslog/secrets/` (`--admin-password-file`/`--reader-password-file`; the installer reads and deletes them), so no secret is on a command line. See [syslog.md](syslog.md).
  - `_DEPLOY_ROLES` (5 — run their own installer as a background subprocess, module_type `agent`, not hosted sub-spokes; each deploys a SERVER, and a separate `_ROLE_MAP` module sub-spoke manages it): `ab` (curl|bash `lbockenstedt/ab` `install.sh`), `netbox-server` (`netbox` `install.sh --infra-only` → NetBox app; managed by the `netbox`/ipam role), `ldap-server` (`ldap` `install_ldap.sh --infra-only` → OpenLDAP; managed by the `ldap`/directory role), `dns-server` (`lm` `dns/install_dns.sh --infra-only` → Unbound; managed by the `dns` role), `dhcp-server` (`lm` `dhcp/install_dhcp.sh --infra-only` → Kea; managed by the `dhcp` role). `--infra-only` stands up the server ONLY (no `lm-<x>` spoke unit).
  - `GET_HOST_ADDRESSING` (read-only): each global IPv4 address on an Ethernet interface with its MAC and `mode` (`static`, `dhcp` when the kernel marks it `dynamic`, `unknown` for secondary addresses). The hub relays the answers to the netbox spoke, which reserves static hosts in DHCP; see [dhcp.md](dhcp.md#static-hosts-become-reservations).
  - `_RoleAdapter` wraps non-BaseSpoke roles (e.g. cppm). `LOAD_ROLE`/`UNLOAD_ROLE`/`UPDATE_CONFIG` handling; `_load_role_class`/`_sync_load_role`/`_install_role` (git clone + venv pip install). All roles on one agent share one Python process: each role's `src/` goes on `sys.path` and its flat imports land in one shared `sys.modules`, so two roles must not have a module with the same file name (the second role would get the first one's). `_warn_borrowed_modules` logs an error naming any such module after a role loads; prefix role modules with the role (`truenas_perf_store.py`, `opn_perf_store.py`).

## Key files

`agent/src/agent_spoke.py`, `agent/src/control_plane.py`, `agent/install_agent.sh`. (The legacy `generic_agent/` directory — leaf agent, its `install_github.sh`, and the 4th vendored `hub_discovery.py` copy — was removed in commit `3ddda2c`.)

## Notable behaviors & gotchas

- **An agent offline too long cannot reconnect on its own — and deleting it makes recovery HARDER.** The limit is the hub ROOT secret window (2 rotations survived, so 60 days guaranteed and up to 90), never the session key, which has no enforced expiry and is not rotated while the agent is away. A hard Delete wipes recoverable crypto state and mints a 1-hour first secret that can never reach an unreachable box; **decommission** a temporarily-down agent instead. Full explanation, the exact journal line to grep for, and the recovery runbook: [agent-offline-and-key-rotation.md](agent-offline-and-key-rotation.md).
- **Boot `--role` does NOT run `_install_role`** — `install_agent.sh` stages a boot `--role`/`--roles` but only pre-installs system packages; the role class loads on first `LOAD_ROLE` from the hub (staged roles auto-load at startup).
- **9 sibling repos auto-clone on `LOAD_ROLE`** — `dns`/`dhcp`/`console` ship in-repo (staged from the `/opt/lm` clone); the other 9 roles (`network`, `netbox`, `opnsense`, `ldap`, `simulation`, `cppm`, `proxmox`, `le`, `truenas`) clone from their own GitHub repos. Covers every canonical hub module type except `agent`.

## How it works

- **One base connection, many sub-spokes.** The agent's primary WebSocket connection to
  the hub always stays `module_type "agent"` — it never morphs. When a role is loaded,
  the agent opens a *second*, independent WebSocket connection (a `RoleConnection`,
  `agent/src/control_plane.py::RoleConnection`) under the sub-spoke id `{agent}-{role}`
  (e.g. `agent-svr-02-dns`) carrying the role's real `module_type` (`dns`, `dhcp`, `nw`,
  `ipam`, `firewall`, `directory`, `simulation`, `nac`, `hypervisor`, `certificates`,
  `console`, `storage`). The hub routes commands to that role purely by `module_type`/spoke id,
  exactly as it would to any dedicated spoke.
- **Role-hosted `/ws/agent` listener (node-agents).** Two roles can host their own
  node-agent listener on their `RoleConnection` (`_agent_listener_enabled`): **`proxmox`**
  always (a Proxmox host agent dials the box running the proxmox role), and **`simulation`**
  opt-in via `LM_CS_AGENT_LISTENER=1` (set automatically by `install_agent.sh` for a
  non-colocated `--roles simulation`). With the simulation listener on, a Proxmox host
  agent (`pxmx/agent/install_agent.sh --spoke-ip <this-box>`) reports to the *agent box
  running the simulation role* directly and the hub relays `CS_COMMAND`s to it — so one
  unified agent with the simulation role replaces a dedicated cs/pxmx spoke. The cs
  listener uses its own ports (`:443` / fallback `:8767`) so it can't collide with a
  co-loaded proxmox role (`:8443` / `:8766`); every other role never binds a port.
- **Parent-auto-approve.** A `RoleConnection` sends `parent_spoke_id` (the base agent's
  id) in its auth frame instead of an install UUID. Because the base agent is already
  admin-approved, the hub auto-approves the sub-spoke and binds it to the parent's
  tenant — no separate manual approval click per role. This is also why, in the WebUI,
  one physical box can show up as several entries: the base agent under **Setup →
  Agents**, plus one Spoke row per loaded role under that role's own module page (DNS,
  DHCP, NetBox, etc.) — they are the same box, split by connection.
- **Independent role bindings.** Initial auto-approval inherits the base agent's
  tenant, but later changes to the base binding do not overwrite already-approved
  role bindings. A Shared Proxmox role on a tenant-assigned base can be intentional.
- **Relayed host status.** Spokes & Agents shows the actual parent spoke name,
  not `pxmx` as a substitute name. Dashboard status resolves unambiguous legacy
  hostnames and registered historical aliases to persisted agent identities,
  including after a hub restart: green
  under 120 seconds since contact, yellow from 120 to under 300, and red thereafter.
  The dashboard displays at most one metadata row per resolved agent, preferring
  canonical identity metadata over a deterministic legacy alias. Persisted
  metadata is never deleted. Real direct spokes and ambiguous hostname identities
  are not merged. A separately indexed raw-key live agent keeps its own contact
  timestamp, even without config; it cannot exchange timestamps with a historical
  name holder.
- **Dashboard tenant groups.** Selected groups include direct spokes bound to
  member tenants, including members of descendant groups. Global admins selecting
  the same group see the same rows; existing shared/unassigned visibility is unchanged.
- **Relayed host ownership.** An explicit `client_simulation.tenant_id` overrides
  stale legacy metadata. If unset, the newest relay/heartbeat parent evidence
  must identify one approved hypervisor or simulation spoke with a tenant binding;
  that binding is inherited even if the parent is offline. Missing, conflicting,
  unapproved, or wrong-type evidence never guesses another spoke or assumes a
  shared parent. Unresolved ownership is visible only to global admins without a
  selected tenant. No stored bindings change; genuine direct spokes retain their
  own bindings.
- **Relayed host alerts.** The canonical `agent:<guid>` alert tier takes precedence
  whenever present, even when its severity is lower or `none` compared with a stale
  hostname error. Only when the canonical alert is absent does the highest severity
  among matching unambiguous legacy aliases apply. An alert can raise the displayed
  severity, but a genuinely offline host remains red regardless of alert tier.
- **`LOAD_ROLE` / `UNLOAD_ROLE`.** On `LOAD_ROLE {role: "dns"}` the agent (1) clones the
  sibling repo if the role isn't in-repo yet (`dns`/`dhcp`/`console` ship inside the `lm`
  clone; `network`, `netbox`, `opnsense`, `ldap`, `simulation`, `cppm`, `proxmox`, `le`,
  `truenas` are separate GitHub repos cloned into `/opt/lm/<dir>`), (2) installs any system
  packages the role needs (for example `certbot` for le) and pip-installs the role's
  `requirements.txt` into the agent's
  shared venv, (3) instantiates the real spoke class and — for a role whose class isn't
  a `BaseSpoke` subclass (currently `cppm`) — wraps it in `_RoleAdapter` so command
  dispatch and status reporting stay uniform, and (4) spawns the `RoleConnection` and
  starts it as a background task. `UNLOAD_ROLE` cancels that task and closes its socket;
  the role stops appearing as a spoke but the base agent stays connected.
  **`ab` is a *deploy* role**, not a hosted role: `LOAD_ROLE {role: "ab"}`
  runs ab's own `install.sh` as a background subprocess instead of hosting a
  sub-spoke — the deployed ab service then connects to the hub independently
  under its own agent id.
- **Durability.** The set of currently-loaded roles is persisted to `.env` as
  `LOADED_ROLES` (comma list) every time a role is loaded/unloaded. A self-update
  (`SPOKE_UPDATE`) restarts the whole agent process; on the next boot `LOADED_ROLES` is
  read back and every role is re-loaded automatically, so a self-update or reboot never
  silently drops a role.
- **Cluster worker sidecars follow code updates.** `lm-dhcp-worker` / `lm-dns-worker`
  run from the same `/opt/lm` checkout but are separate systemd units, so the agent
  restart above does not reload them. Whenever the hub polls role status
  (`_active_deploy_roles`), the agent restarts an *active* worker whose `*.py` files
  (its `src/` dir plus `core/src/messaging/`) are newer than its running process —
  once per code version, after a 10 s settle (`_restart_stale_service_workers`).
  Without this a worker kept old code indefinitely and new coordinator ops (e.g.
  `KEAW_PACKET_TRACE`) failed with "unsupported worker operation".
- **Mutual auth + reconnect.** Both the base connection and every `RoleConnection`
  perform the standard hub mutual-auth handshake (`HUB_VERIFIED`/`HUB_OK`) and
  reconnect with backoff on a dropped socket. If the hub is unreachable at boot, the
  agent (and any role connection) keeps retrying — including via mDNS/DNS
  re-discovery — instead of giving up.

## How to use it

1. **Install the agent on a new node** (as root on the target box):
   ```
   curl -sSL https://raw.githubusercontent.com/lbockenstedt/lm/main/agent/install_agent.sh \
     | sudo bash -s -- --hub wss://HUB_IP:443/ws/spoke [--id my-agent-1] [--roles dns,dhcp]
   ```
   Omit `--hub` (or pass `auto`) to let the box auto-discover the hub. Omit `--roles`
   entirely to install a bare agent and assign roles later from the WebUI — this is the
   normal path for a general-purpose node. If no `--secret` is given, the agent connects
   zero-touch and waits for an admin to approve it in **Setup → Spoke Approvals**.
2. **Load a role from the WebUI** (preferred over the boot flag for a running agent):
   go to **Setup → Agents**, find the agent, choose **Load Role**, pick the role (one of
   `dns`, `dhcp`, `network`, `netbox`, `opnsense`, `ldap`, `simulation`, `cppm`,
   `proxmox`, `le`, `console`, or the deploy role `ab`). The agent installs deps
   and opens the sub-spoke; within a few seconds it shows up as a Spoke under that
   role's own module page.
3. **Unload a role:** same **Setup → Agents** panel, **Unload Role**. The sub-spoke
   disconnects immediately and is removed from `LOADED_ROLES`, so it will not come back
   on the next restart.
4. **Multi-role box:** repeat step 2 for each additional role — one agent can host
   `dns` + `dhcp`, or any other combination, simultaneously.

## Troubleshooting / common questions

- **"Load Role failed" / role won't load.** The most common causes are a failed
  `git clone` of the sibling repo (network/DNS access to github.com from that node) or a
  failed `pip install -r requirements.txt` for the role. Check `/var/log/lm/lm-agent.log`
  on the node — `_install_role` logs the exact clone or pip error and returns it in the
  `LOAD_ROLE` response shown in the WebUI.
- **Agent shows offline/red in the WebUI.** That's the base `agent` connection, not a
  role. Check that the `lm-agent` systemd unit is running on the node
  (`systemctl status lm-agent`) and that it can reach the hub's `wss://<hub>:443/ws/spoke`.
  A role can still show connected even if its parent looks briefly stale, but a role can
  never be approved before its parent agent is approved.
- **"Why does my one box show up as multiple entries?"** By design: the physical agent
  is one entry under **Setup → Agents** (`module_type "agent"`), and each loaded role is
  a *separate* Spoke entry under its own module type's page (e.g. a box running
  `dns`+`dhcp` shows one Agent row plus a DNS spoke row plus a DHCP spoke row). They
  share the same underlying process but are different hub connections.
- **"I passed `--roles` at install time but the role didn't actually load anything."**
  A boot-time `--role`/`--roles` on `install_agent.sh` only *stages* the role — it
  clones the sibling repo and installs its Python/system deps ahead of time so the
  agent can load quickly at boot. The role class itself is only instantiated and its
  `RoleConnection` opened on the first `LOAD_ROLE` the agent processes (which happens
  automatically at startup for staged roles, or later from the hub WebUI). If a staged
  role never shows up as a spoke, check the agent's boot log for the startup-role
  `LOAD_ROLE` result.
- **cppm role behaves oddly / missing status.** `cppm`'s spoke class isn't a
  `BaseSpoke` subclass, so it's wrapped in `_RoleAdapter`. If it's missing a
  `get_status()` implementation, `_RoleAdapter` supplies a minimal `READY` status so
  the hub still sees it as live — this is expected, not a bug.

## Related pages

[architecture-topology.md](architecture-topology.md), [lm-hub.md](lm-hub.md), [install-flags.md](install-flags.md).