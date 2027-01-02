---
summary: "Client Simulation spoke. Repo: cs. moduletype = 'simulation', label 'Agent'/'Client Simulator'."
keywords: [client, client_offline, collab, cs, dashboard, dhcp_fail, dns_fail, dns_latency, download, iperf, lm, sims, simulation, traffic, www_traffic]
---

# cs — Client Simulation

If OS Updates reports `sudo: unable to change to root gid`, check the standalone `lm-cs` service capability bounds. Re-run the corrected installer during maintenance to replace the root-owned unit; updating Python alone does not change it.

Client Simulation spoke. Repo: `cs`. `module_type = "simulation"`, label "Agent"/"Client Simulator". See [architecture-topology.md](architecture-topology.md).

## Role & module_type

The active LM spoke is `lm-spoke/` (`CSSpoke`), **relay-only** for Proxmox/USB auto-provisioning (the gate/VMID audit runs in the pxmx agent). It owns: the sim engine, client registry, per-client override control panel, hub-config store, command queue, token store, demo scenarios, and the DHCP/client API for the isolated sim-client network. `webui-spoke/` is the **legacy/standalone** combined spoke+UI server (FastAPI :8000, Aruba Central, older relay) — a parallel path, not the LM-native active one. `clients/` holds sim-agent scripts that run on sim VMs (Linux/Windows/T3).

## What it does

Client Simulation drives a fleet of lightweight "fake client" VMs that pretend to be real end-user devices — they associate to Wi-Fi, pull DHCP, run DNS/ping/iperf/download/web traffic, and report health — so you can demo and exercise the lab (NAC, firewall, DHCP/DNS, monitoring) with realistic load and realistic failures without touching real hardware.

In the WebUI it is the left-nav **Simulations** page. From there you watch client health and hardware checks (Dashboard, Clients), then three product tabs — **Central**, **Central On-Prem**, and **Mist** — each with its own Sites / Alerts / Insights / Clients / Hardware / **Diagnostic** children (plus a per-product API subtab under Setup: Central API, Central On-Prem API, Mist API); you see the Proxmox hosts and VMs that back the sim clients (VM Server), edit the traffic profiles (Config), and turn on/tune auto-provisioning and the isolated sim network (Setup → Proxmox, plus the hub-level Setup → Simulations tile for the DHCP-server card).

The cs spoke itself owns the simulation "profile" logic, the per-client override/demo controls, the isolated sim-client DHCP network, and the client-facing API the sim VMs phone home to. It does **not** create Proxmox VMs itself — that brain lives in the pxmx agent (see below).

## Remote USB

Administrators can pair a USB exporter with a Client-Sim-enabled Proxmox host in **Simulations → VM Server → Remote USB**. The exporter exposes only USB VID:PIDs certified for the selected tenant; the importer attaches those devices through Linux USB/IP. Enter each host's reachable private IPv4 address. Pairing is tenant-scoped and the importer must have Client Simulation enabled.

USB/IP is unauthenticated and unencrypted. Keep it on a trusted private network or VPN, never expose TCP 3240 publicly, and allow that port only between the paired hosts in any Proxmox or network firewall. Existing Proxmox agents receive the feature through their self-update cycle (first check after 2 minutes, then every 10 minutes); the agent installs the `usbip` and `nftables` packages when Remote USB is enabled. The UI shows "not reported" until the updated agent reports runtime telemetry, then distinguishes waiting, active and error states. Unpair first before changing a paired agent's tenant or its parent spoke's tenant.

The **Configured pairs** table shows each host's reported diagnostic beneath the USB/IP status, labeled **Exporter** or **Importer**, when a message is available. These are the latest reported runtime messages, not live host logs; reopen the Remote USB page to load newer telemetry without resetting an unfinished pairing form automatically. Older agents or unavailable hosts may have no diagnostic message.

**Check-type icons.** Dashboard and Checks rows are tagged by type — 🔔 for an alert check, ℹ️ for an insight (earlier rendered as `(A)` / `(I)`) — keyed off the tenant's `monitored_checks` (`csCheckTypeTag` in `WebUI/sim-views.js`), so you can tell at a glance whether a row is an alert you're meant to keep firing or a softer insight.

New Central workspace OAuth accepts compact hexadecimal or hyphenated workspace IDs and sends compact IDs to the GreenLake token endpoint. An explicit token URL override still takes priority.

## Entrypoints

- **lm-spoke (native):** `python3 -m src.control_plane` (`CSControlPlane`), systemd `lm-cs.service`, `User=svc_lm`, `--port $CS_API_PORT --host $CS_API_HOST`. Installer `lm-spoke/install_cs.sh` (clones lm core `core/` to `/opt/lm/core`, cs to `/opt/lm/cs`, a cs-OWNED Kea DHCP4 sim instance on the 2nd NIC, `lm-cs.service`, rollback watchdog + sudoers). `--standalone` opts out of hub mode.
- **webui-spoke (legacy):** `uvicorn server:app` :8000. Installer `installers/install-lxc.sh`.
- **Sim agents:** `clients/linux/agent.sh` (systemd `client-sim-agent.service`), `clients/windows/*.ps1`, `clients/t3/*`.

> **Primarily a role now.** cs runs mainly as the **`simulation`** role hosted by the agent (`agent-<hostname>`, unit `lm-agent`): the agent opens a sub-spoke `{agent}-simulation` (module_type `simulation`, parent-auto-approved) and self-installs the role via `agent/src/agent_spoke.py::_install_role` — cloning `lbockenstedt/cs.git` + deps and running `install_cs.sh --infra-only` for the idempotent host prep (cs-owned Kea + 2nd-NIC). The dedicated `lm-cs.service` / `install_cs.sh` `{module}-spoke-1` path below is the **legacy/standalone** alternative. Sim/provisioning config arrives via the hub push (WebUI), not a per-module `.env`.

## Ports

- lm-spoke client API: `CS_API_PORT` (default **8080**, not 8000 — the legacy webui-spoke used :8000; the unified LM hub owns :443). Bound `0.0.0.0`/`CS_API_HOST` so it also lands on the DHCP NIC `169.253.1.1`. Clients reach `169.253.1.1:8080`.
- Spoke dials hub on **443** (`/ws/spoke`, wss — verify-off same-box).
- webui-spoke legacy: **8000** HTTP + WS `/ws`.
- DHCP: a **cs-owned Kea** DHCP4 instance on the auto-detected 2nd NIC (SEPARATE from the `dhcp` module's Kea, which is ctrl-agent :8001), static subnet `169.253.1.0/24`, pool `169.253.1.11`–`169.253.1.254`, no default gateway/router option. Configs `/etc/kea/kea-dhcp4-sim.conf` + `/etc/kea/kea-ctrl-agent-sim.conf`; ctrl-agent on **127.0.0.1:8002**; control socket `/run/kea/kea4-ctrl-socket-sim`; memfile leases `/var/lib/kea/kea-leases4-sim.csv`; units `kea-dhcp4-sim.service` + `kea-ctrl-agent-sim.service`.

## Environment variables

- `.env`: `HUB_URL`, `SPOKE_ID`, `SPOKE_SECRET`, `HUB_SECRET`, `CS_API_PORT`, `CS_API_HOST`, `LM_HUB_TLS_VERIFY`, `LM_HUB_CA_CERT`.
- Process: `LM_ONBOARDING_PSK`, `LM_TENANT_ID_HINT`, `CS_TELEMETRY_INTERVAL_S` (10), `LM_DEP_GUARD_DISABLE`.
- DHCP (installer): `DHCP_IFACE`, `DHCP_SUBNET`, `DHCP_PREFIX`, `DHCP_GATEWAY`, `DHCP_RANGE_START`, `DHCP_RANGE_END`, `DHCP_LEASE_TIME`, `DHCP_SKIP`.

## Install flags

`lm-spoke/install_cs.sh`: `--hub`, `--id`/`--name`, `--secret`, `--hub-secret`, `--dhcp-iface`, `--no-dhcp`, `--tls-verify` (+ `--tls-ca-cert`, **required**), `--admin-token` (deprecated no-op), `--all-prereqs` (no-op). A stale `CS_API_PORT=8000` is auto-migrated to 8080. `control_plane.py` CLI also accepts `--port`, `--host`, `--standalone`, `--onboarding-psk`, `--tenant-id-hint`.

## Key commands / handlers (`CSSpoke.handle_command`, `lm-spoke/src/cs_spoke.py`)

- Identity: `GET_VERSION`/`CS_GET_VERSION`.
- Simulation: `CS_TRIGGER_ITERATION` (legacy `TRIGGER_ITERATION`), `CS_GET_SIMULATION_STATE`, `CS_SET_SIMULATION_PROFILE`.
- Config: `CS_GET_CONFIG`, `CS_UPDATE_CONFIG`/`UPDATE_CONFIG`, `CS_UPDATE_USER_OVERRIDES`.
- Kill switch: `CS_KILL_SWITCH`, `CS_GET_KILL_SWITCH`.
- Demo scenarios (TTL + auto-expiry): `CS_DEMO_SCENARIO`, `CS_DEMO_CLEAR`, `CS_GET_DEMO_ACTIVE`, `CS_GET_DEMO_SCENARIOS`.
- Per-client override panel: `CS_GET/SET/CLEAR/SET_ALL_CLIENT_OVERRIDES`. Toggles include `kill_switch`, `dns_fail`, `iperf`, `download`, `www_traffic`, `rogue_dns`, `ping_test`, `ssidpw_fail`, `auth_fail`, `dhcp_fail`, `port_flap`, `assoc_fail`.
- Per-host USB VMID overrides: `CS_GET/SET/CLEAR_HOST_USB_OVERRIDE`.
- CS ingest (unified pxmx agent → hub → here): `CS_INGEST_TELEMETRY/LOG/PROGRESS/WATCHDOG_EVENT/HW_RESET/COMMAND_RESULT`, `CS_STORE_PROXMOX_TOKEN`.
- Command queue: `CS_QUEUE_COMMAND`, `CS_POLL_AGENT_INBOX`, `CS_ACK_COMMAND`, `CS_GET_USB_CONFIG`, `CS_GET_COMMANDS`, `CS_CLEAR_COMMANDS`, `CS_DELETE_COMMAND`, `CS_UPDATE_SETTINGS`, `CS_CONFIG_UPDATE` (hub-pushed provisioning config; `_HUB_DIRECT_KEYS` + `_HUB_KEY_REMAP`; writes `hub-sim-overrides.conf`/`hub-user-overrides.conf`).
- Retired (hub no longer sends): `CS_START_SIMULATION`, `CS_STOP_SIMULATION`, `CS_GET_STATUS`, `CS_GET_TELEMETRY`, `CS_GET_CLIENTS`.

## Key files

- lm-spoke: `lm-spoke/src/cs_spoke.py`, `control_plane.py` (`CSControlPlane`, `module_type="simulation"`, CS telemetry relay, standalone), `client_api.py` (FastAPI :8080 — `/api/health`, `/api/kill-switch`, `POST /api/status`, `/api/client/key`, `/api/config`(+`/overrides`/`/parsed`), `/api/scripts/{platform}/*`, `/api/clients`(+`/{h}/control`), `/api/commands`, `/api/inbox`(/ack), `ws /ws/client`), `client_registry.py`, `command_queue.py`, `proxmox_deploy.py` (`ProxmoxDeploy` — telemetry ingest, `relay_payload` with `provision` diagnostic), `sim_config.py`, `simulation_engine.py`, `demo_scenarios.py`, `token_store.py`, `data_models.py`, `dhcp_status.py`, `sim_primitives.py`, `agent_role.py`; `lm-spoke/role.py`, `lm-spoke/API_SPEC.md`.
- webui-spoke legacy: `webui-spoke/server.py`, `lm_relay.py` (`CSBridge`/`LMControlPlane`), `acme.py`.
- Clients: `clients/linux/agent.sh` + scripts, `clients/windows/*.ps1`, `clients/t3/*`; configs `configs/simulation.conf`, `configs/user-overrides.conf`.

## Rogue DNS (static IP + fixed DNS)

`rogue_dns` is a default-off Linux/Windows wireless simulation based on
`www_traffic`, classified as an exclusive failure sim with **no alert**.
Enable its toggle in the `[s0]`–`[s9]` bucket editor or per-client controls and
set `[address] rogue_dns_server` to an existing local DNS server IP in the
engine's simulation-conf editor. The simulation does not create a DNS server.

The repeating cycle is **30 minutes DHCP → 60 minutes static → DHCP**.
During DHCP it browses with the usual `www_traffic` pacing and `websites.txt`
whenever the rogue script is not running, even if `www_traffic` is off.
During the static phase it retains the lease's IPv4 address/mask/gateway,
uses the supplied DNS server, and browses one random URL in headless Firefox
every 60 seconds. Enabling `www_traffic` separately leaves that sim unchanged.

Config levers under `[simulation]` are `rogue_dns_dhcp_interval=1800`,
`rogue_dns_duration=3600`, and `rogue_dns_browse_interval=60` (all seconds).
`rogue_dns_server` defaults to blank; a blank/invalid server or missing lease
skips the network change. DHCP is restored by trap/finally, then the DHCP
window restarts. Persistent `rogue_dns.state` files in `/usr/local/scripts/`
and `C:\Scripts\` recover stale static phases after a crash/reboot/update;
Windows also restores at orchestrator startup. Linux changes are runtime-only,
not saved NetworkManager profile changes.

Requires the companion client implementation in **cs#257**; deploy the LM
catalog before the cs changes. See [Rogue DNS configuration and recovery](alert-generation.md#rogue-dns-static-ip--fixed-dns--rogue_dns).

## Rogue DNS burst

`rogue_dns_burst` is a default-off Linux/Windows wireless simulation copied
from `rogue_dns` (same DHCP → static → DHCP cycle, same recovery state file
`rogue_dns_burst.state`). During the static phase it also sends a steady DNS
query load to the rogue server, round-robin over `rogue_dns_burst_domains`.
It is an exclusive failure sim; clients keep their IP, so it is excluded from
no-IP dongle shedding via `QT_EXCLUDE_NONISOLATING_SIMS`. The load uses the
shared DNS ceiling and gateway breaker. Config keys and behaviour:
[Rogue DNS burst](alert-generation.md#rogue-dns-burst-static-ip--fixed-dns--query-load--rogue_dns_burst).
Requires the companion client implementation in **cs#284**; deploy the LM
catalog before the cs changes.

## WWW Discover - Network Diagnostics

`www_discover` is a Linux/Windows steady-traffic simulation cloned from
`www_traffic`. Enable its on/off flag in the Simulations Config per-bucket
editor or the per-client control panel. The flag defaults to `off` in every
`[s0]`–`[s9]` bucket. It generates no alert and consumes no quota.

Each run picks one URL uniformly at random from its own
`www_discover_websites.txt` and opens it in headless Firefox. The dedicated
list contains the five requested HTTPS endpoints (no Marvis Minis URL):

- `https://worldaz.tr.teams.microsoft.com`
- `https://zoom.us`
- `https://www.okta.com`
- `https://www.google.com`
- `https://www.linkedin.com`

The cs repo ships identical lists at `configs/www_discover_websites.txt`,
`clients/linux/www_discover_websites.txt`, and
`clients/windows/www_discover_websites.txt`. Linux reads
`/usr/local/scripts/www_discover_websites.txt`; Windows reads
`C:\Scripts\www_discover_websites.txt`. The existing `www_traffic` simulation
and shared `websites.txt` are unchanged.

- **Linux:** `simulation.sh` dispatches `run_simulation "www_discover.sh" 30`
  when enabled, using its skip-if-running guard. `www_discover.sh` wraps the
  browser invocation in `timeout 60`, uses `cpulimit -l 10` when available
  (otherwise plain `firefox-esr --headless`), and logs to
  `debug-www-discover.log`.
- **Windows:** `simulation.ps1` dispatches `www_discover.ps1` only when enabled
  and not already running. It starts Firefox hidden with `--headless <url>`,
  waits up to 60 seconds, then stops only the Firefox process it launched.
- **Safe skips:** an empty list or missing Firefox is logged and exits with
  status 0. There is no DNS-flood logic or self-kill of the simulation process;
  the orchestrator owns the single-instance guard.

Client scripts, lists, and default config ship through the companion
[cs change (#239)](https://github.com/lbockenstedt/cs/issues/239); the LM UI
requires those client updates to generate this traffic.

## L1 Switches (Virtual Switch Board)

A per-tenant, hub-relayed view for wiring the lab's L1 switch ports together with a Virtual Switch Board (VSB), and for reading the board back with `show virtual-switchboard`.

- **The gate.** Simulations → **Setup** carries a **"Configure L1 Switches"** checkbox (per-tenant hub-config key `configure_l1_switches`, `"on"`/`"off"`, default **off**; saved with full write access). While it is off the **L1 Switches** submenu is hidden from the Simulations nav and every VSB route answers 403 — the VSB is not reachable by accident.
- **The view.** With the gate on, Simulations grows an **L1 Switches** submenu (between Spoke Management and Assistant) that:
  - picks the tenant's **L1 switch** (`object_type = l1_switch` in the nw fleet) — defaults to the tenant's first one, and offers the device **name**, not its UUID;
  - **Connect VSB**: enters **2 or more switch ports** (comma- or space-delimited, e.g. `1/0/1, 1/0/2`), the **SVLAN start** (integer ≥ 1, ports are wired sequentially from there), an optional **tap port** (must not collide with a connected port), and an optional **OOBM management** checkbox. **No ISL** — the ports are connected directly; an ISL request is refused.
  - **Disconnect Ports**: removes 1 or more previously connected ports.
  - **Refresh status**: runs `show virtual-switchboard` on the switch and shows the raw reply.
- **Routes** (all tenant-scoped, `?tenant_id=`): `GET /sim/api/<t>/l1-config`, `POST /sim/api/<t>/toggle-l1-config` (`{"enabled": true|false}`), `GET /sim/api/<t>/vsb/status`, `POST /sim/api/<t>/vsb/connect`, `POST /sim/api/<t>/vsb/disconnect`. Connect/disconnect require full write access; a device from another tenant answers 403, an unknown one 404.
- **Spoke path.** The hub relays to the tenant's **nw** spoke with `NW_VSB_STATUS` / `NW_VSB_CONNECT` / `NW_VSB_DISCONNECT` (each a live SSH round-trip to the switch, listed in `_KEEPALIVE_CMDS` so a slow switch extends the timeout instead of hard-failing). With no own-tenant (or shared) nw spoke connected the route answers 503; an older spoke that answers "unknown command" gets a clear **"update the nw spoke"** error instead of a fake success. The spoke-side handlers themselves are a follow-up in the **nw repo** — until then the hub-side gate, auth and relays are in place, and the VSB view reports the spoke's actual reply or the update error.
- **Hub-only.** The gate lives in the hub's simulations store and is **not** pushed to the cs spoke (the VSB lives on the nw spoke), so the cs twin of `sim-views.js` carries none of this.

## Notable behaviors & gotchas

- **Linux terminal dashboard:** `PHY` and `Adapter` describe hardware selected by the effective simulation transport, including the USB hint, using the existing adapter selectors rather than deriving PHY from the default route.
  A present wired simulation adapter shows `ethernet` even before DHCP or a default route. Missing matching hardware shows `unknown` and `-`; gateway reachability is reported separately. Selection remains first-match and excludes wired interfaces carrying `169.253.*`/`169.254.*` addresses; it does not identify arbitrary management NICs or bind to a specific USB device.

- **lm-spoke is relay-only for Proxmox** — `proxmox_deploy.py` ingests telemetry + builds `relay_payload` (per-host `provision` diagnostic with `cs_enabled`/`loop_running`/`auto_provision_on`/`reason`/`halt`); the brain is `pxmx/agent/src/usb_provision.py`.
- **Client API port 8080** (was 8000) — at the time, the hub owned :8000 in hub mode; a second bind failed with `[Errno 98]` and crash-looped `lm-cs`. The hub has since moved to unified :443, but cs stays on 8080. Installer migrates stale `.env`.
- **Two flags trap** — tenant `usb_auto_provision` toggle ≠ per-agent `client_simulation.enabled`; the provision loop only spawns on the latter (the "enabled but nothing provisions" root cause).
- **store.set_hub_config REPLACES** — Hub Config and Auto-Provisioning autosaves share one serialized GET-merge-PUT queue. Each save captures only the edited field and its tenant before queuing, preserving unrelated fetched settings even on the same card (LM #2312). Selects and checkboxes save on change; edited text/numbers save when leaving the field. Unchanged focus/blur writes nothing.
  The merge read must be fresh: HTTP 503 aborts the save rather than writing from a cached snapshot. Invalid save sources make no request. A failed field save reports an error without blocking later saves; edit that field again to retry, because unrelated saves do not replay failed changes.
  Image counts and individual row fields save independently. Reducing the count can retain stored inactive rows; editing a row does not increase the server count. Host pickers can clear to `[]` and `sim_pool` to `''`; other blank scalars report that they were not saved.
  This is not an atomic multi-client write protocol: same-field edits remain last-writer-wins, and another client's write between the merge GET and PUT can still race.
  A write succeeds only when the API confirms `saved: true`, including when delivery is queued. A failed Auto-Provisioning status refresh is reported separately after the save and does not block later configuration writes.
  Post-save status-refresh checks require a fresh response; a cached fallback after HTTP 503 is not a successful refresh. Ordinary view and post-toggle status reads retain their last-good fallback.
  Only an explicit Hub Config master-checkbox edit or an explicit Auto-Provisioning On edit changes the hub-enable flag. AP On enables hub push; AP Off and unrelated field edits preserve the fetched flag, including in standalone CS.
- **CS_CONFIG_UPDATE handler** is required for hub config pushes (usb_vidpids, templates, sim/user overrides) to land — without it they silently dropped to "Unknown command" and `usb_vidpids` stayed `[]`.
- **Full-config sync (long-offline spokes come back current).** Saves push *partial* `CS_CONFIG_UPDATE`s. A spoke that was offline longer than the mailbox backlog window (`backlog_max_age_s`, 1h) used to miss them for good, and the old reconnect push re-sent only a subset of keys. It also always timed out, because it was awaited before the hub's message loop started. Now the hub's `_cs_full_config` (`simulations/routes.py`) assembles every hub-owned key (overrides, hub_config + effective USB/PCI lists, Central/Mist/on-prem creds + sites configs, quotas/stacking/pool, relay timeouts, github_config) and sends it as one `CS_CONFIG_UPDATE` stamped `full_config: true` + `config_hash`, routed through `_push_config` (per-spoke quota apportionment, config_source, token stripping). It is delivered:
  - **on reconnect**, as a task run *after* the mailbox flush (`handle_connection` defers the `push_config_to_spoke` cs branch);
  - **on request**: the spoke sends `CS_CONFIG_REQUEST {config_hash}` once per connect, and the hub pushes unless the hash matches or it pushed within 60s;
  - **on drift**: every 5 min, `_cs_config_sync_loop` compares the `cs_config_hash` each spoke reports in `CS_TELEMETRY` with the expected hash and re-pushes on a mismatch;
  - **as a backstop**: at least one full push per spoke every hour.

  The spoke (`handlers_config._handle_cs_config_update`) applies a full push **per-key diffed** against in-memory hashes of what it last applied, so an unchanged refresh fires no `update_now` / quota reconcile / repo sync. Coupled keys ride along: `central_sites_config` → `qt_exclude_sims`/`tier_priority`, and `config_source`/`github_config` → the override texts. The drift loop and the hourly backstop only target spokes whose telemetry carries `cs_config_hash`; older spokes still get the reconnect push. Queued `CS_CONFIG_UPDATE`s in the mailbox are **merged** (newer key wins) rather than replayed one by one. Limitation: the per-key cache is in memory, so an apply that failed is only retried after the value changes or the spoke restarts.
- **Auto-provision config fans out to ALL bound cs spokes** — the hub's `get_client_sim_spokes` (plural) pushes the auto-provision toggle, hub-config save, and USB approval merge to *every* approved, connected cs spoke for the tenant (a tenant may bind several — cs-svr-02 / -03 / -04), concurrently — not just one (with a singular fallback for older hub builds).
- **Setup/Proxmox list fields are comma- or space-delimited** in the WebUI (USB certified/ignored VID:PIDs, T1/T3 PCI VID:PIDs, ignored hostnames); the hub normalizes them to a list (`normalize_hub_config_lists`, split on `[,\s]+`) before storing/pushing — no raw JSON to paste.
- **T1/T3 Exclude Hosts** use searchable multi-selection from the tenant's cached Proxmox host inventory. Search a hostname and select it to add a removable chip; each dropdown shows at most 50 matches, so refine the search for larger fleets. Changes save automatically, including removing the last chip to clear the list.
  Existing exclusions remain selected even when missing from inventory, including legacy hostname prefixes; remove them explicitly if no longer needed. An inventory error leaves saved selections intact and reports the error. Both exclusion lists are normalized before hub storage/push; excluded hosts use individual USB/T2 clients instead of PCI-passing the corresponding T1/T3 card. This setting does not automatically detach existing PCI assignments.
- **Sim-client Site/PHY/Sim-ID is SERVER-resolved** — the bash client's `/api/status` beacon OMITS `wsite` and `sim_phy` entirely and may carry a stale `simulation_id` (the old character-position hashing produced values like `sl`). The cs relay (`control_plane.py` `CS_TELEMETRY` build) calls `sim_config.effective_client_fields`, which re-resolves the authoritative `simulation_id` + `wsite` + `sim_phy` from the hostname's bucket profile (`resolve_profile`: `crc32(hostname) % 10` → `s0`–`s9` + per-`[username]` override) and injects them into the client payload sent to the hub. So the WebUI Clients view shows the server-resolved Site/PHY/Sim-ID, not whatever the bash client reported — the local dashboard (`local_ui_routes.py`) uses the same shared helper so the two never diverge.

## How it works

**End-to-end, cs is a control + relay plane; the pxmx agent is the execution plane.**

**Proxmox is relay-only here.** The cs lm-spoke never talks to Proxmox directly. The unified **pxmx agent** (running on each Proxmox host) is where the auto-provisioning *brain* lives (`pxmx/agent/src/usb_provision.py::run_provision_loop`). That loop decides when to clone, reboot, reclone, or delete sim VMs. cs only: (a) ingests the agent's telemetry (`CS_INGEST_TELEMETRY` etc.), (b) stores per-host Proxmox state + rolling CPU/mem 1h averages (`proxmox_deploy.py`), (c) re-emits a `CS_TELEMETRY` frame to the hub every ~10s so the VM Server view has data, and (d) surfaces a per-host **`provision` diagnostic** (`cs_enabled` / `loop_running` / `auto_provision_on` / `reason` / `halt`) that reports *why* the agent's loop is or isn't provisioning. Commands the UI issues (start/stop/reclone a VM, push USB/dongle config) are queued on cs and relayed to the agent by the hub's `CSBridgePoller`. The poller drains the tenant's broker cs spoke and, for a host connected to a different cs spoke of the same tenant, that spoke's queue too — fleet-wide commands (Reclone All, Clear USB quarantine) are queued on every cs spoke, each under the hosts connected to it. Only hosts with Client-Sim **enabled** are relayed to; a disabled host's copy waits in its queue and expires. Fleet Reclone (and its Stop/Clear) skips cs spokes whose servers all have Client-Sim switched off, so nothing is queued for a disabled server.

**Simulation role on the unified agent hosts its own `/ws/agent` listener.** The `simulation` role (via the generic `lm/agent`) can host the client-sim node-agent listener itself — so a Proxmox host agent (`pxmx/agent/install_agent.sh --spoke-ip <this-box>`) dials the *agent box running the simulation role* directly and the hub relays `CS_COMMAND`s to it — no separate cs/pxmx spoke needed (the split-topology `cs_bridge` documents). It is **opt-in**: `install_agent.sh` sets `LM_CS_AGENT_LISTENER=1` when `--roles simulation` is installed on a **non-colocated** box (master installer menu → Agent → check *Client Simulator*), mirroring the standalone cs spoke's `install_cs.sh --agent-listener`. Default OFF (and suppressed with `--loopback`) so a relay-only / all-in-one box never binds `:443`. `RoleConnection` (`agent/src/control_plane.py`) honors that env and gives the cs listener its own ports (`:443` / fallback `:8767`) so it can't collide with a co-loaded `proxmox` role (`:8443` / `:8766`).

**The sim engine + config resolver.** `simulation_engine.py` + `sim_config.py` compute each client's effective profile. A client is deterministically bucketed into one of ten profiles `s0`–`s9` by `crc32(hostname) % 10`, then layered: `[simulation]` globals → `[address]`/`[server]` targets → the `[sX]` bucket → a per-`[username]` override (username = hostname before the first `-`, e.g. `jsmith-1` → `jsmith`). All of this is edited in **Simulations → Config → Simulation** (`simulation.conf`) and user-overrides. Hub-pushed overrides are merged from `hub-sim-overrides.conf` / `hub-user-overrides.conf` on top.

**Client registry + per-client overrides.** Every sim VM that reports in is tracked in `client_registry.py` (persisted to `data/clients.json`): last-seen, SSID, gateway reachability, running sims, recent errors. The **per-client Control Panel** (including the `rogue_dns` toggle) writes *persisted* overrides into that registry. **Demo scenarios** (`demo_scenarios.py`) are the ephemeral counterpart: an in-memory, 120-minute-TTL override that flips one failure flag and auto-expires (or clears on reboot) back to whatever the operator had set — demos never mutate the persisted registry.

**Hub-config store + command queue.** Auto-provisioning knobs (templates, VMID range, thresholds, dongle VID:PIDs) live in a local store (`local_store.py`) and/or arrive from the hub via `CS_CONFIG_UPDATE`. The command queue (`command_queue.py`) holds VM actions (`pending → delivered → completed/failed/expired`) with an idempotent enqueue and a sim-VMID safeguard (refuses anything below VMID 90000 or in `protected_vmids`, default `{1001}`) so the UI can only ever touch sim VMs.

**The cs-owned sim DHCP.** cs owns its **own** Kea DHCP4 instance for the isolated sim-client network — this is **separate** from the `dhcp` module's Kea. `install_cs.sh` provisions it on an auto-detected **second NIC** at `169.253.1.1`, static subnet **`169.253.1.0/24`**, pool **`169.253.1.11`–`169.253.1.254`**, **no** router/gateway option (the network is deliberately isolated). Configs: `/etc/kea/kea-dhcp4-sim.conf` + `/etc/kea/kea-ctrl-agent-sim.conf`; the sim control agent listens on **127.0.0.1:8002** (the `dhcp` module's Kea control agent is on a different port); leases in `/var/lib/kea/kea-leases4-sim.csv`; units `kea-dhcp4-sim.service` + `kea-ctrl-agent-sim.service`. `dhcp_status.py` cheaply reads the lease CSV (not the ctrl-agent) and rides the 10s telemetry frame to the hub's DHCP-server card.

**How a sim client gets an address and phones home.** A sim VM boots on the isolated sim network → the cs-owned Kea leases it an address from `169.253.1.11`–`.254` → the client reaches the **client API at `169.253.1.1:8080`** (`client_api.py`, FastAPI). It fetches its profile from `GET /api/config?hostname=…` (bucket + overrides + any live demo flags baked in), POSTs status beacons to `/api/status` (upserting the registry), and opens `ws /ws/client` for live command push. When a client-api key is set, the linux agent fetches it from `/api/client/key` first; the t3 agent sends none (empty key = open).

## Client offline window (`client_offline`)

On Linux and Windows, `client_offline` periodically takes only the client's
**simulation interface** offline so Aruba Central sees realistic client-count
and traffic variation. It generates no dedicated alert. Enable it in
**Simulations → Config → Simulation** for the desired buckets, or override the
flag per user. It is off by default, so installing it does not change fleet
behaviour until enabled.

| Key | Scope | Default | Meaning |
| --- | --- | --- | --- |
| `client_offline` | `[s0]`–`[s9]`, also overridable per user | `off` | `on` enables an offline window at the end of each cycle. |
| `client_offline_min_minutes` | `[simulation]` | `60` | Minimum offline duration in minutes. |
| `client_offline_max_minutes` | `[simulation]` | `240` | Maximum offline duration in minutes. |

For a 1–2 hour window use `60` and `120`; the defaults give 1–4 hours.
Invalid or non-numeric bounds fall back to their respective defaults; a minimum
below 1 becomes 60, and a minimum above the maximum swaps the bounds. Each
window chooses a random duration in seconds, inclusive of both bounds after
conversion to seconds.

The orchestrator passes the resolved `sim_phy` to the dedicated
`client_offline.sh` / `client_offline.ps1` script and waits in the **foreground**
at the end of the cycle. `sim_phy=wireless` (default) selects only the wireless
adapter; `sim_phy=ethernet` selects only the wired adapter. The other adapter is
never touched. **Any chosen adapter carrying a `169.253.*` management address
is protected**: if the simulation adapter is missing or carries that address,
the script logs the reason and skips the window without sleeping. The
management interface, `agent.sh`, and the agent/spoke API connection stay up;
the orchestrator does not stop the agent.

Linux uses `ip link set down` and an EXIT trap; Windows uses
`Disable-NetAdapter` and `try/finally`. After sleeping the full duration, cleanup
restores **only the adapter the script brought down**, then the outer loop
reconnects and resumes. On Linux, the orchestrator's USR1 handler interrupts the
child for `restart_sim` / `kill_switch`, restoring the adapter so config pushes
can take effect immediately. Linux also skips the window while an engine-driven
`dhcp_fail`, `dns_fail`, `assoc_fail`, `port_flap`, `ssidpw_fail`, `auth_fail`, or
`mac_auth_fail` is on for that client.

This is a lifecycle simulation, not a background traffic job or a
`randomizable_sims` entry. The dead commented-out Linux `allow_offline` block is
replaced by this dispatch. Legacy `allow_offline` remains separate on Windows
and in the engine; keep **`allow_offline=no`** so both mechanisms do not fire.
The client scripts and orchestrator changes ship from the cs repo; this LM UI
requires that companion update to execute the windows.

## Sim Quotas (alert-driven auto-fill, multi-source)

**The idea.** A sim quota links a *monitored* vendor alert or insight to the simulation that produces it, plus a run policy: *keep N online clients in a site running that sim*. Example: "DNS Fail = 10 in site MIA" → the engine grabs 10 online clients in MIA and runs the DNS-failure sim on them; if one dies/goes offline, a substitute is picked up; if the original comes back, the over-N trim releases the substitute. The INVERTED-semantics poller (HEALTHY when the error IS present; the quota engine is what keeps it reliably present) is run **per source**.

**Three sources, each a first-class quota source.** Quotas are no longer Aruba-Central-only. There are now three sources — **`Central:`** (cloud Aruba Central), **`Central On-Prem:`** (a second, on-prem Aruba Central instance), and **`Mist:`** (Juniper Mist) — each with its own config, sites-config, poller, and telemetry bucket. The catalog alert-id prefix (`Central:` / `Central On-Prem:` / `Mist:`) is what binds a quota to its source, and the `SimQuotaEngine` routes each quota to its OWN source's telemetry (`data_key = source`, the canonical lowercase key) so an on-prem quota fires on on-prem telemetry, never on cloud Central's — the firing eval strips the prefix to a bare id, then reads only that source's status block (`_hub_block_for_source`: `central` → `_hub_central`, `mist` → `_hub_mist`, `central_on_prem` → `_hub_central_on_prem`). Each source is a separate poller instance (`core/src/main.py`: `central_on_prem_hub_poller` is a second `CentralHubPoller(instance="central_on_prem")` alongside cloud `central_hub_poller`, plus the Mist poller). See the dedicated per-source docs: [mist.md](mist.md) and [central-on-prem.md](central-on-prem.md).

**Central poll clock-boundary guard.** Aruba Central refreshes several metrics on the 5-minute wall clock (:00, :05, :10 …), so a query that lands within ~60s of a boundary reads transitional/half-updated values that present as a false positive. The Central poller (`core/src/simulations/central_hub_poller.py`, `_boundary_guard_delay`) therefore never polls within `_BOUNDARY_GUARD_S` (60) of a 5-minute boundary — if a scheduled poll would land in that window it sleeps past it first.

**Two layers of config.** Platform-wide **defaults** live in Setup → Simulations (superadmin); a tenant **overrides** per alert in Config → Sim Quotas. The hub merges them (`sim_quota.merge_effective_quotas`): if a tenant declares ANY row for an alert (enabled or disabled), the tenant OWNS that alert — its rows win and the global default for that alert is suppressed (so a tenant can explicitly turn an alert OFF with a disabled row). Alerts the tenant hasn't touched inherit the global default. The merged enabled-only list is pushed to the cs spoke (`CS_CONFIG_UPDATE` → `set_effective_sim_quotas`) and the `SimQuotaEngine` reconciles against it.

**The engine** (`sim_quota_engine.py`) owns a persisted ledger (`sim_quota_ledger.json`) and a 60s reconcile loop (plus an immediate reconcile on every effective-quota push). Per sweep, per quota: keep ledger clients still online + in-site + running the sim; keep an offline client in the ledger (the sim keeps running on the VM through a WS blip) and let a substitute fill the online gap; release only a client offline past `OFFLINE_TTL_S` (3600s); top up to N from the free-runner pool; trim over-N extras. Quotas that left the effective set release all their clients. Provenance: the engine only ever toggles the specific `sim_id` flag (+ `wsite`) it owns on a ledger client; a human manual pin on any other sim flag is never touched.

**multi_capable — exclusivity vs packing.** Failure sims (`dns_fail`, `dhcp_fail`, `assoc_fail`, `auth_fail`, `ssidpw_fail`, `port_flap`, `rogue_dns`) are `multi_capable=False` → **exclusive: one failure sim per client** (the engine won't stack a second failure sim onto a client already running one, whether the existing one came from the engine, a manual pin, or the bucket default). Traffic sims (`ping_test`, `download`, `www_traffic`, `iperf`) are `multi_capable=True` → **they PACK**: a traffic quota may stack onto a client the engine already owns under another quota, and onto a client running an exclusive failure sim. So a single client can run `dns_fail` + `ping_test` + `download`, but never `dns_fail` + `assoc_fail`.

**Site resolution — why it's PXMX-server-based (per-site pool vs tenant pool).** A quota's `site` decides which clients are eligible. The engine resolves a client's effective site in priority order: a per-client `wsite` **override** → the **hosting PXMX server's assigned site** (`pxmx_site_map`, Config → PXMX Sites; only servers with Client-Sim enabled are listed there — a disabled server keeps its saved pool for when it is re-enabled) → the bucket-default `wsite` → a `sim_config` fallback. The PXMX-server step is the load-bearing one, and it exists because of how the RF plant is wired:

> The sim systems live in **RF chambers** with **dedicated Proxmox nodes per site**. A "site" is a physical chamber, and the pxmx server is its boundary. With **site-based SSID** enabled, the SSID appends the site — site `MIA` with a `PSK` SSID becomes `MIA-PSK` — so each site's clients associate to a distinct SSID. With site-based SSID **disabled**, every site uses the same SSID (e.g. just `PSK`).

That is why the sim↔site linkage is **PXMX-server-based, not bucket-based**: linking the pxmx servers to a site (`pxmx_site_map`) makes each site its **own pool** of runners — the quota "10 DNS-fail in MIA" fills from the clients on MIA's nodes only, matching the RF chamber boundary. **Without** that linkage, every client resolves to its bucket-default `wsite` and you effectively get **one entire-tenant pool** (a quota with a blank site draws from anywhere). The key difference is **scale**: per-site pools bound a quota's blast radius and runner count to one chamber; a tenant-wide pool lets one quota consume runners across every chamber. Use per-site pools when chambers must be independent (separate RF isolation, separate SSIDs, separate client counts); use a tenant-wide pool when the plant is one logical fleet and you want maximum runner availability.

**SSID auth types (PSK / MPSK / 1X / Open).** Each SSID matrix cell has an **Auth**: PSK and MPSK use the cell password, 1X uses 802.1X (`dot1x_*` settings or a JIT account location), and **Open** has no password. The engine sends the cell's auth to the client as the `ssid_auth` override along with `wsite`/`ssid`/`ssidpw`; the Linux and Windows clients (T1/T2 `connect_open.sh` / `connect_open.ps1`, T3 `iot_sim.sh`) connect without a password when it is `open`. Without `ssid_auth`, the old rule applies (an SSID named `1X` is 802.1X, anything else PSK). On an Open SSID the **SSID Incorrect Password** (`ssidpw_fail`) sim is skipped; `auth_fail` and `mac_auth_fail` still run.

**Re-home (opt-in).** A per-quota `rehome` flag (default off) lets a site-specific quota borrow free runners from OTHER sites when its own pool can't fill the count — the engine sets `wsite` to re-home the borrowed client and the ledger records its original site (`from_site`) so a later release reverts it. Off by default so it doesn't defeat the per-site-pool isolation above; turn it on only when filling the count matters more than chamber isolation.

**Per-site apportionment across site-serving spokes.** A site-scoped quota is split ONLY across the spokes that actually hold clients for that site (each spoke's `CS_TELEMETRY` `pool_by_site` block), not across every bound cs spoke. The site is alias-resolved (a transitive fixpoint, so a site label and its normalized form both count), and the split is **proportional to presence** — the count each spoke is asked to fill scales with how many of that site's clients live on it. Alert-tied quotas stay EVEN among the site-eligible spokes; presence/untethered quotas stay PROPORTIONAL. When no telemetry places the site on any spoke (cold cache / a just-connected spoke), it falls back to the legacy even/total-pool split so a freshly-joined spoke isn't starved. (`core/src/simulations/routes.py` `_site_weights` / `_payload_for`.)

**Adaptive "max without firing" alert.** When a quota is in adaptive-learning mode and has ramped its target up to `max` (the `at_max` phase) but the underlying monitored alert STILL isn't firing — and the engine actually filled to that max from the online pool — the hub fires an `adaptive_quota_maxed` alert ("Adaptive quota — at max, alert not firing"). It's the floor-learner telling you it's capped: the learner can't push the count higher, so if the alert still isn't appearing the sim quota alone won't surface it (the check definition, mapping, or upstream telemetry is the suspect). Edge-triggered against the spoke ledger so it only fires when the quota genuinely filled.

**Sharing is GLOBAL, not per-quota.** The per-quota stacking/sharing flag was removed — sharing (which sims may stack on the same client) is a **platform-wide** property, stored under the store's `__global__` key (`get_sim_shareable_global`) and pushed to every tenant's spoke. Per-quota rows carry only `multi_capable` / `rehome` / `learning` / `learn_knobs`, not a sharing flag. Configure the shareable/stackable map once in Setup → Simulations; it applies to all tenants and all three sources.

**Quota State view.** Config → Quota State shows the live ledger: which clients are currently assigned to each effective quota, the target count vs. assigned count, and `multi_capable`/`rehome` flags. (Manual-refresh under Config — form editors and the state view share the Config primary's no-auto-refresh.)

**Inherit learned values (adaptive count).** A consumer row in the Sim Quota editor has an **Inherit learned values (count)** checkbox: with it on, the row's target tracks the adaptive controller's learned floor/ceiling instead of a pinned min/max, and the controller folds `producing_count` into its confirmed count so a stale stored limit won't cap the fill (`WebUI/sim-views.js`, `core/src/simulations/sim_quota.py`). Leave it off to keep the row pinned to its own min/max.

**Learned-value approvals.** When a Learning-lab row goes stable, the hub saves its known-good (client count, learned floor, knobs) and proposes it under Setup → Simulations → Learned Values, where a global admin approves (publishes it to every tenant) or rejects it; a rejected alert/count pair is persisted and is not proposed again, even by an in-flight first recovery pass or after a restart. This global rejection applies regardless of the proposing tenant, floor or knobs; a different count for that alert, or the same count for another alert, remains eligible. A tenant keeps one known-good per alert: when several of its sites learn the same alert, it is the best of those stable on that pass (the highest count, then a learned floor, then the higher floor, then the site name), saved and proposed once. While one of those sites re-probes, only the others are stable, so a lower count can replace the known-good until that site is stable again; each such change is proposed again. A proposal that approving would add nothing to (the published count, with no floor or the published one) is dropped. A known-good saved by an older hub has no floor: it is proposed without one, and once approved an inheriting consumer keeps its stored max as the cap. The next time that lab learns its floor, the known-good takes it and is proposed again with it. (`core/src/simulations/routes.py` `_run_adaptive_controller` and `_propose_unchecked_known_goods`, `core/src/simulations/store.py` `propose_global_learned`.)

## Compliance views (Dashboard, preview)

Three candidate Dashboard tabs for leadership reporting. All three read one endpoint, `GET /sim/api/aggregate/compliance`, so any of them can be kept or dropped. **Compliance** means the share of graded polls where a check was OK. Polls with no data are left out. Checks are combined across sites, and Central, Central On-Prem and Mist are shown together.

- **Compliance:** a scorecard. It shows the rolling week, month (30d), quarter (90d) and year (365d), each compared with the previous period of the same length. Below that are a 12-month bar chart, the last 4 quarters, and a table of every check with its week / month / quarter / year %, worst month first.
- **Compliance by Check:** one row per check. It has a 24-hour bar with one cell per hour (green = all OK, amber = mixed or flapping, red = mostly failing, grey = no data), a **Flaps** count (status changes between consecutive polls in the last 24h), and 24h / 7d / 30d / 90d / 1y scores.
- **Compliance Heatmap:** checks against the last 12 calendar months, plus a year column.

**Email.** Setup → Notifications → Reports sends the **Compliance** view by email (`build_report` in `core/src/simulations/email_report.py`). It uses the same data (`gather_compliance` in `central_hub_poller.py`) and shows the period cards, 12-month bars, quarters and the all-checks table as inline-styled tables. The subject line carries the month's %. Client Count is an optional second section.

**Storage.** Each check-health history (`CheckHealthHistory` in `core/src/simulations/central_hub_poller.py`) now also keeps a daily store, `<name>_daily.json`, for 400 days. The store also holds the last 24h of status flips. The first time a check is loaded, its daily store is back-filled from the 30-day hourly history, so a year of history builds up from that point. Months and quarters are UTC calendar periods. Distributed spokes relay only daily buckets, so their checks have scores but no hourly bar or flap count.

## Diagnostic tab (per product)

Each product tab (Central, Central On-Prem, Mist) has a **Diagnostic** subtab that compares the RAW vendor-API findings (alerts + insights) against the DERIVED dashboard status + firing, per monitored check and per site — so you can see exactly where the engine's view of a check diverges from what the vendor API actually returned (a stale poll, a missing site mapping, a check that's monitored but never fires). The render is one shared function, `_csRenderDiag(source)` (`WebUI/sim-views.js`), that routes per-source to its own browse call (`csCentralBrowse` / `csCentralOnPremBrowse` / `csMistBrowse`) and filters `monitored_checks` to that source only. A **Copy** button (`csCopyText(window._csDiagCopyText, …)`) puts the raw comparison in the clipboard for a support paste.

**Freshness + "monitored but not firing" signals.** The Central alerts/insights tables carry a **freshness badge** driven by `telemetry_stale` (from the service's `stale_collect`, surfaced by the poller's per-check `monitored_checks`, `core/src/simulations/central_hub_poller.py`) so you can tell at a glance whether the numbers are live or a stale poll. Checks that Central has configured/monitored but that aren't currently tripping are counted and labelled **monitored but not firing** — expected when a check is armed but the live plant isn't currently in the fault state, and a quick tell that a supposedly-active fault sim isn't actually surfacing at the vendor.

## How to use it

**Enable client simulation / auto-provisioning (the two toggles that both must be on).** Auto-provisioning has a *tenant* switch and a *per-agent* switch, and VMs only spawn when **both** are on:

1. Turn on the **tenant** switch: Simulations → **Setup → Proxmox** (or Config → Simulation), in the **"VM Auto-Provisioning"** card, set **"Auto-Provision VMs"** on (`usb_auto_provision`). While here also confirm the card's other knobs — VM template IDs, VMID range, CPU/mem thresholds, dongle VID:PIDs — since a missing template or empty dongle list also stops provisioning.
2. Turn on the **per-agent** switch for each Proxmox host: Setup → **Spokes & Agents** → the agent's row → **Edit** → check **"Enable Client Simulation mode on this host"** (`client_simulation.enabled`) and save. This is what actually puts the pxmx agent's provision loop into CS mode.
3. Watch **Simulations → VM Server**: each host row shows the `provision` diagnostic; when both flags are on and thresholds pass, the agent begins cloning sim VMs into the 90000+ VMID range.

**Overview Auto-Prov tile.** The VM Server → **Overview** page carries an **Auto-Provisioning** tile (top-aligned 2-col alongside the Fleet Reclone card, `csRenderVmServer` in `WebUI/sim-views.js`) listing every in-flight VM across the fleet with its status — prov-run / teardown / reclone — plus an inline **Enable** toggle (`csToggleAutoProvision`). It's live: `csAutoProvLivePanel` aggregates the fleet's in-flight VMs into `#cs-autoprov-live`, driven by `cs_progress` websocket frames via `csOverviewLiveRefresh` (re-renders within ~1s of a progress event and self-schedules a 2.5s refresh while work is in flight), so you can watch a clone/teardown sweep happen in real time without a manual refresh.

**Run a demo scenario (auto-expiring fault).** Simulations → **Clients** tab → the target client's **Demo** column → pick a scenario (`normal` = clear, or one of `dns_fail` / `dhcp_fail` / `assoc_fail` / `auth_fail` / `ssidpw_fail` / `port_flap`) → trigger. It shows in the **"Active Demo Scenarios"** card with minutes remaining; it auto-clears after **120 minutes** (or on client reboot), reverting to the client's persisted state. Clear early from the same card / column.

**Toggle a per-client fault (persisted override).** Simulations → **Clients** → the client row's **⚙ Control** button opens **"Live Overrides — {hostname}"** with toggles including `kill_switch`, `dns_fail`, `iperf`, `download`, `www_traffic`, `rogue_dns`, `ping_test`, `ssidpw_fail`, `auth_fail`, `dhcp_fail`, `port_flap`, `assoc_fail`. Set what you want → **Apply** (persists to that client), **Clear Overrides** (removes them), or **Apply to ALL** (pushes the same set to every registered client). Unlike a demo, these persist until you clear them. The client picks them up on its next `/api/config` fetch.

**Use the kill switch (emergency stop).** Simulations → **Clients** → the banner at the top: **"⛔ Emergency Stop"** halts all sims (clients poll `/api/kill-switch` and stand down); **"▶ Resume Sims"** re-enables. This is global; the per-client `kill_switch` override above stops just one client.

**Manage the client fleet (Offline view, delete, purge).** The **Clients** tab has an **Offline** sub-tab (`Clients → Offline`) that filters the list to offline rows only — a view over the same client data, not a separate source (`WebUI/sim-views.js`, `WebUI/main.js`). To remove clients: a client row's **🗑 Remove** button deletes that one client record (`DELETE /{tenant}/clients/{hostname}`) surgically — it never touches the real VM — and **🗑 Purge Clients** wipes the whole client fleet from memory/disk (`cs_purge_clients`, `core/src/simulations/routes.py`). A background scrub loop (`_clients_scrub_loop` / `_stale_clients_no_vm`) also auto-prunes stale clients that no longer match any VM, so the list self-cleans between sweeps.

**Trip a MAC-auth-failure alert (`mac_auth_fail`).** A Wi-Fi client sim that flaps a predictable deny-listed MAC so Aruba Central / ClearPass fires a MAC-auth-failure alert. Enable **Mac Auth Fail** on a client (its help field `mac_auth_fail_mac` sets the exact MAC to spoof, `WebUI/sim-views.js`); the client script (`lm-spoke/src/sim_primitives.py sim_mac_auth_fail`, Windows `simulation.ps1`) does the association attempt. Gotcha: the alert only fires when the spoofed MAC matches the value actually deny-listed/monitored in Central.

**Scope a new simulation with the Assistant.** Simulations → **Assistant** is an
AppBuilder agent that reads the real cs and lm code (including each repo's rules
and the `add-simulation` recipe) and asks what it needs, one question at a time.
Its tool activity streams into the chat ("Viewing file: cs/clients/linux/dns_fail.sh"),
suggested answers appear as buttons, and the **Spec** panel on the right fills in
as it learns: name, behaviour, platforms, alert, config knobs, the files each repo
needs, and open questions. When it marks the spec **Ready to build**, a Global
Admin presses **Submit to AppBuilder**. AppBuilder files one issue per repo and
builds each as a PR to `dev`, and the panel shows the build status and PR links.
Other users press **File for approval**, which sends the spec to an admin through
the normal feature-request approval. The conversation survives a page reload;
**New conversation** starts over and **Stop** interrupts a running turn.
The assistant only makes cosmetic changes to the Simulations pages (move, add or
rename a button, label or column), creates a simulation (including duplicating
one), changes or removes an existing one, or explains how one works. It declines
anything else. AppBuilder refuses to build a spec that touches files outside the
simulation code. A **UI change** may only touch the two `sim-views.js` copies and
docs. It changes no simulation, so you are never asked to duplicate anything; a
request that needs a backend change is out of scope. **Removing a simulation**
warns that every client running it loses it, needs your confirmation and reason,
and is built as its own PR. **Explain** conversations are never
built. **Changing an existing simulation** follows a fixed sequence:
1. The assistant warns that every client running the simulation will change,
   and recommends duplicating it and editing the copy.
2. It asks you to confirm.
3. It checks the code against what you say is wrong. A real defect becomes a
   focused patch.
4. If the simulation works as built, it tells you what it actually does and
   suggests duplicating it again.
5. Only if you still insist does it record your reason.

Each repo's change is built as its own PR. Each issue records your LM login,
the diagnosis and the reason, so the change can be traced back. It needs
an AppBuilder that has the GitHub Copilot CLI and a Copilot credential (see
[appbuilder.md](appbuilder.md)); otherwise the older single-turn assistant is
shown.

## Troubleshooting / common questions

**"Auto-provisioning is enabled but nothing provisions."** This is almost always the **two-flag trap**: the tenant-level **"Auto-Provision VMs"** toggle (`usb_auto_provision`) is a *different* switch from each host's **"Enable Client Simulation mode on this host"** (`client_simulation.enabled`). The pxmx agent's loop only spawns when **both** are on. Check the host's `provision` diagnostic on **VM Server** — it reports `cs_enabled`, `loop_running`, `auto_provision_on`, a `reason` string for the current gate, and `halt`. Common gate reasons beyond the two flags: no VM template configured, an empty dongle VID:PID list, CPU/mem over the 1h-average thresholds, or `provision_halt` set. Remember the brain runs in the agent; cs only relays and displays the diagnostic.

**"Sim clients aren't getting an IP."** Their addresses come from the **cs-owned Kea** (`kea-dhcp4-sim`) on the **second NIC** at `169.253.1.1`, subnet `169.253.1.0/24`, pool `169.253.1.11`–`.254` — not from the `dhcp` module. Check the hub-level **Setup → Simulations** DHCP-server card (or the telemetry `dhcp` block) for `installed`/`running`/utilization. On the box: `systemctl is-active kea-dhcp4-sim`, confirm the second NIC is up at `169.253.1.1`, and that the sim VMs are actually on the isolated network. Because the scope serves no router option, sim clients are intentionally isolated and reach only `169.253.1.1:8080`.

**"I changed a config/provisioning setting and nothing happened."** Hub-pushed provisioning config lands via the **`CS_CONFIG_UPDATE`** handler; without it, `usb_vidpids` stays `[]`, the bridge pulls an empty list every 60s, and auto-provision never fires. Also note the hub-config store **REPLACES** on write, so the two Setup cards ("VM Auto-Provisioning" and the flat "Hub Config") must GET-merge-PUT — if a save wiped the other card's values, re-open both and re-save. For simulation-profile edits, remember they only apply to a client on its next `/api/config` fetch, and per-`[username]` overrides key off the hostname's first `-` segment.

**"The simulation spoke is offline / red."** cs runs mainly as the **`simulation`** role on the agent (sub-spoke `{agent}-simulation`), dialing the hub on 443. If it's red: confirm the agent (`lm-agent`) is up and approved, that `install_cs.sh --infra-only` host prep ran (cs Kea + second NIC), and check the spoke logs. A spoke that never provisioned its Kea/NIC still connects but the DHCP card shows "Not configured."

**"Why is the client API on 8080 and not 8000?"** The legacy `webui-spoke` used :8000, but the unified LM hub owns that box, so binding :8000 collided and crash-looped cs. The client API moved to **8080**; sim clients reach `169.253.1.1:8080`. The installer auto-migrates a stale `CS_API_PORT=8000` in `.env` to 8080.

## Related pages

[architecture-topology.md](architecture-topology.md), [pxmx.md](pxmx.md), [lm-hub.md](lm-hub.md), [environment-variables.md](environment-variables.md), [install-flags.md](install-flags.md), [mist.md](mist.md), [central-on-prem.md](central-on-prem.md), [nw.md](nw.md).