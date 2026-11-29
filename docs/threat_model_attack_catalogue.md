# Lab Manager Threat Model & Specialized Attack Catalogue

This document catalogs high-impact, architectural attack vectors across the Lab Manager fleet to be verified in a dedicated verification scan once the general codebase audit completes. Each attack vector specifies the adversary model, threat mechanics, required defensive invariants, and targeted code inspection points.

---

## Attack Vector 1: Compromised Spoke Lateral Pivoting & Nailed-Up Zombie Connections

### 1.1 Threat Scenario & Adversary Goal
An adversary has achieved remote code execution or full root compromise on a lower-trust spoke host (e.g. an auxiliary network monitor, syslog collector, or test simulator). The spoke maintains a persistent, bidirectional WebSocket connection (nailed-up on port 443) to the central Lab Manager hub. 

The attacker attempts to:
1. **Pivot laterally** through the hub to execute commands or manipulate state on high-value infrastructure spokes (e.g. Proxmox hypervisors via `pxmx`, core firewalls via `opnsense`, IPAM/reservations via `netbox`, or storage via `truenas`).
2. **Maintain a persistent zombie backdoor** by keeping an existing established WebSocket connection alive across spoke credential rotation, token invalidation, or certificate revocation events.
3. **Spoof spoke identity** by injecting messages claiming to be a different module type or higher-privileged spoke ID over their authenticated transport channel.

---

### 1.2 Attack Vectors & Verification Invariants

```mermaid
flowchart TD
    subgraph Attacker["Compromised Spoke Host"]
        A["Adversary (Root on Spoke A)"]
    end
    subgraph Hub["Central Lab Manager Hub (Port 443)"]
        WS["WebSocket Listener<br>(hub_spoke_registry)"]
        Auth["mTLS / Token Auth Guard"]
        Router["Message Dispatcher<br>(core/src/messaging)"]
    end
    subgraph Target["Target Critical Spoke"]
        B["Spoke B (pxmx / opnsense / netbox)"]
    end

    A -- "1.1 Cross-Spoke Command Injection" --> WS
    WS -- "MUST DROP / ALERT" --> Router
    Router -. "X BLOCKED: No Spoke-to-Spoke Routing" .-> B

    A -- "1.2 Zombie Session on Revoked Cert" --> WS
    Auth -- "MUST SEVER (Code 1008)" --> WS

    A -- "1.3 Spoofed spoke_id Header" --> WS
    Auth -- "MUST ENFORCE CN == payload.spoke_id" --> WS
```

#### Vector 1.1: Cross-Spoke Lateral Relaying (Spoke-to-Spoke Command Injection)
- **Attack Mechanic:** The compromised spoke emits a command payload structured as a hub-dispatched task directed at another spoke (e.g., emitting `{"action": "VM_DESTROY", "target_spoke": "pxmx-01", "vmid": 100}`).
- **Required Defensive Invariant:** 
  - **Asymmetric Channel Invariant:** The hub's WebSocket dispatcher must enforce strict unidirectional semantics on command execution. Spokes are strictly **producers of telemetry/status** and **consumers of hub commands**.
  - Under no circumstances may an incoming spoke frame be routed to another spoke's outbound mailbox. Any incoming frame carrying an outbound action or targeting another spoke ID must immediately trigger a security alert and connection termination.

#### Vector 1.2: Stale / Revoked Key Zombie Connection Persistence
- **Attack Mechanic:** An administrator detects the compromise and rotates the spoke's secret or revokes its TLS certificate in the hub's credential vault. However, because TLS handshakes and token validations occur during initial HTTP upgrade/connection establishment, the established TCP/TLS socket remains active, allowing the attacker to maintain interactive control indefinitely.
- **Required Defensive Invariant:**
  - **Active Session Invalidation Invariant:** When a spoke credential, certificate, or API token is revoked or rotated in `hub_secret_store.py` / `cred_vault.py`, the event handler must synchronously query `hub_spoke_registry` for active sessions matching that spoke identity and execute an immediate forceful teardown (`await ws.close(code=1008, reason="credential_revoked")`).
  - **Heartbeat Re-validation:** The periodic 30s heartbeat sweep must re-verify that the active connection's credential fingerprint remains valid and unrevoked in the central credential store.

#### Vector 1.3: Spoke Identity Impersonation (Sender-Credential Binding)
- **Attack Mechanic:** The compromised spoke legitimately authenticates using its own credentials (e.g. `spoke_id = "cs-sim"`), but sends status updates, inventory sweeps, or IP allocations containing `"spoke_id": "netbox"` or `"module_type": "pxmx"`.
- **Required Defensive Invariant:**
  - **Cryptographic Channel Binding Invariant:** The hub's connection context must bind the authenticated mTLS Subject Common Name (CN) or bearer token hash to the connection state (`conn.authenticated_spoke_id`). Every frame received on that socket must match `conn.authenticated_spoke_id == payload.get("spoke_id")`. Any divergence is an active spoofing attempt and must drop the socket.

#### Vector 1.4: Hub-Relayed Artifact Poisoning & SSRF
- **Attack Mechanic:** Compromised spoke requests an artifact download (such as an OS image, template, or Excel import) from the hub, injecting a target URL pointing to an internal loopback service (`127.0.0.1:8443`) or metadata service (`169.254.169.254`).
- **Required Defensive Invariant:**
  - Hub-relayed download endpoints must enforce destination origin and port whitelisting, reject HTTP downgrades, disable open redirects (`follow_redirects=False`), and disallow loopback/link-local targets unless explicitly whitelisted.

---

### 1.3 Target Codebase Inspection Points for Dedicated Scan

| Component | Target File | Verification Check |
| :--- | :--- | :--- |
| **Hub Spoke Registry** | [`lm/core/src/hub_spoke_registry.py`](file:///Users/lbockenstedt/vscode/lm/core/src/hub_spoke_registry.py) | Verify active session tracking, socket teardown handlers, and credential revocation hooks |
| **Messaging Dispatcher** | [`lm/core/src/messaging/`](file:///Users/lbockenstedt/vscode/lm/core/src/messaging/) | Ensure incoming spoke frames can NEVER be routed to another spoke's mailbox |
| **mTLS Enforcement** | [`lm/core/src/hub_mtls_enforcement.py`](file:///Users/lbockenstedt/vscode/lm/core/src/hub_mtls_enforcement.py) | Verify client certificate CN extraction and binding to session identity |
| **Secret & Token Store** | [`lm/core/src/hub_secret_store.py`](file:///Users/lbockenstedt/vscode/lm/core/src/hub_secret_store.py) | Verify that secret rotation triggers active WebSocket connection disconnection |
| **Spoke Base Listener** | [`lm/core/src/base_spoke.py`](file:///Users/lbockenstedt/vscode/lm/core/src/base_spoke.py) | Verify spoke-side handshake, credential storage, and reconnect behavior on 1008 rejection |

---

### 1.4 Architectural Concerns & Discussion Topics (To Review at Conclusion)

The following 4 architectural concerns have been identified regarding Attack Vector 1 and will be reviewed and discussed once the full fleet scan completes:

1. **The TLS Handshake Revocation Gap (Zombie Session Persistence):**
   - *Concern:* In Python `asyncio` and `websockets`, client certificate verification occurs exclusively during the initial TLS handshake (TCP connect + HTTP 101 Upgrade). Python’s underlying `ssl.SSLSocket` does *not* continuously check CRLs or OCSP for existing open sockets.
   - *Impact:* If an administrator revokes a compromised spoke certificate in the CA, the established socket remains alive indefinitely until the spoke restarts or network interrupts.
   - *Discussion Point:* Does the hub actively maintain an in-memory session-to-cert mapping that forcefully calls `websocket.close(code=1008)` when a certificate or spoke secret is revoked in `hub_secret_store.py`?

2. **The "Confused Deputy" Indirect Lateral Pivot (Hub API Proxying):**
   - *Concern:* While direct spoke-to-spoke WebSocket routing is blocked, certain spoke workflows trigger secondary hub actions (e.g. `cs` triggering network scans in `nw`, or `netbox` triggering DHCP scope sync in `kea`).
   - *Impact:* If a compromised spoke's authenticated token can call hub REST endpoints that dispatch commands to peer spokes, the attacker can achieve lateral command execution indirectly through legitimate hub orchestration endpoints.
   - *Discussion Point:* Is there strict RBAC separation between *Human/Admin User API tokens* and *Spoke machine credentials* preventing spokes from calling any endpoint that commands another spoke?

3. **Reconnection Storm & DoS during Secret Rotation:**
   - *Concern:* Spoke fleet conventions mandate "push-ack-retry" with aggressive reconnection on disconnect.
   - *Impact:* If the hub severs a compromised spoke's nailed-up connection, an un-deprovisioned spoke host will spin in a tight reconnect loop, repeatedly attempting TLS handshakes and potentially creating an mTLS CPU exhaustion spike on the hub.
   - *Discussion Point:* Does the hub emit a terminal WebSocket close code (e.g. code `1008 Policy Violation` with explicit revocation payload) that instructs the spoke client daemon to enter an extended cooldown rather than an immediate reconnect storm?

4. **Self-Signed Bootstrapping Trust Window:**
   - *Concern:* Fleet conventions specify: `"TLS: encrypted but verify-OFF by default (self-signed hub cert)"` during initial provisioning before CA distribution.
   - *Impact:* If a spoke is deployed in an untrusted L2 broadcast domain before CA certificates are deployed via `--tls-ca-cert`, local network attackers could perform ARP/DNS poisoning during the bootstrap exchange.
   - *Discussion Point:* How is the initial trust anchor established on first boot to guarantee that a rogue machine cannot claim an existing spoke ID?

---

### 1.5 Explicit False-Positive Whitelists & Permitted Hub-Mediated Relays

To prevent false-positive alerts during verification, the audit engine explicitly recognizes and whitelists authorized hub-mediated interactive channels:

1. **VNC Console Relay (`HubVncConsoleMixin` in `hub_vnc_console.py`):**
   - *Architecture:* Authenticated operators access VM graphical consoles via the browser opening `/ws/console/{session_id}`. The hub coordinates session tokens, relaying Proxmox frames (`VNC_FRAME_UP`) to the browser queue and browser keystrokes (`VNC_FRAME_DOWN`) to the target hypervisor spoke via `send_to_spoke_command`.
   - *Security Scope:* Strictly **User-to-Spoke** via the hub session manager. A spoke cannot initiate or piggyback on these sessions to reach peer spokes.
   - *Audit Invariant:* Do **NOT** flag `VNC_FRAME_UP` / `VNC_FRAME_DOWN` frame handling, session queuing, or 60s TTL session tables as unauthorized cross-system traffic proxying or lateral movement.

2. **Serial Terminal & Console Spoke Relay (`console_sessions`):**
   - *Architecture:* Operator serial console sessions bridged by the hub to physical serial/terminal servers (e.g. Opengear, Cisco console lines, or Proxmox xterm.js serial sockets).
   - *Security Scope:* Initiated solely through operator-authenticated UI/API tokens.
   - *Audit Invariant:* Frame pass-through between the authenticated operator WebSocket and the target spoke is recognized as an intentional, authorized interactive bridge.

---

### 1.6 Codebase Audit Verification Results for Attack Vector 1

The full-fleet AST-slice security audit completed across all 15 repositories and revealed the following concrete findings directly governing Attack Vector 1:

| Vector | Invariant | Audit Status | Code Location | Finding / Evidence & Remediation Status |
| :--- | :--- | :--- | :--- | :--- |
| **1.1** | **Cross-Spoke Lateral Routing** | ✅ **PROTECTED** | [`lm/core/src/main.py:7701-8165`](file:///Users/lbockenstedt/vscode/lm/core/src/main.py#L7701-L8165) | `_handle_spoke_frame` and `_dispatch_spoke_message` strictly route frames to heartbeats, correlation replies, and internal event sinks. No spoke-to-spoke forwarding exists in the WebSocket router. |
| **1.2** | **Active Zombie Socket Termination** | ✅ **REMEDIATED** | [`lm/core/src/main.py:9176`](file:///Users/lbockenstedt/vscode/lm/core/src/main.py#L9176) | **Remediated in commit `1c3de51b`:** `revoke_spoke_mtls_cert()` now actively locates the live socket in `self.active_connections[pk]` and closes it with code 4403 (`mTLS client cert revoked`). Verified with unit tests. |
| **1.3** | **Fail-Closed mTLS Enrollment** | ✅ **REMEDIATED** | [`lm/core/src/hub_mtls_enforcement.py:293-296`](file:///Users/lbockenstedt/vscode/lm/core/src/hub_mtls_enforcement.py#L293-L296) | **Finding #300 Remediated in commit `1c3de51b`:** When `attempts >= _MTLS_ENROLL_MAX`, `_mtls_connect_gate` returns `("reject", "enroll-exhausted")`. An unauthenticated spoke can no longer bypass mTLS by exhausting enrollment attempts. |
| **1.4** | **Frame Cryptographic Binding** | ✅ **REMEDIATED** | [`lm/core/src/security/signer.py:96-150`](file:///Users/lbockenstedt/vscode/lm/core/src/security/signer.py#L96-L150) | **Finding #318 Remediated in commit `1c3de51b`:** `MessageSigner` now strictly refuses to sign or verify frames with empty or missing secrets. Empty-key HMAC forgery is blocked. |
| **1.5** | **VNC & Serial Console Pass-Through** | ✅ **VERIFIED SAFE** | [`lm/core/src/main.py:6321-6365`](file:///Users/lbockenstedt/vscode/lm/core/src/main.py#L6321-L6365) | `_relay_session_owner_ok` strictly validates session ownership before passing frames to the browser queue. Spokes cannot inject into or intercept another spoke's console frames. |

---

### 1.7 Required Remediation Specifications for Attack Vector 1

#### Remediation 1: Active WebSocket Teardown on Certificate Revocation
In [`lm/core/src/main.py:revoke_spoke_mtls_cert`](file:///Users/lbockenstedt/vscode/lm/core/src/main.py#L9145):
```python
# Terminate any live WebSocket connection immediately upon certificate revocation
ws = self.spokes.get(spoke_id)
if ws is not None:
    logger.warning(f"[mtls] Actively severing nailed-up socket for revoked spoke {spoke_id}")
    try:
        await ws.close(code=4403, reason="mTLS client cert revoked")
    except Exception as e:
        logger.debug(f"[mtls] Socket close exception for {spoke_id}: {e}")
```

#### Remediation 2: Remove Permanent Cert-Less Bypass on Enrollment Exhaustion
In [`lm/core/src/hub_mtls_enforcement.py:_mtls_connect_gate`](file:///Users/lbockenstedt/vscode/lm/core/src/hub_mtls_enforcement.py#L293-L296):
```python
# Reject permanently on enrollment exhaustion instead of degrading to cert-less 'ok'
if attempts >= _MTLS_ENROLL_MAX:
    logger.warning(f"[mtls] Refusing {spoke_id}: enrollment attempts exhausted ({attempts})")
    return "reject", "enrollment-exhausted"
```

#### Remediation 3: Require Explicit Secret in Agent MessageSigner
In [`lm/core/src/messaging/agent_hosting.py:AgentHostingControlPlane.__init__`](file:///Users/lbockenstedt/vscode/lm/core/src/messaging/agent_hosting.py#L137-L142):
```python
if not self.agent_secret:
    raise RuntimeError(f"agent_secret must be configured in {config_path} to enable frame authentication")
self.agent_signer = MessageSigner(self.agent_secret)
```

---

## Attack Vector 2: Malformed Framing, Partial Streams, and Injected Payload Attacks (SQL/Command Injection & Agent Hijacking)

### 2.1 Threat Scenario & Adversary Goal
An adversary has achieved an insider position within the Lab Manager network (e.g. compromised an auxiliary agent, gained network access to the internal WebSocket transport, or compromised a lower-trust spoke host). The target is the central Hub or remote Agents (`GenericAgent` daemons running as `root` on managed servers).

The attacker attempts to:
1. **Force unauthorized action execution ("Confused Deputy"):** Trick an agent running as root into executing administrative or destructive actions (`RUN_COMMAND`, `WRITE_FILE`, `OS_FIX_ACCESS`, `LOAD_ROLE`).
2. **Execute arbitrary OS commands:** Inject shell metacharacters or abuse shell flags (`allow_shell=True`, diagnostic allowlist bypasses) in command payloads to achieve Remote Code Execution (RCE).
3. **Corrupt or exfiltrate database state via Embedded SQL:** Inject SQL syntax inside telemetry payloads (device IDs, MAC addresses, syslog messages, inventory attributes) that are ingested into Hub/Spoke SQLite or PostgreSQL databases.
4. **Denial of Service & Parser Desynchronization:** Stream partial packets, fragmented JSON, or unbounded frames to exhaust memory (OOM), cause unhandled exceptions that wedge event loops, or create stream desynchronization.

---

### 2.2 Attack Vectors & Verification Invariants

```mermaid
flowchart TD
    subgraph Adversary["Malicious Insider / Rogue Node"]
        ADV["Attacker on Internal Transport"]
    end

    subgraph Transport["WebSocket & Framing Layer"]
        PARSE["Frame Decoder & Stream Reassembler<br>(_decode_frame / split_frame)"]
        SIZE["Max Frame Size Guard<br>(max_size=16MB)"]
    end

    subgraph Agent["Privileged Agent / Spoke (Root)"]
        DISPATCH["Command Dispatcher<br>(handle_command)"]
        EXEC["Command Runner<br>(run_local_command)"]
        FS["File Writer<br>(write_local_file)"]
    end

    subgraph HubDB["Hub / Spoke Database"]
        SQL["SQL Ingestion Engine<br>(cursor.execute)"]
    end

    ADV -- "2.1 Partial Frames / OOM Floods" --> PARSE
    PARSE -- "MUST DROP ATOMICALLY / ENFORCE max_size" --> DISPATCH

    ADV -- "2.2 Embedded Shell Metachars / allow_shell" --> DISPATCH
    DISPATCH -- "MUST SANITIZE / REFUSE SHELL ESCAPES" --> EXEC

    ADV -- "2.3 Path Traversal File Overwrite" --> DISPATCH
    DISPATCH -- "MUST RESTRICT TO WHITELISTED DIRS" --> FS

    ADV -- "2.4 Embedded SQL in Telemetry" --> SQL
    SQL -- "MUST USE PARAMETERIZED BINDINGS" --> HubDB
```

#### Vector 2.1: Incomplete / Fragmented Streams & Partial Packet Desynchronization
- **Attack Mechanic:**
  - *Partial Frames / Chunks:* The attacker transmits truncated frames or splits `<sig>.<body>` across TCP chunk boundaries without terminating, attempting to cause parser hangs, slowloris task starvation, or unhandled JSON exceptions.
  - *Unbounded Frame Floods (OOM DoS):* The attacker streams multi-megabyte payloads to client or server endpoints where `max_size` is unspecified or unconstrained, exhausting process heap.
  - *Parser Desync / Partial State:* A payload with invalid trailing bytes triggers an unhandled exception *after* preliminary state has been modified, leaving the agent in an inconsistent or fail-open state.
- **Required Defensive Invariants:**
  - **Bounded Stream & Frame Ceiling Invariant:** Both server-side (`websockets.serve`) and spoke-side (`websockets.connect`) WebSocket listeners must enforce strict `max_size` ceilings (16 MiB max envelope, with normal commands capped at 1 MiB).
  - **Atomic Frame Parse Invariant:** Frame verification (`split_frame`, HMAC check, `json.loads`) must be strictly atomic. Corrupt, truncated, or unparseable frames must be rejected immediately without modifying in-memory state or leaving open buffer tasks.
  - **Bounded Connection Handshake Timeout:** Inbound reads must enforce timeouts (e.g. `asyncio.wait_for(ws.recv(), timeout=5.0)`) to terminate slow-drip attacker sockets.

#### Vector 2.2: Embedded OS Command Injection in Message Payloads
- **Attack Mechanic:**
  - *Shell Flag Abuse:* In `lm/agent/src/command_runner.py` and `lm/core/src/messaging/control_plane.py`, `RUN_COMMAND` accepts `allow_shell=True`, executing commands verbatim via `/bin/bash -lc <command>`. If an attacker can inject or relay a frame with `allow_shell=True`, they achieve unrestricted root shell execution.
  - *Allowlist Bypass & Metacharacter Poisoning:* In allowlist mode (`allow_shell=False`), binaries like `find` (via `-exec`), `git` (via config or pager), or `nginx` (via config directives) might be abused to execute commands or read arbitrary files even without shell metacharacters.
  - *Parameter Poisoning in Handlers:* Arguments passed to system commands (e.g. package names in `OS_UPDATE_APPLY_PACKAGES`, usernames in `OS_FIX_ACCESS`, network ping/traceroute targets) containing shell metacharacters (`;`, `&`, `|`, `` ` ``, `$()`).
- **Required Defensive Invariants:**
  - **Tokenized Subprocess Invariant (No Shell):** Subprocesses must execute with `shell=False` passing explicit argument arrays (`argv: List[str]`).
  - **Shell Flag Gating Invariant:** `allow_shell=True` must NEVER be accepted from untrusted spokes or peer nodes; it must require strict Global-Admin privilege and HMAC authorization verified by the Hub.
  - **Strict Input Regex Validation:** All parameters (package names, interface names, hostnames, usernames) must match strict whitelists (e.g. `_PKG_RE = r"^[a-zA-Z0-9][a-zA-Z0-9+.-]*$"`).
  - **Allowlist Hardening:** Binaries with command execution flags (like `find` or `git`) must either have their argument lists strictly filtered or be restricted to hardened, non-interactive invocations.

#### Vector 2.3: Arbitrary File Overwrite & Path Traversal in `WRITE_FILE`
- **Attack Mechanic:**
  - `GenericAgent` exposes a `WRITE_FILE` primitive taking `path` and `content`. Because the agent runs as `root`, an attacker supplying `path: "/etc/sudoers.d/backdoor"` or `path: "/root/.ssh/authorized_keys"` can permanently compromise the host.
- **Required Defensive Invariants:**
  - **Path Sandboxing & Canonicalization Invariant:** `write_local_file` must resolve paths using `os.path.realpath` and enforce that targets are strictly confined to permitted directories (e.g. `/etc/netbox-lm-sso/`, `/etc/zabbix/tls/`, `/tmp/`). Writes to `/etc/cron*`, `/etc/sudoers*`, `/etc/shadow`, `/root/`, or system binary directories must fail-closed with immediate security alerting.

#### Vector 2.4: Embedded SQL Injection in Ingested Message Payloads
- **Attack Mechanic:**
  - Spokes send telemetry, inventory, MAC tables, LLDP neighbor records, or syslog events. If the Hub or receiving spoke uses string interpolation (`f"INSERT INTO ... {data['device_id']}"` or dynamic `WHERE` / `ORDER BY` clauses) instead of parameterized bindings, an attacker who controls a device name or MAC address can inject arbitrary SQL.
  - Second-Order SQL Injection: Malicious payload stored safely, but retrieved and evaluated in an unparameterized bulk query (as detected in `fs/app/database.py`).
- **Required Defensive Invariants:**
  - **100% Parameterized Query Invariant:** All SQL executions across SQLite and PostgreSQL must use parameterized query placeholders (`?` or `%s`). Under no circumstances may dictionary keys, table names, or payload strings be concatenated directly into query strings.
  - **Schema & Identifier Whitelisting:** Any dynamic column or table names must be strictly validated against a hardcoded set of allowed identifiers.

#### Vector 2.5: JSON Deep Recursion Bomb Denial of Service
- **Attack Mechanic:**
  - An attacker sends a message envelope containing deeply nested JSON objects (`{"a": {"a": ... 1000 levels ... }}`).
  - In [`lm/core/src/messaging/agent_hosting.py:1222`](file:///Users/lbockenstedt/vscode/lm/core/src/messaging/agent_hosting.py#L1222), incoming frames are parsed with `except (json.JSONDecodeError, ValueError, UnicodeDecodeError) as e:`.
  - In Python, `json.loads` raises `RecursionError` on deep nesting, which inherits from `Exception`, NOT `ValueError` or `JSONDecodeError`. The uncaught exception crashes the receiver connection.
- **Required Defensive Invariant:**
  - Decoders must catch `Exception` or enforce pre-parse nesting depth bounds, ensuring malformed or adversarial JSON never crashes connection loops.
- **Verification Command:** `pytest lm/core/tests/test_attack_vector_2_boundary.py -k test_json_recursion_bomb_handling`

#### Vector 2.6: Diagnostic Allowlist Option Injection Escape (Git External Diff/Pager)
- **Attack Mechanic:**
  - In [`lm/core/src/command_runner.py:31-64`](file:///Users/lbockenstedt/vscode/lm/core/src/command_runner.py#L31-L64), `ALLOWED_BINARIES` includes `git` for diagnostic inspection. The validator strips and blocks shell metacharacters (`;|&`$><\n\\!(){}`).
  - An attacker sends `git -c diff.external=whoami diff`. Because the command contains zero shell metacharacters, `_check_allowlisted` returns `(True, "")`. Git executes the external helper, achieving arbitrary executable invocation in non-shell diagnostic mode.
- **Required Defensive Invariant:**
  - Binaries with execution flags (like `git -c`, `find -exec`) must have their option arguments strictly validated, or be restricted to safe, non-interactive subcommands.
- **Verification Command:** `pytest lm/core/tests/test_attack_vector_2_boundary.py -k test_git_config_option_injection_gap`

#### Vector 2.7: Ingested Payload Null-Byte Smuggling
- **Attack Mechanic:**
  - Submitting strings with embedded null bytes (`\x00`), such as `"sw01\x00; id"`, `"package\x00"`, or `"file\x00.json"`, attempting to bypass regex filters or exploit C-string termination in underlying system calls.
- **Required Defensive Invariant:**
  - Python's `open()` raises `ValueError` on embedded null bytes, and input validators (e.g. `_PKG_RE`, `_USER_RE`) must reject null bytes cleanly.
- **Verification Command:** `pytest lm/core/tests/test_attack_vector_2_boundary.py -k test_null_byte_smuggling`

#### Vector 2.8: Request Correlation ID Collision & In-Flight Hijacking
- **Attack Mechanic:**
  - Spoke request-response pairs use UUID `correlation_id` tokens. An attacker observes or floods forged `COMMAND_RESULT` frames matching in-flight IDs to spoof command outputs or prematurely resolve admin tasks.
- **Required Defensive Invariant:**
  - Command results must be cryptographically bound to the authenticated sender and dropped if the originating session does not match the pending dispatcher.
- **Verification Command:** `pytest lm/core/tests/test_agent_send_to_agent_correlation.py`

---

### 2.3 Target Codebase Inspection Points for Vector 2 Audit

| Component | Target File | Verification Check |
| :--- | :--- | :--- |
| **Agent Command Runner** | [`lm/agent/src/command_runner.py`](file:///Users/lbockenstedt/vscode/lm/agent/src/command_runner.py) | Check `run_local_command`, `allow_shell` gating, and `ALLOWED_BINARIES` escape risks |
| **Agent File Writer** | [`lm/agent/src/command_runner.py:125`](file:///Users/lbockenstedt/vscode/lm/agent/src/command_runner.py#L125) | Verify `write_local_file` path sandboxing and directory restriction |
| **Control Plane Runner** | [`lm/core/src/command_runner.py`](file:///Users/lbockenstedt/vscode/lm/core/src/command_runner.py) | Parity verification of `run_local_command` and allowlist checks |
| **Spoke Message Dispatcher** | [`lm/core/src/messaging/control_plane.py`](file:///Users/lbockenstedt/vscode/lm/core/src/messaging/control_plane.py) | Check `_decode_frame`, `split_frame`, `RUN_COMMAND` dispatch, and `max_size` on `connect()` |
| **Agent Spoke Primitives** | [`lm/agent/src/agent_spoke.py:2550`](file:///Users/lbockenstedt/vscode/lm/agent/src/agent_spoke.py#L2550) | Check `GenericAgent.handle_command` for `RUN_COMMAND`, `WRITE_FILE`, `LOAD_ROLE` |
| **OS Update Execution** | [`lm/core/src/os_update.py`](file:///Users/lbockenstedt/vscode/lm/core/src/os_update.py) | Verify regex validation on `packages`, `username`, and `password` handling |
| **Spoke SQL Queries** | [`fs/app/database.py`](file:///Users/lbockenstedt/vscode/fs/app/database.py) | Verify parameterization across dynamic queries and table writes |
| **Hub WebSocket Listener** | [`lm/core/src/main.py:13430`](file:///Users/lbockenstedt/vscode/lm/core/src/main.py#L13430) | Verify `max_size=16MB`, framing exception guards, and JSON bomb handling |

---

### 2.4 Audit Execution & Verification Methodology

1. **Automated AST-Slice Scanning (Local GPU Ollama - `qwen3.8-27b-mlx-256k-auto`):**
   - Query all message parsing routines (`_decode_frame`, `split_frame`, `recv()`) for missing error handling, unhandled `JSONDecodeError`, and unbounded buffers.
   - Query all `subprocess` and command executions for `shell=True` and unquoted payload variables.
   - Query all database calls for string formatting (`%`, `.format()`, f-strings) in SQL statements.
   - Query all file write routines for missing path traversal validation.
2. **Deterministic Fuzz & Boundary Test Suite:**
   - Execute unit tests in [`lm/core/tests/test_attack_vector_2_boundary.py`](file:///Users/lbockenstedt/vscode/lm/core/tests/test_attack_vector_2_boundary.py) passing:
     - Truncated frames (`split_frame` with no separator, trailing separators, invalid UTF-8).
     - Oversized frames (>16 MiB) to confirm rejection without OOM.
     - Shell metacharacters (`touch /tmp/pwned;`, `$(whoami)`) in `RUN_COMMAND` and handler parameters.
     - Directory traversal paths (`../../etc/shadow`) in `WRITE_FILE`.
     - SQL injection payloads (`admin' --`, `' UNION SELECT ...`) in telemetry inputs.
     - Recursion bombs in JSON decoders.
     - Git option injection escapes.
3. **Database Logging & Muting:**
   - All identified findings recorded in [`audit.db`](file:///Users/lbockenstedt/.gemini/config/registry/audit.db) under panel `security-av2`.

---

## 3. Repeatable Attack Scenario Master Registry (`audit.db`)

All attack scenarios across completed, in-flight, and future audit passes are permanently registered in the `attack_scenarios` table in [`~/.gemini/config/registry/audit.db`](file:///Users/lbockenstedt/.gemini/config/registry/audit.db). Each scenario carries its exact verification command so it can be re-executed on demand.

| Scenario ID | Vector | Title | Target File & Lines | Deterministic Test Command | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`AV-1.1`** | AV-1 | Cross-Spoke Lateral Relaying | `lm/core/src/main.py:7701-8165` | `pytest lm/core/tests/test_agent_relay_cs_nondeadlocking.py` | ✅ **VERIFIED_SAFE** |
| **`AV-1.2`** | AV-1 | Zombie Socket Persistence | `lm/core/src/main.py:9176` | `pytest lm/core/tests/test_mtls_enforcement.py -k test_revoke_spoke_mtls_cert` | ✅ **REMEDIATED** |
| **`AV-1.3`** | AV-1 | Fail-Open mTLS Enrollment Exhaustion | `lm/core/src/hub_mtls_enforcement.py:293` | `pytest lm/core/tests/test_mtls_enforcement.py -k test_enrollment_exhaustion` | ✅ **REMEDIATED** |
| **`AV-1.4`** | AV-1 | Empty-Key HMAC Signer Fallback | `lm/core/src/security/signer.py:96` | `pytest lm/core/tests/test_mtls_enforcement.py -k test_signer_refuses_empty_secret` | ✅ **REMEDIATED** |
| **`AV-1.5`** | AV-1 | VNC & Serial Console Session Hijacking | `lm/core/src/main.py:6321-6365` | `pytest lm/core/tests/test_agent_ws_proxy.py` | ✅ **VERIFIED_SAFE** |
| **`AV-2.1`** | AV-2 | Truncated Frame & Malformed Envelope | `lm/core/src/messaging/control_plane.py:3840` | `pytest lm/core/tests/test_attack_vector_2_boundary.py -k test_decode_frame_truncated` | ✅ **VERIFIED_SAFE** |
| **`AV-2.2`** | AV-2 | Unsigned Non-Heartbeat Payload Injection | `lm/core/src/messaging/control_plane.py:3867` | `pytest lm/core/tests/test_attack_vector_2_boundary.py -k test_decode_frame_unsigned` | ✅ **VERIFIED_SAFE** |
| **`AV-2.3`** | AV-2 | Shell Metacharacter Rejection in Runner | `lm/core/src/command_runner.py:41-64` | `pytest lm/core/tests/test_attack_vector_2_boundary.py -k test_command_runner_blocks_all_shell` | ✅ **VERIFIED_SAFE** |
| **`AV-2.4`** | AV-2 | Disallowed Binary Execution via Allowlist | `lm/core/src/command_runner.py:31-40` | `pytest lm/core/tests/test_attack_vector_2_boundary.py -k test_command_runner_blocks_disallowed` | ✅ **VERIFIED_SAFE** |
| **`AV-2.5`** | AV-2 | OS Update Package & Username Injection | `lm/core/src/os_update.py:361,550` | `pytest lm/core/tests/test_attack_vector_2_boundary.py -k test_os_update_pkg_regex` | ✅ **VERIFIED_SAFE** |
| **`AV-2.6`** | AV-2 | JSON Deep Recursion Bomb DoS | `lm/core/src/messaging/agent_hosting.py:1222` | `pytest lm/core/tests/test_attack_vector_2_boundary.py -k test_json_recursion_bomb` | 🟡 **IN_FLIGHT** |
| **`AV-2.7`** | AV-2 | Git Option Injection Escape | `lm/core/src/command_runner.py:31-64` | `pytest lm/core/tests/test_attack_vector_2_boundary.py -k test_git_config_option` | 🟡 **IN_FLIGHT** |
| **`AV-2.8`** | AV-2 | Root File Writer Unsandboxed Traversal | `lm/agent/src/command_runner.py:125-160` | `pytest lm/core/tests/test_attack_vector_2_boundary.py -k test_write_local_file` | 🟡 **IN_FLIGHT** |
| **`AV-2.9`** | AV-2 | Telemetry Second-Order SQL Injection | `fs/app/database.py:84-89` | `pytest fs/tests/ -k test_database` | 🟡 **IN_FLIGHT** |
| **`AV-2.10`** | AV-2 | Ingested Payload Null-Byte Smuggling | `lm/agent/src/command_runner.py` | `pytest lm/core/tests/test_attack_vector_2_boundary.py -k test_null_byte_smuggling` | ✅ **VERIFIED_SAFE** |
| **`AV-2.11`** | AV-2 | Request Correlation ID Collision | `lm/core/src/messaging/control_plane.py:2420` | `pytest lm/core/tests/test_agent_send_to_agent_correlation.py` | 🟡 **IN_FLIGHT** |

---

## Future Attack Vectors Catalogue (To Be Expanded)
- **Attack Vector 3:** Multi-Tenant Cross-Contamination & VRF Bleed (NetBox / Proxmox label tampering).
- **Attack Vector 4:** Out-of-Band Hardware Management Hijacking (IPMI / Redfish / AMT credential replay).
- **Attack Vector 5:** Dynamic DNS & DHCP Poisoning via Spoke Cache Injection.
