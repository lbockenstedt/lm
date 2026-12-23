# Private branch sandbox controller

This is a real, local privileged controller, not an installed or attested Azure
runtime. It does not fetch/build images, expose a web API, install dependencies,
change Azure policy, activate real data or open a PR. LM-DEV currently cannot
pass prerequisites: Docker, runsc and nft are reported absent. Ordinary Docker is
never an automatic fallback for an unavailable sandbox.

## Integration

Install this code from an independently reviewed platform artifact into a
root-owned, non-writable location, **not a developer branch checkout**. A root
service runs `python -m developer.sandbox.server /absolute/private/config.json`.
The configuration accepts exactly `state_root`, `approval_file`, `ingress_uid`,
`manager_uid`, and `socket_path`, optionally `first_port` and `port_count`.
The default private host port range starts at 4001; expansion needs measured
host capacity. Paths are operator-selected, absolute and
protected. Create the state directory and socket parent before startup; the
service never silently recovers/unlinks another existing controller socket.

Use `/run/lm-sandbox/control.sock`: parent root-owned, not group/world writable
(0755 permits manager traversal), socket 0600 owned by the dedicated non-root
manager UID. Controller effective UID is 0. The server checks Linux SO_PEERCRED
against exactly that manager UID before reading; the manager must check server
UID 0 and socket ownership/path before sending. Manager/ingress must not use the
workload UID 65532. No SSH credentials or production identities cross this RPC.

One UTF-8 JSON object plus newline per connection; requests maximum 4096 bytes,
responses maximum 16384 bytes; read/connect timeout five seconds. Unknown
fields/operations are rejected. No commands, paths, mounts, Docker options,
credentials or destinations are accepted from callers.

| Operation | Exact fields besides `operation` |
|---|---|
| `start` | `env_id`, `incarnation`, `generation`, `immutable_artifact_digest` |
| `status`, `stop`, `connect` | `env_id`, `incarnation`, `generation` |
| `release` | `env_id`, `incarnation`, `generation`, `connection_id` |

IDs/incarnations are 32 lowercase hex; generation is integer 1..2^31-1 (not
boolean); image is `sha256:` followed by 64 lowercase hex, a **preloaded Docker
image ID**, not a floating tag or automatic registry fetch. A never-reused
environment ID can initially serve as incarnation. Replacement requires stop
and a higher generation. Tombstones prevent resurrection and stale teardown.

Success is `{"ok":true,"result":{...}}`; baseline result has exactly `handle`
(24 lowercase hex), `env_id`, `incarnation`, `generation`, `state`, `image`,
`endpoint`. States: `starting`, `running`, `stopped`, `failed`, `cleanup_failed`.
Only `running` has a `https://127.0.0.1:<allocated-port>` endpoint; all other states
have null endpoint. This is metadata, not a safe connect capability or UI
readiness. Errors are `{"ok":false,"category":"rejected"|"unavailable","error":...}`.
Unauthorized peers are disconnected; partial descriptor sends revoke the stream
and close the control connection instead of producing a second ambiguous reply.

`connect` adds `connection_id` (32 lowercase hex), `tls_certificate` (public PEM)
and `tls_sha256` (SHA256 DER-certificate pin, 64 lowercase hex), and passes exactly
one TCP FD through SCM_RIGHTS. Authenticate/authorize the user, group and current
environment fence **before every request**. Lookup, connect and FD handoff share
the controller lifecycle lock. Clients must use recvmsg, reject extra/missing
FDs, truncated messages and identity mismatch, and close all FDs on errors.
Wrap the received socket in verified TLS using the returned certificate and
check its DER pin; never reconnect using cached endpoint metadata or disable
verification. HTTP/API/WebSocket readiness is the manager's responsibility.

Controller retains a duplicate to shutdown all streams before teardown or
replacement. Manager calls `release` on closure, logout, group/approval
revocation; the manager owns that authorization mapping, not the branch or this
controller. Sixteen simultaneous streams maximum; streams become eligible for
revocation after five minutes, but only when reconciliation runs. This is not a
hard deadline: manager and ingress must enforce independent lease deadlines.
Startup recovery kills old workers before post-crash service admission because
passed FDs can outlive the controller. Idle/after-request reconciliation
withdraws unverifiable workers and retries incomplete cleanup. Unit crashes,
blocked commands and external root-policy changes still require live
failure-injection validation.

Failed socket shutdown retains the original descriptor and tracking for retry.
Release, expiry or failed handoff then terminates the worker, verifying container
and network absence before discarding retained handles. If termination fails,
state stays `cleanup_failed`, new admission/connect is denied and reconciliation
retries; revocation is explicitly **incomplete**, not reported as safe/successful.

## Fixed execution policy

One environment admitted by default on the small pilot host. An operator-owned
image must include `/opt/lm/core/src`, `/opt/lm/WebUI`, and
`/opt/lm/.venv/bin/python`; entrypoint is a fixed TLS-materialization bootstrap,
then `core/src/main.py`. `LM_TLS_PORT=10443` avoids low-port privilege and the
separate Proxmox agent's default 8443 listener. Independent per-generation
TLS/Fernet secrets go only into the disposable sandbox, not RPC or argv.

The hub runs as 65532, read-only root, no capabilities/host namespaces/control
sockets/host volumes, no image-declared implicit volumes, bounded tmpfs for
state, keys, home and temporary files; memory/swap 1 GiB, CPU 0.75, PIDs 128,
bounded file descriptors and logs. Persistence across generations is not
provided. Image packaging, all other writable paths and dependency/runtime
compatibility remain unverified; missing paths fail, not gain host access.

Each immutable artifact has its own offline-built venv at that fixed path;
read-only runtime filesystems prevent shared writable interpreter/site-packages.
Startup sets `LM_DEP_GUARD_DISABLE=1` and runs venv `pip check` before the hub.
That check verifies installed-package consistency, not completeness against
branch requirements. The trusted builder must supply a fully resolved hashed
lock and verify required imports offline; current ranged requirements/global
Docker install are not that packaging. Venvs manage dependencies, not OS/security
isolation, and add disk/build-cache cost that must be measured.

An independently labeled internal IPv4-only Docker bridge is created per fence;
only one container may join. Host nftables applies ordered inet INPUT/FORWARD/
OUTPUT rules before start: new workload-host/forwarded connections denied, only
tracked TCP replies to the fixed hub port accepted. Host initiation is restricted
to the trusted ingress UID or privileged controller sockets carrying SO_MARK.
The actual bridge, IPv6 setting, membership, namespace, readonly/capability and
loopback bind configuration and exact ordered live policy are checked.
Userland proxy must be explicitly disabled. Hooks after DNAT/before Docker
filtering, embedded DNS, bridge netfilter, IPv6 and marked sockets must be tested
on the chosen actual backend; this document does not attest them. No public UI
binds or Azure network changes are made here.

## Host approval and residual gates

Require root-owned non-writable executable paths, a root-only local Docker
socket, private root JSON daemon config and a registered exact runsc executable.
Operator approval is private root JSON, current boot/daemon identity, no more
than one hour old, containing `boot_id`, `docker_id`, `tested_at`, `profile`
(policy template SHA256), `implementation_sha256` (ordered SHA256 of
controller.py + policy.py + server.py), `binaries` (docker/nft/runsc file SHA256),
and `proofs` keyed by every `REQUIRED_PROOFS` name. Each proof records
`passed:true` and an `evidence_sha256` for independently retained validation.

The controller never manufactures this approval. It is an operator authorization
record, **not cryptographic proof that a boolean means a real test ran**.
Independently review the retained evidence before supplying it. Run real
positive/negative tests for IMDS/WireServer, DNS including embedded DNS, host
sockets/listeners, IPv6, peer access, offline builds, approved ingress, nft/daemon
restart, SO_MARK/NAT, TLS rotation and stale descriptors. Verify startup after
controller death and group revocation, capacity and disk/log exhaustion.
Supervisor egress and unpeered-VNet ingress require separate approved
infrastructure; no production feed or credentials are authorized by this gate.

gVisor is a candidate with unverified compatibility and host-kernel residual
risk, not a proven VM boundary. Additional capacity/worker VM or residual-risk
acceptance remains an owner decision. The manager must report blocked/degraded,
not ready, until the actual host and image pass these gates.

Offline tests: `python3 -m pytest -q core/tests/test_developer_sandbox_boundary.py`.
