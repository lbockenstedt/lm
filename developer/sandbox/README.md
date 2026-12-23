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
`manager_uid`, and `socket_path`, optionally `first_port`, `port_count` and
`enable_connect`. Descriptor connections default to **disabled**; only an
operator may enable them after independent review and actual host validation.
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
responses maximum 16384 bytes; total request-read/connect timeout at most five
seconds each, further bounded by authorization expiry. Unknown
fields/operations are rejected. No commands, paths, mounts, Docker options,
credentials or destinations are accepted from callers.

| Operation | Exact fields besides `operation` |
|---|---|
| `start` | `env_id`, `incarnation`, `generation`, `immutable_artifact_digest` |
| `status`, `stop` | `env_id`, `incarnation`, `generation` |
| `connect` | `env_id`, `incarnation`, `generation`, `protocol_version:3`, `connection_id`, `authorization_deadline` |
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

Only v3 `connect` is accepted, without v1/v2 fallback. The trusted manager
mints a fresh random connection ID (32 lowercase hex), never supplied by a
browser or branch, then obtains authorization bound to the user/session,
environment fence, that ID and deadline **before requesting a descriptor**.
`authorization_deadline` is an integer or finite float in shared-host monotonic
seconds, strictly future and at most 60 seconds away; booleans/NaN/infinities are
rejected. The controller checks the authenticated peer's Linux time namespace.
Manager/authority/receiver must independently establish the same host, boot and
clock namespace; deadlines are not portable across reboot or hosts.

The controller durably consumes an ID once per exact fence before socket
creation, including subsequent acquisition/handoff failures. Release/restart
does not restore it; retry needs a fresh ID and fresh decision. The private
per-generation ledger admits at most 1024 consumed IDs and then fails explicitly,
without evicting replay evidence; a new generation is required. New generation
and incarnation fences never validate an old decision. The controller trusts
the authenticated manager's authorization; it cannot establish user permissions
or prove the manager did not reuse browser-provided input.

Success adds `connection_id`, `authorization_deadline` (exact JSON numeric
round-trip echo), `protocol_version:3`, `lease_seconds:60`, `tls_certificate`
(public PEM) and `tls_sha256` (SHA256 DER-certificate pin, 64 lowercase hex), and
passes exactly one TCP FD through SCM_RIGHTS. Success ends at its **one newline,
not EOF**. The same authenticated Unix control connection must stay open for the
stream's lifetime. No ACK, further bytes or requests are valid on that channel.
Errors have no FDs and close the channel; partial descriptor sends close/revoke
without a second reply.

The controller registers the exact control/TCP objects before any FD send.
TCP acquisition is outside the lifecycle lock; fence and deadline are checked
again after acquisition and atomically before a genuinely nonblocking sendmsg.
There is no response-write wait under that lock. Clients must use recvmsg,
reject extra/missing FDs, truncation and any echoed identity/deadline mismatch,
and close all received FDs/control on parse, TLS, authorization or registration
failure—even if no trustworthy connection ID was received. Set close-on-exec on
every received descriptor; controller-owned control/stream FDs are protected too.
Wrap the received socket in verified TLS using the returned certificate and
check its DER pin; never reconnect using cached endpoint metadata or disable
verification. Retain and supervise the control channel before exposing the
authenticated stream; EOF/error/junk must shut down both receiver copies and
any owned TLS stream. The receiver must enforce its independent trusted
authorization deadline, not restart a timer at response receipt.
HTTP/API/WebSocket readiness is the manager's responsibility.

Controller retains a duplicate to shutdown all streams before teardown or
replacement. Manager calls `release` on closure, logout, group/approval
revocation; the manager owns that authorization mapping, not the branch or this
controller. Sixteen simultaneous streams maximum. Independent bounded watcher
threads revoke on control EOF/error/junk or the exact authorization deadline,
at most 60 seconds after admission; no later request/reconcile is needed.
Reauthorize/reconnect for longer sessions. Startup recovery kills old
workers before post-crash service admission because passed FDs can outlive the
controller. Idle/after-request reconciliation withdraws unverifiable workers and
retries incomplete cleanup. Unit crashes, blocked commands and external
root-policy changes still require live failure-injection validation. A manager
crash normally closes its channel. Fork-inherited descriptors can delay EOF
(close-on-exec does not prevent fork inheritance), so deadline supervision remains
necessary. Controller death needs receiver EOF cleanup, an **external worker
watchdog**, and verified startup recovery; its own thread cannot protect against
its process dying. Neither side guarantees hard realtime expiry during process
stalls, kernel failures, blocking host commands or scheduler starvation.

Failed socket shutdown retains the original descriptor and tracking for retry.
Release, expiry or failed handoff then terminates the worker, verifying container
and network absence before discarding retained handles. If termination fails,
state stays `cleanup_failed`, new admission/connect is denied and reconciliation
retries; revocation is explicitly **incomplete**, not reported as safe/successful.
The watcher shuts the TCP stream independently of lifecycle waits when shutdown
succeeds. Failed shutdown still needs fenced worker containment: Docker/nft,
JSON persistence and cleanup remain bounded blocking operations under lifecycle
locking, so containment can be delayed. Shutdown requests close control channels
and allow a bounded join; lingering cleanup requires the external supervisor.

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
controller.py + policy.py + server.py + leases.py), `binaries` (docker/nft/runsc file SHA256),
and `proofs` keyed by every `REQUIRED_PROOFS` name. Each proof records
`passed:true` and an `evidence_sha256` for independently retained validation.

The controller never manufactures this approval. It is an operator authorization
record, **not cryptographic proof that a boolean means a real test ran**.
Independently review the retained evidence before supplying it. Run real
positive/negative tests for IMDS/WireServer, DNS including embedded DNS, host
sockets/listeners, IPv6, peer access, offline builds, approved ingress, nft/daemon
restart, SO_MARK/NAT, TLS rotation and stale descriptors. Verify startup after
controller death and group revocation, capacity and disk/log exhaustion. New
proofs include lost-response/manager-crash/controller-crash reclamation, the
independent lease timer, one-use connection replay rejection, shared authorization
clock and deadline fencing. Synthetic socket/process tests are not live Linux
authentication, TLS ingress or hostile-branch isolation attestation.
Supervisor egress and unpeered-VNet ingress require separate approved
infrastructure; no production feed or credentials are authorized by this gate.

gVisor is a candidate with unverified compatibility and host-kernel residual
risk, not a proven VM boundary. Additional capacity/worker VM or residual-risk
acceptance remains an owner decision. The manager must report blocked/degraded,
not ready, until the actual host and image pass these gates.

Offline tests: `python3 -m pytest -q core/tests/test_developer_sandbox_boundary.py core/tests/test_developer_sandbox_leases.py`.

## Disabled offline input-validation prototype

`artifacts.validate_inputs(manifest_bytes, source_tar_bytes, lock_bytes, wheel_bytes_by_filename, policy=ValidationPolicy(...))` performs static checks only. It defaults to disabled, needs an independently supplied exact manifest SHA256, accepts immutable in-memory bytes, and never reads credentials, extracts files, installs dependencies, builds images or imports branch code. No RPC/portal/controller launch path invokes it. A `ValidationReport` is an integrity/path-check receipt, **not execution authority or a trusted builder boundary**.

Manifest v1 has exactly `schema_version`, `source_commit`, `base_image_digest`, `recipe_sha256`, `python_version:"3.11"`, `platform` (`linux/amd64` or `linux/arm64`), `source_archive_sha256`, `requirements_lock_sha256`, and `wheels` (exact `name`, `version`, `filename`, `sha256` rows). The conservative ASCII lock contains one numeric release pin and one SHA256 per declared wheel, in `name==version --hash=sha256:<digest>` form; comments/empty lines are permitted, installer flags/URLs/includes/extras/pre/post releases are not. Wheel bytes are hash-checked, **not interpreted or ABI-validated**. Dependency closure, recipe correctness and actual source-to-Git correspondence require separate independent verification.

Source input is bounded uncompressed tar (16 MiB, 4096 entries, 2 MiB per file), only `core/src/**`, `WebUI/**`, and `core/requirements.txt`, with the hub entrypoint, requirements and index required. Noncanonical/hidden paths, runtime-secret filenames, links/devices/sparse files, privileged modes, duplicate/file-parent collisions and trailing payload are rejected. Extended metadata permits only a matching Git commit comment. Manifest/lock are at most 64 KiB; at most 128 wheel blobs, 16 MiB each/64 MiB total. Missing wheels/unsupported inputs fail explicitly. These restrictions are intentionally narrower than general Git/pip/archive formats.

Activation still requires a separately reviewed isolated offline builder, approved base/wheels/recipe, complete dependency/ABI/import/boot verification, writable-path inventory (including uncovered `/var/log/lm` diagnostics), and actual host/network/supervisor isolation tests. Do not execute even venv/package initialization on the trusted manager host: installed `.pth`/native code can run before branch imports. No real data or public UI is authorized. Synthetic tests: `python3 -m pytest -q core/tests/test_developer_sandbox_artifacts.py`.

## Default-disabled offline v4 admission prototype
`admission.OfflineAdmission(directory, recover=..., withdraw=..., authority_ready=..., fence_current=..., enabled=False)` is an unmounted state-machine library, not a v4 RPC server, execution grant or authority/transport/containment adapter. Explicit synthetic opt-in requires a separate private directory; unrelated/v3 state is rejected and never migrated. `claim(peer)` generates a fresh 64-hex epoch after blocked persistence and verified withdrawal; `activate(peer, epoch)` privately reconciles current authority before active; `rotate(peer, epoch)` returns a new pending epoch. `state(peer)` copies floors and always reports `execution_authorized:false`. `consume(peer, Ticket(fence, controller_epoch, admission_sequence, connection_id, authorization_deadline))` durably consumes canonical uint64-string floors before any caller opens a stream; `handoff(ticket, send_nonblocking)` permits one serialized effect; `release(peer,ticket)` uses the full original creation identity. All callbacks must affect only this prototype's developer resources, check full identity at their actual effect, and raise on incomplete containment; no successful fallback is supplied.
Floors are bounded to 32 fences, active reservations to 16, with no lifetime 1024-ID ceiling; sequence exhaustion needs a new epoch. A single independent watcher withdraws on process/control failure, expiry or stale fence and retries incomplete cleanup; blocking callback/kernel/scheduler delays prevent hard realtime claims. Callbacks are synchronous: they cannot dispatch deferred effects or reenter lifecycle methods in any thread. Concurrent lifecycle/read calls are explicitly rejected while callbacks run, except same-thread read-only reconciliation; callers must retry after completion, never acknowledge revocation before completed rotation/reconciliation. Unexpected adapter exceptions become logged, sanitized denial with preserved causes, not successful receipts. Failed handoffs record exact cancellation before busy cleanup; failed revocations latch denial in an epoch-specific event before attempting guarded containment, even if the next registry lookup succeeds. Authentication still permits release/fresh-claim recovery, not new effects; delayed old events cannot block a fresh epoch. Already-started effects remain in flight, not atomically revoked publication. Persistence uncertainty poisons admission; startup always blocks and requires explicit recovery before fresh claim. Failed close retains the store lock and automatic full-shutdown retries even without tickets; a bounded finalizer releases the store only after the watcher terminates. Crash staging/unknown files block startup for explicit operator recovery, never broad cleanup. `peer_identity.KernelPeer` requires Linux atomic `SO_PEERPIDFD`, per-chunk `SCM_CREDENTIALS` and matching time namespace, with no PID-lookup fallback. Synthetic identity tests are not kernel evidence; `probe_local_capabilities()` probes only the current host, not LM-DEV.
Global interruption on revocation and prohibition of all live restores are provisional developer-only design choices, not user-approved policies. Whole-VM rollback needs a separate external anchor if in scope. Real manager decisions still lack controller epoch/sequence and authenticated revocation IPC; no callback bridge, mounted route, real-data publication or host activation exists. Target-host kernel capability/isolation, independently authenticated authority, actual nonblocking FD/lease/containment integration and recovery remain activation blockers; no uninterrupted stream or atomic publication-revocation guarantee is made. Synthetic tests: `python3 -m pytest -q core/tests/test_developer_sandbox_admission.py`.

`KernelPeer.read_frame()` failure closes only its control, retaining the original pidfd so malformed input cannot make a still-live epoch owner appear dead. Keep lifetime-only ownership peers separate from per-request peers. The owning controller closes retained identity only at verified replacement/shutdown; callers must explicitly `close()` unbound request peers after parse failure. No v4 service uses this primitive yet.

## Default-off build-input correspondence gate

`build_inputs.validate_build_inputs(repository, manifest, source_archive, requirements_lock, wheels, commit_object, tree_objects, policy=BuildInputPolicy(...))` is an in-memory verifier, not an isolated builder. Private opt-in requires independently approved repository identity, exact commit ID, manifest SHA256 and candidate source-proof SHA256. `source_proof_digest(repository, commit_bytes, tree_bytes_by_oid, archive_bytes)` hashes length-framed candidate bytes for that out-of-band approval; a branch may propose those bytes, never approve them. SHA1/SHA256 Git IDs prove byte correspondence only: full parent/tree membership and regular file bytes/executable modes are checked, directories must also have tree proof. Unsupported commit headers/signatures/tree metadata are rejected; neither repository origin nor signatures are authenticated.

The gate reuses the static manifest/tar/lock limits above and checks only narrow purelib `py3`/`py311` `none-any` wheels. Canonical ZIP local/central records, bounded expansion, matching METADATA/WHEEL identities/tags and exact SHA256 RECORD inventory are required. Duplicate/path collisions, links/devices/privilege modes, `.data`, `.pth`, native suffixes, ZIP64/comments/extra fields/descriptors and build tags are rejected, not normalized. A trusted installed `packaging` parser is required and never installed automatically. Unconditional source and wheel requirements must match the complete reachable pinned inventory; URLs, extras and conditional markers fail explicitly. This is not a general resolver and intentionally cannot validate typical native/conditional hub dependency sets. `Requires-Python` is returned as a checked declaration, not evaluated against an invented target patch/ABI.

Every `BuildInputReport` has `execution_authorized=False` and blockers for unattested repository origin/recipe, unverified target Python/ABI/imports/boot/writable paths, missing isolated builder and unverified host isolation. No API/controller/portal path mounts the gate, no bytes are extracted/installed/imported and no real feed, credentials, public UI or execution is enabled. Synthetic validation: `python3 -m pytest -q core/tests/test_developer_sandbox_build_inputs.py`.
