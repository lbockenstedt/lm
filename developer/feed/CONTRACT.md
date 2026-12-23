# Provisional developer feed and ingress contracts

These are unintegrated library interfaces, not an installed service or an
approved production-data design. Both interfaces deny access when their
trusted callback is absent. Only trusted manager or relay code may supply
callbacks; branch-controlled callers cannot be trusted to enforce them.

* `inspect_route_metadata(identity_context, environment_id, query_manager=...)`
  accepts a server-established identity context and a 32-character lowercase
  hexadecimal opaque ID. The callback must authenticate
  the context, authorize the requested environment and check readiness in one
  trusted operation. It returns `None` or a mapping with `environment_id`,
  positive integer `generation`, literal `127.0.0.1` host and integer port
  from 1 through 65535. The helper checks syntax and returns an immutable
  `UnfencedRouteMetadata`; this is **not a capability to connect**. A callback
  is not proof of identity, authorization, readiness, or endpoint ownership.
  A valid loopback address and generation cannot prevent port reuse between
  inspection and connection. The helper does not open or authorize streams.
  It does not authenticate the caller or manager, verify readiness itself,
  proxy, strip headers, isolate cookies, or implement WebSockets.
* `read_snapshot(environment_id, snapshot_name, is_approved=...)` uses the
  same ID syntax. The trusted relay callback must make an explicit `True`
  approval decision for that environment and snapshot; all other responses
  deny. The only snapshot is `test-feed-synthetic-v1`, a fixed generated
  fixture using the top-level and spoke fields of `/api/test-feed/snapshot`.
  Every read returns a fresh object. This fixture is not a replacement source:
  the intended source is the existing Test Data Feed, accessed exclusively by
  a separate trusted relay. There is no source input, credential, production
  feed, refresh, persistence, HTTP API or write API in this module.

The identity provenance and revocation model, manager generation lifecycle,
endpoint/network policy, relay authentication, approval workflow, approved
production-derived schema and independently verified sanitization remain
unresolved. The existing source can return identifiers verbatim by default; its
scrubbing is not approval for branch runtimes. Real source data must not be
connected until those contracts and the infrastructure boundaries receive
security review and explicit activation. A synthetic fixture is not evidence
that any production-derived snapshot is safe.

## Automatic feed lifecycle (proposed; not implemented)

One environment request should create the requested branch-connected hub
and automatically arrange the existing Test Data Feed through the trusted
relay. The user should not need a second action to turn it on. The source
credentials remain with the relay; neither the environment request nor the
branch runtime receives them. A synthetic fixture is not the live feed.

The manager and relay must agree on an authenticated, generation-bound
provisioning and status protocol. Feed setup should be idempotent and tied to
the current environment generation; stop, replacement, revocation and cleanup
must stop delivery to the old generation. Unknown authorization, unavailable
policy or relay, stale generation and failed sanitization must deny delivery.
Real source activation remains blocked until source-owner approval,
independently verified sanitization, isolation and security review are in
place. A failed gate must not silently switch to raw source data.

`deliver_once(environment_id, poller=..., manager=..., enabled=False)` is an
unintegrated, default-off adapter to the existing relay's `poll()`. When
explicitly enabled, it asks the trusted manager for a lease before polling,
then submits the result to `publish_if_current` and ends the lease. A missing
lease, poll error, rejection or cleanup error reports `DeliveryUnavailable`
without exposing exception details. A failure can occur after publication, so
callers must reconcile manager state rather than assume no delivery occurred.

The manager must authenticate this caller; issue a unique, single-flight
lease bound to the exact environment, non-reused incarnation, generation,
approval epoch and policy; and use a durable cross-process lifecycle fence to
atomically verify those values, destination ownership, policy and independently
validated bounded snapshot data while publishing. Teardown, replacement and
revocation must invalidate that fence and remove delivery access and published
state under the same coordination. Reads must enforce the current fence.
The manager must not hold that fence across source or destination network I/O;
how the actual destination is securely bound to an atomic publication is not
yet designed. The poller and its transport must enforce deadlines and bounded
resources; a timed-out or abandoned worker must not be allowed to publish.
None of these requirements is implemented by the adapter or proven by its
fake-manager tests. No production wiring or real-source activation is approved.

The portal needs separate observed hub and feed states. At minimum it must
distinguish feed pending, blocked, failed, and active, include whether its
data is synthetic or approved source-derived, and avoid reporting the feed
active without current relay evidence of delivery. Names, timestamps,
freshness thresholds, error handling and the precise manager/portal protocol
remain decisions for integration. An available hub with a blocked or failed feed
must not be represented as satisfying the full request.

Acceptance tests must exercise the real request path through portal, manager,
relay and environment: automatic setup without a second user action; accurate
pending, blocked, failure and active status; retry and cleanup; generation
replacement and revocation; no source credentials in the runtime; and denial
of real data when any approval, sanitization or isolation gate fails. The
fixture test only verifies compatibility with the receiver's preserved-feed
adapter and does not prove delivery, network isolation or sanitization.

## Required ingress integration contract (not implemented)

The portal must remain loopback-only while setup is unfinished and until the
user can configure the UI. Do not deploy public ingress or expose or transmit
SSH credentials to the web; this prototype opens no listener.

* Authenticate the user through a trusted verified Entra session, authorize
  Developer access, and authenticate the gateway-to-manager private channel
  using OS-level peer identity. Neither browser-supplied identity headers nor
  branch-runtime claims establish either identity.
* The trusted manager must bind the authorization and current healthy
  environment generation to the **actual connection**, not just return a
  host and port. The design must establish peer ownership outside branch
  control, prevent endpoint substitution or port reuse between authorization
  and connection, and define cleanup and revocation on stop, restart, update
  and session/group removal. A manager-mediated stream or a supervisor-held
  listener may be candidates, not approved implementations.
* Apply those checks on every HTTP request and WebSocket handshake. Strip
  untrusted forwarded identity/security headers and manager/portal credentials;
  enforce per-environment cookie and origin isolation. Define what happens to
  existing streams when the generation or authorization changes.
* Integration tests must force stop/restart and port reuse between lookup and
  connect, a generation change during connection setup, a stale or unhealthy
  runtime, unauthorized identities, spoofed headers, cross-environment
  cookies, and authorization removal during HTTP and WebSocket use. Tests
  must exercise the actual manager, trusted transport and gateway; fake
  callbacks cannot establish those guarantees. Until the design and tests are
  security reviewed, no route may forward traffic.

### Connection and revocation coordination (proposed)

The runtime owner reports a controller prototype that authenticates a manager
peer over a private Unix socket, checks an environment/incarnation/generation
fence, and transfers a connected descriptor with `SCM_RIGHTS`, a connection ID
and certificate pin. Its shutdown-error handling is under investigation.
Controller expiry is reconciliation-driven, not a proven deadline. The manager
does not yet integrate descriptor reception or pinned TLS, bind user
authorization, or supervise streams. None of these prototype claims establishes
an authorized connection.

An unmounted `ControllerClient` prototype in `developer/ingress` requests the
proposed protocol v3, receives a controller FD after protected-path, Linux
peer-UID and peer time-namespace checks, checks the returned fence and connected loopback peer, and
establishes pinned TLS. It holds the private control socket and monitors it
for data, EOF or error; it shuts the stream on those events or its local
monotonic lease deadline. A trusted caller must provide a manager-minted
connection ID and finite, unexpired same-host monotonic authorization
deadline no more than 60 seconds away, both bound to its authorization
decision; the receiver checks their exact controller echo. These values alone
are not authorization. The caller must own and close the lease.
This timer is not a hard deadline under process or scheduler stalls, and
closing a duplicate alone does not revoke copies in other processes. The
prototype has no session authorization, independent supervisor, or gateway;
do not use it to expose a route. Mac tests simulate Linux peer credentials;
real controller integration, the authority's clock namespace, and multi-process
revocation remain unverified.

The portal owner reports only an unmounted authorization prototype, with no
browser-session lifecycle, current group refresh or revocation bus. A proposed
decision must bind a verified server-owned Entra session and current Developer
entitlement to a server-selected environment, exact runtime generation,
stream ID, permission and bounded deadline. The private manager channel must
authenticate its peer independently; caller-supplied actor or headers and
branch claims cannot authenticate the user. The coordinator selected
owner/admin-only connect as a temporary conservative default, while all
verified Developers may list environments; this is not a confirmed user
requirement and must be revisited before enabling access. Lease duration
remains undecided.

Ingress must validate session, authorization and browser origin/CSRF on each
request or WebSocket handshake, independently authenticate the manager and
verify the descriptor and certificate against the current manager fence
before forwarding. It must own and actively shut down both sides on logout,
session expiry, membership loss, failed or unknown reauthorization, policy or
generation change, manager loss, pin mismatch or uncertain state. The manager
must enforce its own deadline; closing a duplicate descriptor alone is not
sufficient to revoke a transferred descriptor. Group removal detection is
bounded by the recheck interval unless a verified revocation arrives sooner.
No component here implements these guarantees.

Acceptance requires actual multi-process tests for peer impersonation,
descriptor substitution/count errors, pin mismatch, stop/restart during
handshake, concurrent revocation, manager or identity-backend outage,
expired/revoked sessions, group removal, and close of established HTTP and
WebSocket streams. Failures must close streams without leaking credentials.
Keep the portal loopback-only and no public UI or SSH exposure while setup
remains unfinished; no connect route is enabled by this proposal.
