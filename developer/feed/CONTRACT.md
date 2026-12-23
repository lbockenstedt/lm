# Provisional developer feed and ingress contracts

These are unintegrated library interfaces, not an installed service or an
approved production-data design. Both interfaces deny access when their
trusted callback is absent. Only trusted manager or relay code may supply
callbacks; branch-controlled callers cannot be trusted to enforce them.

* `resolve_route(identity_context, environment_id, authorize_and_resolve=...)`
  accepts a server-established identity context and a 32-character lowercase
  hexadecimal opaque ID. The callback must authenticate
  the context, authorize the requested environment and check readiness in one
  trusted operation. It returns `None` or a mapping with `environment_id`,
  positive integer `generation`, literal `127.0.0.1` host and integer port
  from 1 through 65535. The helper validates these fields and returns an
  immutable `RouteTarget`; it re-resolves on every invocation. It does not
  authenticate the caller or manager, verify readiness itself, proxy, strip
  headers, isolate cookies, or implement WebSockets. The future gateway must
  invoke it on every request and WebSocket handshake over an authenticated
  private manager channel, never using browser-supplied URLs or identity.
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
