# Developer portal setup and integration

## Initial administrator setup

`setup_server.py` and `bootstrap.py` use only the Python 3.13 standard library.
The setup server binds exclusively to `127.0.0.1`; do not bind it to a public
address, proxy it from the internet, or expose the private operator socket. Keep
the current private-network/AF_UNIX bootstrap service unchanged. Follow the
operator's current access policy: SSH and public ingress are prohibited, and
neither Azure Serial Console nor Run Command may be used to deliver a proof or
password. Initial setup is unavailable until private browser access and
administrator approval are verified.

Create a state directory owned by the portal service account with mode `0700`,
for example:

```sh
install -d -o <portal-user> -g <portal-group> -m 0700 /var/lib/lm-dev-portal
```

Run the setup service as that same service account, from the deployed source
root:

```sh
sudo -u <portal-user> env LM_DEV_PORTAL_STATE_FILE=/var/lib/lm-dev-portal/state.json \
  python3.13 -m developer.portal.setup_server --host 127.0.0.1 --port 8765
```

The default UI hides first-admin enrollment. The state file and lock file are
service-owned and mode `0600`; the state directory must be service-owned and
mode `0700`. Do not paste a proof or password into chat.

A browser-generated fingerprint enrollment prototype is test-only and cannot
be enabled through the server CLI. Do not deploy or enable it until both the
browser connection and the administrator approval path are independently
authenticated and confidential; the fingerprint does not provide either.

The server exposes a dependency-free health/setup check on the VM:

```sh
python3.13 -c 'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8765/api/setup/status", timeout=2).read().decode())'
```

For service wiring, set `LM_DEV_PORTAL_STATE_FILE` to the same absolute path
and run `python3.13 -m developer.portal.setup_server --host 127.0.0.1
--port 8765` as the account that owns the state directory. No Docker, PyPI
download, or third-party Python package is required for this setup process.

## Azure / Entra configuration

The administrator UI stores only nonsecret OIDC values: `tenant_id`,
`client_id`, `redirect_uri`, `redirect_uris`, `developer_group_id`,
`admin_group_id`, `key_path`, and `cert_path`. Group values are GUID object IDs,
not display names. Callback URIs must be exact HTTPS URLs and the primary URI
must appear in the allowlist. The operator provisions the private key and
public certificate on the VM separately; the portal accepts paths, never key
contents, client secrets, access tokens, or passwords.

The private key must be a regular, non-symlink PEM file owned by root or the
portal service user, effectively readable by the service, not world-readable,
and not group/world-writable. A root-owned `0600` key is rejected when the
non-root service cannot read it. The public certificate must also be a regular
non-symlink PEM file that the service can read and that is not group/world
writable. Saving these values reports `state: saved`; `entra_auth_available`
always remains false in this setup server. It does not activate OIDC or prove
the Entra app registration, callback domain, certificate match, DNS, TLS, or
group membership. The eventual host integration should map
`developer_group_id` to LM OIDC's `allowed_group`, verify the full OIDC flow,
and only then mark the linkage active.

## Environment API boundary

`routes.py` contains a separate optional FastAPI router contract. It has no
default manager and returns 503 when one is not injected. Do not mount it until
the private manager adapter, trusted Entra resolver, explicit `read`/`create`
authorization, owner/admin checks, exact-Origin/CSRF guard, and response
schemas are integrated. It must not call or proxy the private `/api/requests`
operator interface. The future browser API is `/api/environments`; the manager
owns durable requests, opaque 32-hex IDs, server-owned desired/observed state,
and stable `tid:oid` owners. The manager and the environment runtime receive
neither an Entra token nor the setup password, cookie, or Azure key.

The unmounted delegation prototype verifies an LM-audience access token and
current Graph membership, and can request an AB-audience token via OBO. Its
resolver is not a browser session, stream authorization, revocation service,
or authenticated transport; do not activate it until those are implemented.
The unmounted in-memory `SessionAuthority` prototype can issue short
resource-bound decisions and local invalidation notifications, but provides no
browser authentication, IPC, scheduled expiry, delivery acknowledgments, or
active stream closure. Its local unhealthy signal is not a revocation channel;
future integrations must supervise the authority and close streams on failure.
It must not be used as an integration boundary yet.

The disabled offline decision binder depends on the manager's matching
`developer/authority_channel.py` types. It provides no transport, execution
authorization, revocation acknowledgment, or evidence of remote containment.
Its in-process revocation mapping retains opaque handles and blocks further
bindings after a mapped event; unknown or missed events fail closed.

The unmounted browser-session prototype keeps opaque browser and CSRF proofs
separate from server-held LM tokens. Rotation accepts an already-acquired LM
token and revokes the old local session; it does not implement OAuth refresh.
Expiry requires host-driven sweeps and authenticated stream supervision.

The unmounted Entra OAuth prototype uses a one-use, browser-bound state,
nonce and PKCE transaction, verifies both token identities, and keeps refresh
tokens in memory. Refresh rotates the browser session before token expiry and
never extends its one-hour absolute lifetime. Failed or ambiguous refreshes
discard the local session; logout deletes the local refresh token but does not
revoke it at Entra. The host must enforce callback parameter uniqueness,
rate limits, confidential HTTPS, and scheduled cleanup before activation.

The unmounted portal-only AB head gate checks the owner, current session, and
manager snapshot before and after the read. Its result is not a write permit:
the authenticated manager must atomically recheck the fence before journaling.

Before that integration, there is no environment listing, request, stop, or
delete action in this UI. Do not return sample environments or report an
environment as provisioned unless a future manager adapter confirms durable
acceptance and observed runtime state. The visible sign-in, selection and
creation controls remain disabled until trusted authentication, branch-list
and manager contracts are connected and verified.
