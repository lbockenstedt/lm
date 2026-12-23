# Developer portal setup and integration

## Initial administrator setup

`setup_server.py` and `bootstrap.py` use only the Python 3.13 standard library.
The setup server binds exclusively to `127.0.0.1`; do not bind it to a public
address, proxy it from the internet, or expose the private operator socket. Keep
the current private-network/AF_UNIX bootstrap service unchanged. Follow the
operator's current access policy; it may prohibit SSH. If SSH is explicitly
permitted, an authenticated tunnel can be used:

```sh
ssh -L 8765:127.0.0.1:8765 <operator>@<lm-dev-host>
```

Create a state directory owned by the portal service account with mode `0700`,
for example:

```sh
install -d -o <portal-user> -g <portal-group> -m 0700 /var/lib/lm-dev-portal
```

Run both commands below as that same service account, from the deployed source
root. The CLI writes only a SHA-256 proof digest into the mode-`0600` state
file and prints the 15-minute proof once to the SSH terminal. Do not display
the proof in Azure Serial Console or Run Command output; those channels can
log it.

```sh
sudo -u <portal-user> env LM_DEV_PORTAL_STATE_FILE=/var/lib/lm-dev-portal/state.json \
  python3.13 -m developer.portal.bootstrap
sudo -u <portal-user> env LM_DEV_PORTAL_STATE_FILE=/var/lib/lm-dev-portal/state.json \
  python3.13 -m developer.portal.setup_server --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765` on the operator workstation while the tunnel is
active. Enter the proof and set a 14–128 character password. The proof and
password are sent only in same-origin POST bodies; query strings are rejected,
and request logging omits query strings, headers and bodies. The state file and
lock file are service-owned and mode `0600`; the state directory must be
service-owned and mode `0700`. Do not paste the proof or password into chat.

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

Before that integration, there is no environment listing, request, stop, or
delete action in this UI. Do not return sample environments or report an
environment as provisioned unless a future manager adapter confirms durable
acceptance and observed runtime state. The visible sign-in, selection and
creation controls remain disabled until trusted authentication, branch-list
and manager contracts are connected and verified.
