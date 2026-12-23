"""Edge-proxy role spoke — per-tenant local WebUI front door.

A ``BaseSpoke`` loaded IN-REPO by the generic agent (``_ROLE_MAP`` repo_url=None,
module_type "proxy"). It serves the browser leg on :443 with a server cert from
the ``le`` role and **NO client-cert request** (CERT_NONE) — so a macOS browser
holding a client cert is never prompted — and reverse-proxies every request to the
hub over an mTLS upstream. The hub keeps ALL logic and the live ``hub`` object;
this role is a dumb forwarding front door (Option A). See docs/edge-proxy-role.md.

Data flow:
  - browser → this spoke's :443 (LE cert, no client-cert prompt)
  - → forwarded to the hub's :443 over mTLS (the proxy presents its hub-issued
    spoke client cert), with X-Forwarded-For/Proto/Host stamped so the hub's
    per-IP login lockout sees the real client.

Commands (hub → spoke):
  UPDATE_CONFIG   — web bind, public hostname, upstream hub URL, verify flag.
  INSTALL_CERT    — TLS fullchain+key from the le cert-distribution pipeline
                    (proxy is a CERT_CAPABLE target); re-binds HTTPS.

Phase 2 (console shortcut) is NOT here yet — console still relays through the hub.
"""
# asyncio: the event loop and the bind-retry sleep.
import asyncio
# datetime: validity window of the bootstrap self-signed certificate.
import datetime
# errno: recognise "address already in use" when binding :443.
import errno
# ipaddress: add an IP SAN to the self-signed cert when the name is an IP.
import ipaddress
# logging: lifecycle and error messages.
import logging
# os: environment variables, file existence checks and private file permissions.
import os
# socket: this host's FQDN as a fallback certificate name.
import socket
# ssl: TLS contexts for the browser-facing listener and the upstream hub leg.
import ssl
# Path for cert/data locations; typing for hints; urlsplit/urlunsplit to rewrite the hub URL.
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit, urlunsplit

# BaseSpoke is the common spoke base class; import path depends on how we were loaded.
try:
    from base_spoke import BaseSpoke
except ImportError:  # loaded from the repo root / as core package
    from core.src.base_spoke import BaseSpoke

# The aiohttp app that does the actual reverse proxying.
try:
    from proxy_app import build_proxy_app
except ImportError:  # loaded as a package by the agent role loader
    from .proxy_app import build_proxy_app  # type: ignore

# Named logger for this role.
logger = logging.getLogger("ProxySpoke")

# A self-update / systemd restart can briefly overlap with the outgoing proxy
# process that still holds :443, so the successor's first bind can hit
# EADDRINUSE. Retry a few times (≈4s total) so the new listener waits for the
# predecessor to release instead of coming up with NO front door until the next
# hub poll re-triggers _ensure_web_server.
_BIND_MAX_ATTEMPTS = 5
_BIND_RETRY_DELAY = 1.0  # seconds between bind attempts


def _ws_to_http(url: str) -> str:
    """Turn a hub ws(s)://host:port[/path] into the https base https://host:port."""
    # No hub URL configured: no upstream.
    if not url:
        return ""
    # A malformed URL yields "" (no upstream) instead of an exception.
    try:
        parts = urlsplit(url)
        # Map WebSocket schemes to their HTTP equivalents; default to https.
        scheme = {"wss": "https", "ws": "http"}.get(parts.scheme, parts.scheme or "https")
        netloc = parts.netloc or parts.path  # bare host slipped into path
        # Keep only scheme and host:port; drop any path such as /ws/spoke.
        return urlunsplit((scheme, netloc, "", "", ""))
    except Exception:  # noqa: BLE001
        return ""


def _as_bool(*vals, default: bool) -> bool:
    """First of ``vals`` that is a recognizable bool wins; else ``default``.
    Accepts real bools and the usual 1/true/yes/on ↔ 0/false/no/off strings."""
    # Return the first value that clearly means true or false; skip None and unknown text.
    for v in vals:
        if v is None:
            continue
        if isinstance(v, bool):
            return v
        s = str(v).strip().lower()
        if s in ("1", "true", "yes", "on"):
            return True
        if s in ("0", "false", "no", "off"):
            return False
    # Nothing recognisable: use the default.
    return default


class ProxySpoke(BaseSpoke):
    """Generic-agent role that fronts the hub's WebUI on :443 and forwards to the hub over mTLS."""
    def __init__(self, spoke_id: str, config: Dict[str, Any]):
        """Read listener, upstream, TLS, tenant and probe settings from config and environment.

        Config values win over LM_PROXY_* environment variables, which win over defaults.
        """
        # Base spoke setup; the control plane and loop are attached later.
        super().__init__(spoke_id, config)
        self.control_plane = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None

        # Browser-facing listener: bind address/port and its TLS cert/key files.
        cfg = config or {}
        self.web_host = cfg.get("web_host") or os.environ.get("LM_PROXY_HOST", "0.0.0.0")
        self.web_port = int(cfg.get("web_port") or os.environ.get("LM_PROXY_PORT", "443"))
        self.tls_cert = cfg.get("tls_cert") or os.environ.get("LM_PROXY_TLS_CERT") or ""
        self.tls_key = cfg.get("tls_key") or os.environ.get("LM_PROXY_TLS_KEY") or ""
        # Name to put in the bootstrap self-signed cert. web_host is a bind
        # address (0.0.0.0), so it is useless as a CN.
        self.public_host = (cfg.get("public_host")
                            or os.environ.get("LM_PROXY_PUBLIC_HOST") or "").strip()
        # True while the listener is using the generated self-signed cert, so
        # status reporting can flag it and INSTALL_CERT knows it may replace it.
        self._using_bootstrap_cert = False

        # Upstream = the hub's HTTPS base. Explicit config wins; else derive from
        # the hub URL the control plane already dials (HUB_URL / --hub).
        self.upstream_url = (cfg.get("upstream_url")
                             or os.environ.get("LM_PROXY_UPSTREAM")
                             or _ws_to_http(os.environ.get("HUB_URL", "")))
        # Verify the hub's SERVER cert on the upstream leg. OFF by default (matches
        # the fleet's self-signed-hub default); flip on once the hub has an LE cert.
        self.upstream_verify = str(cfg.get("upstream_verify")
                                   or os.environ.get("LM_PROXY_UPSTREAM_VERIFY", "")
                                   ).strip().lower() in ("1", "true", "yes", "on")
        # Client cert the proxy presents to the hub. This MUST be the DEDICATED
        # hub-leg cert (mtls-hub-client.*, LM_MTLS_HUB_CLIENT_CERT/KEY) — issued by
        # the local hub mTLS CA (self-managed), written by the hub's
        # _handle_set_mtls_client_cert. It must NEVER be the shared mtls-client.* /
        # LM_MTLS_CLIENT_CERT that SPOKE_SET_MTLS_MATERIALS writes for the /ws/agent
        # leg — that one is the public LE wildcard (*.orange-tme.com), which the hub
        # REJECTS here (→ upstream 502). Mirrors core/src/messaging/control_plane.py's
        # own hub dial, which likewise presents only the dedicated hub-leg cert (and
        # none if absent — the hub accepts anonymous, unlike the rejected wildcard).
        self.upstream_cert = (cfg.get("upstream_cert")
                              or os.environ.get("LM_MTLS_HUB_CLIENT_CERT") or "")
        self.upstream_key = (cfg.get("upstream_key")
                             or os.environ.get("LM_MTLS_HUB_CLIENT_KEY") or "")

        # Where this role keeps installed certs and other state.
        self._data_dir = cfg.get("data_dir") or os.environ.get(
            "LM_PROXY_DATA_DIR", "/var/lib/lm/proxy")

        # Rediscover a previously-installed listener cert across restarts. INSTALL_CERT
        # persists fullchain/privkey under <data_dir>/tls, but __init__ otherwise only
        # seeds tls_cert/tls_key from cfg/env — so a bare restart (self-update, crash,
        # watchdog reboot) would forget the cert and silently fall back to plaintext
        # HTTP on :443 (browsers then get a TLS handshake reset). Reload it here.
        # Only look on disk when no cert was given in config/env.
        if not (self.tls_cert and self.tls_key):
            _tls_dir = Path(self._data_dir) / "tls"
            _fc, _pk = _tls_dir / "fullchain.pem", _tls_dir / "privkey.pem"
            # Use the persisted pair only if both files exist.
            if _fc.exists() and _pk.exists():
                self.tls_cert, self.tls_key = str(_fc), str(_pk)

        # Phase 2 console shortcut: the co-located spoke's agent-listener base
        # (where /ws/console-relay lives), e.g. wss://<spoke-ip>:443 or
        # ws://<spoke-ip>:8443. When set, console sessions relay browser↔proxy↔
        # spoke↔agent↔Proxmox locally (hub out of the byte path); unset → the
        # Phase-1 hub proxy carries console too. Descriptor cache is filled by
        # snooping the hub's /api/pxmx/console response.
        self.relay_spoke_url = (cfg.get("relay_spoke_url")
                                or os.environ.get("LM_PROXY_RELAY_SPOKE_URL") or "")
        self._console_relay_cache = {}  # session_id → relay descriptor

        # Tenant awareness for the Phase-2 console shortcut. The hub pushes this
        # proxy's OWN assigned tenant (+ whether that tenant is shared) via
        # UPDATE_CONFIG on every (re)connect. The shortcut is taken ONLY for a
        # target whose tenant matches this proxy's non-shared tenant; a shared or
        # unassigned proxy never shortcuts (all console traffic via the hub).
        self.tenant_id = (cfg.get("tenant_id")
                          or os.environ.get("LM_PROXY_TENANT_ID") or "")
        self.tenant_shared = bool(cfg.get("tenant_shared"))

        # HTTPS-port scanner detection at this edge (see proxy_app._dispatch). ON
        # by default — it's inherently safe (report-only; the hub's auto-block is
        # itself opt-in and exempts trusted IPs). Per-node toggle so an operator
        # can silence a proxy that legitimately sees odd paths. Hub can flip it
        # live via UPDATE_CONFIG; LM_PROXY_PROBE_DETECTION env overrides the boot
        # default.
        self.probe_detection_enabled = _as_bool(
            cfg.get("probe_detection"),
            os.environ.get("LM_PROXY_PROBE_DETECTION"),
            default=True)

        # aiohttp application, runner and site objects once the server is running.
        self._proxy_app = None
        self._runner = None
        self._site = None
        self._bind = None  # (host, port, cert, key) the running site used
        self._royal_ssh = None
        self._royal_config = None
        self._royal_lock = asyncio.Lock()
        self._royal_error = ""

    # ── SSL contexts ─────────────────────────────────────────────────────────
    def _ensure_bootstrap_cert(self) -> bool:
        """Generate a self-signed cert under ``<data_dir>/tls/selfsigned.*`` and
        adopt it, returning True when a usable cert is in place.

        Port 443 is the HTTPS port, so serving plaintext there is never the
        right answer: a browser sent to ``https://<spoke>/`` gets a TLS
        protocol error / handshake reset, which reads as "the proxy is broken"
        rather than "no certificate yet". That is the state a fresh install
        sits in until the ``le`` role finishes issuing — which may be never if
        DNS-01 can't complete.

        A self-signed cert gives a working HTTPS listener immediately. The
        browser shows an untrusted-certificate warning (expected, and
        click-through), but the transport is correct from the first boot. Any
        real cert delivered later via INSTALL_CERT takes precedence: this only
        ever fills the gap, and is never written over fullchain/privkey."""
        # Self-signed pair location, kept separate from the real fullchain/privkey files.
        tls_dir = Path(self._data_dir) / "tls"
        crt, key = tls_dir / "selfsigned.pem", tls_dir / "selfsigned.key"
        # Reuse a self-signed pair generated on an earlier start.
        if crt.exists() and key.exists():
            self.tls_cert, self.tls_key = str(crt), str(key)
            self._using_bootstrap_cert = True
            return True
        # Any failure (cryptography missing, disk error) falls back to plaintext with a warning.
        try:
            # cryptography is imported only here, since it is only needed to make a cert.
            from cryptography import x509
            from cryptography.x509.oid import NameOID
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa

            # Cert name: the public hostname, else this host's FQDN, else a fixed placeholder.
            cn = (self.public_host or socket.getfqdn() or "lm-proxy").strip()
            # New 2048-bit RSA key; subject and issuer are the same name (self-signed).
            pkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
            # Validity starts now and the SAN list always includes the name as a DNS name.
            now = datetime.datetime.utcnow()
            alt = [x509.DNSName(cn)]
            try:  # let the IP form work too, when the CN is literally an IP
                alt.append(x509.IPAddress(ipaddress.ip_address(cn)))
            except ValueError:
                pass
            # Build and sign the certificate: valid from 5 minutes ago (clock skew) for 825 days
            # (the longest browsers accept), not a CA.
            cert = (x509.CertificateBuilder()
                    .subject_name(name).issuer_name(name)
                    .public_key(pkey.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - datetime.timedelta(minutes=5))
                    .not_valid_after(now + datetime.timedelta(days=825))
                    .add_extension(x509.SubjectAlternativeName(alt), critical=False)
                    .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                                   critical=True)
                    .sign(pkey, hashes.SHA256()))

            # Create the tls folder if needed.
            tls_dir.mkdir(parents=True, exist_ok=True)
            # Key first, at 0600, before the cert exists — so the pair is never
            # momentarily readable or half-present to a concurrent reader.
            fd = os.open(str(key), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(pkey.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption()))
            # Then the public certificate, readable by all.
            crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            os.chmod(str(crt), 0o644)
        # Could not make a cert: caller will serve plain HTTP.
        except Exception as e:  # noqa: BLE001
            logger.warning("could not generate bootstrap self-signed cert (%s) — "
                           "falling back to plaintext HTTP on :%d", e, self.web_port)
            return False
        # Adopt the new pair and flag that it is the bootstrap cert.
        self.tls_cert, self.tls_key = str(crt), str(key)
        self._using_bootstrap_cert = True
        logger.warning("No CA-issued cert yet — serving HTTPS on :%d with a "
                       "SELF-SIGNED certificate for %r (browsers will warn). "
                       "It is replaced automatically when the le role delivers "
                       "a real cert via INSTALL_CERT.", self.web_port, cn)
        return True

    def _listener_ssl(self) -> Optional[ssl.SSLContext]:
        """Browser-facing context: server cert ONLY, no client-cert request
        (CERT_NONE) → no TLS CertificateRequest → no macOS Keychain prompt."""
        # Missing or deleted cert files trigger the self-signed fallback.
        if not (self.tls_cert and self.tls_key
                and os.path.exists(self.tls_cert) and os.path.exists(self.tls_key)):
            # No CA-issued cert. Bootstrap a self-signed one rather than
            # silently downgrading :443 to plaintext.
            if not self._ensure_bootstrap_cert():
                return None
        # Server-side context; Purpose.CLIENT_AUTH defaults to not asking for client certs.
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)  # verify_mode=CERT_NONE
        ctx.load_cert_chain(self.tls_cert, self.tls_key)
        return ctx

    def upstream_ssl(self):
        """Upstream (proxy → hub) context: present our client cert for mTLS, and
        verify the hub's server cert only when explicitly enabled."""
        # Client-side context for connecting to the hub.
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        # Verify the hub cert and hostname only when enabled; otherwise accept self-signed.
        if self.upstream_verify:
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        # Present the dedicated hub-leg client cert when both files exist; load errors just warn.
        if (self.upstream_cert and self.upstream_key
                and os.path.exists(self.upstream_cert) and os.path.exists(self.upstream_key)):
            try:
                ctx.load_cert_chain(self.upstream_cert, self.upstream_key)
            except Exception as e:  # noqa: BLE001
                logger.warning("proxy: upstream client cert load failed: %s", e)
        return ctx

    # ── web server lifecycle ─────────────────────────────────────────────────
    async def _ensure_web_server(self) -> None:
        """Start (or restart) the HTTPS listener if it is not running with the current settings."""
        # Remember the loop for later use by the proxy app.
        self._loop = asyncio.get_event_loop()
        # Everything that, when changed, requires a re-bind.
        bind = (self.web_host, self.web_port, self.tls_cert, self.tls_key)
        if self._site is not None and bind == self._bind:
            return  # already serving the right bind
        # Tear down an existing site to re-bind (config / cert change).
        if self._runner is not None:
            try:
                await self._runner.cleanup()
            except Exception:  # noqa: BLE001
                pass
            self._runner = self._site = None

        # Build the proxy app and prepare it to serve (no per-request access log).
        from aiohttp import web  # local import so a missing dep can't brick load
        self._proxy_app = build_proxy_app(self)
        self._runner = web.AppRunner(self._proxy_app, access_log=None)
        await self._runner.setup()
        # TLS context for the listener (None means plain HTTP).
        ctx = self._listener_ssl()
        # Try to bind several times in case the previous process still holds the port.
        last_err: Optional[BaseException] = None
        for attempt in range(_BIND_MAX_ATTEMPTS):
            site = web.TCPSite(self._runner, self.web_host, self.web_port,
                               ssl_context=ctx)
            # Success: record what we bound to and log it.
            try:
                await site.start()
                self._site = site
                self._bind = bind
                logger.info("Edge proxy serving on %s://%s:%d → %s (no client-cert prompt)",
                            "https" if ctx else "http", self.web_host, self.web_port,
                            self.upstream_url or "?")
                return
            # OS-level bind error.
            except OSError as e:
                last_err = e
                # Port busy and attempts left: wait and try again.
                if (getattr(e, "errno", None) == errno.EADDRINUSE
                        and attempt < _BIND_MAX_ATTEMPTS - 1):
                    logger.warning("edge proxy %s:%d in use (predecessor draining?); "
                                   "retry %d/%d in %.1fs",
                                   self.web_host, self.web_port, attempt + 1,
                                   _BIND_MAX_ATTEMPTS - 1, _BIND_RETRY_DELAY)
                    await asyncio.sleep(_BIND_RETRY_DELAY)
                    continue
                # Other OS errors (e.g. permission denied) are not retried.
                break
            # Any other unexpected error also stops the retries.
            except Exception as e:  # noqa: BLE001
                last_err = e
                break
        # All attempts failed; the next status poll will call this again.
        logger.warning("edge proxy could not bind %s:%d yet: %s "
                       "(will retry on next status poll)",
                       self.web_host, self.web_port, last_err)
        self._site = None

    # ── command dispatch (hub → spoke) ───────────────────────────────────────
    async def handle_command(self, command_type: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """Handle a hub command: config updates and certificate installs."""
        # Commands are case-insensitive.
        cmd = (command_type or "").upper()
        data = data or {}
        if cmd == "ROYAL_SSH_CREDENTIAL":
            accepted = self._royal_ssh and self._royal_ssh.accept_credential(data)
            return {"status": "SUCCESS"} if accepted else {
                "status": "ERROR", "message": "Royal SSH request is no longer pending"}
        if cmd == "ROYAL_CONFIG_REFRESH":
            if not self.control_plane:
                return {"status": "ERROR", "message": "Hub connection unavailable"}
            reply = await self.control_plane.request_to_hub("ROYAL_CONFIG_GET", {}, timeout=10)
            if not isinstance(reply, dict) or reply.get("status") != "SUCCESS":
                return {"status": "ERROR", "message": "Could not retrieve current Royal configuration"}
            config = reply.get("config")
            if not isinstance(config, dict):
                return {"status": "ERROR", "message": "Invalid Royal configuration response"}
            return await self._apply_config(config)
        # A browser-listener restart must not delay an SSH credential acknowledgement.
        await self._ensure_web_server()
        if cmd == "UPDATE_CONFIG":
            return await self._apply_config(data)
        if cmd in ("INSTALL_CERT", "PROXY_SET_CERT"):
            return await self._apply_cert(data)
        return {"status": "ERROR", "message": f"unknown command {command_type}"}

    async def _apply_config(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Apply an UPDATE_CONFIG payload; re-bind the listener only if bind-related settings
        changed.
        """
        # Serialise tenant and Royal configuration changes against each other.
        async with self._royal_lock:
            return await self._apply_config_locked(data)

    async def _apply_config_locked(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Apply one ordered configuration update and invalidate old tenant sessions."""
        changed = False
        royal_tls_changed = any(key in data and data[key] is not None
                                and getattr(self, key) != data[key]
                                for key in ("tls_cert", "tls_key"))
        previous_tenant = (self.tenant_id, self.tenant_shared)
        # Settings that take effect immediately without re-binding.
        if "relay_spoke_url" in data and data["relay_spoke_url"] is not None:
            self.relay_spoke_url = data["relay_spoke_url"]  # hot — no re-bind needed
        if "tenant_id" in data and data["tenant_id"] is not None:
            self.tenant_id = str(data["tenant_id"] or "")  # hot — gates the shortcut
        if "tenant_shared" in data and data["tenant_shared"] is not None:
            self.tenant_shared = bool(data["tenant_shared"])
        if data.get("probe_detection") is not None:  # hot — no re-bind needed
            self.probe_detection_enabled = _as_bool(
                data["probe_detection"], default=self.probe_detection_enabled)
        # Listener/upstream settings: record changes that require a re-bind.
        for key in ("web_host", "tls_cert", "tls_key", "upstream_url",
                    "upstream_cert", "upstream_key"):
            if key in data and data[key] is not None and getattr(self, key) != data[key]:
                setattr(self, key, data[key])
                changed = True
        # Port change also requires a re-bind.
        if data.get("web_port") is not None and int(data["web_port"]) != self.web_port:
            self.web_port = int(data["web_port"]); changed = True
        # Upstream verify flag is read per request, so it does not need a re-bind.
        if data.get("upstream_verify") is not None:
            v = str(data["upstream_verify"]).strip().lower() in ("1", "true", "yes", "on")
            if v != self.upstream_verify:
                self.upstream_verify = v
        tenant_changed = previous_tenant != (self.tenant_id, self.tenant_shared)
        result = None
        if (tenant_changed or ("royal_sync" in data and data["royal_sync"] != self._royal_config)
                or (self._royal_ssh is not None
                    # A listener left by a failed shutdown is retried on every push.
                    and (royal_tls_changed or not self._royal_ssh.running))):
            config = (data.get("royal_sync") if "royal_sync" in data else
                      None if tenant_changed else self._royal_config)
            result = await self._configure_royal(config)
        # Rebuild the listener with the new settings.
        if changed:
            await self._ensure_web_server()  # re-bind
        return result or {"status": "SUCCESS", "rebound": changed}

    async def on_hub_disconnect(self):
        """Close all Royal connections until the hub supplies fresh configuration."""
        async with self._royal_lock:
            await self._configure_royal(None)

    async def _configure_royal(self, config):
        """Replace the tenant listener; malformed or unavailable config fails closed."""
        # Forget the old settings first: if the stop fails, its retry must not
        # restart a previous tenant's listener or one the hub has not confirmed.
        self._royal_config = None
        if self._royal_ssh is not None:
            await self._royal_ssh.stop()
            self._royal_ssh = None
        self._royal_error = ""
        if config is None or isinstance(config, dict) and config.get("enabled") is False:
            return None
        if not isinstance(config, dict) or config.get("enabled") is not True:
            self._royal_error = "Invalid Royal SSH configuration"
            return {"status": "ERROR", "message": self._royal_error}
        try:
            try:
                from royal_ssh import RoyalSSHBroker
            except ImportError:
                from .royal_ssh import RoyalSSHBroker
            broker = RoyalSSHBroker(self)
            await broker.start(config)
        except (ImportError, ValueError, OSError) as exc:
            logger.warning("Royal SSH could not start (%s)", type(exc).__name__)
            self._royal_error = "Royal SSH unavailable; check AsyncSSH, gateway networks and host keys"
            return {"status": "ERROR", "message": self._royal_error}
        self._royal_ssh = broker
        self._royal_config = dict(config)
        return None

    def stop_background_loops(self):
        """Close the Royal listener and its sessions when the proxy role unloads."""
        if self._royal_ssh is not None:
            return asyncio.create_task(self._royal_ssh.stop())
        return None

    async def _apply_cert(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Install a TLS cert/key pushed by the le role and re-bind HTTPS with it."""
        async with self._royal_lock:
            return await self._apply_cert_locked(data)

    async def _apply_cert_locked(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Replace the TLS identity without leaving Royal on an obsolete certificate."""
        # Accept either naming convention used by the cert-distribution pipeline.
        cert_pem = data.get("fullchain") or data.get("cert")
        key_pem = data.get("privkey") or data.get("key")
        # Both parts are required.
        if not (cert_pem and key_pem):
            return {"status": "ERROR", "message": "missing cert material"}
        # Certs are stored under <data_dir>/tls.
        cert_dir = Path(self._data_dir) / "tls"
        # Disk errors are returned to the hub as an ERROR result.
        try:
            royal_config = self._royal_config
            if self._royal_ssh is not None:
                try:
                    await self._configure_royal(None)
                except Exception:
                    # The hub still wants Royal on: keep its settings for the retry.
                    self._royal_config = royal_config
                    raise
            cert_dir.mkdir(parents=True, exist_ok=True)
            # Write cert and key; the key is made owner-only.
            cp, kp = cert_dir / "fullchain.pem", cert_dir / "privkey.pem"
            cp.write_text(cert_pem)
            kp.write_text(key_pem)
            os.chmod(kp, 0o600)
            # Switch to the real cert (no longer bootstrap) and re-bind.
            self.tls_cert, self.tls_key = str(cp), str(kp)
            self._using_bootstrap_cert = False
            self._bind = None
            await self._ensure_web_server()  # re-bind HTTPS
            if royal_config is not None:
                result = await self._configure_royal(royal_config)
                if result:
                    return result
            return {"status": "SUCCESS"}
        except Exception as e:  # noqa: BLE001
            return {"status": "ERROR", "message": str(e)}

    # ── status / version ─────────────────────────────────────────────────────
    async def get_status(self) -> Dict[str, Any]:
        """Return the role's health/config snapshot for the hub (also ensures the listener is up).
        """
        # Each poll doubles as a retry for a listener that failed to bind earlier.
        await self._ensure_web_server()
        return {
            "role": "proxy",
            "serving": bool(self._site is not None),
            "host": self.web_host,
            "port": self.web_port,
            "tls": bool(self.tls_cert and self.tls_key),
            # True → HTTPS is up but on the generated self-signed cert, so
            # browsers warn. Distinguishes "no cert at all" from "not yet
            # issued by the le role".
            "tls_self_signed": bool(self._using_bootstrap_cert),
            "upstream": self.upstream_url or None,
            "upstream_verify": self.upstream_verify,
            "upstream_mtls": bool(self.upstream_cert and self.upstream_key),
            "console_relay": bool(self.relay_spoke_url),
            "tenant_id": self.tenant_id or None,
            "tenant_shared": self.tenant_shared,
            "probe_detection": self.probe_detection_enabled,
            "relay_sessions": len(self._console_relay_cache),
            "royal_ssh": bool(self._royal_ssh and self._royal_ssh.running),
            "royal_ssh_host_fingerprint": self._royal_ssh.fingerprint if self._royal_ssh else None,
            "royal_ssh_error": self._royal_error or None,
        }

    def get_version(self) -> str:
        """Return this repo's VERSION file contents, or "unknown"."""
        # VERSION sits two folders above this file (repo root of the proxy component).
        try:
            vp = Path(__file__).resolve().parent.parent / "VERSION"
            if vp.exists():
                return vp.read_text().strip()
        except Exception:  # noqa: BLE001
            pass
        return "unknown"
