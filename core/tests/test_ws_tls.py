"""Hub/spoke WebSocket TLS — client SSL context + mDNS TXT advertisement.

Covers the three TLS pieces added to lm/core:

* ``BaseControlPlane._client_ssl_ctx`` — verify-OFF by default
  (``ssl._create_unverified_context()`` → ``CERT_NONE``; encrypt without
  authenticating the self-signed hub cert, the lab default) and verify-ON when
  ``LM_HUB_TLS_VERIFY=1`` + ``LM_HUB_CA_CERT`` point at a CA
  (``ssl.create_default_context(cafile=…)`` → ``CERT_REQUIRED``).
* ``BaseControlPlane._connect_and_serve`` — a ``wss://`` hub_url is handed an
  SSL context and a ``ws://`` hub_url is left plaintext (``ssl=None``).
* ``LabManagerHub._build_hub_service_info`` — the mDNS TXT advertises
  ``tls_port`` + the real ``agent_port`` when TLS is enabled, and just
  ``agent_port`` (no ``tls_port``) when it is not.
"""

import os
import ssl
import sys

# conftest puts core/src on sys.path so `main` / `security.*` import flat.
# control_plane.py uses relative imports (``from ..security.signer``) that only
# resolve when imported as ``core.src.messaging.control_plane`` — so also put the
# lm repo root (parent of core/) on sys.path for that one module (mirrors
# test_install_uuid_identity).
_LM_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _LM_ROOT not in sys.path:
    sys.path.insert(0, _LM_ROOT)

import asyncio  # noqa: E402
import pytest  # noqa: E402

import main  # noqa: E402
from core.src.messaging import control_plane as cp  # noqa: E402


# ── helpers ──────────────────────────────────────────────────────────────────

def _stub_cp(hub_url="wss://hub.example:443", verify=False, ca_cert=""):
    """A bare BaseControlPlane with just the attrs _client_ssl_ctx /
    _connect_and_serve read (avoids running the real __init__, which expects a
    full spoke environment)."""
    bc = cp.BaseControlPlane.__new__(cp.BaseControlPlane)
    bc.hub_url = hub_url
    bc._tls_verify = verify
    bc._tls_ca_cert = ca_cert
    return bc


class _BreakConnect(Exception):
    """Distinctive exception raised from the faked connect CM to break out of
    _connect_and_serve after the kwargs are captured."""


class _FakeConnectCM:
    """Records the ssl kwarg, then raises on __aenter__ so _connect_and_serve
    never enters its handshake (the retry loop lives in run(), not here, so the
    exception propagates straight out)."""
    def __init__(self, recorded, url):
        self._recorded = recorded
        self._url = url

    async def __aenter__(self):
        # __aenter__ raising means __aexit__ is never called (async-with
        # protocol) — the exception surfaces from _connect_and_serve directly.
        raise _BreakConnect()

    async def __aexit__(self, *a):
        return False


def _patch_connect(monkeypatch, recorded):
    def _fake_connect(url, **kwargs):
        recorded["url"] = url
        recorded["ssl"] = kwargs.get("ssl")
        recorded["compression"] = kwargs.get("compression")
        return _FakeConnectCM(recorded, url)
    monkeypatch.setattr(cp.websockets, "connect", _fake_connect)


# ── _client_ssl_ctx ──────────────────────────────────────────────────────────

def test_client_ssl_ctx_default_is_unverified():
    bc = _stub_cp()  # verify=False, no CA
    ctx = bc._client_ssl_ctx()

    assert isinstance(ctx, ssl.SSLContext)
    # Lab default: encrypt the link but do NOT authenticate the self-signed
    # hub cert (MITM-able on-path; hardened via LM_HUB_TLS_VERIFY+CA).
    assert ctx.verify_mode == ssl.CERT_NONE


def test_client_ssl_ctx_verify_on_with_ca(tmp_path):
    cert = tmp_path / "ca.crt"
    key = tmp_path / "ca.key"
    # Generate a throwaway self-signed CA to point the context at. Skip the
    # test if openssl is unavailable (the installers guard on it the same way).
    import subprocess
    r = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=lm-test-ca"],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        pytest.skip(f"openssl unavailable or failed: {r.stderr[:200]}")

    bc = _stub_cp(verify=True, ca_cert=str(cert))
    ctx = bc._client_ssl_ctx()

    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED  # verify-on → authenticate


def test_client_ssl_ctx_verify_flag_without_ca_uses_system_trust_store():
    """LM_HUB_TLS_VERIFY=1 with no CA path is the PUBLIC-CA (Let's Encrypt)
    case: trust the system store and still authenticate the hub.

    This used to fall back to an unverified context, which is the footgun the
    current implementation calls out by name -- an operator who explicitly
    asked for verification would believe the hub cert was authenticated when
    it wasn't. Silently downgrading is exactly what must not happen.
    """
    bc = _stub_cp(verify=True, ca_cert="")
    ctx = bc._client_ssl_ctx()

    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_client_ssl_ctx_missing_ca_path_fails_fast_rather_than_downgrading():
    """A CA path that is SET but missing returns None (fail fast) instead of
    quietly handing back an unverified context."""
    bc = _stub_cp(verify=True, ca_cert="/nonexistent-lm-test-ca.pem")
    assert bc._client_ssl_ctx() is None


# ── _connect_and_serve ssl ctx selection ─────────────────────────────────────

def test_connect_and_serve_passes_ssl_ctx_for_wss(monkeypatch):
    bc = _stub_cp(hub_url="wss://hub.example:443")
    recorded = {}
    _patch_connect(monkeypatch, recorded)

    with pytest.raises(_BreakConnect):
        asyncio.run(bc._connect_and_serve())

    assert recorded["url"] == "wss://hub.example:443"
    # wss:// → an SSL context is supplied (verify-off by default here).
    assert isinstance(recorded["ssl"], ssl.SSLContext)
    assert recorded["compression"] is None  # deflate still disabled


def test_connect_and_serve_no_ssl_for_ws(monkeypatch):
    bc = _stub_cp(hub_url="ws://127.0.0.1:8765")
    recorded = {}
    _patch_connect(monkeypatch, recorded)

    with pytest.raises(_BreakConnect):
        asyncio.run(bc._connect_and_serve())

    assert recorded["url"] == "ws://127.0.0.1:8765"
    # ws:// (loopback / legacy) → plaintext, no SSL context.
    assert recorded["ssl"] is None


@pytest.mark.parametrize("failure,expected", [
    ("dns", "DNS failed"),
    ("empty_dns", "DNS returned no addresses"),
    ("tcp", "TCP failed"),
    ("tls", "TLS failed"),
    ("missing_ctx", "TLS context unavailable"),
    ("plaintext", "plaintext connection"),
    (None, "TLS handshake completed"),
])
def test_opening_diagnostics_reports_stage_without_exception_details(monkeypatch, caplog, failure, expected):
    """A separate bounded probe identifies DNS, TCP and TLS failures without logging secrets."""
    bc = _stub_cp()
    bc._opening_diagnostics_ssl_ctx = object()
    state = {"closed": 0}

    class FakeSocket:
        def setblocking(self, value):
            pass

        def close(self):
            state["closed"] += 1

    class FakeWriter:
        def close(self):
            state["closed"] += 1

    async def probe():
        loop = asyncio.get_running_loop()

        async def resolve(*args, **kwargs):
            if failure == "dns":
                raise TimeoutError("do-not-log-this")
            if failure == "empty_dns":
                return []
            return [(cp.socket.AF_INET, cp.socket.SOCK_STREAM, 0, "", ("192.0.2.1", 443))]

        async def connect(sock, address):
            if failure == "tcp":
                raise TimeoutError("do-not-log-this")

        async def tls(**kwargs):
            assert kwargs["ssl"] is bc._opening_diagnostics_ssl_ctx
            assert kwargs["server_hostname"] == "hub.example"
            if failure == "tls":
                raise TimeoutError("do-not-log-this")
            return None, FakeWriter()

        monkeypatch.setattr(loop, "getaddrinfo", resolve)
        monkeypatch.setattr(loop, "sock_connect", connect)
        monkeypatch.setattr(cp.socket, "socket", lambda *args: FakeSocket())
        monkeypatch.setattr(asyncio, "open_connection", tls)
        url = "ws://hub.example:443" if failure == "plaintext" else bc.hub_url
        ctx = None if failure == "missing_ctx" else bc._opening_diagnostics_ssl_ctx
        await bc._diagnose_opening_handshake(url, ctx)

    with caplog.at_level("INFO", logger="BaseControlPlane"):
        asyncio.run(probe())
    assert expected in caplog.text
    assert "do-not-log-this" not in caplog.text
    assert state["closed"] == (0 if failure in ("dns", "empty_dns") else 1)
    if failure not in ("dns", "empty_dns"):
        assert "separate direct probe" in caplog.text


def test_opening_diagnostics_is_rate_limited_and_does_not_overlap(monkeypatch):
    """Repeated opening timeouts do not create concurrent or frequent probes."""
    bc = _stub_cp()
    state = []

    async def probe(hub_url, ssl_ctx):
        state.append("started")
        await asyncio.sleep(0)

    async def run():
        monkeypatch.setattr(bc, "_diagnose_opening_handshake", probe)
        monkeypatch.setattr(cp.time, "monotonic", lambda: 1000)
        bc._schedule_opening_diagnostics()
        task = bc._opening_diagnostics_task
        bc._schedule_opening_diagnostics()
        assert bc._opening_diagnostics_task is task
        await task
        bc._schedule_opening_diagnostics()
        assert bc._opening_diagnostics_task is task
        monkeypatch.setattr(cp.time, "monotonic", lambda: 1301)
        bc._schedule_opening_diagnostics()
        await bc._opening_diagnostics_task

    asyncio.run(run())
    assert state == ["started", "started"]


@pytest.mark.parametrize("trusted", [True, False])
def test_opening_diagnostics_uses_verified_tls_on_real_socket(tmp_path, caplog, trusted):
    """The probe completes trusted TLS and reports an untrusted certificate as a TLS failure."""
    import subprocess

    cert, key = tmp_path / "hub.crt", tmp_path / "hub.key"
    result = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
        capture_output=True, text=True,
    )
    if result.returncode:
        pytest.skip("openssl cannot generate a test certificate")
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    client_ctx = ssl.create_default_context(cafile=str(cert) if trusted else None)

    async def run():
        async def handler(reader, writer):
            writer.close()

        server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=server_ctx)
        try:
            port = server.sockets[0].getsockname()[1]
            bc = _stub_cp()
            await bc._diagnose_opening_handshake(f"wss://127.0.0.1:{port}/ws/spoke", client_ctx)
        finally:
            server.close()
            await server.wait_closed()

    with caplog.at_level("INFO", logger="BaseControlPlane"):
        asyncio.run(run())
    assert "TCP connected" in caplog.text
    assert ("TLS handshake completed" if trusted else "TLS failed") in caplog.text
    assert client_ctx.verify_mode == ssl.CERT_REQUIRED


@pytest.mark.parametrize("error,expected", [
    (TimeoutError("timed out during opening handshake"), True),
    (TimeoutError("timed out waiting for response"), False),
])
def test_only_opening_timeout_schedules_diagnostics(monkeypatch, error, expected):
    """Timeouts after opening do not trigger the opening-handshake probe."""
    bc = _stub_cp()
    scheduled = []

    async def resolve():
        pass

    async def connect():
        raise error

    async def stop(_):
        raise _BreakConnect()

    monkeypatch.setattr(bc, "_clear_healthy_marker", lambda: None)
    monkeypatch.setattr(bc, "_resolve_hub_url", resolve)
    monkeypatch.setattr(bc, "_connect_and_serve", connect)
    monkeypatch.setattr(bc, "_schedule_opening_diagnostics", lambda: scheduled.append(True))
    monkeypatch.setenv("LM_DISABLE_DRIFT_WATCHDOG", "1")
    monkeypatch.setenv("LM_DISABLE_HUB_CONTACT_WATCHDOG", "1")
    monkeypatch.setenv("LM_SPOKE_SELF_UPDATE", "0")

    async def run():
        monkeypatch.setattr(asyncio, "sleep", stop)
        await bc.run()

    with pytest.raises(_BreakConnect):
        asyncio.run(run())
    assert bool(scheduled) is expected


def test_real_websocket_opening_timeout_schedules_diagnostics(monkeypatch):
    """A stalled HTTP upgrade triggers diagnostics through the real reconnect loop."""
    connect = cp.websockets.connect
    monkeypatch.setenv("LM_DISABLE_DRIFT_WATCHDOG", "1")
    monkeypatch.setenv("LM_DISABLE_HUB_CONTACT_WATCHDOG", "1")
    monkeypatch.setenv("LM_SPOKE_SELF_UPDATE", "0")

    def short_connect(*args, **kwargs):
        return connect(*args, open_timeout=0.25, **kwargs)

    monkeypatch.setattr(cp.websockets, "connect", short_connect)

    async def run():
        async def stall_upgrade(reader, writer):
            try:
                await reader.read()
            finally:
                writer.close()

        server = await asyncio.start_server(stall_upgrade, "127.0.0.1", 0)
        task = None
        try:
            port = server.sockets[0].getsockname()[1]
            bc = _stub_cp(hub_url=f"ws://127.0.0.1:{port}/ws/spoke")
            scheduled = asyncio.Event()

            async def resolve():
                pass

            monkeypatch.setattr(bc, "_clear_healthy_marker", lambda: None)
            monkeypatch.setattr(bc, "_resolve_hub_url", resolve)
            monkeypatch.setattr(bc, "_schedule_opening_diagnostics", scheduled.set)
            task = asyncio.create_task(bc.run())
            await asyncio.wait_for(scheduled.wait(), timeout=5)
        finally:
            if task is not None:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            server.close()
            await server.wait_closed()

    asyncio.run(run())


# ── _build_hub_service_info TXT ──────────────────────────────────────────────
# A fake zeroconf is injected into sys.modules so no real mDNS stack is needed
# (mirrors test_mdns_broadcast).

class _FakeServiceInfo:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


def _fake_zeroconf_module():
    mod = type(sys)("zeroconf")
    mod.ServiceInfo = _FakeServiceInfo
    mod.Zeroconf = type("Zeroconf", (), {})
    return mod


def _stub_hub(tls_enabled, tls_port=443, pxmx_agent_port=8443, port=8765):
    hub = main.LabManagerHub.__new__(main.LabManagerHub)
    hub.port = port
    hub.tls_enabled = tls_enabled
    hub.tls_port = tls_port
    hub.pxmx_agent_port = pxmx_agent_port
    return hub


def test_build_service_info_advertises_tls_when_enabled(monkeypatch):
    monkeypatch.setattr(main.LabManagerHub, "_mdns_warned", False)
    monkeypatch.setitem(sys.modules, "zeroconf", _fake_zeroconf_module())
    monkeypatch.setattr(main.LabManagerHub, "_local_ipv4s", lambda self: ["10.0.0.5"])
    monkeypatch.setattr(main.LabManagerHub, "_hub_version_str", lambda self: "9.9.9")
    hub = _stub_hub(tls_enabled=True, tls_port=443, pxmx_agent_port=8443)

    info = hub._build_hub_service_info()

    assert info is not None
    props = info.kwargs["properties"]
    assert props["tls_port"] == "443"        # remote callers switch to wss://:443
    assert props["agent_port"] == "443"     # unified external agent dial port (tls_port)
    assert props["version"] == "9.9.9"
    assert info.kwargs["port"] == 443        # unified srv_port = tls_port (443)


def test_build_service_info_no_tls_txt_when_disabled(monkeypatch):
    monkeypatch.setattr(main.LabManagerHub, "_mdns_warned", False)
    monkeypatch.setitem(sys.modules, "zeroconf", _fake_zeroconf_module())
    monkeypatch.setattr(main.LabManagerHub, "_local_ipv4s", lambda self: ["10.0.0.5"])
    monkeypatch.setattr(main.LabManagerHub, "_hub_version_str", lambda self: "9.9.9")
    hub = _stub_hub(tls_enabled=False, pxmx_agent_port=8443)

    info = hub._build_hub_service_info()

    assert info is not None
    props = info.kwargs["properties"]
    # No tls_port → a remote caller's discovery stays ws:// (legacy, cert-less).
    assert "tls_port" not in props
    assert props["agent_port"] == "443"  # external agent dial port = tls_port


def test_build_service_info_external_agent_port_independent_of_loopback(monkeypatch):
    # The advertised agent_port TXT is the EXTERNAL dial port (the unified
    # tls_port=443 surface an agent reaches /ws/agent on), NOT the co-located
    # pxmx spoke's loopback LM_PXMX_AGENT_PORT. So even when pxmx_agent_port
    # (loopback) is absent AND external_agent_port is unset, the TXT advertises
    # tls_port (443) — the two ports are deliberately distinct under the
    # unified-443 merge (external 443 advertised; loopback 8443 NOT advertised).
    monkeypatch.setattr(main.LabManagerHub, "_mdns_warned", False)
    monkeypatch.setitem(sys.modules, "zeroconf", _fake_zeroconf_module())
    monkeypatch.setattr(main.LabManagerHub, "_local_ipv4s", lambda self: ["10.0.0.5"])
    monkeypatch.setattr(main.LabManagerHub, "_hub_version_str", lambda self: "9.9.9")
    hub = _stub_hub(tls_enabled=False, pxmx_agent_port=8443)
    del hub.pxmx_agent_port  # loopback attr absent — must NOT affect advertised port

    info = hub._build_hub_service_info()

    assert info is not None
    props = info.kwargs["properties"]
    assert props["agent_port"] == "443"     # external_agent_port fallback → tls_port
    assert "tls_port" not in props