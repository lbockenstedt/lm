"""Tests for the isolated development feed relay; no real source is contacted."""

import json
import threading
import traceback
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import dev_feed_relay as relay
import pytest
from test_feed_scrub import build_payloads

KEY = b"p" * 32
URL = "https://feed.example/api/test-feed/snapshot"
SNAPSHOT = {
    "spokes": {"private-spoke": {
        "tenant": "private-tenant", "clients": [
            {"hostname": "private-host", "password": "do-not-export",
             "opaque": "other-private-value", "nested": {"private-key-name": "private-data"}}
        ],
    }},
    "tenants": {"private-tenant": {"name": "private-tenant"}},
    "spoke_count": 1,
}


class Store:
    """A fake durable store with an exclusive shared lock."""

    def __init__(self, expiry=200):
        self.record = {"access_token": "old-access", "refresh_token": "old-refresh",
                       "expires_at": expiry, "pending": False}
        self.lock = threading.Lock()
        self.fail_write = 0
        self.writes = 0

    @contextmanager
    def exclusive(self):
        with self.lock:
            yield self

    def read(self):
        return dict(self.record)

    def write(self, record):
        self.writes += 1
        if self.fail_write == self.writes:
            raise RuntimeError("credential old-refresh")
        self.record = dict(record)


class Source:
    """Bounded fake transport that records requests."""

    def __init__(self):
        self.calls = []
        self.snapshot = json.loads(json.dumps(SNAPSHOT))
        self.refresh = {"access_token": "new-access", "refresh_token": "new-refresh",
                        "expires_in": 600}
        self.refresh_status = 200
        self.snapshot_status = 200
        self.raise_refresh = False

    def request(self, method, url, headers, body, timeout, limit):
        self.calls.append((method, url, headers, body, timeout, limit))
        if method == "POST":
            if self.raise_refresh:
                raise RuntimeError("old-refresh in transport error")
            return self.refresh_status, json.dumps(self.refresh).encode()
        return self.snapshot_status, json.dumps(self.snapshot).encode()


def make(store=None, source=None, **kwargs):
    """Construct a relay with a fake clock and no network."""
    return relay.DevFeedRelay(URL, store or Store(), KEY, allowed_sources=(URL,),
                              transport=source or Source(), clock=lambda: 100, **kwargs)


def test_sanitizes_values_and_dynamic_keys():
    source = Source()
    result = make(source=source).poll()
    text = json.dumps(result)
    for private in ("private-spoke", "private-tenant", "private-host", "do-not-export",
                    "other-private-value", "private-key-name", "private-data"):
        assert private not in text
    assert result["spoke_count"] == 1
    spoke = next(iter(result["spokes"].values()))
    assert spoke["clients"]
    assert next(iter(result["tenants"])) in json.dumps(spoke)
    assert make(source=source).poll() == result


def test_sanitized_snapshot_reaches_feed_payload_consumer():
    source = Source()
    source.snapshot = {
        "spokes": {"private-spoke": {
            "tenant": "TENANT-A", "name": "private-spoke", "module_type": "simulation",
            "clients": [{
                "hostname": "private-client", "spoke_id": "private-spoke",
                "online": True, "spoke_online": False, "gateway_reachable": True,
                "has_usb": True, "tier_stale": False, "tier": "t2", "error_count": 3,
                "vmid": 1234, "ip": "10.10.1.23", "mac": "aa:bb:cc:dd:ee:ff",
                "secret_token": "credential-value", "unexpected": "private-free-text",
                "nested": {"private-id": "sensitive-value"},
            }],
            "proxmox_vms": [{
                "name": "private-client", "vmid": 1234, "node": "private-node",
                "status": "running", "cpu": 12.5, "mem_bytes": 2048,
                "uptime": 300, "api_token": "another-secret",
            }],
            "usb_devices": [], "vm_count": 1, "usb_count": 0,
        }},
        "tenants": {"tenant-a": {"name": "private-label", "shared": True}},
        "spoke_count": 1, "client_count": 1,
    }
    clean = make(source=source).poll()
    # This is the preserved shape produced by hub_feed.Source.snapshot().
    payloads = build_payloads({"_preserved": clean}, "unused", "feed-")
    spoke_id, body = next(iter(payloads.items()))
    client, vm = body["clients"][0], body["proxmox_vms"][0]
    assert body["module_type"] == "simulation"
    assert client["online"] is True and client["spoke_online"] is False
    assert client["gateway_reachable"] is True and client["has_usb"] is True
    assert client["tier_stale"] is False and client["tier"] == "t2"
    assert client["error_count"] == 3 and type(client["error_count"]) is int
    assert vm["status"] == "running" and vm["cpu"] == 12.5
    assert type(vm["cpu"]) is float and type(vm["mem_bytes"]) is int
    assert vm["mem_bytes"] == 2048 and vm["uptime"] == 300
    assert client["vmid"] == vm["vmid"] != 1234 and type(vm["vmid"]) is int
    assert client["spoke_id"] == spoke_id
    assert body["tenant"] in clean["tenants"]
    text = json.dumps(payloads)
    for private in ("private-spoke", "private-client", "private-node", "TENANT-A",
                    "10.10.1.23", "aa:bb:cc:dd:ee:ff", "credential-value",
                    "another-secret", "private-free-text", "private-id", "sensitive-value"):
        assert private not in text
    assert "unexpected" not in client and "nested" not in client


def test_projection_drops_unknown_values_and_fails_unknown_module():
    source = Source()
    source.snapshot["spokes"]["private-spoke"]["clients"][0].update({
        "online": "private-text", "status": "secret-status", "error_count": True,
        "tier": "unknown-private-tier",
    })
    client = next(iter(make(source=source).poll()["spokes"].values()))["clients"][0]
    assert not ({"online", "status", "error_count", "tier"} & client.keys())
    source.snapshot["spokes"]["private-spoke"]["module_type"] = "private-module"
    with pytest.raises(relay.RelayError) as error:
        make(source=source).poll()
    assert error.value.category == "sanitation"
    assert "private-module" not in str(error.value)


def test_tenant_case_ambiguity_fails_closed():
    source = Source()
    source.snapshot = {"spokes": {}, "tenants": {"Tenant": {}, "tenant": {}}}
    with pytest.raises(relay.RelayError) as error:
        make(source=source).poll()
    assert error.value.category == "sanitation"


def test_errors_have_safe_actionable_categories():
    source = Source()
    source.raise_refresh = True
    with pytest.raises(relay.RelayError) as error:
        make(Store(expiry=100), source).poll()
    assert error.value.category == "source_request"
    assert "old-refresh" not in str(error.value)
    assert "old-refresh" not in "".join(traceback.format_exception(error.value))
    source = Source()
    source.snapshot_status = 403
    with pytest.raises(relay.RelayError) as error:
        make(source=source).poll()
    assert error.value.category == "snapshot"
    assert "feed.example" not in str(error.value)
    assert relay.RelayError("credential old-refresh").category == "internal"
    with pytest.raises(relay.RelayError) as error:
        relay.DevFeedRelay("https://user:credential@feed.example/api/test-feed/snapshot",
                           Store(), KEY, allowed_sources=(URL,))
    assert error.value.category == "configuration"
    assert "credential" not in str(error.value) and "feed.example" not in str(error.value)


def test_refresh_persisted_before_snapshot():
    store, source = Store(expiry=100), Source()
    make(store, source).poll()
    assert [call[0] for call in source.calls] == ["POST", "GET"]
    assert source.calls[0][1] == "https://feed.example/auth/token/refresh"
    assert source.calls[1][2]["Authorization"] == "Bearer new-access"
    assert store.record == {"access_token": "new-access", "refresh_token": "new-refresh",
                            "expires_at": 700, "pending": False}
    assert json.loads(source.calls[0][3]) == {"refresh_token": "old-refresh"}


def test_unauthorized_access_refreshes_at_most_once():
    class ExpiredAccess(Source):
        def request(self, method, url, headers, body, timeout, limit):
            status, data = super().request(method, url, headers, body, timeout, limit)
            if method == "GET" and headers["Authorization"] == "Bearer old-access":
                return 401, b""
            return status, data

    store, source = Store(), ExpiredAccess()
    make(store, source).poll()
    assert [call[0] for call in source.calls] == ["GET", "POST", "GET"]
    assert store.record["refresh_token"] == "new-refresh"


def test_concurrent_polls_share_transaction_and_refresh_once():
    store, source = Store(expiry=100), Source()
    instances = [make(store, source), make(store, source)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda instance: instance.poll(), instances))
    assert results[0] == results[1]
    assert [call[0] for call in source.calls].count("POST") == 1
    assert all(call[2]["Authorization"] == "Bearer new-access"
               for call in source.calls if call[0] == "GET")


@pytest.mark.parametrize("failure", ["pending_write", "pair_write", "transport", "bad_pair", "status"])
def test_refresh_failures_never_replay_or_return_snapshot(failure, capsys):
    store, source = Store(expiry=100), Source()
    if failure == "pending_write":
        store.fail_write = 1
    elif failure == "pair_write":
        store.fail_write = 2
    elif failure == "transport":
        source.raise_refresh = True
    elif failure == "bad_pair":
        source.refresh["refresh_token"] = "old-refresh"
    else:
        source.refresh_status = 500
    with pytest.raises(relay.RelayError) as error:
        make(store, source).poll()
    assert "old-refresh" not in str(error.value)
    assert not [call for call in source.calls if call[0] == "GET"]
    if failure != "pending_write":
        assert store.record["pending"] is True
        before = len(source.calls)
        with pytest.raises(relay.RelayError):
            make(store, source).poll()
        assert len(source.calls) == before
    captured = capsys.readouterr()
    assert not captured.out and not captured.err


@pytest.mark.parametrize("snapshot", [None, [], {}, {"spokes": []}, {"spokes": {}, "tenants": []}])
def test_malformed_snapshot_fails_closed(snapshot):
    source = Source()
    source.snapshot = snapshot
    with pytest.raises(relay.RelayError):
        make(source=source).poll()


@pytest.mark.parametrize("url", [
    "http://feed.example/api/test-feed/snapshot",
    "https://user:secret@feed.example/api/test-feed/snapshot",
    "https://feed.example/api/test-feed/snapshot?token=secret",
    "https://feed.example/api/test-feed/snapshot#x",
    "https://feed.example/api/aggregate",
    "https://feed.example/api/test-feed/snapshot/",
])
def test_invalid_source_rejected(url):
    with pytest.raises(relay.RelayError):
        relay.DevFeedRelay(url, Store(), KEY, allowed_sources=(url,))


@pytest.mark.parametrize("allowed", [
    (), [], URL, ("https://other.example/api/test-feed/snapshot",),
    (URL, "https://user:secret@feed.example/api/test-feed/snapshot"),
])
def test_source_allowlist_fails_closed(allowed):
    source = Source()
    with pytest.raises(relay.RelayError) as error:
        relay.DevFeedRelay(URL, Store(), KEY, allowed_sources=allowed, transport=source)
    assert error.value.category == "configuration"
    assert source.calls == []


def test_default_transport_verifies_tls_and_disables_redirects(monkeypatch):
    handlers = []

    def capture(*items):
        handlers.extend(items)
        return object()

    monkeypatch.setattr(relay.urllib.request, "build_opener", capture)
    relay.HttpsTransport()
    https = next(h for h in handlers if isinstance(h, relay.urllib.request.HTTPSHandler))
    redirect = next(h for h in handlers if isinstance(h, relay._NoRedirect))
    proxy = next(h for h in handlers if isinstance(h, relay.urllib.request.ProxyHandler))
    assert proxy.proxies == {}
    assert https._context.check_hostname
    assert https._context.verify_mode == relay.ssl.CERT_REQUIRED
    assert redirect.redirect_request(None, None, 302, "", {}, "https://other.example") is None


def test_response_limits_and_duplicate_json():
    source = Source()
    with pytest.raises(relay.RelayError):
        make(source=source, max_bytes=8).poll()
    with pytest.raises(relay.RelayError):
        relay._json(b'{"spokes":{},"spokes":{}}', 100)


def test_real_transport_caps_reads_and_hides_errors():
    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def read(self, size):
            assert size == 9
            return b"x" * size

    class Opener:
        def open(self, request, timeout):
            return Response()

    transport = relay.HttpsTransport()
    transport._opener = Opener()
    with pytest.raises(relay.RelayError):
        transport.request("GET", URL, {}, None, 1, 8)


def test_sanitize_failure_does_not_return_snapshot(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("do-not-export")

    monkeypatch.setattr(relay, "scrub_snapshot", fail)
    with pytest.raises(relay.RelayError) as error:
        make().poll()
    assert "do-not-export" not in str(error.value)
