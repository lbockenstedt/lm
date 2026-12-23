"""Trusted, single-poll relay for a development test feed.

The supplied credential store is a security boundary: ``exclusive()`` must
serialize all users of the token family across processes, and its context
manager must provide ``read()`` and durable, atomic ``write(record)`` methods.
Writes must survive a crash before returning and either commit completely or
leave the previous record intact. Store records and the pseudonymization key
must be protected independently of branch containers.

Provision a record with access_token, refresh_token, expires_at (Unix seconds)
and pending=False. A pending record requires operator re-provisioning: a refresh
may have reached the source even when its response was lost. Never retry it.

The source allowlist must come from trusted administrator-controlled
configuration, not branch containers. HTTPS and URL allowlisting do not replace
host-level egress isolation or protect against an allowed host resolving to an
unexpected address. No trusted supervisor is provided here.
"""

import hashlib
import hmac
import ipaddress
import json
import math
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import ClassVar

try:
    from test_feed_scrub import scrub_snapshot
except ImportError:
    from core.src.test_feed_scrub import scrub_snapshot


class RelayError(Exception):
    """A failure carrying only an allowlisted, non-sensitive category."""

    _MESSAGES: ClassVar[dict[str, str]] = {
        "configuration": "Invalid relay configuration",
        "credential_store": "Credential store unavailable or requires provisioning",
        "clock": "Relay clock failed",
        "source_request": "Source request failed",
        "source_response": "Invalid or oversized source response",
        "refresh": "Token refresh failed or returned an invalid pair",
        "snapshot": "Snapshot request failed",
        "sanitation": "Snapshot sanitation failed",
        "internal": "Relay operation failed",
    }

    def __init__(self, category="internal"):
        self.category = category if isinstance(category, str) and category in self._MESSAGES else "internal"
        super().__init__(self._MESSAGES[self.category])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpsTransport:
    """HTTPS transport with certificate verification, no redirects and capped reads."""

    def __init__(self):
        self._opener = urllib.request.build_opener(
            _NoRedirect(), urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context())
        )

    def request(self, method, url, headers, body, timeout, limit):
        """Return status and at most limit bytes, or fail without exposing input."""
        try:
            request = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                response = self._opener.open(request, timeout=timeout)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                data = response.read(limit + 1)
                if len(data) > limit:
                    raise RelayError("source_response")
                return response.status, data
        except RelayError as error:
            raise RelayError(error.category) from None
        except Exception:  # noqa: BLE001 - transport errors can include credentials
            raise RelayError("source_request") from None


def _source_urls(snapshot_url):
    """Validate the sole configured source endpoint and derive its refresh URL."""
    if not isinstance(snapshot_url, str) or any(c.isspace() or ord(c) < 32 for c in snapshot_url):
        raise RelayError("configuration")
    try:
        parts = urllib.parse.urlsplit(snapshot_url)
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.query or parts.fragment
                or parts.path != "/api/test-feed/snapshot"):
            raise ValueError
        _ = parts.port
    except ValueError:
        raise RelayError("configuration") from None
    return snapshot_url, urllib.parse.urlunsplit(
        ("https", parts.netloc, "/auth/token/refresh", "", "")
    )


def _object(pairs):
    """Reject ambiguous JSON objects."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _json(data, limit):
    """Decode bounded strict JSON from an untrusted source."""
    if not isinstance(data, bytes) or len(data) > limit:
        raise RelayError("source_response")
    try:
        return json.loads(data, object_pairs_hook=_object,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError):
        raise RelayError("source_response") from None


def _token(value):
    """Accept only bounded header-safe token strings."""
    return (isinstance(value, str) and 0 < len(value) <= 8192
            and all(33 <= ord(c) <= 126 for c in value))


# Module values are drawn from update_pipeline's source, in-LM and
# self-updating module maps, plus the hosted service types in cert_distribution.
_MODULE_TYPES = frozenset({
    "hypervisor", "firewall", "nac", "directory", "ipam", "simulation", "nw",
    "certificates", "storage", "monitoring", "logging", "agent", "dns", "dhcp",
    "henet", "console", "statuspage", "proxy", "llm", "ab",
    "netbox-server", "ldap-server", "zabbix-server",
})
_IDENTITIES = frozenset({
    "id", "hostname", "name", "host", "spoke_id", "spoke_name", "spoke_hostname",
    "node", "tenant", "tenant_id", "username", "user", "serial", "serial_number",
    "ssid", "connected_ssid", "site",
})
_ADDRESS_FIELDS = frozenset({"ip", "ip_address", "ipv4", "ipv6"})
_MAC_FIELDS = frozenset({"mac", "mac_address"})
_CLIENT_BOOLS = frozenset({"online", "spoke_online", "gateway_reachable", "has_usb", "tier_stale"})
_VM_NUMBERS = frozenset({"cpu", "mem_bytes", "maxcpu", "uptime"})
_VM_STATUS = frozenset({"running", "stopped"})
_CLIENT_HEALTH = frozenset({"healthy", "no_driver", "no_assoc", "no_gateway", "not_visible"})


def _sanitize(snapshot, key):
    """Project known feed fields, dropping everything else and remapping identities."""
    if (not isinstance(snapshot, dict) or not isinstance(snapshot.get("spokes"), dict)
            or not isinstance(snapshot.get("tenants"), dict)):
        raise RelayError("sanitation")

    def digest(kind, value):
        raw = json.dumps([kind, value], ensure_ascii=True, separators=(",", ":"))
        return hmac.new(key, raw.encode(), hashlib.sha256).digest()

    def identity(value):
        if not isinstance(value, str) or not value:
            raise ValueError("invalid identity")
        return "anon-" + digest("identity", value).hex()

    def tenant_id(value):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("invalid tenant")
        return identity(value.strip().casefold())

    # Collisions in the finite numeric and IPv4 spaces fail closed rather than
    # silently merging distinct production records in the synthetic feed.
    mappings = {}

    def unique(kind, original, result):
        old = mappings.setdefault((kind, result), original)
        if old != original:
            raise ValueError("pseudonym collision")
        return result

    def vmid(value):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError("invalid vmid")
        result = 100 + int.from_bytes(digest("vmid", value)[:8], "big") % 999999900
        if result == value:
            result = 100 + (result - 99) % 999999900
        return unique("vmid", value, result)

    def address(value):
        ip = ipaddress.ip_address(value)
        data = digest("address", str(ip))
        if ip.version == 4:
            # The three TEST-NET /24s are reserved for documentation.
            number = int.from_bytes(data[:4], "big") % (3 * 254)
            blocks = ("192.0.2", "198.51.100", "203.0.113")
            result = f"{blocks[number // 254]}.{number % 254 + 1}"
            if result == str(ip):
                number = (number + 1) % (3 * 254)
                result = f"{blocks[number // 254]}.{number % 254 + 1}"
        else:
            number = (int(ipaddress.IPv6Address("2001:db8::"))
                      | int.from_bytes(data[:12], "big"))
            if number == int(ip):
                number ^= 1
            result = str(ipaddress.IPv6Address(number))
        return unique("address", str(ip), result)

    def mac(value):
        if not isinstance(value, str):
            raise TypeError("invalid MAC")
        parts = value.lower().split(":")
        if len(parts) != 6 or any(len(part) != 2 or any(c not in "0123456789abcdef"
                                                         for c in part) for part in parts):
            raise ValueError("invalid MAC")
        data = digest("mac", ":".join(parts))
        mac_bytes = bytearray(bytes([(data[0] & 0xfc) | 2]) + data[1:6])
        result = ":".join(f"{n:02x}" for n in mac_bytes)
        if result == ":".join(parts):
            mac_bytes[-1] ^= 1
            result = ":".join(f"{n:02x}" for n in mac_bytes)
        return unique("mac", ":".join(parts), result)

    def row(value, kind):
        if not isinstance(value, dict):
            raise TypeError("invalid row")
        out = {}
        for field, item in value.items():
            if field in ("tenant", "tenant_id") and isinstance(item, str) and item.strip():
                out[field] = tenant_id(item)
            elif field in _IDENTITIES and isinstance(item, str) and item:
                out[field] = identity(item)
            elif field in _ADDRESS_FIELDS and isinstance(item, str) and item:
                out[field] = address(item)
            elif field in _MAC_FIELDS and isinstance(item, str) and item:
                out[field] = mac(item)
            elif field == "vmid" and kind in ("client", "vm") and item is not None:
                out[field] = vmid(item)
            elif (
                (kind == "client" and field in _CLIENT_BOOLS and (item is None or type(item) is bool))
                or (kind == "tenant" and field in ("active", "shared") and type(item) is bool)
                or (kind == "client" and field == "error_count" and type(item) is int and item >= 0)
                or (kind == "vm" and field in _VM_NUMBERS and type(item) in (int, float)
                    and math.isfinite(item) and item >= 0)
                or (kind == "vm" and field == "status" and isinstance(item, str) and item in _VM_STATUS)
                or (kind == "client" and field == "tier" and item in ("t1", "t2", "t3"))
                or (kind == "client" and field == "health" and isinstance(item, str) and item in _CLIENT_HEALTH)
            ):
                out[field] = item
        return out

    def spoke(value):
        if not isinstance(value, dict):
            raise TypeError("invalid spoke")
        out = {}
        if isinstance(value.get("tenant"), str) and value["tenant"].strip():
            out["tenant"] = tenant_id(value["tenant"])
        if isinstance(value.get("name"), str) and value["name"]:
            out["name"] = identity(value["name"])
        if "module_type" in value:
            module = value["module_type"]
            if not isinstance(module, str) or module not in _MODULE_TYPES:
                raise ValueError("unsupported module")
            out["module_type"] = module
        for field, kind in (("clients", "client"), ("proxmox_vms", "vm"), ("usb_devices", "usb")):
            if field in value:
                if not isinstance(value[field], list):
                    raise ValueError("invalid telemetry list")
                out[field] = [row(item, kind) for item in value[field]]
        for field in ("vm_count", "usb_count"):
            if type(value.get(field)) is int and value[field] >= 0:
                out[field] = value[field]
        return out

    try:
        # The source scrub removes known secrets; the projection then drops
        # all unknown fields rather than trusting its free-form leaf values.
        clean = scrub_snapshot(snapshot, "", pseudonymise=False)
        result = {"spokes": {}, "tenants": {}}
        for source_id, body in clean["spokes"].items():
            result["spokes"][identity(source_id)] = spoke(body)
        for source_id, body in clean["tenants"].items():
            tid = tenant_id(source_id)
            if tid in result["tenants"]:
                raise ValueError("ambiguous tenant")
            result["tenants"][tid] = row(body, "tenant")
        for field in ("spoke_count", "client_count"):
            if type(clean.get(field)) is int and clean[field] >= 0:
                result[field] = clean[field]
        if (type(clean.get("generated_at")) in (int, float)
                and math.isfinite(clean["generated_at"]) and clean["generated_at"] >= 0):
            result["generated_at"] = clean["generated_at"]
        return result
    except Exception:  # noqa: BLE001 - source data must not appear in errors
        raise RelayError("sanitation") from None


class DevFeedRelay:
    """Fetch one sanitized snapshot per call, with durable token rotation.

    Transport and store are trusted injected dependencies. The transport must
    honor the supplied timeout and byte limit, verify TLS and never follow
    redirects. The store's cross-process lock covers the entire request, not
    merely rotation. Do not share a token family with another client.
    """

    def __init__(self, snapshot_url, store, pseudonym_key, *, allowed_sources, transport=None,
                 clock=time.time, timeout=10, max_bytes=4 * 1024 * 1024,
                 refresh_margin=60):
        self._snapshot_url, self._refresh_url = _source_urls(snapshot_url)
        if (not isinstance(allowed_sources, (list, tuple, frozenset))
                or not allowed_sources):
            raise RelayError("configuration")
        for source in allowed_sources:
            _source_urls(source)
        if snapshot_url not in allowed_sources:
            raise RelayError("configuration")
        if not isinstance(pseudonym_key, bytes) or len(pseudonym_key) < 32:
            raise RelayError("configuration")
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout) or not 0 < timeout <= 30
                or isinstance(max_bytes, bool) or not isinstance(max_bytes, int)
                or not 1 <= max_bytes <= 16 * 1024 * 1024
                or isinstance(refresh_margin, bool) or not isinstance(refresh_margin, (int, float))
                or not math.isfinite(refresh_margin) or not 0 <= refresh_margin <= 300):
            raise RelayError("configuration")
        self._store, self._key = store, pseudonym_key
        self._transport = transport if transport is not None else HttpsTransport()
        self._clock, self._timeout, self._limit = clock, timeout, max_bytes
        self._margin = refresh_margin

    def _request(self, method, url, headers, body=None):
        """Call the trusted transport and enforce the response bound again."""
        try:
            status, data = self._transport.request(
                method, url, headers, body, self._timeout, self._limit
            )
        except RelayError:
            raise
        except Exception:  # noqa: BLE001 - transport errors can include credentials
            raise RelayError("source_request") from None
        if type(status) is not int or not isinstance(data, bytes) or len(data) > self._limit:
            raise RelayError("source_response")
        return status, data

    def _refresh(self, transaction, record, now):
        """Durably mark the old refresh spent before making the one-use call."""
        transaction.write({**record, "pending": True})
        body = json.dumps({"refresh_token": record["refresh_token"]}).encode()
        status, data = self._request("POST", self._refresh_url,
                                     {"Content-Type": "application/json"}, body)
        if status != 200:
            raise RelayError("refresh")
        payload = _json(data, self._limit)
        if not isinstance(payload, dict):
            raise RelayError("refresh")
        access, refresh, ttl = (payload.get("access_token"), payload.get("refresh_token"),
                                payload.get("expires_in"))
        if (not _token(access) or not _token(refresh) or refresh == record["refresh_token"]
                or isinstance(ttl, bool) or not isinstance(ttl, (int, float))
                or not math.isfinite(ttl) or not 0 < ttl <= 86400 * 30):
            raise RelayError("refresh")
        updated = {"access_token": access, "refresh_token": refresh,
                   "expires_at": now + ttl, "pending": False}
        transaction.write(updated)
        return updated

    def _now(self):
        """Read the injected clock without exposing its errors."""
        try:
            now = self._clock()
            if (isinstance(now, bool) or not isinstance(now, (int, float))
                    or not math.isfinite(now)):
                raise ValueError
            return now
        except Exception:  # noqa: BLE001 - injected clock errors can include secrets
            raise RelayError("clock") from None

    def poll(self):
        """Return a sanitized snapshot or raise a non-sensitive RelayError."""
        try:
            with self._store.exclusive() as transaction:
                record = transaction.read()
                if (not isinstance(record, dict) or record.get("pending") is not False
                        or not _token(record.get("access_token"))
                        or not _token(record.get("refresh_token"))
                        or isinstance(record.get("expires_at"), bool)
                        or not isinstance(record.get("expires_at"), (int, float))
                        or not math.isfinite(record["expires_at"])):
                    raise RelayError("credential_store")
                now = self._now()
                refreshed = False
                if now + self._margin >= record["expires_at"]:
                    record = self._refresh(transaction, record, now)
                    refreshed = True
                status, data = self._request(
                    "GET", self._snapshot_url,
                    {"Authorization": "Bearer " + record["access_token"]},
                )
                if status == 401 and not refreshed:
                    now = self._now()
                    record = self._refresh(transaction, record, now)
                    status, data = self._request(
                        "GET", self._snapshot_url,
                        {"Authorization": "Bearer " + record["access_token"]},
                    )
                if status != 200:
                    raise RelayError("snapshot")
                return _sanitize(_json(data, self._limit), self._key)
        except RelayError as error:
            raise RelayError(error.category) from None
        except Exception:  # noqa: BLE001 - credential-store errors can include secrets
            # Dependencies may include credentials or URLs in their errors.
            raise RelayError("credential_store") from None
