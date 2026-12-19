"""Validation and tenant-scoped projection for Royal SSH proxy settings."""

import hashlib
import ipaddress
import json
import logging
import re

import access
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import load_ssh_public_key

_HOST = re.compile(r"[A-Za-z0-9.:-]{1,253}\Z")
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}\Z")
_DEFAULTS = {
    "enabled": False, "port": 2222, "bind_host": "0.0.0.0",
    "proxy_host": "", "gateway_cidrs": [], "known_hosts": "", "device_bindings": [],
    "gateway_ca": "", "gateway_certificates": "",
    "authorized_clients": [],
}
logger = logging.getLogger("RoyalConfig")


def config_version(tenant, config):
    """Bind approvals to the exact tenant configuration the proxy received."""
    data = json.dumps([tenant, config], sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def validate_config(value):
    """Validate an explicit proxy configuration without accepting private keys."""
    if not isinstance(value, dict) or type(value.get("enabled")) is not bool:
        raise ValueError("enabled must be a boolean")
    config = dict(_DEFAULTS)
    config.update({key: value[key] for key in _DEFAULTS if key in value})
    port = config["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    try:
        config["bind_host"] = str(ipaddress.ip_address(config["bind_host"]))
    except ValueError as exc:
        raise ValueError("bind_host must be an IP address") from exc
    proxy_host = config["proxy_host"]
    if not isinstance(proxy_host, str) or (proxy_host and not _HOST.fullmatch(proxy_host)):
        raise ValueError("proxy_host must be a hostname or IP address")
    networks = config["gateway_cidrs"]
    if not isinstance(networks, list) or len(networks) > 256:
        raise ValueError("gateway_cidrs must be a list of at most 256 networks")
    parsed = []
    try:
        for item in networks:
            if not isinstance(item, str):
                raise TypeError("network must be a string")
            network = ipaddress.ip_network(item, strict=False)
            if network.prefixlen == 0:
                raise ValueError("gateway network cannot allow every source")
            parsed.append(str(network))
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid or unrestricted gateway network") from exc
    config["gateway_cidrs"] = sorted(set(parsed))
    known_hosts = config["known_hosts"]
    if not isinstance(known_hosts, str) or len(known_hosts) > 1024 * 1024:
        raise ValueError("known_hosts must be text of at most 1 MiB")
    entries = []
    for line in known_hosts.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3 or any(c in parts[0] for c in "*?!|@"):
            raise ValueError("known_hosts must contain explicit host public keys")
        try:
            load_ssh_public_key(f"{parts[1]} {parts[2]}".encode())
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise ValueError("known_hosts contains an invalid public key") from exc
        entries.append(" ".join(parts[:3]))
    config["known_hosts"] = "\n".join(entries)
    for key in ("gateway_ca", "gateway_certificates"):
        pem = config[key]
        if not isinstance(pem, str) or len(pem) > 1024 * 1024:
            raise ValueError(f"{key} must be PEM certificate text of at most 1 MiB")
        if pem.strip():
            try:
                certs = x509.load_pem_x509_certificates(pem.encode("ascii"))
            except (UnicodeError, ValueError) as exc:
                raise ValueError(f"{key} contains invalid certificates") from exc
            if not certs or "PRIVATE KEY" in pem:
                raise ValueError(f"{key} must contain only public certificates")
    bindings = config["device_bindings"]
    if not isinstance(bindings, list) or len(bindings) > 1024:
        raise ValueError("device_bindings must be a list of at most 1024 bindings")
    seen = set()
    for binding in bindings:
        if not isinstance(binding, dict) or set(binding) != {"device_id", "address", "vault_credential"}:
            raise ValueError("each device binding needs a device ID, address and vault credential")
        ref = binding["vault_credential"]
        if (not isinstance(ref, dict) or set(ref) != {"bucket", "name"}
                or any(not isinstance(value, str) or not value.strip() or len(value) > 256
                       for value in (binding["device_id"], binding["address"],
                                     ref["bucket"], ref["name"]))
                or binding["device_id"] in seen):
            raise ValueError("invalid or duplicate device binding")
        seen.add(binding["device_id"])
    clients = config["authorized_clients"]
    if not isinstance(clients, list) or len(clients) > 1024:
        raise ValueError("authorized_clients must be a list of at most 1024 clients")
    fingerprints, users = set(), set()
    for client in clients:
        if not isinstance(client, dict) or set(client) != {"fingerprint", "user_id"}:
            raise ValueError("each client needs a public-key fingerprint and user ID")
        fingerprint, user = client["fingerprint"], client["user_id"]
        if (not isinstance(fingerprint, str) or not _FINGERPRINT.fullmatch(fingerprint)
                or not isinstance(user, str) or not user.strip() or len(user) > 256
                or fingerprint in fingerprints or user in users):
            raise ValueError("invalid or duplicate authorized client")
        fingerprints.add(fingerprint)
        users.add(user)
    if config["enabled"] and (not proxy_host or not parsed or not entries
                              or not config["gateway_ca"].strip()
                              or not config["gateway_certificates"].strip() or not clients):
        raise ValueError("proxy host, gateway and client identities, and device host keys are required")
    return config


def config_for_proxy(hub, spoke_id):
    """Project only a dedicated proxy's own currently configured tenant."""
    pk = hub._primary_key(spoke_id)
    tenant = hub.state.get_spoke_tenant(pk) or ""
    record = (hub.state.tenant_state or {}).get("tenants", {}).get(tenant)
    config = record.get("royal_sync") if isinstance(record, dict) else None
    if (not tenant or access.tenant_is_shared(tenant)
            or hub.spoke_module_types.get(pk) != "proxy"
            or hub.approved_modules.get(pk) is not True):
        return {"tenant_id": tenant, "tenant_shared": bool(tenant) and access.tenant_is_shared(tenant),
                "royal_sync": {"enabled": False}}
    try:
        clean = validate_config(config or {"enabled": False})
    except ValueError:
        logger.warning("Invalid Royal SSH configuration for proxy; disabling listener")
        clean = dict(_DEFAULTS)
    clean.pop("device_bindings", None)
    clean["authorized_clients"] = [item["fingerprint"] for item in clean["authorized_clients"]]
    clean["config_version"] = config_version(tenant, config or {"enabled": False})
    return {"tenant_id": tenant, "tenant_shared": False, "royal_sync": clean}
