"""Tenant-owned rotation policies, immutable vault versions and target evidence.

Vault edits are not evidence of a device change. Only authenticated target
checks may update observations; older credentials remain available for recovery.
"""
import asyncio
import copy
import logging
import time
import uuid
import weakref
from collections import Counter

import access
import cred_vault
import instance_vault

_DEFAULTS = {"period_days": 90, "enabled": False}
_DAY = 86400
_CHECK_INTERVAL = 300
_LOCKS = weakref.WeakKeyDictionary()
logger = logging.getLogger(__name__)


class ScanEvidenceUnavailable(cred_vault.CredVaultError):
    """Signal unavailable vault evidence only after Unknown observations were persisted."""


def _lock(hub, tenant):
    """Serialize version changes and observations for one tenant on this hub."""
    return _LOCKS.setdefault(hub, {}).setdefault(tenant, asyncio.Lock())


def _state(hub, tenant):
    """Return tenant rotation metadata without creating state on reads."""
    return (hub.state.system_state.get("global_config", {})
            .get("credential_rotation", {}).get(tenant, {}))


async def _save(hub, tenant, state):
    """Persist metadata through the existing state writer off the event loop."""
    cfg = hub.state.system_state.setdefault("global_config", {})
    old = copy.deepcopy(cfg.get("credential_rotation", {}).get(tenant))
    cfg.setdefault("credential_rotation", {})[tenant] = state
    try:
        await hub.state.save_state_now()
    except Exception:
        if old is None:
            cfg["credential_rotation"].pop(tenant, None)
        else:
            cfg["credential_rotation"][tenant] = old
        raise


def policy(hub, tenant):
    """Merge a tenant's saved policy with safe report-only defaults."""
    return {**_DEFAULTS, **_state(hub, tenant).get("policy", {})}


async def set_policy(hub, tenant, period_days, enabled, actor):
    """Save a validated tenant policy; enabling never initiates device writes."""
    if (isinstance(period_days, bool) or not isinstance(period_days, int)
            or not 1 <= period_days <= 3650 or not isinstance(enabled, bool)):
        raise cred_vault.CredVaultError("period_days must be 1-3650; enabled must be boolean")
    async with _lock(hub, tenant):
        state = copy.deepcopy(_state(hub, tenant))
        state["policy"] = {"period_days": period_days, "enabled": enabled,
                           "updated_at": int(time.time()), "updated_by": actor}
        await _save(hub, tenant, state)
    return policy(hub, tenant)


def managed_ref(hub, bucket, name):
    """Protect enrolled secrets and immutable versions from ordinary CRUD."""
    groups = _state(hub, bucket).get("groups", {})
    return name in groups or any(
        v["name"] == name for g in groups.values() for v in g["versions"])


async def _write_version(hub, tenant, name, number, value, metadata, psk, actor, staged_at):
    """Write and read back an immutable encrypted version before referencing it."""
    version_name = f"{name} (rotation {number} {uuid.uuid4().hex[:8]})"
    await cred_vault.put_secret(
        hub, tenant, version_name, value, mode="hub", sec_type=metadata["type"],
        description=f"Immutable rotation version {number} for {name}",
        psk=psk, actor=actor)
    if await cred_vault.automation_get(hub, tenant, version_name) != value:
        raise cred_vault.CredVaultError("vault version readback failed")
    return {"number": number, "name": version_name, "staged_at": staged_at,
            "staged_by": actor}


async def stage(hub, tenant, name, value, psk, actor):
    """Snapshot the initial credential and stage a distinct immutable version.

    Existing device references are deliberately not overwritten. A failed save
    can leave an encrypted, unreferenced version in the vault, never lose the
    credential used by a device.
    """
    if not isinstance(name, str) or not name.strip():
        raise cred_vault.CredVaultError("select a vault secret")
    if not isinstance(value, dict) or not value:
        raise cred_vault.CredVaultError("credential value must be an object")
    secret_keys = {"password", "enable_secret", "api_token", "apikey", "api_key",
                   "api_secret", "token", "client_secret", "snmp_community"}
    supplied = {k: v for k, v in value.items() if k in secret_keys}
    if (not supplied or any(not isinstance(v, str) or not v.strip()
                            for v in supplied.values())
            or any(k.startswith("_") for k in value)):
        raise cred_vault.CredVaultError("enter a non-empty password or API credential")
    async with _lock(hub, tenant):
        if not cred_vault.verify_psk(hub, tenant, psk):
            raise cred_vault.CredVaultError("incorrect bucket pass-phrase")
        state = copy.deepcopy(_state(hub, tenant))
        if (state.get("current_password") == name and any(current_bindings(hub, tenant).values())
                and set(supplied) != {"password"}):
            raise cred_vault.CredVaultError("Current Password rotation can change only the password")
        group = state.setdefault("groups", {}).get(name)
        source = group["versions"][-1]["name"] if group else name
        old = await cred_vault.automation_get(hub, tenant, source)
        if any(k not in old for k in supplied):
            raise cred_vault.CredVaultError("keep the existing credential field names")
        if all(old[k] == v for k, v in supplied.items()):
            raise cred_vault.CredVaultError("the new credential must differ from the current one")
        if any(k not in old for k in value):
            raise cred_vault.CredVaultError("rotation cannot add credential fields")
        new = {**old, **value}
        # Usernames and provider markers cannot silently change account identity.
        if any(new.get(k) != old.get(k) for k in old if k not in secret_keys):
            raise cred_vault.CredVaultError("rotation must preserve the account identity")
        metadata = next((s for s in cred_vault.list_secrets(hub, tenant)
                         if s["name"] == source), None)
        if metadata is None:
            raise cred_vault.CredVaultError("vault secret not found")
        now = int(time.time())
        if group is None:
            group = {"versions": [{"number": 1, "name": name, "staged_at": None}],
                     "observations": {}}
        number = group["versions"][-1]["number"] + 1
        if source == name:
            group["versions"][0] = await _write_version(
                hub, tenant, name, 1, old, metadata, psk, actor, None)
        group["versions"].append(await _write_version(
            hub, tenant, name, number, new, metadata, psk, actor, now))
        group["fields"] = sorted(set(group.get("fields", [])) | {
            k for k in secret_keys if new.get(k) != old.get(k)})
        state["groups"][name] = group
        await _save(hub, tenant, state)
        refresh = (await refresh_current_bindings(hub, tenant)
                   if state.get("current_password") == name else None)
    result = {"name": name, "desired_version": number, "staged_at": now}
    if refresh is not None:
        result["module_refresh"] = refresh
    return result


def targets(hub, tenant, name):
    """List only this tenant's records referring to an enrolled credential."""
    group = _state(hub, tenant).get("groups", {}).get(name, {})
    names = {name} | {v["name"] for v in group.get("versions", [])}
    cfg = hub.state.system_state.get("global_config", {})
    out = []
    for kind in instance_vault.SECRET_FIELDS:
        records = cfg.get(kind, [])
        if not isinstance(records, list):
            continue
        for record in records:
            if not isinstance(record, dict) or not record.get("id"):
                continue
            ref = instance_vault._normalize_ref(record)
            if (access.same_tenant(record.get("tenant_id"), tenant)
                    and ref is not None and ref["bucket"] == tenant
                    and (ref.get("name") in names
                         or ref.get("source") == "current_password"
                         and _state(hub, tenant).get("current_password") == name)):
                out.append((kind, record))
    return out


async def set_current_password(hub, tenant, name, psk, actor, *, refresh=True):
    """Select an immutable tenant password for scan reporting, never device writes."""
    if not isinstance(name, str):
        raise cred_vault.CredVaultError("select a tenant vault password")
    async with _lock(hub, tenant):
        state = copy.deepcopy(_state(hub, tenant))
        if not name and any(current_bindings(hub, tenant).values()):
            raise cred_vault.CredVaultError(
                "change NW and Console bindings to named credentials before clearing Current Password")
        if name:
            if not cred_vault.verify_psk(hub, tenant, psk):
                raise cred_vault.CredVaultError("incorrect bucket pass-phrase")
            group = state.setdefault("groups", {}).get(name)
            if group is None and managed_ref(hub, tenant, name):
                raise cred_vault.CredVaultError("select the original credential, not a rotation snapshot")
            source = group["versions"][-1]["name"] if group else name
            value = await cred_vault.automation_get(hub, tenant, source)
            if (not isinstance(value.get("password"), str) or not value["password"]
                    or group and group.get("fields", ["password"]) != ["password"]):
                raise cred_vault.CredVaultError("select a password-only rotation credential")
            metadata = next((row for row in cred_vault.list_secrets(hub, tenant)
                             if row["name"] == source), None)
            if metadata is None:
                raise cred_vault.CredVaultError("vault password not found")
            # Snapshot unenrolled or failed-initial-check sources using the existing version store.
            if group is None:
                group = {"versions": [{"number": 1, "name": name, "staged_at": None}],
                         "observations": {}, "fields": ["password"]}
            if source == name:
                group["versions"][-1] = await _write_version(
                    hub, tenant, name, group["versions"][-1]["number"], value, metadata, psk, actor, None)
            state["groups"][name] = group
        state["current_password"] = name or None
        await _save(hub, tenant, state)
        if refresh:
            delivery = await refresh_current_bindings(hub, tenant)
        else:
            # Scan credentials resolve at scan time; device and Console bindings need a tenant-admin refresh.
            modules = {module: {"status": "pending", "reason_code": "tenant_admin_required"}
                       for module, required in current_bindings(hub, tenant, include_scan=False).items()
                       if required}
            delivery = {"status": "pending" if modules else "queued", "modules": modules}
    return {"name": name or None, "module_refresh": delivery}


def console_current_tenant(hub, tenant):
    """Resolve the stored current-source bucket for an equivalent spoke tenant."""
    config = hub.state.system_state.get("global_config", {}) or {}
    return next((key for key, source in (config.get("console_credential_sources") or {}).items()
                 if source == "current_password" and access.same_tenant(key, tenant)), None)


def console_uses_current(hub, tenant):
    """Read the explicit Console source; an absent source preserves named selections."""
    return console_current_tenant(hub, tenant) is not None


def current_bindings(hub, tenant, *, include_scan=True):
    """Find this tenant's NW password bindings and explicit Console source."""
    config = hub.state.system_state.get("global_config", {}) or {}
    nw = any(isinstance(record, dict)
             and access.same_tenant(record.get("tenant_id"), tenant)
             and isinstance(record.get("vault_credential"), dict)
             and record["vault_credential"].get("source") == "current_password"
             for key in (("nw_devices", "nw_scan_credentials") if include_scan else ("nw_devices",))
             for record in config.get(key, []) or [])
    return {"nw": nw, "console": console_uses_current(hub, tenant)}


async def refresh_current_bindings(hub, tenant):
    """Queue module refreshes under the rotation lock without disguising partial saves."""
    results = {}
    # A saved vault version remains saved even when its module delivery is pending.
    for module, required in current_bindings(hub, tenant).items():
        if not required:
            continue
        callback = getattr(hub, f"{module}_refresh_current_credentials", None)
        try:
            if callback is None:
                raise RuntimeError("module integration is not loaded")
            results[module] = await asyncio.wait_for(callback(tenant), timeout=20)
        except Exception as error:  # noqa: BLE001 -- provider errors can contain credentials
            logger.warning("Current Password %s refresh pending for %r (%s)",
                           module, tenant, type(error).__name__)
            results[module] = {"status": "pending", "reason": "Module credential refresh is pending"}
    return {"status": ("pending" if any(result["status"] == "pending"
                                      for result in results.values()) else "queued"),
            "modules": results}


def _current_password(hub, tenant):
    """Identify the selected immutable version without resolving a secret."""
    state = _state(hub, tenant)
    name = state.get("current_password")
    group = state.get("groups", {}).get(name)
    if not group:
        return None
    version = group["versions"][-1]
    return {"name": name, "number": version["number"], "version_name": version["name"]}


async def current_credential(hub, tenant):
    """Resolve the tenant's latest selected version, never a retained fallback."""
    tenants = (hub.state.tenant_state or {}).get("tenants", {})
    if tenant == cred_vault.ADMIN_BUCKET or tenant not in tenants:
        raise cred_vault.CredVaultError("current password requires a live tenant")
    selected = _current_password(hub, tenant)
    if selected is None:
        raise cred_vault.CredVaultError("no current tenant password is selected")
    # Do not let a slow vault read deliver an obsolete selection to a module.
    try:
        value = await cred_vault.automation_get(hub, tenant, selected["version_name"])
    except Exception:  # noqa: BLE001 -- provider errors can contain secret values
        raise cred_vault.CredVaultError("current tenant password is unavailable") from None
    if selected != _current_password(hub, tenant):
        raise cred_vault.CredVaultError("current tenant password changed; retry")
    if not isinstance(value, dict) or not isinstance(value.get("password"), str) or not value["password"]:
        raise cred_vault.CredVaultError("current tenant password is unavailable")
    return value


def scan_context(hub, tenant):
    """Bind a scan to the selected version and existing device identities before SSH."""
    return {"current": _current_password(hub, tenant), "devices": {
        record["id"]: _identity(record)
        for record in hub.state.system_state.get("global_config", {}).get("nw_devices", [])
        if isinstance(record, dict) and record.get("id")
        and access.same_tenant(record.get("tenant_id"), tenant)}}


async def observe_scan(hub, tenant, spoke_id, results, credentials, context, added_ids=(), scanned_addresses=()):
    """Record trusted password-only scan evidence using hub-held credential values.

    Neither a configured reference nor SNMP/key authentication proves a password.
    Source values stay in memory; only status, identity and public names are persisted.
    """
    if not context["current"]:
        return
    async with _lock(hub, tenant):
        if (_current_password(hub, tenant) != context["current"]
                or not access.same_tenant(access.nw_spoke_tenant(hub, spoke_id), tenant)):
            return
        vault_error = None
        try:
            current = await cred_vault.automation_get(
                hub, tenant, context["current"]["version_name"])
        except cred_vault.CredVaultError as exc:
            current, vault_error = {}, exc
        by_credential = {}
        for row in credentials:
            if isinstance(row, dict) and isinstance(row.get("id"), str):
                by_credential.setdefault(row["id"], []).append(row)
        by_address = {}
        for result in results:
            if isinstance(result, dict) and isinstance(result.get("address"), str):
                by_address.setdefault(result["address"].strip(), []).append(result)
        state = copy.deepcopy(_state(hub, tenant))
        records = hub.state.system_state.get("global_config", {}).get("nw_devices", [])
        address_counts = Counter(
            str(record.get("address") or "").strip() for record in records
            if isinstance(record, dict) and record.get("spoke_id") == spoke_id
            and access.same_tenant(record.get("tenant_id"), tenant))
        live = {record.get("id") for record in records if isinstance(record, dict)
                and access.same_tenant(record.get("tenant_id"), tenant)}
        observations = state["scan_observations"] = {
            key: value for key, value in state.get("scan_observations", {}).items() if key in live}
        now = int(time.time())
        # Only exact own-spoke identities, including devices actually added by this scan, qualify.
        for record in records:
            if (not isinstance(record, dict) or not record.get("id")
                    or not access.same_tenant(record.get("tenant_id"), tenant)
                    or record.get("spoke_id") != spoke_id):
                continue
            address = str(record.get("address") or "").strip()
            hits = by_address.get(address, [])
            if not hits and address not in scanned_addresses:
                continue
            if (record["id"] not in added_ids
                    and context["devices"].get(record["id"]) != _identity(record)):
                continue
            hit = hits[0] if hits else {}
            credential_id = hit.get("credential_id")
            candidates = by_credential.get(credential_id, []) if isinstance(credential_id, str) else []
            candidate = candidates[0] if len(candidates) == 1 else {}
            username = candidate.get("username") or candidate.get("user")
            verified = (address_counts[address] == 1 and len(hits) == 1 and hit.get("method") == "ssh"
                        and hit.get("password_verified") is True
                        and record.get("port") in (None, "", 22, "22")
                        and isinstance(username, str) and bool(username.strip())
                        and username.strip() == str(record.get("username") or "").strip()
                        and isinstance(candidate.get("password"), str) and bool(candidate["password"])
                        and isinstance(current.get("password"), str) and bool(current["password"]))
            status = ("current" if candidate["password"] == current["password"] else "non_compliant") if verified else "unknown"
            observations[record["id"]] = {
                "current": context["current"], "identity": _identity(record), "checked_at": now,
                "status": status, "credential": candidate.get("name") if verified else None,
                "reason": ("Pinned password-only SSH authenticated with the selected password"
                           if status == "current" else "Pinned password-only SSH authenticated with another password"
                           if status == "non_compliant" else
                           "Current vault password is unavailable; scan evidence is Unknown"
                           if vault_error is not None else
                           "Scan did not provide trusted password-only SSH evidence for this inventory account and endpoint")}
        await _save(hub, tenant, state)
        if vault_error is not None:
            raise ScanEvidenceUnavailable(
                "Current vault password unavailable; scanned password evidence is Unknown") from vault_error


def scan_report(hub, tenant, now):
    """Report all own-tenant NW devices; stale or changed identities are Unknown."""
    current = _current_password(hub, tenant)
    observations = _state(hub, tenant).get("scan_observations", {})
    rows = []
    for record in hub.state.system_state.get("global_config", {}).get("nw_devices", []):
        if not isinstance(record, dict) or not access.same_tenant(record.get("tenant_id"), tenant):
            continue
        observation = observations.get(record.get("id"), {})
        checked = observation.get("checked_at")
        # Changed identities or desired versions invalidate historical success.
        usable = (current and observation.get("current") == current
                  and observation.get("identity") == _identity(record)
                  and isinstance(checked, int) and 0 <= now - checked <= _DAY)
        rows.append({"target": record.get("name") or "Unnamed device",
                     "status": observation.get("status", "unknown") if usable else "unknown",
                     "last_checked_at": checked if usable else None,
                     "credential": observation.get("credential") if usable else None,
                     "reason": observation.get("reason") if usable else
                     "Select a current tenant password and run a fresh trusted NW scan"})
    return rows


def _identity(record):
    """Bind evidence to the target's connection identity, never its secrets."""
    return [record.get(k) for k in ("id", "tenant_id", "spoke_id", "address", "port", "username")]


def _reset_device(record):
    """Limit explicit writes to supported SSH-managed Aruba families."""
    family, transport = record.get("object_type"), record.get("transport")
    return (family == "cx_switch" and transport == "ssh"
            or family == "aos_switch" and transport in ("ssh", "auto", None, ""))


def report(hub, tenant, now=None):
    """Build a secret-free report from persisted evidence, with no live calls."""
    now = int(time.time()) if now is None else now
    cfg = policy(hub, tenant)
    rows, groups = [], []
    enrolled = _state(hub, tenant).get("groups", {})
    metadata = {s["name"]: s for s in cred_vault.list_secrets(hub, tenant)}
    names = {s["name"] for s in metadata.values()
             if s["automation"] and not managed_ref(hub, tenant, s["name"])}
    names.update(enrolled)
    for name in sorted(names):
        group = enrolled.get(name, {"versions": [{"number": 1, "staged_at": None}],
                                    "observations": {}})
        desired = group["versions"][-1]
        groups.append({"name": name, "desired_version": desired["number"],
                       "staged_at": desired["staged_at"],
                       "versions": [{"number": v["number"], "staged_at": v["staged_at"]}
                                    for v in group["versions"]]})
        for kind, record in targets(hub, tenant, name):
            obs = group["observations"].get(f"{kind}:{record['id']}", {})
            changed = obs.get("last_verified_rotation_at")
            due = changed + cfg["period_days"] * _DAY if changed else None
            status = "unknown"
            if obs.get("version") and obs["version"] != desired["number"]:
                status = "non_compliant"
            elif obs.get("version") == desired["number"] and changed:
                status = "overdue" if now >= due else "current"
            if obs.get("outcome") == "unknown":
                status = "unknown"
            if obs.get("checked_at") and now - obs["checked_at"] > _DAY:
                status = "unknown"
            if obs and obs.get("identity") != _identity(record):
                status, changed, due = "unknown", None, None
            if not cfg["enabled"] and status in ("current", "overdue"):
                status = "policy_disabled"
            rows.append({"kind": kind, "id": record["id"],
                         "target": record.get("name") or record.get("host") or "Unnamed target",
                         "credential": name, "desired_version": desired["number"],
                         "verified_version": obs.get("version"), "status": status,
                         "last_checked_at": obs.get("checked_at"),
                         "last_verified_rotation_at": changed, "next_due_at": due,
                         "reason": obs.get("reason", "No verified rotation history"),
                         "reset_supported": kind == "nw_devices"
                         and _reset_device(record)
                         and len(group["versions"]) >= 2 and group.get("fields", ["password"]) == ["password"],
                         "check_supported": kind == "nw_devices"
                         and group.get("fields", ["password"]) == ["password"]
                         and "password" in metadata.get(name, {}).get("fields", [])})
    counts = {s: sum(r["status"] == s for r in rows)
              for s in ("current", "non_compliant", "overdue", "unknown", "policy_disabled")}
    return {"policy": cfg, "groups": groups, "targets": rows, "counts": counts,
            "current_password": (_current_password(hub, tenant) or {}).get("name"),
            "scan_credentials": scan_report(hub, tenant, now)}


async def check(hub, tenant, name, device_id, *, apply=False):
    """Ask the owning NW spoke to verify at most two vault credential versions.

    This does not change device configuration. Unknown replies never become
    compliance evidence. The tenant lock and cooldown bound failed logins.
    """
    if not isinstance(name, str) or not name or not isinstance(device_id, str) or not device_id:
        raise cred_vault.CredVaultError("select a vault credential and target")
    async with _lock(hub, tenant):
        state = copy.deepcopy(_state(hub, tenant))
        group = state.get("groups", {}).get(name)
        if group is None:
            if not isinstance(name, str) or not name:
                raise cred_vault.CredVaultError("select a vault credential")
            initial = await cred_vault.automation_get(hub, tenant, name)
            if not initial.get("password"):
                raise cred_vault.CredVaultError("only SSH password checks are supported")
            group = {"versions": [{"number": 1, "name": name, "staged_at": None}],
                     "observations": {}}
            state.setdefault("groups", {})[name] = group
        if group.get("fields", ["password"]) != ["password"]:
            raise cred_vault.CredVaultError("adapter unavailable for this credential field")
        device = next((r for k, r in targets(hub, tenant, name)
                       if k == "nw_devices" and r["id"] == device_id), None)
        if device is None:
            raise cred_vault.CredVaultError("target not found")
        if apply and (not _reset_device(device) or len(group["versions"]) < 2):
            raise cred_vault.CredVaultError("stage a new password for an SSH-managed AOS-CX/AOS-S device")
        key = f"nw_devices:{device_id}"
        old = group["observations"].get(key, {})
        identity = _identity(device)
        if old.get("identity") != identity:
            old = {}
        now = int(time.time())
        if now - old.get("checked_at", 0) < _CHECK_INTERVAL:
            raise cred_vault.CredVaultError("wait five minutes between credential checks")
        spoke_id = device.get("spoke_id")
        if (not spoke_id or not access.same_tenant(
                access.nw_spoke_tenant(hub, spoke_id), tenant)):
            raise cred_vault.CredVaultError("target needs an owning tenant NW spoke")
        obs = {**old, "checked_at": now, "outcome": "unknown",
               "identity": identity,
               "reason": ("Password reset outcome unknown; retain vault versions and inspect the device"
                          if apply else "Credential check failed or device unavailable")}
        group["observations"][key] = obs
        await _save(hub, tenant, state)
        versions = group["versions"]
        # Retain the target's usable recovery password even after several staged rotations.
        recovery = next((v for v in versions[:-1] if v["number"] == old.get("version")), None)
        if recovery is None:
            ref_name = device["vault_credential"]["name"]
            recovery = next((v for v in versions[:-1] if v["name"] == ref_name
                             or (ref_name == name and v["number"] == 1)),
                            versions[-2] if len(versions) > 1 else versions[-1])
        selected = [versions[-1]]
        if recovery["number"] != versions[-1]["number"]:
            selected.append(recovery)
        candidates = []
        for version in selected:
            value = await cred_vault.automation_get(hub, tenant, version["name"])
            candidates.append({"version": version["number"], "credential": {
                "password": value.get("password", ""),
                "username": value.get("username") or value.get("user") or device.get("username"),
            }})
        try:
            result = await hub.request_response(
                spoke_id, "NW_RESET_CREDENTIAL" if apply else "NW_VERIFY_CREDENTIAL",
                {"device_id": device_id, "tenant": tenant, "candidates": candidates},
                timeout=360 if apply else 60)
            reply = access.unwrap_spoke(result)
        except Exception:  # noqa: BLE001 -- transport errors may embed credentials
            # Never propagate a transport exception that might embed secrets.
            raise cred_vault.CredVaultError("NW credential check unavailable") from None
        data = reply.get("data") if isinstance(reply, dict) else None
        if (not isinstance(data, dict) or reply.get("status") != "SUCCESS"
                or isinstance(data.get("version"), bool) or not isinstance(data.get("version"), int)
                or data.get("version") not in [v["version"] for v in candidates]):
            if apply:
                raise cred_vault.CredVaultError("reset not verified; outcome unknown, inspect the device using retained vault versions")
            raise cred_vault.CredVaultError("check not verified; update the NW spoke if unsupported")
        if apply and (data["version"] != group["versions"][-1]["number"]
                      or not isinstance(data.get("changed"), bool)):
            raise cred_vault.CredVaultError("reset not verified; keep previous vault credentials for recovery")
        version = data["version"]
        current = next((r for k, r in targets(hub, tenant, name)
                        if k == "nw_devices" and r["id"] == device_id), None)
        if current is None or _identity(current) != identity:
            raise cred_vault.CredVaultError("target changed during the check; recheck its current identity")
        verified_at = int(time.time())
        obs.update(version=version, outcome="verified", checked_at=verified_at,
                   reason="Credential version authenticated; rotation age unknown")
        if ((apply and data["changed"]) or (old.get("version") and version > old["version"]
                and version > old.get("last_rotation_version", 0))):
            obs["last_verified_rotation_at"] = verified_at
            obs["last_rotation_version"] = version
            obs["reason"] = "Verified transition to a newer credential version"
        elif obs.get("last_verified_rotation_at"):
            obs["reason"] = "Verified credential version"
        previous_ref = copy.deepcopy(current.get("vault_credential"))
        if (version == group["versions"][-1]["number"]
                and (not isinstance(previous_ref, dict) or previous_ref.get("source") != "current_password")):
            current["vault_credential"] = {"bucket": tenant, "name": group["versions"][-1]["name"]}
        try:
            await _save(hub, tenant, state)
        except Exception:
            current["vault_credential"] = previous_ref
            raise
        # A verified reference is now durable; reconnect also re-pushes it.
        try:
            await hub.push_config_to_spoke(spoke_id)
        except Exception:  # noqa: BLE001 -- sanitize credential-bearing config errors
            raise cred_vault.CredVaultError("credential verified and saved; NW config re-push failed") from None
    return {"version": version, "checked_at": verified_at}
