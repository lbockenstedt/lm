"""Tenant-scoped cached evidence for developing compliance checks."""
import asyncio
import copy
import json
import time
import weakref

import access
import cred_vault
import credential_rotation
from fastapi import HTTPException

_LOCKS = weakref.WeakKeyDictionary()
_DAY = 86400
# The owner requested these three initial API-key tracking providers.
_KEY_PROVIDERS = ("LabManager", "Aruba Central", "Mist")


def _devices(hub, tenant):
    """Return only explicitly tenant-owned pfSense inventory entries."""
    return [d for d in hub.state.system_state.get("global_config", {}).get("nw_devices", [])
            if d.get("object_type") == "pfsense" and access.same_tenant(d.get("tenant_id"), tenant)]


def _identity(device):
    """Bind cached evidence to the current device and vault reference."""
    return {key: device.get(key) for key in (
        "id", "tenant_id", "spoke_id", "address", "port", "username", "vault_credential")}


def _state(hub, tenant):
    """Read persisted JSON evidence without initiating external calls."""
    return hub.state.system_state.get("global_config", {}).get("compliance_audits", {}).get(tenant, {})


async def _save(hub, tenant, state):
    """Persist one tenant's evidence, restoring only that tenant on failure."""
    cfg = hub.state.system_state.setdefault("global_config", {})
    previous = copy.deepcopy(cfg.get("compliance_audits", {}).get(tenant))
    cfg.setdefault("compliance_audits", {})[tenant] = state
    try:
        await hub.state.save_state_now()
    except Exception:
        if previous is None:
            cfg["compliance_audits"].pop(tenant, None)
        else:
            cfg["compliance_audits"][tenant] = previous
        raise


def _project_evidence(evidence):
    """Allowlist the spoke contract; never persist raw configuration or secrets."""
    if (not isinstance(evidence, dict) or not isinstance(evidence.get("rules"), list)
            or not isinstance(evidence.get("nat"), list)
            or isinstance(evidence.get("collected_at"), bool)
            or not isinstance(evidence.get("collected_at"), int)
            or not 0 < evidence["collected_at"] <= int(time.time()) + 300
            or len(evidence["rules"]) + len(evidence["nat"]) > 4096):
        raise HTTPException(502, "Invalid firewall evidence; status remains unknown")
    keys = ("collected_at", "allowed_rules", "unresolved_rules", "configuration_sha256",
            "limitations", "compliance")
    result = {key: evidence[key] for key in keys if key in evidence
              and (key == "limitations" or isinstance(evidence[key], (str, int, bool)))}
    result["limitations"] = evidence.get("limitations", [])
    result["compliance"] = "not_assessed"
    for kind in ("rules", "nat"):
        rows = []
        for row in evidence[kind]:
            if not isinstance(row, dict):
                raise HTTPException(502, "Invalid firewall rule evidence")
            fields = ("order", "description", "interface", "action", "protocol", "ip_version",
                      "direction", "floating", "quick", "disabled", "logging", "resolution",
                      "schedule", "gateway", "target", "target_port", "associated_rule")
            clean = {key: value for key, value in row.items()
                     if key in fields and isinstance(value, (str, int, bool))}
            for side in ("source", "destination"):
                endpoint = row.get(side)
                if not isinstance(endpoint, dict):
                    raise HTTPException(502, "Invalid firewall endpoint evidence")
                clean[side] = {key: value for key, value in endpoint.items()
                               if key in ("address", "port", "negate", "resolved")
                               and isinstance(value, (str, bool))}
                for key in ("resolved_addresses", "resolved_ports"):
                    values = endpoint.get(key, [])
                    if (not isinstance(values, list) or len(values) > 256
                            or any(not isinstance(v, str) for v in values)):
                        raise HTTPException(502, "Invalid alias evidence")
                    clean[side][key] = values
            rows.append(clean)
        result[kind] = rows
    runtime = evidence.get("runtime", {})
    if not isinstance(runtime, dict):
        raise HTTPException(502, "Invalid runtime evidence")
    result["runtime"] = {kind: {key: value for key, value in runtime.get(kind, {}).items()
                               if key in ("collected", "lines", "sha256")
                               and isinstance(value, (str, int, bool))}
                         for kind in ("filter", "nat") if isinstance(runtime.get(kind), dict)}
    reasons = {"command_failed", "timeout", "connection_lost", "channel_unavailable",
               "ssh_error", "skipped_after_disconnect"}
    for kind, projected in result["runtime"].items():
        row = runtime[kind]
        if isinstance(row.get("attempted"), bool):
            projected["attempted"] = row["attempted"]
        if isinstance(row.get("reason"), str) and row["reason"] in reasons:
            projected["reason"] = row["reason"]
    if (not isinstance(result.get("limitations", []), list)
            or any(not isinstance(v, str) for v in result.get("limitations", []))
            or len(json.dumps(result).encode()) > 3 * 1024 * 1024):
        raise HTTPException(502, "Invalid or oversized projected evidence")
    return result


def report(hub, tenant, user_id=None):
    """Serve cached firewall evidence and the existing credential-rotation report."""
    now, saved = int(time.time()), _state(hub, tenant)
    rows = []
    for device in _devices(hub, tenant):
        observation = saved.get(device.get("id"), {})
        same_identity = observation.get("identity") == _identity(device)
        evidence = observation.get("evidence") if same_identity else None
        collected = (evidence or {}).get("collected_at")
        status = observation.get("status", "unknown") if same_identity else "unknown"
        if collected and now - collected > _DAY:
            status = "unknown"
        rows.append({
            "id": device.get("id"), "name": device.get("name") or "Unnamed firewall",
            "address": device.get("address"), "status": status,
            "compliance": "not_assessed", "cached": bool(collected and now - collected > 300),
            "last_attempt_at": observation.get("attempted_at") if same_identity else None,
            "last_success_at": collected, "evidence": evidence,
            "reason": (observation.get("reason") if same_identity else None) or "Not audited",
        })
    tenants = (hub.state.tenant_state or {}).get("tenants", {})
    metadata = tenants.get(tenant) or {}
    return {
        "tenant_name": metadata.get("display_name") or metadata.get("name") or "Selected tenant",
        "firewalls": rows, "credentials": credential_rotation.report(hub, tenant),
        "coverage": {s: sum(r["status"] == s for r in rows)
                     for s in ("collected", "partial", "unknown")},
        "criteria": "not_configured",
        "api_keys": key_report(hub, tenant, user_id),
        "vault_names": [s["name"] for s in cred_vault.list_secrets(hub, tenant)],
        "key_providers": list(_KEY_PROVIDERS),
    }


def key_report(hub, tenant, user_id=None):
    """Report declared external key age and the caller's tenant-bound LM LLM keys."""
    now, rows = int(time.time()), []
    cfg = credential_rotation.policy(hub, tenant)
    records = list(hub.state.system_state.get("global_config", {})
                   .get("compliance_keys", {}).get(tenant, {}).values())
    if user_id:
        import api_tokens
        records += [{"provider": "LabManager", "name": t.get("name") or "LM LLM API key",
                     "issued_at": t.get("created"), "expires_at": t.get("expires"),
                     "date_source": "LM-issued; current user's tenant-bound LLM key"}
                    for t in api_tokens.list_tokens(user_id)
                    if t.get("scope") == "llm" and t.get("tenant") == tenant]
    available = {s["name"] for s in cred_vault.list_secrets(hub, tenant)}
    for record in records:
        issued, expires = record.get("issued_at"), record.get("expires_at")
        due = issued + cfg["period_days"] * _DAY if issued else None
        status = "unknown" if not issued else "not_due"
        if issued and now >= due:
            status = "due"
        if issued and not cfg["enabled"]:
            status = "policy_disabled"
        if expires and now >= expires:
            status = "expired"
        if record.get("vault_name") and record["vault_name"] not in available:
            status = "unknown"
        rows.append({**record, "age_days": int((now - issued) // _DAY) if issued else None,
                     "next_due_at": due, "status": status,
                     "date_source": record.get("date_source", "Administrator-reported; not vendor-verified")})
    return rows


async def track_key(hub, tenant, body):
    """Track metadata for a vault-linked API key; never accept a plaintext key."""
    if (set(body) != {"tenant", "provider", "name", "vault_name", "issued_at", "expires_at"}
            or any(not isinstance(body[k], str) or not body[k].strip() or len(body[k]) > 120
                   for k in ("provider", "name", "vault_name"))):
        raise HTTPException(400, "Provider, name and tenant vault credential are required")
    if body["provider"] not in _KEY_PROVIDERS:
        raise HTTPException(400, "Select a supported tracking provider")
    now = int(time.time())
    for field in ("issued_at", "expires_at"):
        value = body[field]
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value <= 0
                                  or value > 253402300799):
            raise HTTPException(400, "Dates must be UTC timestamps or null")
    if body["issued_at"] and body["issued_at"] > now:
        raise HTTPException(400, "Issue/rotation date cannot be in the future")
    if body["issued_at"] and body["expires_at"] and body["expires_at"] < body["issued_at"]:
        raise HTTPException(400, "Expiry cannot precede issue date")
    if body["vault_name"] not in {s["name"] for s in cred_vault.list_secrets(hub, tenant)}:
        raise HTTPException(404, "Tenant vault credential not found")
    lock = _LOCKS.setdefault(hub, {}).setdefault(tenant, asyncio.Lock())
    async with lock:
        cfg = hub.state.system_state.setdefault("global_config", {})
        previous = copy.deepcopy(cfg.get("compliance_keys", {}).get(tenant))
        records = copy.deepcopy(previous or {})
        key = body["provider"] + ":" + body["vault_name"]
        records[key] = {k: body[k] for k in ("provider", "name", "vault_name", "issued_at", "expires_at")}
        cfg.setdefault("compliance_keys", {})[tenant] = records
        try:
            await hub.state.save_state_now()
        except Exception:
            if previous is None:
                cfg["compliance_keys"].pop(tenant, None)
            else:
                cfg["compliance_keys"][tenant] = previous
            raise


async def audit(hub, tenant, device_id, user_id=None):
    """Request bounded collection; failures preserve but invalidate old evidence."""
    lock = _LOCKS.setdefault(hub, {}).setdefault(tenant, asyncio.Lock())
    async with lock:
        device = next((d for d in _devices(hub, tenant) if d.get("id") == device_id), None)
        if device is None:
            raise HTTPException(404, "firewall not found")
        identity = copy.deepcopy(_identity(device))
        spoke = device.get("spoke_id")
        if not spoke or not access.same_tenant(access.nw_spoke_tenant(hub, spoke), tenant):
            raise HTTPException(409, "Select an owning tenant NW agent for this firewall")
        ref = device.get("vault_credential") or {}
        if not isinstance(ref, dict) or ref.get("bucket") != tenant or not ref.get("name"):
            raise HTTPException(409, "Select an SSH credential from this tenant's vault")
        state = copy.deepcopy(_state(hub, tenant))
        old = state.get(device_id, {})
        now = int(time.time())
        if now - old.get("attempted_at", 0) < 300:
            raise HTTPException(429, "Wait five minutes between firewall audits")
        observation = {"identity": identity, "attempted_at": now, "status": "unknown",
                       "reason": "Audit did not complete; previous evidence is historical"}
        if old.get("identity") == identity and old.get("evidence"):
            observation["evidence"] = old["evidence"]
        state[device_id] = observation
        await _save(hub, tenant, state)
        # The saved fleet already receives vault overlays on push/reconnect.
        try:
            result = await hub.request_response(
                spoke, "NW_AUDIT_FIREWALL", {"tenant": tenant, "device_id": device_id}, timeout=90)
        except Exception:  # noqa: BLE001 -- transport exceptions must not expose credentials
            raise HTTPException(502, "Firewall audit unavailable; evidence is unknown") from None
        current = next((d for d in _devices(hub, tenant) if d.get("id") == device_id), None)
        if (current is None or _identity(current) != identity
                or not access.same_tenant(access.nw_spoke_tenant(hub, spoke), tenant)):
            raise HTTPException(409, "Firewall ownership or connection changed during the audit")
        result = access.unwrap_spoke(result)
        if not isinstance(result, dict) or result.get("status") not in ("SUCCESS", "PARTIAL"):
            raise HTTPException(502, "Audit unsupported or failed; check/update the tenant NW agent")
        evidence = _project_evidence(result.get("data"))
        complete = (result["status"] == "SUCCESS"
                    and all(evidence["runtime"].get(kind, {}).get("collected") is True
                            for kind in ("filter", "nat")))
        observation.update(evidence=evidence, status="collected" if complete else "partial",
                           reason="Configured policy evidence; compliance criteria not configured")
        await _save(hub, tenant, state)
    return report(hub, tenant, user_id)
