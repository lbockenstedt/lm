"""Generic-agent provision + agent command/load-role routes."""
# Regular expressions, used to sanitise tenant names into Zabbix-safe identifiers.
import re
# Shared Hub helpers: HTTP error type, request object and the hub logger.
from api import (
    HTTPException, Request, logger,
)
# Access-control helpers: name/identifier validators and spoke-binding permission check.
from access import valid_display_name, valid_identifier, can_bind_spoke, same_tenant
# Table of roles that bind network ports, plus helpers that detect/describe port clashes.
from role_listeners import (
    LISTENER_PORT_ROLES, listener_conflict, listener_conflict_message,
)
# Let's Encrypt certificate access helpers (used for the ldap-server certificate).
import le_cert_access as _lca
import syslog_archive


def _guard_legacy_dpa(role, config):
    """New role loads must configure DPA through the vault-backed Console page."""
    if role == "console" and isinstance(config, dict) and config.get("console_dpa_enabled"):
        raise HTTPException(status_code=400, detail="Load the console role first, then enable DPA on the Console page")


def _agent_role_preflight(hub, spoke_id):
    """Shared connected + authenticated preflight for the role-management routes
    (admin ``/api/agent/*`` and tenant ``/tenant/agent/*``). Raises 503 with an
    actionable hint when the agent is offline or a legacy/incompatible node that
    connects but never adopts a session key (so LOAD_ROLE would hang to the 120s
    timeout)."""
    # The agent must hold a live WebSocket connection to receive any role command.
    if hub._primary_key(spoke_id) not in hub.active_connections:
        raise HTTPException(status_code=503, detail=f"Agent {spoke_id} not connected")
    # A connected but unauthenticated agent (no session key) would hang LOAD_ROLE, so fail fast.
    _ok, reason = hub.spoke_can_accept_commands(spoke_id)
    if reason == hub._CMD_UNAUTHENTICATED:
        raise HTTPException(
            status_code=503,
            detail=(
                f"Agent {spoke_id} is connected but not authenticated — it has "
                f"not adopted a session key, so it cannot load roles. This is a "
                f"legacy/incompatible agent: reinstall it via install_menu.sh "
                f"(agent/install_agent.sh), approve the base generic node, then retry."
            ),
        )


# The listener/port table and conflict helpers live in ``role_listeners`` so the
# hub's role RE-ADOPTION path (main._readopt_agent_roles) enforces exactly the
# same rule as these routes -- a re-push must not be able to recreate a
# collision the API refuses to create.
# Module-local aliases keep older imports of these private names working.
_LISTENER_PORT_ROLES = LISTENER_PORT_ROLES
_listener_conflict = listener_conflict
_listener_conflict_message = listener_conflict_message


async def _active_role_names(hub, spoke_id):
    """Role names currently loaded on the agent, or None when it can't be asked.

    None means "unknown", not "none loaded". It deliberately does not block the
    load: an agent that cannot answer GET_AVAILABLE_ROLES would otherwise become
    unmanageable, and the spoke-side bind retry still contains the damage."""
    # Ask the agent which roles it currently runs (15 s timeout).
    try:
        result = await hub.request_response(spoke_id, "GET_AVAILABLE_ROLES", {},
                                            timeout=15.0)
    except Exception:  # noqa: BLE001 — best-effort probe
        logger.warning("listener-conflict check: %s did not answer "
                       "GET_AVAILABLE_ROLES; proceeding without it", spoke_id)
        return None
    # Unwrap the reply envelope; anything that isn't the expected dict means "unknown".
    payload = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
    if not isinstance(payload, dict):
        return None
    # The "active" field must be a list of role entries.
    active = payload.get("active")
    if not isinstance(active, list):
        return None
    # Collect each role's name; entries may be dicts with a "role" key or plain strings.
    names = set()
    for entry in active:
        name = entry.get("role") if isinstance(entry, dict) else entry
        if name:
            names.add(str(name))
    # Return the set of loaded role names.
    return names


async def _guard_listener_conflicts(hub, spoke_id, requested):
    """Reject a LOAD_ROLE that would put two port-binding roles on one box.

    Checks the requested roles against each other AND against what is already
    loaded, so neither a batch nor a later single load can create the collision."""
    # Only roles that bind a listener port can clash; nothing to check if there are none.
    candidates = [r for r in requested if r in _LISTENER_PORT_ROLES]
    if not candidates:
        return

    # First reject clashes between roles requested in the same batch.
    seen = []  # within the batch itself
    for cand in candidates:
        clash = _listener_conflict(seen, cand)
        if clash:
            raise HTTPException(
                status_code=409,
                detail=_listener_conflict_message(spoke_id, cand, clash))
        seen.append(cand)

    # Then compare against roles already loaded; skip that check if the agent can't answer.
    active = await _active_role_names(hub, spoke_id)
    if active is None:
        return
    # Any requested port-binding role that clashes with a loaded one is refused with 409.
    for cand in candidates:
        clash = _listener_conflict(active, cand)
        if clash:
            raise HTTPException(
                status_code=409,
                detail=_listener_conflict_message(spoke_id, cand, clash))


def _zbxproxy_tenant(hub, spoke_id):
    """Return the tenant that owns ``spoke_id``, falling back to "default"."""
    # Look up the spoke's tenant; a missing tenant or lookup error means "default".
    try:
        return hub.state.get_spoke_tenant(hub._primary_key(spoke_id)) or "default"
    except Exception:  # noqa: BLE001
        return "default"


def _monitoring_tls(hub, cfg, common_name):
    """Add a hub-CA client+server cert for ``common_name`` to a monitoring role's
    config so the proxy/agent link is mTLS. Off when System → General → Monitoring Server TLS is
    disabled (``global_config.monitoring_tls == False``)."""
    # TLS for monitoring is on unless explicitly disabled; when off, leave the config as is.
    if hub.state.system_state.get("global_config", {}).get("monitoring_tls") is False:
        return cfg
    # Issue a hub-CA-signed cert/key for this name and add it (plus the CA) to the config.
    from security import mtls_ca
    leaf, key, ca = mtls_ca.issue_service_cert(common_name)
    return {**cfg, "tls_cert_pem": leaf, "tls_key_pem": key, "tls_ca_pem": ca,
            "tls_subject": common_name}


async def _zbxproxy_register(hub, cfg):
    """Create the proxy in Zabbix so the server accepts it. Best effort: the
    next install or a manual registration covers a monitoring spoke that is down."""
    # Need both a proxy name and a connected monitoring spoke to register anything.
    name = cfg.get("proxy_name")
    sid = hub.get_spoke_by_type("monitoring")
    if not (name and sid):
        logger.warning("zbxproxy: not registered in Zabbix (name=%r, monitoring spoke=%s)", name, bool(sid))
        return
    # Ask the monitoring spoke to create the proxy in Zabbix; failure is only logged.
    try:
        await hub.request_response(sid, "MON_PROXY_REGISTER",
                                   {"name": name, "tls_subject": cfg.get("tls_subject")}, timeout=60.0)
    except Exception:  # noqa: BLE001
        logger.exception("zbxproxy: registering proxy %r in Zabbix failed", name)


def _zbxproxy_load_config(hub, cfg, spoke_id=None):
    """Fill the proxy's Zabbix server from the System → General → Monitoring Server setting and
    name it as the monitoring sync maps tenant hosts: the tenant's
    ``monitoring.tenant_proxies`` entry, else ``lm-<tenant>``."""
    # Helper that returns the configured Zabbix server address; work on a config copy.
    from routes.monitoring import monitoring_server_address
    cfg = dict(cfg or {})
    # No explicit proxy name: use the tenant's mapped proxy name, else "lm-<tenant>".
    if not cfg.get("proxy_name"):
        tenant = _zbxproxy_tenant(hub, spoke_id)
        mapped = ((hub.state.system_state.get("global_config", {}).get("monitoring") or {})
                  .get("tenant_proxies") or {}).get(tenant)
        cfg["proxy_name"] = mapped or "lm-" + re.sub(r"[^A-Za-z0-9._-]+", "-", tenant)
    # No explicit server: use the System -> General setting, which must be set.
    if not cfg.get("server"):
        server = monitoring_server_address(hub)
        if not server:
            raise HTTPException(status_code=400, detail="Monitoring server address is not set: "
                                "enter it under System → General → Monitoring Server before installing a proxy")
        cfg["server"] = server
    # Add mTLS certs unless the caller already supplied them.
    return _monitoring_tls(hub, cfg, cfg["proxy_name"]) if not cfg.get("tls_cert_pem") else cfg


async def _zbxagent_load_config(hub, cfg, spoke_id):
    """Point a monitoring agent at the local proxy: find the zbxproxy agent in the
    same tenant, ask it for its LAN address, and name the Zabbix host
    ``<tenant>--<hostname>`` so the registered host record matches. An explicit
    ``proxy`` in the config wins (used when the proxy can't be discovered)."""
    # Work on a copy and record the (Zabbix-safe) tenant name.
    cfg = dict(cfg or {})
    tenant = re.sub(r"[^A-Za-z0-9._-]+", "-", _zbxproxy_tenant(hub, spoke_id))
    cfg["tenant"] = tenant
    # No hostname given: ask the node for its hostname and name the host "<tenant>--<host>".
    if not cfg.get("hostname"):
        try:
            res = await hub.request_response(spoke_id, "GET_PRIMARY_IP", {}, timeout=15.0)
            info = res.get("payload", {}).get("data", res) if isinstance(res, dict) else {}
            host = (info or {}).get("hostname")
        except Exception:  # noqa: BLE001
            host = None
        if not host:
            raise HTTPException(status_code=502, detail="Could not read this node's hostname for the monitoring agent")
        cfg["hostname"] = f"{tenant}--{host}"
    # No explicit proxy: discover the tenant's proxy node.
    if not cfg.get("proxy"):
        cfg = await _zbxagent_find_proxy(hub, cfg, spoke_id, tenant)
    # Add mTLS certs unless the caller already supplied them.
    return _monitoring_tls(hub, cfg, cfg["hostname"]) if not cfg.get("tls_cert_pem") else cfg


async def _zbxagent_find_proxy(hub, cfg, spoke_id, tenant):
    """Set ``cfg["proxy"]`` to the address of an online zbxproxy node in the same tenant.

    Raises 400 when no such node answers."""
    # Walk every agent's recorded roles looking for a zbxproxy in this tenant.
    for pk, roles in list(hub._agent_roles_store().items()):
        # Tenant tags compared in any case (fleet rule 6.1), as tenant_may_manage does.
        if "zbxproxy" not in (roles or []) or not same_tenant(hub.state.get_spoke_tenant(pk),
                                                              _zbxproxy_tenant(hub, spoke_id)):
            continue
        # Ask the proxy node for its primary IP; skip nodes that don't answer.
        try:
            res = await hub.request_response(pk, "GET_PRIMARY_IP", {}, timeout=15.0)
        except Exception:  # noqa: BLE001
            logger.warning("zbxagent: proxy node %s did not answer GET_PRIMARY_IP", pk)
            continue
        # Use the first node that reports an IP; Zabbix proxies listen on port 10051.
        info = res.get("payload", {}).get("data", res) if isinstance(res, dict) else {}
        if isinstance(info, dict) and info.get("ip"):
            cfg["proxy"] = f"{info['ip']}:10051"
            logger.info("zbxagent: tenant %s proxy resolved to %s (node %s)", tenant, cfg["proxy"], pk)
            return cfg
    # No proxy found in the tenant: the operator must install one first.
    raise HTTPException(status_code=400, detail=f"No online Monitoring Proxy found in tenant '{tenant}': "
                        "install the Monitoring Proxy for this tenant first")


async def _zbxagent_register(hub, cfg):
    """Create the agent's host in Zabbix (best effort, same as the proxy)."""
    # Split "<tenant>--<host>" back apart; need a monitoring spoke and a host to register.
    sid = hub.get_spoke_by_type("monitoring")
    tenant, _, host = str(cfg.get("hostname") or "").partition("--")
    if not (sid and host):
        logger.warning("zbxagent: host not registered in Zabbix (hostname=%r, monitoring spoke=%s)",
                       cfg.get("hostname"), bool(sid))
        return
    # Ask the monitoring spoke to create the host in Zabbix; failure is only logged.
    try:
        await hub.request_response(sid, "MON_AGENT_REGISTER",
                                   {"tenant": tenant, "hostname": host,
                                    "tls_subject": cfg.get("tls_subject")}, timeout=60.0)
    except Exception:  # noqa: BLE001
        logger.exception("zbxagent: registering host %r in Zabbix failed", cfg.get("hostname"))


async def _load_roles_impl(hub, spoke_id, data):
    """Core LOAD_ROLE dispatch shared by the admin + tenant role routes. Accepts
    either a batch (``{"roles": [...]}`` loaded sequentially) or a single
    ``{"role": ..., "config": ...}``. Returns the agent's payload/results. The
    caller MUST run :func:`_agent_role_preflight` first."""
    # Work out every role name being requested, from a batch or a single "role".
    roles = data.get("roles")
    _requested = []
    if isinstance(roles, list) and roles:
        _requested = [(r.get("role") if isinstance(r, dict) else r) for r in roles]
    elif data.get("role"):
        _requested = [data["role"]]
    for entry in roles if isinstance(roles, list) and roles else [data]:
        if isinstance(entry, dict):
            _guard_legacy_dpa(entry.get("role"), entry.get("config"))
    # Refuse the whole request if any requested role would clash on a listener port.
    await _guard_listener_conflicts(hub, spoke_id, [r for r in _requested if r])
    # Batch request: load each role in turn, collecting a result per role.
    if isinstance(roles, list) and roles:
        results = []
        for r in roles:
            # Each entry may be a dict (role/config/force) or just a role name.
            rname = (r.get("role") if isinstance(r, dict) else r)
            rcfg = (r.get("config", {}) if isinstance(r, dict) else {})
            rforce = bool(r.get("force")) if isinstance(r, dict) else False
            # An entry without a role name is reported as an error and skipped.
            if not rname:
                results.append({"role": None, "status": "ERROR",
                                "message": "role is required"})
                continue
            # Fill in role-specific config (LDAP cluster, mTLS certs, Zabbix proxy/agent).
            try:
                if rname == "ldap-server":
                    rcfg = await _ldap_server_load_config(hub, spoke_id, rcfg)
                elif rname == "zabbix-server":
                    rcfg = _monitoring_tls(hub, dict(rcfg or {}), "zabbix-server")
                elif rname == "zbxproxy":
                    rcfg = _zbxproxy_load_config(hub, rcfg, spoke_id)
                elif rname == "zbxagent":
                    rcfg = await _zbxagent_load_config(hub, rcfg, spoke_id)
                else:
                    # Syslog collector/archive: tenant, cert, generated passwords.
                    # An ArchiveConflict becomes this role's ERROR result below.
                    rcfg = await syslog_archive.pre_load_role(hub, spoke_id, rname, rcfg)
                # Ask the agent to load the role (120 s: a first load may git-clone the role repo).
                res = await hub.request_response(spoke_id, "LOAD_ROLE",
                                                 {"role": rname, "config": rcfg,
                                                  **({"force": True} if rforce else {})},
                                                 timeout=120.0)
                # Unwrap the reply; a legacy single-role "morph" changes the agent's module type.
                pl = res.get("payload", {}).get("data", res) if isinstance(res, dict) else res
                if isinstance(pl, dict) and pl.get("status") == "SUCCESS" \
                        and pl.get("morph") is True and pl.get("module_type"):
                    hub.spoke_module_types[hub._primary_key(spoke_id)] = pl["module_type"]
                    logger.info("Agent %s morphed to module_type %s",
                                spoke_id, pl["module_type"])
                # After a successful load, register Zabbix proxies/agents and request LDAP certs.
                if rname == "zbxproxy" and isinstance(pl, dict) and pl.get("status") == "SUCCESS":
                    await _zbxproxy_register(hub, rcfg)
                if rname == "zbxagent" and isinstance(pl, dict) and pl.get("status") == "SUCCESS":
                    await _zbxagent_register(hub, rcfg)
                if rname == "ldap-server" and isinstance(pl, dict) and pl.get("status") == "SUCCESS":
                    await _auto_request_ldap_server_cert(hub, spoke_id, rcfg)
                # Syslog: load the syslog spoke role / register the archive.
                await syslog_archive.post_load_role(hub, spoke_id, rname, pl)
                # Record this role's result (the agent's dict, or the raw value wrapped).
                results.append({"role": rname,
                                **(pl if isinstance(pl, dict) else {"result": pl})})
            # One role failing must not stop the rest of the batch.
            except Exception as e:  # noqa: BLE001 — one role's failure ≠ batch fail
                logger.exception("load_agent_role[%s] failed", rname)
                results.append({"role": rname, "status": "ERROR", "message": str(e)})
        # The batch itself succeeded; per-role outcomes are in "results".
        return {"status": "SUCCESS", "results": results}
    # Single-role request: role name (required) and its config.
    role   = data.get("role")
    config = data.get("config", {})
    if not role:
        raise HTTPException(status_code=400, detail="role is required")
    # Fill in role-specific config, same as in the batch path.
    if role == "ldap-server":
        config = await _ldap_server_load_config(hub, spoke_id, config)
    elif role == "zabbix-server":
        config = _monitoring_tls(hub, dict(config or {}), "zabbix-server")
    elif role == "zbxproxy":
        config = _zbxproxy_load_config(hub, config, spoke_id)
    elif role == "zbxagent":
        config = await _zbxagent_load_config(hub, config, spoke_id)
    else:
        # Syslog collector/archive: tenant, cert, generated passwords.
        try:
            config = await syslog_archive.pre_load_role(hub, spoke_id, role, config)
        except syslog_archive.ArchiveConflict as e:
            raise HTTPException(status_code=400, detail=str(e))
    # LOAD_ROLE on the multi-role agent shallow-clones the role's sibling repo on
    # first load — a network git clone that routinely exceeds the 5s default.
    result = await hub.request_response(spoke_id, "LOAD_ROLE",
                                        {"role": role, "config": config,
                                         **({"force": True} if data.get("force") else {})},
                                        timeout=120.0)
    # Unwrap the agent's reply envelope.
    payload = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
    # Multi-role agent: the base stays module_type "agent" and HOSTS the role as
    # a new sub-spoke; only a legacy single-role morph (explicit ``morph: true``)
    # rewrites the base's module_type.
    # Only act on a successful load.
    if isinstance(payload, dict) and payload.get("status") == "SUCCESS":
        if payload.get("morph") is True:
            new_mtype = payload.get("module_type")
            if new_mtype:
                hub.spoke_module_types[hub._primary_key(spoke_id)] = new_mtype
                logger.info("Agent %s morphed to module_type %s", spoke_id, new_mtype)
        else:
            sub_id = payload.get("sub_spoke_id")
            if sub_id:
                logger.info("Agent %s hosting role sub-spoke %s (module_type=%s)",
                            spoke_id, sub_id, payload.get("module_type"))
        # Post-load follow-ups: request the LDAP cert and register Zabbix proxy/agent.
        if role == "ldap-server":
            await _auto_request_ldap_server_cert(hub, spoke_id, config)
        if role == "zbxproxy":
            await _zbxproxy_register(hub, config)
        if role == "zbxagent":
            await _zbxagent_register(hub, config)
        # Syslog: load the syslog spoke role / register the archive.
        await syslog_archive.post_load_role(hub, spoke_id, role, payload)
    # Return the agent's reply to the caller.
    return payload


async def _ldap_server_load_config(hub, spoke_id, cfg):
    """Config for loading ``ldap-server`` on ``spoke_id``. Once Setup ->
    Directory has been saved, the node joins that cluster with the stored
    domain/admin account (see ldap_cluster.join_config); before that, the
    legacy per-load fields plus 2-node auto-pairing apply."""
    # Prefer joining the saved directory cluster; a failure here must not block the deploy.
    import ldap_cluster
    try:
        joined = await ldap_cluster.join_config(hub, spoke_id, cfg)
    except Exception as e:  # noqa: BLE001 — never block the deploy
        logger.warning("ldap-server: joining the directory cluster failed: %s", e)
        joined = None
    # Joined the cluster: just add Entra credentials.
    if joined is not None:
        return _enrich_ldap_server_config(hub, joined)
    # No saved directory yet: add Entra creds and auto-pair with an existing node if any.
    cfg = _enrich_ldap_server_config(hub, cfg)
    return await _auto_cluster_ldap_server_config(hub, spoke_id, cfg)


def _enrich_ldap_server_config(hub, cfg):
    """Inject the Entra app creds into an ``ldap-server`` LOAD_ROLE config from
    the hub's OIDC config so the WebUI never has to handle them. The installer
    consumes --entra-tenant/--entra-client/--entra-cert/--entra-key; source them
    from get_oidc_config (tenant_id, client_id, cert path, key path). Only fills
    values the caller didn't already provide."""
    # Copy the config, then fill any missing Entra values from the hub's OIDC config.
    cfg = dict(cfg or {})
    try:
        from security.oidc import get_oidc_config
        oc = get_oidc_config(hub)
        cfg.setdefault("entra_tenant", oc.tenant_id)
        cfg.setdefault("entra_client", oc.client_id)
        cfg.setdefault("entra_cert", oc.cert_path)
        cfg.setdefault("entra_key", oc.key_path)
    # Entra is optional: log and deploy LDAP without it.
    except Exception as e:  # noqa: BLE001 — Entra optional; deploy LDAP anyway
        logger.warning("ldap-server: could not source Entra creds from OIDC: %s", e)
    # Return the (possibly) enriched copy.
    return cfg


async def _agent_primary_address(hub, spoke_id):
    """Best-effort private IPv4 an agent advertises, via GET_AVAILABLE_ROLES'
    ``service_addresses`` (the same probe used for the Spokes & Agents list).
    Returns None if the agent is unreachable or reports nothing routable."""
    # Ask the agent for its roles/addresses; an unreachable agent yields None.
    try:
        result = await hub.request_response(spoke_id, "GET_AVAILABLE_ROLES", {}, timeout=15.0)
    except Exception:  # noqa: BLE001 — best-effort
        return None
    # Unwrap the reply and return the first advertised service address, if any.
    payload = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
    if not isinstance(payload, dict):
        return None
    addrs = payload.get("service_addresses") or []
    return addrs[0] if addrs else None


def _parse_env_file(text):
    """Parse a simple ``KEY=value`` ``.env`` (no quoting) into a dict — used to
    read back an already-provisioned ldap-server's ``.env`` so an auto-cluster
    re-push can reuse its EXACT base_dn/admin_dn/admin_pw rather than guessing
    or regenerating them."""
    # Parse line by line, skipping blanks, comments and lines without "=".
    out = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        # Split at the first "=" and store the trimmed key/value.
        k, _, v = line.partition("=")
        out[k.strip()] = v.strip()
    # Return the parsed key/value pairs.
    return out


async def _read_ldap_server_env(hub, spoke_id):
    """Read an already-provisioned ldap-server's ``/opt/lm/ldap/.env`` via the
    hub's own RUN_COMMAND RPC (``cat`` is allowlisted). Returns {} on any
    failure — callers must treat that as "peer's existing config unknown"."""
    # Run "cat" on the agent's LDAP .env file via the allowlisted RUN_COMMAND RPC.
    try:
        result = await hub.request_response(
            spoke_id, "RUN_COMMAND",
            {"command": "cat /opt/lm/ldap/.env"}, timeout=15.0)
    except Exception:  # noqa: BLE001
        return {}
    # Unwrap the reply; any unexpected shape or failed command means "unknown" ({}).
    payload = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
    if not isinstance(payload, dict):
        return {}
    res = payload.get("result") or {}
    if not res.get("ok"):
        return {}
    # Parse the file's text into a dict.
    return _parse_env_file(res.get("stdout", ""))


async def _auto_cluster_ldap_server_config(hub, spoke_id, cfg):
    """Automatically wire 2-node OpenLDAP mirror-mode when a SECOND
    ``ldap-server`` is loaded in the same tenant as an already-installed one —
    so clustering is part of the role/install, not a manual per-node form the
    operator has to fill in twice with matching server-id/peer values.

    Any ``server_id``/``peers`` the caller already supplied are left alone
    (manual input always wins — this only fills gaps). When exactly one
    existing peer is found: this node is auto-assigned the other server-id,
    base_dn/admin_dn/admin_pw are copied from the peer's live ``.env`` (so both
    nodes share the SAME bind identity, required for syncrepl), and the peer
    itself is re-pushed a matching ``LOAD_ROLE`` (``force`` — deploy roles are
    normally a no-op once installed) so the mirror is wired on BOTH sides from
    one action. Re-pushing always echoes the peer's OWN already-set admin_pw
    back to it unchanged — install_ldap.sh re-applies whatever admin_pw it is
    given on every run, so omitting it (or sending a different one) would
    silently reset the peer's bind password.

    Zero or 2+ existing peers in the tenant are left untouched (first node, or
    an ambiguous 3+-node topology best left to manual configuration)."""
    # Work on a copy of the caller's config.
    cfg = dict(cfg or {})
    # Caller already gave a server-id and peer(s): respect them as-is.
    if cfg.get("server_id") and (cfg.get("peers") or cfg.get("peer")):
        return cfg  # caller fully specified the topology — don't second-guess it
    # This node's key and tenant; look for exactly one other ldap-server in the same tenant.
    try:
        my_pk = hub._primary_key(spoke_id)
        tenant_id = hub.state.get_spoke_tenant(my_pk) or ""
        peer_pk = None
        # Skip this node, nodes without ldap-server, and nodes in other tenants.
        for pk, roles in hub._agent_roles_store().items():
            if pk == my_pk or "ldap-server" not in (roles or []):
                continue
            # Compared in any case; two unbound nodes still pair, as before.
            if not same_tenant(hub.state.get_spoke_tenant(pk), tenant_id):
                continue
            # A second match means 3+ nodes: ambiguous, so leave clustering manual.
            if peer_pk is not None:
                logger.warning("ldap-server auto-cluster: >1 existing ldap-server in "
                               "tenant %r — leaving server-id/peer manual", tenant_id or "(default)")
                return cfg
            peer_pk = pk
        # No existing peer: this is the first ldap-server in the tenant.
        if not peer_pk:
            return cfg  # first ldap-server in this tenant — nothing to mirror yet
        # The peer must be online to read its config and push the mirror settings.
        if peer_pk not in hub.active_connections:
            logger.warning("ldap-server auto-cluster: existing peer %s not connected — "
                           "leaving server-id/peer manual", peer_pk)
            return cfg
        # Read the peer's live .env and both nodes' addresses; give up if any is missing.
        peer_env = await _read_ldap_server_env(hub, peer_pk)
        peer_addr = await _agent_primary_address(hub, peer_pk)
        my_addr = await _agent_primary_address(hub, spoke_id)
        if not peer_env or not peer_addr or not my_addr:
            logger.warning("ldap-server auto-cluster: could not read peer %s's existing "
                           "config/address — leaving server-id/peer manual", peer_pk)
            return cfg
        # Give this node the other server-id (1 <-> 2) and build both LDAP URLs.
        peer_server_id = peer_env.get("LDAP_SERVER_ID") or "1"
        my_server_id = "2" if peer_server_id == "1" else "1"
        my_url = f"ldap://{my_addr}:389"
        peer_url = f"ldap://{peer_addr}:389"
        # Fill only missing values: share the peer's bind identity and point at the peer.
        cfg.setdefault("base_dn", peer_env.get("LDAP_BASE_DN"))
        cfg.setdefault("admin_dn", peer_env.get("LDAP_ADMIN_DN"))
        cfg.setdefault("admin_pw", peer_env.get("LDAP_ADMIN_PW"))
        cfg.setdefault("server_id", my_server_id)
        cfg.setdefault("peers", [peer_url])
        cfg.setdefault("server_url", my_url)
        logger.info("ldap-server auto-cluster: pairing %s (server-id %s) with existing "
                   "peer %s (server-id %s)", spoke_id, my_server_id, peer_pk, peer_server_id)
        # Matching config for the peer: its own identity, now pointing back at this node.
        peer_cfg = _enrich_ldap_server_config(hub, {
            "base_dn": peer_env.get("LDAP_BASE_DN"),
            "admin_dn": peer_env.get("LDAP_ADMIN_DN"),
            "admin_pw": peer_env.get("LDAP_ADMIN_PW"),  # unchanged — never reset the peer's password
            "server_id": peer_server_id,
            "peers": [my_url],
            "server_url": peer_url,
        })
        # Force-reload the role on the peer so mirroring is wired on both sides.
        try:
            await hub.request_response(
                peer_pk, "LOAD_ROLE",
                {"role": "ldap-server", "config": peer_cfg, "force": True},
                timeout=120.0)
            logger.info("ldap-server auto-cluster: re-applied mirror config on existing peer %s", peer_pk)
        except Exception as e:  # noqa: BLE001 — new node still deploys standalone-capable
            logger.warning("ldap-server auto-cluster: failed to update existing peer %s: %s",
                           peer_pk, e)
    # Detection problems fall back to manual config rather than failing the deploy.
    except Exception as e:  # noqa: BLE001 — never block the deploy on detection failure
        logger.warning("ldap-server auto-cluster: detection failed, falling back to "
                       "manual config: %s", e)
    # Return the (possibly) auto-clustered config.
    return cfg


def _domain_from_base_dn(base_dn):
    """``dc=orange-tme,dc=com`` -> ``orange-tme.com``. None/malformed -> None."""
    # No base DN: no domain.
    if not base_dn:
        return None
    # Collect the value of every "dc=" component, in order.
    parts = []
    for comp in str(base_dn).split(","):
        comp = comp.strip()
        if comp.lower().startswith("dc="):
            parts.append(comp[3:].strip())
    # Join the non-empty parts with dots, or None if there were none.
    return ".".join(p for p in parts if p) or None


async def _le_relay(hub, le_sid, command, body, timeout=None):
    """Send ``command`` to the connected ``certificates`` (LE) spoke and
    unwrap the hub transport envelope down to the spoke's own
    ``{status, data}`` reply (same shape ``net_services._le_request`` exposes
    to the WebUI routes) — never raises, callers check ``status``."""
    # Relay the command; a transport failure becomes an ERROR reply instead of raising.
    try:
        result = await hub.request_response(le_sid, command, body or {},
                                            timeout=timeout or 30.0)
    except Exception as e:  # noqa: BLE001
        return {"status": "ERROR", "message": str(e)}
    # Unwrap to the spoke's own reply dict; anything else is reported as a bad reply.
    payload = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
    return payload if isinstance(payload, dict) else {"status": "ERROR", "message": "bad reply"}


async def _auto_request_ldap_server_cert(hub, spoke_id, cfg):
    """Automatically request + distribute a real Let's Encrypt cert for a newly
    (re)loaded ldap-server node — the LE module exists precisely so this
    doesn't have to be a manual Setup -> Certificate Management trip.
    ``install_ldap.sh`` always bootstraps a self-signed cert so LDAPS listens
    immediately; this replaces it the same way the hub already replaces any
    other cert-capable spoke's self-signed cert ("ldap-server" has been in
    ``cert_distribution.CERT_CAPABLE_MODULES`` since cert distribution was
    built — it's just never been exercised for a live ldap-server node).

    Mirrors the convention already used for this tenant's other
    ``*.ext.<domain>`` certs (DNS-01 via the Hurricane Electric account-login
    vault credential — see le.md/henet.md): ONE shared cert at
    ``ldap.ext.<base_dn's domain>``, with each mirror node added as an
    additional ``ldap-server`` target on that SAME cert (no per-node re-issue,
    no extra ACME rate-limit spend for a 2-node pair).

    Best-effort and NEVER blocks the deploy: any missing prerequisite (no LE
    producer connected, no HE.NET vault credential, no base_dn yet to derive a
    domain from, no prior ``*.ext.<domain>`` cert to source a registration
    email from) just skips with a log line — the self-signed cert keeps LDAPS
    listening, just untrusted, exactly as install_ldap.sh already documents."""
    # Derive the domain from the base DN; without one there's nothing to certify.
    try:
        domain_base = _domain_from_base_dn(cfg.get("base_dn"))
        if not domain_base:
            return  # no base_dn yet — nothing to derive a domain from
        # The shared cert name, this node's key and tenant, and the connected LE spoke.
        cert_domain = f"ldap.ext.{domain_base}"
        my_pk = hub._primary_key(spoke_id)
        tenant_id = hub.state.get_spoke_tenant(my_pk) or "default"
        le_sid = hub.get_spoke_by_type("certificates")
        # No certificates spoke: keep the self-signed cert.
        if not le_sid:
            logger.info("ldap-server auto-cert: no certificates (LE) spoke connected — "
                       "skipping, self-signed TLS stays in place")
            return
        # List existing certs and look for one already issued for this domain.
        listed = await _le_relay(hub, le_sid, "LE_LIST_CERTS", {})
        certs = ((listed.get("data") or {}).get("certs") or []) if listed.get("status") == "SUCCESS" else []
        existing = next((c for c in certs if c.get("domain") == cert_domain), None)
        # This node as a cert-distribution target.
        target = {"module_type": "ldap-server", "identifier": my_pk}
        # Cert exists: if this node isn't already a target, add it and push the cert to it.
        if existing:
            already = any(t.get("module_type") == "ldap-server" and t.get("identifier") == my_pk
                         for t in (existing.get("targets") or []))
            if already:
                return  # already covered — nothing to do
            added = await _le_relay(hub, le_sid, "LE_ADD_TARGET",
                                    {"domain": cert_domain, "target": target})
            if added.get("status") != "SUCCESS":
                logger.warning("ldap-server auto-cert: LE_ADD_TARGET for %s failed: %s",
                               cert_domain, added.get("message"))
                return
            targets = (existing.get("targets") or []) + [target]
            await hub._distribute_one_cert(le_sid, cert_domain, targets,
                                           material_hash=existing.get("material_hash"))
            logger.info("ldap-server auto-cert: added %s as a target on existing cert %s",
                       spoke_id, cert_domain)
            return
        # No cert for this domain yet — issue one. Reuse the registration email
        # already on file for a sibling *.ext.<domain_base> cert (keeps the ACME
        # account/notification contact consistent); skip rather than invent one.
        # Reuse the registration email from a sibling *.ext.<domain> cert, if any.
        email = next((c.get("email") for c in certs
                     if isinstance(c.get("domain"), str)
                     and c["domain"].endswith(f".ext.{domain_base}") and c.get("email")), None)
        if not email:
            logger.info("ldap-server auto-cert: no existing *.ext.%s cert to source an ACME "
                       "registration email from — skipping auto-issue for %s (issue manually "
                       "via Setup -> Certificate Management once)", domain_base, cert_domain)
            return
        # Fetch the Hurricane Electric login used for the DNS-01 challenge from the vault.
        try:
            import cred_vault as _cred_vault
            he_creds = await _cred_vault.automation_get(hub, "__admin__", "HE.NET")
        except Exception as e:  # noqa: BLE001
            logger.info("ldap-server auto-cert: HE.NET vault credential not available (%s) — "
                       "skipping auto-issue for %s", e, cert_domain)
            return
        # Accept the common field-name variants; both username and password are required.
        he_username = he_creds.get("he_username") or he_creds.get("username") or he_creds.get("email")
        he_password = he_creds.get("he_password") or he_creds.get("password")
        if not (he_username and he_password):
            logger.warning("ldap-server auto-cert: HE.NET vault credential missing username/"
                          "password fields — skipping auto-issue for %s", cert_domain)
            return
        # Ask the LE spoke to issue the cert (up to 200 s for DNS propagation).
        issued = await _le_relay(hub, le_sid, "LE_ISSUE_CERT", {
            "domain": cert_domain, "email": email, "challenge": "dns",
            "dns_provider": "he-login", "he_username": he_username, "he_password": he_password,
            "tenant_id": tenant_id, "targets": [target],
        }, timeout=200.0)
        if issued.get("status") != "SUCCESS":
            logger.warning("ldap-server auto-cert: LE_ISSUE_CERT for %s failed: %s",
                          cert_domain, issued.get("message"))
            return
        # Record the tenant as owner of the new cert and persist that immediately.
        inner = issued.get("data") or {}
        _lca.add_tenant(hub, cert_domain, tenant_id)
        try:
            await hub.state.save_state_now()
        except Exception as e:  # noqa: BLE001
            logger.warning("ldap-server auto-cert: persisting tenant ownership for %s failed: %s",
                          cert_domain, e)
        # Push the new cert to its targets (this node).
        await hub._distribute_one_cert(le_sid, cert_domain, inner.get("targets") or [target],
                                       material_hash=inner.get("material_hash"))
        logger.info("ldap-server auto-cert: issued + distributed %s for %s", cert_domain, spoke_id)
    # Cert automation is best-effort; log and keep the self-signed cert.
    except Exception as e:  # noqa: BLE001 — never block the deploy on cert automation failure
        logger.warning("ldap-server auto-cert: detection/issue failed: %s", e)


def register(app, hub, ctx):
    """Register agents routes on the Hub app."""

    # Provision a module on a generic agent (by loading the matching role).
    @app.post("/api/generic/provision")
    async def provision_generic_agent(request: Request):
        """Load the role for ``module_id`` onto the connected generic agent ``agent_id``."""
        hub = app.state.hub
        # Read the request fields.
        try:
            data = await request.json()
            agent_id = data.get("agent_id")
            module_id = data.get("module_id")
            repo_url = data.get("repo_url")
            custom_spoke_id = data.get("spoke_id")
            display_name = data.get("display_name")

            # Both the agent and the module are required.
            if not agent_id or not module_id:
                raise HTTPException(status_code=400, detail="Missing agent_id or module_id")
            # Validate identifiers BEFORE they're relayed to the agent. module_id
            # is mapped to a role and sent in a LOAD_ROLE payload to the agent; an
            # arbitrary string would be forwarded verbatim, so confine it to the
            # identifier grammar (and the known role set below). agent_id /
            # custom_spoke_id are used as spoke lookups/keys; display_name is
            # stored/rendered (no shell), so it gets the softer display check.
            if not valid_identifier(agent_id):
                raise HTTPException(status_code=400, detail="Invalid agent_id")
            if not valid_identifier(module_id):
                raise HTTPException(status_code=400, detail="Invalid module_id")
            if custom_spoke_id and not valid_identifier(custom_spoke_id):
                raise HTTPException(status_code=400, detail="Invalid spoke_id")
            if display_name and not valid_display_name(display_name):
                raise HTTPException(status_code=400, detail="Invalid display_name")

            # The agent must be connected.
            if hub._primary_key(agent_id) not in hub.active_connections:
                raise HTTPException(status_code=503, detail=f"Generic agent {agent_id} not connected")

            # Unified model: provisioning a module on an agent = loading its ROLE
            # (the agent self-installs from _ROLE_MAP — the caller's repo_url is no
            # longer needed). The module runs as a sub-spoke {agent}-{role}.
            role = {
                "cppm": "cppm", "cs": "simulation", "dhcp": "dhcp", "dns": "dns",
                "ldap": "ldap", "netbox": "netbox", "opnsense": "opnsense",
                "pxmx": "proxmox", "nw": "network", "le": "le", "console": "console",
                "statuspage": "statuspage",
            }.get(module_id, module_id)
            # Ask the agent to load the role and return its reply.
            result = await hub.request_response(agent_id, "LOAD_ROLE", {"role": role})
            return result
        except HTTPException:
            raise  # 4xx/503 must propagate as-is, not be re-wrapped as 500
        # Anything unexpected is logged and returned as a 500.
        except Exception as e:
            logger.error(f"Provisioning failed: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail=str(e))

    # ─── Generic Agent API ────────────────────────────────────────────────────

    # Fleet-wide agent roster (admin only).
    @app.get("/api/agents")
    async def list_agents(request: Request):
        """List all connected generic agents and their active roles.

        Fleet-wide roster (every connected agent + its loaded roles, regardless
        of tenant) — Global-Admin-only. ``/api/agent/`` (singular, the command/
        load-role namespace) is already admin-gated by the middleware's
        ``_ADMIN_API_PREFIXES``; this plural roster was missed, so any
        authenticated user (incl. a single-tenant non-admin) could enumerate the
        whole fleet. A tenant Admin doesn't gain fleet visibility via the role
        split (fleet stays Global-only — see the RBAC invariant)."""
        # Only admins may see the whole fleet.
        sess = ctx._session_user(request)
        if not ctx._is_admin(sess):
            raise HTTPException(status_code=403, detail="Admin access required")
        # Build a row for each connected spoke whose module type is "agent".
        hub = app.state.hub
        agents = []
        _meta = hub.state.system_state.get("module_metadata", {})
        for sid, mtype in hub.spoke_module_types.items():
            if mtype == "agent" and sid in hub.active_connections:
                agents.append({
                    "spoke_id": sid,
                    "module_type": mtype,
                    # Canonical guid (alias of install_uuid; primary key in Phase 2).
                    "spoke_guid": ((_meta.get(sid) or {}).get("install_uuid", "")),
                })
        # Return the roster.
        return {"agents": agents}

    # Send an arbitrary command to a generic agent (admin namespace).
    @app.post("/api/agent/{spoke_id}/command")
    async def send_agent_command(spoke_id: str, request: Request):
        """Send any command to a connected generic agent."""
        # The agent must be connected.
        hub = app.state.hub
        if hub._primary_key(spoke_id) not in hub.active_connections:
            raise HTTPException(status_code=503, detail=f"Agent {spoke_id} not connected")
        # Fail fast on a connected-but-unauthenticated agent (see
        # LabManagerHub.spoke_can_accept_commands). The Load Role modal's
        # GET_AVAILABLE_ROLES fetch rides this route at the default 5s
        # request_response timeout; a protocol-incompatible legacy
        # GenericLeafAgent never adopts a session key, so without this gate
        # every modal open hangs 5s with "Timed out waiting for spoke
        # response". Surface the same actionable reinstall hint as load-role.
        _ok, reason = hub.spoke_can_accept_commands(spoke_id)
        if reason == hub._CMD_UNAUTHENTICATED:
            raise HTTPException(
                status_code=503,
                detail=(
                    f"Agent {spoke_id} is connected but not authenticated — it has "
                    f"not adopted a session key, so it cannot accept commands. "
                    f"This is a legacy/incompatible agent: reinstall it via "
                    f"install_menu.sh (agent/install_agent.sh), approve the base "
                    f"generic node, then retry."
                ),
            )
        # Read the command name and its data; a command is required.
        try:
            data = await request.json()
            command = data.get("command")
            payload = data.get("data", {})
            if not command:
                raise HTTPException(status_code=400, detail="command is required")
            if command.upper() == "LOAD_ROLE" and isinstance(payload, dict):
                _guard_legacy_dpa(payload.get("role"), payload.get("config"))
            if command.upper() in ("CONSOLE_SET_DPA", "CONSOLE_SET_DPA_PORT"):
                raise HTTPException(status_code=400, detail="Use Console DPA settings to configure DPA")
            # Long-running agent ops (curl+install/manage.py) blow past the 5s
            # default request_response timeout — give them the 120s window used by
            # load-role. NETBOX_RESET_ADMIN_PASSWORD fetches install.sh + runs a
            # Django shell on the deployed NetBox.
            _LONG_OPS = {"NETBOX_RESET_ADMIN_PASSWORD"}
            # Long operations get 180 s; everything else uses the default timeout.
            if command in _LONG_OPS:
                result = await hub.request_response(spoke_id, command, payload, timeout=180.0)
            else:
                result = await hub.request_response(spoke_id, command, payload)
            # Unwrap; an unloaded/uninstalled syslog archive is disconnected.
            reply = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
            if command in ("UNLOAD_ROLE", "UNINSTALL_ROLE") and isinstance(payload, dict):
                await syslog_archive.on_role_removed(hub, spoke_id, payload.get("role"), reply)
            return reply
        # Our own HTTP errors pass through; anything else is logged and returned as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("send_agent_command failed")
            raise HTTPException(status_code=500, detail=str(e))

    # Load role(s) on a generic agent (admin namespace).
    @app.post("/api/agent/{spoke_id}/load-role")
    async def load_agent_role(spoke_id: str, request: Request):
        """
        Morph a generic agent into a specific role (dns, dhcp, …).
        The agent installs required packages, loads the role, and re-registers
        its module_type so hub APIs can route to it.
        """
        # Check the agent is connected and authenticated, then run the shared load logic.
        hub = app.state.hub
        _agent_role_preflight(hub, spoke_id)
        try:
            data = await request.json()
            return await _load_roles_impl(hub, spoke_id, data)
        # Our own HTTP errors pass through; anything else is logged and returned as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("load_agent_role failed")
            raise HTTPException(status_code=500, detail=str(e))

    # ─── Tenant-scoped role management (a tenant-admin's OWN spokes) ───────────
    # A tenant-admin can't reach /api/agent/* (admin-only: arbitrary remote code
    # on agents). These three routes expose ONLY role load/unload/list, gated by
    # can_bind_spoke (Global Admin → any spoke; tenant-admin → strictly a spoke
    # bound to one of their OWN tenants, never shared/other-tenant), so a tenant
    # admin can morph roles on the nodes they own without the arbitrary-command
    # surface. The /tenant/ prefix is already tenant-admin-gated by the api.py
    # middleware; this adds the per-spoke ownership check.
    def _tenant_role_guard(request, spoke_id):
        """Raise 403 unless the caller may manage roles on ``spoke_id`` (own tenant or admin)."""
        sess = ctx._session_user(request)
        if not can_bind_spoke(hub, sess, hub._primary_key(spoke_id)):
            raise HTTPException(
                status_code=403,
                detail="You can only manage roles on a spoke assigned to your tenant.")

    # Tenant-scoped role load.
    @app.post("/tenant/agent/{spoke_id}/load-role")
    async def tenant_load_agent_role(spoke_id: str, request: Request):
        """Load one or more roles on a spoke the caller owns (tenant-scoped twin
        of ``/api/agent/{spoke_id}/load-role``)."""
        # Ownership check, connection check, then the shared load logic.
        hub = app.state.hub
        _tenant_role_guard(request, spoke_id)
        _agent_role_preflight(hub, spoke_id)
        try:
            data = await request.json()
            return await _load_roles_impl(hub, spoke_id, data)
        # Our own HTTP errors pass through; anything else is logged and returned as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("tenant_load_agent_role failed")
            raise HTTPException(status_code=500, detail=str(e))

    # Tenant-scoped role unload.
    @app.post("/tenant/agent/{spoke_id}/unload-role")
    async def tenant_unload_agent_role(spoke_id: str, request: Request):
        """Unload a single role from a spoke the caller owns. Only UNLOAD_ROLE is
        relayed (no arbitrary-command surface)."""
        # Ownership check and connection check.
        hub = app.state.hub
        _tenant_role_guard(request, spoke_id)
        _agent_role_preflight(hub, spoke_id)
        # Read the role name (required) and relay UNLOAD_ROLE with a 60 s timeout.
        try:
            data = await request.json()
            role = data.get("role")
            if not role:
                raise HTTPException(status_code=400, detail="role is required")
            result = await hub.request_response(spoke_id, "UNLOAD_ROLE",
                                                {"role": role}, timeout=60.0)
            # Unwrap; an unloaded syslog archive is disconnected from the collectors.
            reply = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
            await syslog_archive.on_role_removed(hub, spoke_id, role, reply)
            return reply
        # Our own HTTP errors pass through; anything else is logged and returned as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("tenant_unload_agent_role failed")
            raise HTTPException(status_code=500, detail=str(e))

    # Tenant-scoped role uninstall (purge).
    @app.post("/tenant/agent/{spoke_id}/uninstall-role")
    async def tenant_uninstall_agent_role(spoke_id: str, request: Request):
        """Uninstall a deploy role from a spoke the caller owns.

        Unlike unload-role (which only stops and disables the units, leaving the
        node reporting the role as "installed (stopped)"), this purges the
        packages, LM-authored sidecar units and config/state trees. Only
        UNINSTALL_ROLE is relayed (no arbitrary-command surface). The purge can
        take a while — packages plus an apt lock wait — so the timeout is
        generous compared with unload's."""
        # Ownership check and connection check.
        hub = app.state.hub
        _tenant_role_guard(request, spoke_id)
        _agent_role_preflight(hub, spoke_id)
        # Read the role name (required) and relay UNINSTALL_ROLE (21-minute timeout for purges).
        try:
            data = await request.json()
            role = data.get("role")
            if not role:
                raise HTTPException(status_code=400, detail="role is required")
            result = await hub.request_response(spoke_id, "UNINSTALL_ROLE",
                                                {"role": role}, timeout=1260.0)
            # Unwrap; an uninstalled syslog archive is disconnected from the collectors.
            reply = result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
            await syslog_archive.on_role_removed(hub, spoke_id, role, reply)
            return reply
        # Our own HTTP errors pass through; anything else is logged and returned as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("tenant_uninstall_agent_role failed")
            raise HTTPException(status_code=500, detail=str(e))

    # Tenant-scoped list of loaded roles.
    @app.get("/tenant/agent/{spoke_id}/roles")
    async def tenant_list_agent_roles(spoke_id: str, request: Request):
        """List the roles currently loaded on a spoke the caller owns (relays
        GET_AVAILABLE_ROLES). Returns the agent's payload ({available, active})."""
        # Ownership check and connection check.
        hub = app.state.hub
        _tenant_role_guard(request, spoke_id)
        _agent_role_preflight(hub, spoke_id)
        # Relay GET_AVAILABLE_ROLES and return the unwrapped reply.
        try:
            result = await hub.request_response(spoke_id, "GET_AVAILABLE_ROLES", {})
            return result.get("payload", {}).get("data", result) if isinstance(result, dict) else result
        # Our own HTTP errors pass through; anything else is logged and returned as a 500.
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("tenant_list_agent_roles failed")
            raise HTTPException(status_code=500, detail=str(e))

    # ─── DNS API ──────────────────────────────────────────────────────────────
