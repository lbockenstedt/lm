"""Generic agent spoke for lm.

Loads role spokes (in-repo or from role repos), runs deploy roles (install,
unload, uninstall, self-heal of their services), installs certificates for
NetBox, LDAP and Zabbix web hosts, and manages NetBox SSO settings. Also holds
the helpers for apt lock waits, deploy-role detection and service worker
restarts used by the agent.
"""
# asyncio, importlib, network, JSON, logging, OS, shell-quoting, file and process modules.
import asyncio
import importlib.util
import ipaddress
import json
import logging
import os
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import types
import tempfile
import time
# Path for files; typing helpers.
from pathlib import Path
from typing import Dict, Any, Optional

# Root nginx cert-install helper dropped by netbox/install.sh --infra-only. Its
# presence marks this host as the NetBox web server (see the INSTALL_CERT handler
# + AgentControlPlane._extra_auth_fields).
_NETBOX_INSTALL_CERT_HELPER = "/usr/local/bin/lm-netbox-install-cert"

# Root LDAPS cert-install helper dropped by ldap/install_ldap.sh --infra-only.
# Its presence marks this host as the LDAP (ldaps) server (see the INSTALL_CERT
# handler + AgentControlPlane._extra_auth_fields advertising "ldap_server").
_LDAP_INSTALL_CERT_HELPER = "/usr/local/bin/lm-ldap-install-cert"

# Zabbix web frontend (zabbix-server deploy role): nginx vhost written by
# zabbix/install_zabbix_server.sh. Server binary + vhost present marks this host
# as the Monitoring web UI cert target (AgentControlPlane._extra_auth_fields
# advertises "zabbix_server"). The agent is root, so the cert is swapped
# in-process — no helper script.
_ZABBIX_SERVER_BIN = "/usr/sbin/zabbix_server"
_ZABBIX_NGINX_CONF = "/etc/zabbix/nginx.conf"
_ZABBIX_WEB_CERT = "/etc/zabbix/tls/web.crt"
_ZABBIX_WEB_KEY = "/etc/zabbix/tls/web.key"


def is_zabbix_web_host() -> bool:
    """Return True if this host runs the Zabbix server with its nginx web config."""
    return os.path.exists(_ZABBIX_SERVER_BIN) and os.path.exists(_ZABBIX_NGINX_CONF)


def _zabbix_nginx_cert_paths(conf_text: str):
    """(cert, key) paths from the Zabbix nginx vhost, or (None, None) when the
    vhost doesn't terminate TLS."""
    # Find the ssl_certificate and ssl_certificate_key lines.
    import re as _re
    crt = _re.search(r"^\s*ssl_certificate\s+([^;\s]+)\s*;", conf_text, _re.M)
    key = _re.search(r"^\s*ssl_certificate_key\s+([^;\s]+)\s*;", conf_text, _re.M)
    return (crt.group(1) if crt else None, key.group(1) if key else None)

# NetBox app layout on a netbox-server host (deployed by netbox/install.sh
# --infra-only). Used by the NETBOX_APPLY_SSO handler to apply Entra SSO live
# (the agent runs as root here) without a full installer re-run.
# NetBox install paths, SSO files and config markers.
_NETBOX_APP_DIR = "/opt/netbox-app"
_NETBOX_CONFIG_PY = "/opt/netbox-app/netbox/netbox/configuration.py"
_NETBOX_SSO_PIPELINE = "/opt/netbox-app/netbox/lm_sso_pipeline.py"
_NETBOX_VENV_PIP = "/opt/netbox-app/venv/bin/pip"
# Agent-owned SSO backend + group-sync step, copied verbatim from
# agent/src/netbox_sso_backend.py so NetBox can log in with the hub's Entra
# certificate (private_key_jwt) — independent of the installer's pipeline version.
_NETBOX_SSO_BACKEND = "/opt/netbox-app/netbox/lm_sso_backend.py"
_NETBOX_SSO_BACKEND_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                       "netbox_sso_backend.py")
# The hub's Entra client cert + key, placed for the NetBox service user only.
_NETBOX_SSO_CERT_DIR = "/etc/netbox-lm-sso"
_NETBOX_SSO_LOGIN_LABEL = "Sign in with Microsoft"
# Sentinel delimiters — MUST match netbox/install.sh's LMSSOCFG helper so a later
# install.sh --netbox-sso-* re-run sees the block as its own and replaces in place.
_NB_SSO_BEGIN = "# --- BEGIN LM SSO (Entra ID / OIDC) managed by install.sh --netbox-sso-* ---"
_NB_SSO_END = "# --- END LM SSO ---"

# ── apt lock contention ───────────────────────────────────────────────────────
# By default apt takes /var/lib/dpkg/lock-frontend or dies instantly with
# rc=100 ("Could not get lock ... It is held by process N"). On a managed node
# there are several legitimate apt users — role deploys (install_dns.sh,
# install_dhcp.sh, ...), LM's own OS-update feature (core/src/os_update.py runs
# apt-get dist-upgrade), and the distro's unattended-upgrades timer — so a
# deploy that merely lands while another apt is mid-run FAILS, and the operator
# sees a package error for what is only a scheduling collision.
#
# DPkg::Lock::Timeout (apt >= 1.9.11, i.e. Debian 11 / Ubuntu 20.04 and newer)
# makes apt WAIT for the lock instead. Unknown -o keys are ignored by older
# apt, so setting it is safe on anything we might be running on.
_APT_LOCK_TIMEOUT_S = 600
# Written node-wide so EVERY apt invocation inherits the wait — the module
# install scripts and os_update shell out on their own and are not all reachable
# from here, and future ones would otherwise have to remember the flag.
_APT_CONF_DROPIN = "/etc/apt/apt.conf.d/99lm-lock-timeout"
_APT_LOCK_FLAGS = ["-o", f"DPkg::Lock::Timeout={_APT_LOCK_TIMEOUT_S}"]
# Must exceed the lock wait, or we would kill apt for doing exactly what we
# just asked it to do: wait. Lock wait + a slow mirror's install time.
_APT_INSTALL_TIMEOUT_S = _APT_LOCK_TIMEOUT_S + 600


def ensure_apt_lock_timeout(path: str = _APT_CONF_DROPIN,
                            timeout_s: int = _APT_LOCK_TIMEOUT_S) -> bool:
    """Drop a node-wide apt config making apt wait for the dpkg lock.

    Best-effort and idempotent. Applied at agent startup rather than only at
    install time so nodes provisioned before this existed self-heal as soon as
    the agent restarts, which it does on every SPOKE_UPDATE.
    """
    # The wanted drop-in content.
    desired = (
        "// Managed by LM GenericAgent — do not edit.\n"
        "// Wait for the dpkg/apt lock instead of failing with rc=100 when a\n"
        "// role deploy collides with unattended-upgrades or an LM OS update.\n"
        f'DPkg::Lock::Timeout "{timeout_s}";\n'
    )
    # Already in place: done.
    try:
        p = Path(path)
        if p.read_text() == desired:
            return True
    except (OSError, UnicodeDecodeError):
        pass
    # Write it if the apt config folder exists.
    try:
        p = Path(path)
        if not p.parent.is_dir():
            # Not a Debian-family host (no apt at all) — nothing to configure.
            return False
        p.write_text(desired)
        logger.info("Configured apt to wait up to %ss for the dpkg lock (%s).",
                    timeout_s, path)
        return True
    except PermissionError:
        # The agent normally runs as root; if it does not, the explicit -o
        # flags on the calls below still cover the deploys we run ourselves.
        logger.warning("Cannot write %s (not root); apt lock waits will only "
                       "apply to package installs this agent runs directly.", path)
        return False
    except OSError as exc:
        logger.warning("Could not configure the apt lock timeout at %s: %s", path, exc)
        return False

# Spoke base class, from whichever layout is installed.
try:
    from base_spoke import BaseSpoke
except ImportError:
    from core.src.base_spoke import BaseSpoke

# Module logger.
logger = logging.getLogger("GenericAgent")


def _is_base_spoke(obj) -> bool:
    """Robust ``isinstance(obj, BaseSpoke)`` that survives base_spoke's
    dual-import identity split.

    The agent imports ``base_spoke`` (this module) while a role repo (e.g. cs's
    cs_spoke.py) imports ``core.src.base_spoke`` — SAME source file, but Python
    keys modules by name, so the two ``BaseSpoke`` classes are DISTINCT objects
    and a plain ``isinstance`` against one returns False for a spoke built
    against the other. That false-negative wrongly wraps a genuine BaseSpoke
    subclass (cs's CSSpoke) in ``_RoleAdapter``; RoleConnection then wires
    ``control_plane`` onto the ADAPTER, leaving the inner spoke's
    ``control_plane`` None — so its SPOKE_RELAY handler can never
    ``approve_pending_agent`` (hosted agents flap in "pending" forever). Match
    by isinstance first, then fall back to a name check across the MRO."""
    # Real isinstance first, then match by class name.
    if isinstance(obj, BaseSpoke):
        return True
    return any(getattr(c, "__name__", "") == "BaseSpoke" for c in type(obj).__mro__)

# Set by control_plane.py right after its RoleConnection class is defined (both
# modules are fully loaded by then; see the assignment there for why). LOAD_ROLE
# reads this instead of doing `from control_plane import RoleConnection` at call
# time — that bare import is NOT safe once ANY role has been loaded:
# _load_role_class() below inserts the role's own src/ dir at sys.path[0] so its
# flat imports resolve (e.g. cppm's `from queries import ...`), and nearly every
# role repo also ships its own control_plane.py (its standalone spoke's own
# entrypoint), which then shadows the agent's control_plane module for any
# later bare `import control_plane` — surfacing as "cannot import name
# 'RoleConnection' from 'control_plane' (/opt/lm/<role>/src/control_plane.py)".
RoleConnection = None

# Each entry: (rel_path, cls_name, module_type, repo_url_or_None)
#   rel_path   — spoke file under the lm-root (e.g. dns/src/dns_spoke.py);
#                the first path segment is also the clone target dir name.
#   repo_url   — None for roles that ship inside the lm repo (dns, dhcp, henet);
#                otherwise the GitHub URL the agent shallow-clones on LOAD_ROLE
#                when the spoke code isn't already present on the node.
_ROLE_MAP = {
    "llm": ("agent/src/llm_spoke.py", "LlmSpoke", "llm", None),
    "dns":        ("dns/src/dns_spoke.py",          "DNSSpoke",  "dns",        None),
    "henet":      ("henet/src/henet_spoke.py",      "HENetSpoke", "henet",     None),
    "dhcp":       ("dhcp/src/dhcp_spoke.py",        "DHCPSpoke", "dhcp",       None),
    "network":    ("nw/src/nw_spoke.py",            "NwSpoke",   "nw",         "https://github.com/lbockenstedt/nw.git"),
    "netbox":     ("netbox/src/netbox_spoke.py",    "NetboxSpoke", "ipam",     "https://github.com/lbockenstedt/netbox.git"),
    "opnsense":   ("opnsense/src/opn_spoke.py",     "OpnSpoke",  "firewall",   "https://github.com/lbockenstedt/opnsense.git"),
    "ldap":       ("ldap/src/ldap_spoke.py",        "LdapSpoke", "directory",  "https://github.com/lbockenstedt/ldap.git"),
    "simulation": ("cs/lm-spoke/src/cs_spoke.py",   "CSSpoke",   "simulation", "https://github.com/lbockenstedt/cs.git"),
    "cppm":       ("cppm/src/spoke.py",             "CPPMSpoke", "nac",        "https://github.com/lbockenstedt/cppm.git"),
    "proxmox":    ("pxmx/src/proxmox_spoke.py",     "ProxmoxSpoke", "hypervisor", "https://github.com/lbockenstedt/pxmx.git"),
    "le":         ("le/src/le_spoke.py",            "LESpoke",   "certificates", "https://github.com/lbockenstedt/le.git"),
    "console":    ("console/src/console_spoke.py",  "ConsoleSpoke", "console",   None),
    "statuspage": ("statuspage/src/statuspage_spoke.py", "StatusPageSpoke", "statuspage", None),
    "proxy":      ("proxy/src/proxy_spoke.py",      "ProxySpoke", "proxy",       None),
    "truenas":    ("truenas/src/truenas_spoke.py",  "TruenasSpoke", "storage",   "https://github.com/lbockenstedt/truenas.git"),
    "zabbix":     ("zabbix/src/zabbix_spoke.py",    "ZabbixSpoke",  "monitoring", "https://github.com/lbockenstedt/zabbix.git"),
    "syslog":     ("syslog/src/syslog_spoke.py",    "SyslogSpoke",  "logging",    "https://github.com/lbockenstedt/syslog.git"),
}

# Logger-name prefixes each role emits under. Used by the multi-role agent's
# log-relay scoping (see _SpokeLogRelayHandler in core/src/messaging/
# control_plane.py) so a shared/generic agent hosting several role sub-spokes
# relays each role's lines ONLY under that role's spoke_id — without this, every
# role sub-spoke + the base agent each relay the whole root stream under their
# own id, so CPPM logs land in the OPNSense bucket and vice versa.
#
# A record is relayed by a role's RoleConnection iff its logger name matches
# one of that role's prefixes (stem-style: ``name == p or name.startswith(p)``).
# The base agent's handler EXCLUDES the union of all these prefixes, so its
# bucket holds agent/process/non-role lines instead of duplicating every role.
#
# Roles whose modules share a clean stem (CPPM*, Opn*, Ldap*, Netbox*, Nw*,
# DHCP*+Kea, DNS*+Unbound, LE*+le.) need just that stem; roles with ad-hoc
# helper-module names list each stem. Shared logger names that live in BOTH
# lm/core AND a role repo — HubDiscovery, DepGuard, UpdateRecovery (core +
# pxmx) — are intentionally NOT listed: they're one global logger used by both
# shared infra and the role, so they can't be attributed by name and fall
# through to the base agent bucket (correct: they're process-infra logs).
# Third-party libs (httpx, httpcore, …) are likewise unlisted → base bucket.
# Adding a new top-level logger to a role repo: if it doesn't share one of the
# stems below, add it here or its lines fall to the base agent bucket (a
# discoverable mis-route, never cross-contamination between sibling roles).
_ROLE_LOG_PREFIXES: Dict[str, tuple] = {
    "dns":        ("DNS", "Unbound"),
    "henet":      ("HENet",),
    "llm":        ("LLM",),
    "dhcp":       ("DHCP", "Kea"),
    "network":    ("Nw",),
    "netbox":     ("Netbox",),
    "opnsense":   ("Opn",),
    "ldap":       ("Ldap",),
    "simulation": ("CS", "CentralPoller", "ClientRegistry", "client_sim_dashboard",
                   "ProxmoxDeploy", "SimulationEngine", "TokenStore", "LocalStore"),
    "cppm":       ("CPPM",),
    "proxmox":    ("Proxmox", "Pxmx"),
    "le":         ("LE", "le."),
    "console":    ("Console",),
    "statuspage": ("StatusPageSpoke",),
    "proxy":      ("ProxySpoke",),
    "truenas":    ("Truenas",),
    "zabbix":     ("Zabbix",),
    "syslog":     ("Syslog",),
}

# Deploy roles: instead of morphing the agent into a service, these run an
# install script that deploys an external service as its own systemd unit.
# The deployed service connects to the Hub independently (under its own
# spoke_id), so the generic agent keeps module_type "agent" and stays online.
# Each entry: {"cmd": [...], "module_type": <agent's type after deploy>}
def _infra_install_cmd(installer_url: str) -> list:
    """Background curl-fetch + run of a role installer's ``--infra-only`` mode
    (the same shape the netbox-server deploy role uses inline). Kept as a helper
    so a new deploy role is one line + a URL. ``_build_deploy_cmd`` appends the
    per-load flags after ``--infra-only``."""
    # Fetch the installer and run it with --infra-only.
    fetch = "exec </dev/null; curl -sSL " + shlex.quote(installer_url) + " "
    return ["bash", "-c", fetch + "| bash -s -- --infra-only"]


# Installer URLs for LDAP, Zabbix and in-repo DNS/DHCP roles.
_LDAP_INSTALLER_URL = "https://raw.githubusercontent.com/lbockenstedt/ldap/main/install_ldap.sh"
# dns/dhcp installers live IN the lm repo (in-repo modules), so their deploy-role
# installer URL is the lm raw path (not a sibling repo like netbox/ldap).
_ZBX_SERVER_INSTALLER_URL = "https://raw.githubusercontent.com/lbockenstedt/zabbix/main/install_zabbix_server.sh"
_ZBX_PROXY_INSTALLER_URL = "https://raw.githubusercontent.com/lbockenstedt/zabbix/main/install_zbxproxy.sh"
_ZBX_AGENT_INSTALLER_URL = "https://raw.githubusercontent.com/lbockenstedt/zabbix/main/install_zbxagent.sh"
_DNS_INSTALLER_URL = "https://raw.githubusercontent.com/lbockenstedt/lm/main/dns/install_dns.sh"
_DHCP_INSTALLER_URL = "https://raw.githubusercontent.com/lbockenstedt/lm/main/dhcp/install_dhcp.sh"
_SYSLOG_COLLECTOR_INSTALLER_URL = "https://raw.githubusercontent.com/lbockenstedt/syslog/main/install_syslog_collector.sh"
_SYSLOG_GRAYLOG_INSTALLER_URL = "https://raw.githubusercontent.com/lbockenstedt/syslog/main/install_syslog_graylog.sh"

# Deploy roles: install command and module type per role.
_DEPLOY_ROLES: Dict[str, Dict[str, Any]] = {
    "ab": {
        "cmd": ["bash", "-c",
                "exec </dev/null; curl -sSL "
                "https://raw.githubusercontent.com/lbockenstedt/ab/main/install.sh "
                "| bash"],
        "module_type": "agent",
    },
    # NetBox SERVER: deploy the NetBox application (PostgreSQL/Redis/gunicorn/
    # nginx + WebUI on :80) via the netbox installer's --infra-only mode, which
    # stands up the app but NOT an lm-netbox spoke unit. The IPAM module that
    # talks to this server is the SEPARATE "netbox" role (module_type "ipam")
    # in _ROLE_MAP — load that too and point its connection settings at this
    # server. Split so the heavy app deploy and the lightweight API spoke are
    # independent (server on one node, IPAM spoke here or elsewhere).
    "netbox-server": {
        "cmd": ["bash", "-c",
                "exec </dev/null; curl -sSL "
                "https://raw.githubusercontent.com/lbockenstedt/netbox/main/install.sh "
                "| bash -s -- --infra-only"],
        "module_type": "agent",
    },
    # LDAP SERVER: deploy OpenLDAP (slapd + ldaps + optional 2-node delta-syncrepl
    # mirror + the lm-ldap-install-cert helper) via the ldap installer's
    # --infra-only mode. Stands up the server but NOT an lm-ldap spoke unit — the
    # directory MODULE that talks to it is the SEPARATE "ldap" role (module_type
    # "directory") in _ROLE_MAP. Per-load config (base-dn/admin-dn/admin-pw/
    # server-id/peer/server-url + hub-injected entra creds) is appended as
    # installer flags by _build_deploy_cmd/_ldap_server_install_args. Mirrors
    # netbox-server.
    "ldap-server": {
        "cmd": _infra_install_cmd(_LDAP_INSTALLER_URL),
        "module_type": "agent",
    },
    # DNS SERVER: deploy Unbound (server + remote-control + conf.d include) via the
    # dns installer's --infra-only mode — stands up the server but NOT an lm-dns
    # spoke unit. The DNS MODULE that manages it is the SEPARATE "dns" role
    # (module_type "dns") in _ROLE_MAP; load that too. Mirrors netbox-server/
    # ldap-server so the server deploy and the management spoke are independent.
    "dns-server": {
        "cmd": _infra_install_cmd(_DNS_INSTALLER_URL),
        "module_type": "agent",
    },
    # DHCP SERVER: deploy Kea (kea-dhcp4-server + kea-ctrl-agent on :8001) via the
    # dhcp installer's --infra-only mode — server only, NOT an lm-dhcp spoke unit.
    # The DHCP MODULE that manages it is the SEPARATE "dhcp" role (module_type
    # "dhcp") in _ROLE_MAP. Mirrors netbox-server/ldap-server.
    "dhcp-server": {
        "cmd": _infra_install_cmd(_DHCP_INSTALLER_URL),
        "module_type": "agent",
    },
    # ZABBIX SERVER / PROXY: deploy the Zabbix 7.0 server+frontend, or a tenant's
    # active proxy, via the zabbix repo installers. The management spoke is the
    # separate "zabbix" role in _ROLE_MAP. Config -> flags in _zabbix_install_args.
    "zabbix-server": {
        "cmd": _infra_install_cmd(_ZBX_SERVER_INSTALLER_URL),
        "module_type": "agent",
    },
    "zbxproxy": {
        "cmd": _infra_install_cmd(_ZBX_PROXY_INSTALLER_URL),
        "module_type": "agent",
    },
    # Active zabbix-agent2 that reports to the tenant's local proxy (the hub
    # resolves the proxy address/name at load time).
    "zbxagent": {
        "cmd": _infra_install_cmd(_ZBX_AGENT_INSTALLER_URL),
        "module_type": "agent",
    },
    # SYSLOG: the tenant's rsyslog collector (the "syslog" spoke role is loaded
    # on top of it by the hub) and the optional Graylog long-term archive.
    # Config -> flags in _syslog_install_args.
    "syslog-collector": {
        "cmd": _infra_install_cmd(_SYSLOG_COLLECTOR_INSTALLER_URL),
        "module_type": "agent",
    },
    "syslog-graylog": {
        "cmd": _infra_install_cmd(_SYSLOG_GRAYLOG_INSTALLER_URL),
        "module_type": "agent",
    },
}

# Command flags whose values are secrets.
_SECRET_FLAGS = ("--db-pass", "--admin-password", "--reader-password", "--tls-key", "--password")


def _redact_cmd(cmd: list) -> str:
    """Command line for logs with secret flag values masked."""
    # Mask the value after each secret flag.
    out = []
    for part in cmd:
        toks = shlex.split(part) if isinstance(part, str) and "--" in part else None
        if toks:
            masked = [("***" if i and toks[i - 1] in _SECRET_FLAGS else t) for i, t in enumerate(toks)]
            part = " ".join(shlex.quote(t) for t in masked)
        out.append(str(part))
    return " ".join(out)


def _deploy_host_facts() -> str:
    """OS / arch / disk facts that commonly explain an installer failure."""
    # Distro ID and version from os-release.
    facts = {}
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            k, _, v = line.partition("=")
            if k in ("ID", "ID_LIKE", "VERSION_ID"):
                facts[k] = v.strip('"')
    except OSError:
        pass
    # CPU arch and free disk space.
    facts["arch"] = os.uname().machine
    try:
        facts["free_gb"] = round(shutil.disk_usage("/").free / 1e9, 1)
    except OSError:
        pass
    return json.dumps(facts)


def _tcp_check(host: str, port: int, timeout: float = 5.0) -> str:
    """Return a text line saying whether host:port accepts a TCP connection.

    Args:
        host: host name or address.
        port: TCP port.
        timeout: connect timeout in seconds.
    """
    # Try to connect.
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return f"{host}:{port} reachable"
    except OSError as e:
        return f"{host}:{port} UNREACHABLE ({e})"


def _zbxproxy_preflight(cmd: list) -> list:
    """Connectivity the proxy installer needs: the Zabbix repo and the server's trapper port."""
    # Check the Zabbix repo and GitHub.
    lines = [_tcp_check("repo.zabbix.com", 443), _tcp_check("raw.githubusercontent.com", 443)]
    # Check the --server target if the command has one.
    joined = " ".join(str(c) for c in cmd)
    toks = shlex.split(joined) if "--server" in joined else []
    if "--server" in toks:
        target = toks[toks.index("--server") + 1]
        host, _, port = target.partition(":")
        lines.append(_tcp_check(host, int(port or 10051)))
    else:
        lines.append("no --server in command (proxy config missing the Zabbix server address)")
    return lines


# Marker file per deploy role that shows it is installed.
_DEPLOY_ROLE_MARKERS = {
    "ab": "/etc/systemd/system/ab.service",
    "netbox-server": "/opt/netbox-app/venv/bin/python3",
    "ldap-server": "/usr/sbin/slapd",
    "dns-server": "/usr/sbin/unbound",
    "dhcp-server": "/usr/sbin/kea-dhcp4",
    "zabbix-server": "/usr/sbin/zabbix_server",
    "zbxproxy": "/usr/sbin/zabbix_proxy",
    # The proxy install also lays down zabbix-agent2, so key off the LM drop-in.
    "zbxagent": "/etc/zabbix/zabbix_agent2.d/lm-agent.conf",
    # rsyslog is a base package, so key off the LM include file.
    "syslog-collector": "/etc/rsyslog.d/40-lm-syslog.conf",
    "syslog-graylog": "/usr/share/graylog-server/graylog.jar",
}

# The service binary alone is ambiguous for dhcp-server: the simulation role's
# installer apt-installs kea-dhcp4-server for its own private kea-dhcp4-sim
# instance, so /usr/sbin/kea-dhcp4 exists on every sim host. Reporting that as
# an installed (and, with the distro units auto-enabled, ACTIVE) DHCP Server
# role made a "DHCP" role reappear on sim agents after every cs reinstall, and
# let DHCP discovery enroll them into a Kea HA pair. Only LM's own dhcp
# installer writes these files, so at least one must exist too.
_DEPLOY_ROLE_OWNERSHIP = {
    "dhcp-server": ("/etc/kea/kea-api-password", "/etc/lm-dhcp-worker/worker.env"),
}


def _deploy_role_installed(role_name: str) -> bool:
    """Return True if the role's marker exists and, when needed, an LM-owned file too."""
    # Need the marker file.
    marker = _DEPLOY_ROLE_MARKERS.get(role_name)
    if not marker or not os.path.exists(marker):
        return False
    # Some roles also need an LM-owned file.
    owned_by = _DEPLOY_ROLE_OWNERSHIP.get(role_name)
    if owned_by:
        return any(os.path.exists(path) for path in owned_by)
    return True


def _installed_deploy_roles() -> list:
    """Return the deploy roles installed on this host."""
    return [role for role in _DEPLOY_ROLE_MARKERS if _deploy_role_installed(role)]


def _deploy_role_foreign(role_name: str) -> bool:
    """The role's software is present but NOT LM-owned (e.g. the Kea a client-
    simulation node needs running for its sim DHCP). Unload/uninstall of the
    LM role must leave such software untouched."""
    # Marker present but not owned by LM.
    marker = _DEPLOY_ROLE_MARKERS.get(role_name)
    return bool(marker and os.path.exists(marker)
                and role_name in _DEPLOY_ROLE_OWNERSHIP
                and not _deploy_role_installed(role_name))


def _foreign_deploy_role_reply(role_name: str, action: str) -> dict:
    """Return a SUCCESS reply saying the role's software is not LM-managed and was left alone.

    Args:
        role_name: deploy role name.
        action: what was asked, for the message.
    """
    return {
        "status": "SUCCESS",
        "role": role_name,
        "deploy": True,
        "message": (f"Role '{role_name}' {action} — the software on this host is "
                    f"not LM-managed (e.g. client-simulation Kea) and was left running"),
    }

# Primary systemd units per deploy role.
_DEPLOY_ROLE_UNITS = {
    "dns-server": ("unbound",),
    "dhcp-server": ("kea-dhcp4-server", "kea-ctrl-agent"),
    "zabbix-server": ("zabbix-server",),
    "zbxproxy": ("zabbix-proxy",),
    "zbxagent": ("zabbix-agent2",),
    "syslog-collector": ("rsyslog",),
    "syslog-graylog": ("graylog-server", "opensearch", "mongod"),
    "ab": ("ab", "ab-watchdog"),
}

# Units a cluster deploy ALSO leaves behind. They are stopped on unload but are
# deliberately NOT part of _DEPLOY_ROLE_UNITS: a single-host node never has them,
# and requiring them for the "is this role active" probe would report every
# non-clustered dns/dhcp server as inactive. Without stopping these, unloading a
# server role left the cluster worker (and the Kea HA control agent) running and
# still talking to a coordinator that no longer manages this node.
_DEPLOY_ROLE_EXTRA_UNITS = {
    "dns-server": ("lm-dns-worker",),
    "dhcp-server": ("lm-dhcp-worker", "kea-ha-agent"),
}
# Sidecars that are no longer used. The self-heal turns these OFF instead of on.
# kea-ha-agent: Kea 2.4+ serves HA peer traffic from kea-dhcp4's own listener
# on the same port, and the agent (kea-ctrl-agent as root) is blocked by
# AppArmor, so re-enabling it only crash-looped.
_RETIRED_SIDECARS = ("kea-ha-agent",)

# UNINSTALL_ROLE recipes — the true inverse of a deploy role's install.
#
# UNLOAD_ROLE deliberately only stops+disables the units ("stop managing this",
# not "uninstall"), which leaves the node reporting the role as
# "installed (stopped)" forever: the installed/active badge is driven by
# _DEPLOY_ROLE_MARKERS, i.e. the SERVICE BINARY still being on disk. There was
# no way to get a node back to a clean state short of rebuilding it, so a
# decommissioned DHCP/DNS server kept advertising a role it no longer ran.
#
# ``packages`` are apt-purged (config files included), ``unit_files`` are the
# LM-authored sidecar units that no package owns and so must be deleted by
# hand, and ``paths`` are the config/state/runtime trees left behind by the
# installer that dpkg does not track. Only roles listed here can be
# uninstalled; anything else is refused rather than guessed at.
_SYSTEMD_UNIT_DIR = "/etc/systemd/system"
# Packages, unit files and paths removed by an uninstall.
_DEPLOY_ROLE_PURGE = {
    "dns-server": {
        "packages": ("unbound", "unbound-anchor"),
        "unit_files": ("lm-dns-worker.service",),
        "paths": ("/etc/unbound", "/var/lib/unbound", "/etc/lm-dns-worker"),
    },
    "dhcp-server": {
        "packages": ("kea-dhcp4-server", "kea-ctrl-agent", "kea-common"),
        "unit_files": ("lm-dhcp-worker.service", "kea-ha-agent.service"),
        "paths": ("/etc/kea", "/var/lib/kea", "/run/kea",
                  "/etc/lm-dhcp-worker", "/var/log/kea"),
    },
    # The monitoring database is deliberately left in place on server uninstall.
    "zabbix-server": {
        "packages": ("zabbix-server-pgsql", "zabbix-frontend-php", "zabbix-nginx-conf"),
        "unit_files": (),
        "paths": ("/etc/zabbix/web", "/etc/zabbix/zabbix_server.conf"),
    },
    "zbxproxy": {
        "packages": ("zabbix-proxy-sqlite3",),
        "unit_files": (),
        "paths": ("/etc/zabbix/zabbix_proxy.conf", "/var/lib/zabbix/zabbix_proxy.db",
                  "/etc/systemd/system/zabbix-proxy.service.d/lm-ramdb.conf",
                  "/run/zabbix-db"),
    },
    "zbxagent": {
        "packages": ("zabbix-agent2",),
        "unit_files": (),
        "paths": ("/etc/zabbix/zabbix_agent2.d/lm-agent.conf",),
    },
    # rsyslog is a base package and is never purged; only LM's config and the
    # local 24 h store go. The rendered drop/archive includes live in /etc/lm-syslog.
    "syslog-collector": {
        "packages": (),
        "unit_files": (),
        "paths": ("/etc/rsyslog.d/40-lm-syslog.conf", "/etc/rsyslog.d/30-lm-syslog-drop.conf",
                  "/etc/rsyslog.d/50-lm-syslog-archive.conf", "/etc/lm-syslog",
                  "/var/lib/lm/syslog"),
    },
    # The archive data (/var/lib/opensearch, mongo) is deliberately left in place.
    "syslog-graylog": {
        "packages": ("graylog-server",),
        "unit_files": (),
        "paths": ("/etc/graylog", "/etc/lm-syslog"),
    },
    "ab": {
        "packages": (),
        "unit_files": ("ab.service", "ab-watchdog.service"),
        "paths": (
            "/opt/ab",
            "/etc/ab",
            "/var/log/ab.log",
            "/etc/logrotate.d/ab",
            "/etc/sudoers.d/ab",
            "/usr/local/bin/ab-self-restart",
            "/usr/local/bin/ab-sandbox",
            "/usr/local/bin/ab-ollama-setup",
            "/usr/local/bin/ab-claude-install",
        ),
    },
}


def _configured_service_workers() -> list:
    """Non-secret identity for configured DNS/DHCP worker sidecars."""
    # Read member id and coordinator from each worker's env file.
    out = []
    for role, path, prefix in (
        ("dns-server", "/etc/lm-dns-worker/worker.env", "LM_DNS"),
        ("dhcp-server", "/etc/lm-dhcp-worker/worker.env", "LM_DHCP"),
    ):
        if not os.path.exists(path):
            continue
        values = {}
        try:
            for line in Path(path).read_text(encoding="utf-8").splitlines():
                key, sep, value = line.partition("=")
                if sep and key in (f"{prefix}_MEMBER_ID",
                                   f"{prefix}_COORDINATOR"):
                    values[key] = value.strip()
        except OSError:
            pass
        out.append({
            "role": role,
            "member_id": values.get(f"{prefix}_MEMBER_ID", ""),
            "coordinator": values.get(f"{prefix}_COORDINATOR", ""),
        })
    return out


def _local_service_addresses() -> list:
    """Private IPv4 addresses this agent can advertise to managed services."""
    # Collect candidate addresses.
    candidates = []
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # UDP connect selects the primary routed interface without sending.
            probe.connect(("192.0.2.1", 9))
            candidates.append(probe.getsockname()[0])
        finally:
            probe.close()
    except OSError:
        pass
    # Plus every global IPv4 address from "ip -j".
    try:
        result = subprocess.run(
            ["ip", "-j", "-4", "address", "show", "up"],
            capture_output=True, text=True, check=False, timeout=10)
        if result.returncode == 0:
            for interface in json.loads(getattr(result, "stdout", "") or "[]"):
                for info in interface.get("addr_info") or []:
                    if info.get("family") == "inet" \
                            and info.get("scope") == "global":
                        candidates.append(str(info.get("local") or ""))
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        pass

    # Keep private, non-loopback, non-link-local addresses once each.
    addresses = []
    for value in candidates:
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            continue
        if addr.version == 4 and addr.is_private and not addr.is_loopback \
                and not addr.is_link_local and value not in addresses:
            addresses.append(value)
    return addresses


# Container/virtual interfaces whose addresses never belong in a LAN DHCP
# scope. Virtual link kinds are skipped by type (``ip -d`` linkinfo); NAT
# bridges look like any bridge, so only bridge names that container and VM
# tools create are skipped (tun/tap/wg/veth links are already caught by kind
# or by not being Ethernet). A plain LAN bridge (e.g. Proxmox vmbr0) carries
# the host's own address and is kept. A skipped interface only means a missed
# reservation; the hub also refuses any address outside a NetBox DHCP scope.
_HOST_ADDRESSING_SKIP_KINDS = {"veth", "tun", "tap", "wireguard", "vxlan", "dummy",
                               "macvlan", "macvtap", "ipvlan", "ipip", "gre", "sit"}
_HOST_ADDRESSING_SKIP_IFACES = ("docker", "virbr", "br-", "cni", "podman", "cbr",
                                "lxcbr", "lxdbr", "incusbr", "weave", "kube-")


def _host_addressing() -> list:
    """IPv4 addressing mode per interface address, from ``ip -j -d -4 address``.

    Returns ``[{ip, mac, mode, interface}]``. ``mode`` is ``dhcp`` when the
    kernel marks the address ``dynamic`` (a DHCP lease with a finite
    lifetime), ``static`` for a permanent primary address and ``unknown`` for
    secondary addresses (VIPs move between hosts). Loopback, non-Ethernet and
    container interfaces are left out. Raises nothing; None when ``ip``
    fails, so the hub can tell "no addresses" from "could not read them".
    """
    # Read every up interface's IPv4 addresses as JSON.
    try:
        result = subprocess.run(
            ["ip", "-j", "-d", "-4", "address", "show", "up"],
            capture_output=True, text=True, check=False, timeout=10)
        if result.returncode != 0:
            return None
        interfaces = json.loads(getattr(result, "stdout", "") or "[]")
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return None
    out = []
    for interface in interfaces if isinstance(interfaces, list) else []:
        # Only physical-style Ethernet links with a MAC.
        name = str(interface.get("ifname") or "")
        mac = str(interface.get("address") or "").lower()
        kind = str((interface.get("linkinfo") or {}).get("info_kind") or "")
        if interface.get("link_type") != "ether" or not mac \
                or kind in _HOST_ADDRESSING_SKIP_KINDS \
                or name.startswith(_HOST_ADDRESSING_SKIP_IFACES):
            continue
        for info in interface.get("addr_info") or []:
            # Global IPv4 addresses only.
            if info.get("family") != "inet" or info.get("scope") != "global":
                continue
            ip = str(info.get("local") or "")
            if not ip:
                continue
            # dynamic = DHCP lease; secondary = unknown; else static.
            if info.get("dynamic"):
                mode = "dhcp"
            elif info.get("secondary"):
                mode = "unknown"
            else:
                mode = "static"
            out.append({"ip": ip, "mac": mac, "mode": mode, "interface": name})
    return out


def _retire_sidecar(unit: str) -> list:
    """Stop and disable a retired sidecar that is still enabled, active or
    failed. Returns the action taken (empty when it is already off)."""
    try:
        state = subprocess.run(
            ["systemctl", "show", "-p", "UnitFileState,ActiveState", "--value", unit],
            capture_output=True, text=True, check=False, timeout=10,
        ).stdout.split()
        if "enabled" not in state and "active" not in state and "failed" not in state:
            return []
        subprocess.run(["systemctl", "disable", "--now", unit],
                       capture_output=True, text=True, check=False, timeout=30)
        subprocess.run(["systemctl", "reset-failed", unit],
                       capture_output=True, text=True, check=False, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        logger.warning("self-heal: could not retire %s: %s", unit, e)
        return []
    logger.info("self-heal: disabled retired %s", unit)
    return [f"disabled retired {unit}"]


def _heal_deploy_role_sidecars(installed_roles: list) -> list:
    """Best-effort, fixed-argv repair for a role's cluster sidecar
    (``lm-dhcp-worker``/``lm-dns-worker``/``kea-ha-agent``) being disabled or
    stopped while the role's primary daemon units are fine.

    Production symptom this guards: the primary units
    (kea-dhcp4-server/kea-ctrl-agent, unbound) were enabled and running, but
    ``lm-dhcp-worker.service`` was disabled+dead on both nodes of a Kea HA
    pair — nothing was dialling the HA coordinator, so it reported "cluster
    member not connected" for both, every config apply failed at
    install-hooks, and Kea never bound its listener. That worker sidecar is a
    unit file only (no package pulls it back in), so unlike
    ``kea_manager.py``'s ``_heal_inactive_units`` (which runs INSIDE the
    worker and can restart its own daemon peers), nothing could resurrect the
    worker process itself from within — this runs from the sibling agent
    process instead, which is why it belongs here rather than in the DHCP/DNS
    worker's own self-heal.

    Only acts when the role is actually installed (its marker file exists)
    AND the primary units are present (``LoadState=loaded``) — never installs
    or enables anything that isn't already part of a deployed role. Returns
    the repair actions taken, for logging."""
    # Actions taken.
    actions = []

    def _unit_healthy(u):
        """True/False when determinable; None if the query itself failed."""
        # Enabled and active.
        try:
            enabled = subprocess.run(
                ["systemctl", "is-enabled", "--quiet", u],
                capture_output=True, check=False, timeout=10,
            ).returncode == 0
            if not enabled:
                return False
            return subprocess.run(
                ["systemctl", "is-active", "--quiet", u],
                capture_output=True, check=False, timeout=10,
            ).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return None

    # For each installed role with sidecars and healthy primary units.
    for role, extras in _DEPLOY_ROLE_EXTRA_UNITS.items():
        if role not in installed_roles:
            continue
        # Installed is not the same as deployed: UNLOAD_ROLE disables the
        # primary units AND the sidecars but leaves the marker. Only heal the
        # sidecars when every primary unit is enabled and active, so an
        # intentional unload is never undone.
        primaries = _DEPLOY_ROLE_UNITS.get(role, ())
        if not primaries or not all(_unit_healthy(p) is True for p in primaries):
            continue
        # Check each sidecar unit.
        for unit in extras:
            try:
                loaded = subprocess.run(
                    ["systemctl", "show", "-p", "LoadState", "--value", unit],
                    capture_output=True, text=True, check=False, timeout=10,
                ).stdout.strip() == "loaded"
            except (OSError, subprocess.SubprocessError):
                loaded = False
            if not loaded:
                continue  # not installed on this host — nothing to heal
            if unit in _RETIRED_SIDECARS:
                actions.extend(_retire_sidecar(unit))
                continue
            # Skip unknown state and healthy units.
            healthy = _unit_healthy(unit)
            if healthy is None:
                logger.warning("self-heal: could not query %s state; skipping", unit)
                continue
            if healthy:
                continue
            # Enable and start it.
            try:
                result = subprocess.run(
                    ["systemctl", "enable", "--now", unit],
                    capture_output=True, text=True, check=False, timeout=30,
                )
            except (OSError, subprocess.SubprocessError) as e:
                logger.warning("self-heal: enable --now %s failed: %s", unit, e)
                continue
            if result.returncode == 0:
                actions.append(f"enabled+started {unit} (was disabled/stopped)")
                logger.info("self-heal: enabled+started %s (was disabled/stopped)", unit)
            else:
                logger.warning("self-heal: enable --now %s failed: %s", unit,
                               (result.stderr or result.stdout or "").strip())
    return actions


# Python cluster-worker sidecars that run straight out of this agent's own
# /opt/lm checkout. They have no self-update: the agent's SPOKE_UPDATE pulls new
# code onto disk and restarts the AGENT, but the long-running worker keeps the
# old modules loaded. Production symptom: the coordinator (already on new code)
# sent KEAW_PACKET_TRACE and both Kea nodes answered "unsupported worker
# operation" — lm-dhcp-worker had been up for two days across several pulls.
# (kea-ha-agent is Kea's own kea-ctrl-agent, not LM code, so it is not here.)
# Python worker sidecars per role.
_PY_WORKER_SIDECARS = {
    "dhcp-server": "lm-dhcp-worker",
    "dns-server": "lm-dns-worker",
}
# Don't restart while a pull may still be writing files.
# Wait this long after a code change before restarting.
_STALE_WORKER_SETTLE_S = 10.0
# unit -> code mtime we already restarted for, so a restart that doesn't take
# (or a clock oddity) can never turn into a restart loop.
# Code version each unit was last restarted for.
_stale_worker_restarted_for: dict = {}


def _proc_start_epoch(pid: int):
    """Wall-clock start time of ``pid`` from /proc, or None."""
    # Boot time plus the process start ticks.
    try:
        with open("/proc/stat", encoding="ascii") as f:
            btime = next(int(line.split()[1]) for line in f if line.startswith("btime "))
        with open(f"/proc/{int(pid)}/stat", encoding="ascii") as f:
            # comm (field 2) may contain spaces; fields resume after the last ')'.
            fields = f.read().rpartition(")")[2].split()
        return btime + int(fields[19]) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, StopIteration, IndexError):
        return None


def _worker_code_mtime(workdir: str):
    """Newest *.py mtime across the worker's own src dir and the shared
    core/src/messaging (service_cluster.ServiceWorkerClient), or None."""
    # Newest .py file in the worker and shared messaging folders.
    repo_root = os.path.dirname(os.path.dirname(os.path.normpath(workdir)))
    newest = None
    for d in (workdir, os.path.join(repo_root, "core", "src", "messaging")):
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            if not name.endswith(".py"):
                continue
            try:
                m = os.path.getmtime(os.path.join(d, name))
            except OSError:
                continue
            newest = m if newest is None or m > newest else newest
    return newest


def _restart_stale_service_workers(installed_roles: list, now: float = None) -> list:
    """Restart an ACTIVE LM Python worker sidecar whose code on disk is newer
    than its running process (see ``_PY_WORKER_SIDECARS``). Never starts a
    stopped/unloaded worker — that stays ``_heal_deploy_role_sidecars``' call.
    Returns the actions taken."""
    # Check each installed role's worker.
    now = time.time() if now is None else now
    actions = []
    for role, unit in _PY_WORKER_SIDECARS.items():
        if role not in installed_roles:
            continue
        # Read state, PID and work folder.
        try:
            out = subprocess.run(
                ["systemctl", "show", "-p", "ActiveState", "-p", "MainPID",
                 "-p", "WorkingDirectory", unit],
                capture_output=True, text=True, check=False, timeout=10,
            ).stdout or ""
        except (OSError, subprocess.SubprocessError):
            continue
        props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        try:
            pid = int(props.get("MainPID") or 0)
        except ValueError:
            pid = 0
        workdir = props.get("WorkingDirectory") or ""
        # Only active workers with a PID and folder.
        if props.get("ActiveState") != "active" or pid <= 0 or not workdir:
            continue
        # Compare process start time with code time.
        started = _proc_start_epoch(pid)
        code = _worker_code_mtime(workdir)
        if started is None or code is None:
            continue
        # Skip if not newer, too fresh, or already restarted for this version.
        if code <= started + 1 or now - code < _STALE_WORKER_SETTLE_S:
            continue
        if _stale_worker_restarted_for.get(unit) == code:
            continue
        # Note it and restart.
        _stale_worker_restarted_for[unit] = code
        try:
            result = subprocess.run(["systemctl", "restart", unit],
                                    capture_output=True, text=True,
                                    check=False, timeout=60)
        except (OSError, subprocess.SubprocessError) as e:
            logger.warning("self-heal: restart stale %s failed: %s", unit, e)
            continue
        if result.returncode == 0:
            actions.append(f"restarted {unit} (running code older than checkout)")
            logger.info("self-heal: restarted %s — process started %s, code updated %s",
                        unit, time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(started)),
                        time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(code)))
        else:
            logger.warning("self-heal: restart stale %s failed: %s", unit,
                           (result.stderr or result.stdout or "").strip())
    return actions


def _active_deploy_roles(installed_roles: list) -> list:
    """Return installed deploy roles whose units are all enabled, after running self-heal."""
    # Heal sidecars and restart stale workers; never fail here.
    try:
        _heal_deploy_role_sidecars(installed_roles)
    except Exception as e:  # noqa: BLE001 — self-heal must never break role reporting
        logger.warning("self-heal (deploy role sidecars) failed: %s", e)
    try:
        _restart_stale_service_workers(installed_roles)
    except Exception as e:  # noqa: BLE001 — self-heal must never break role reporting
        logger.warning("self-heal (stale service workers) failed: %s", e)
    # A role is active when all its units are enabled.
    active = []
    for role, units in _DEPLOY_ROLE_UNITS.items():
        if role not in installed_roles:
            continue
        try:
            enabled = all(
                subprocess.run(
                    ["systemctl", "is-enabled", "--quiet", unit],
                    capture_output=True, check=False, timeout=10,
                ).returncode == 0
                for unit in units
            )
        except (OSError, subprocess.SubprocessError):
            enabled = False
        if enabled:
            active.append(role)
    return active


def _purge_deploy_role(role_name: str) -> dict:
    """Blocking package/config purge for a deploy role. Run via ``to_thread``.

    Ordering matters: units are stopped and disabled BEFORE the packages go, so
    dpkg never trips over a running daemon holding its own files open, and the
    LM-authored unit files are removed before the daemon-reload that forgets
    them. Every step is best-effort and recorded — a node part-way through an
    uninstall must still converge on a re-run rather than wedging, so this is
    idempotent: already-absent packages, units and paths are simply skipped.

    Returns a report; the caller decides SUCCESS vs PARTIAL from
    ``marker_before``/``marker_after``.
    """
    # Role's purge spec, marker and report.
    spec = _DEPLOY_ROLE_PURGE[role_name]
    marker = _DEPLOY_ROLE_MARKERS.get(role_name)
    report = {
        "marker": marker,
        "marker_before": bool(marker and os.path.exists(marker)),
        "units_stopped": [],
        "packages_purged": [],
        "unit_files_removed": [],
        "paths_removed": [],
        "errors": [],
    }

    def _run(cmd, timeout):
        """Run a command and capture its output."""
        return subprocess.run(cmd, capture_output=True, text=True,
                              check=False, timeout=timeout)

    # Stop and disable primary and extra units.
    units = list(_DEPLOY_ROLE_UNITS.get(role_name, ()))
    units += [u for u in _DEPLOY_ROLE_EXTRA_UNITS.get(role_name, ())
              if u not in units]
    if units:
        try:
            _run(["systemctl", "disable", "--now", *units], 120)
            report["units_stopped"] = units
        except (OSError, subprocess.SubprocessError) as e:
            report["errors"].append(f"stopping units: {e}")

    # Remove LM-authored unit files.
    for unit_file in spec.get("unit_files", ()):
        path = Path(_SYSTEMD_UNIT_DIR) / unit_file
        try:
            if path.exists():
                path.unlink()
                report["unit_files_removed"].append(str(path))
        except OSError as e:
            report["errors"].append(f"removing {path}: {e}")

    # Purge packages one by one, then autoremove.
    packages = list(spec.get("packages", ()))
    if packages:
        env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
        try:
            # Purge each package on its own: apt aborts the WHOLE transaction if
            # any named package is unknown to dpkg, so one never-installed
            # package (kea-ctrl-agent is packaged separately on some releases)
            # would otherwise leave every other package behind.
            for pkg in packages:
                proc = subprocess.run(
                    ["apt-get", *_APT_LOCK_FLAGS, "purge", "-y", "-qq", pkg],
                    capture_output=True, text=True, check=False,
                    timeout=_APT_INSTALL_TIMEOUT_S, env=env,
                )
                if proc.returncode == 0:
                    report["packages_purged"].append(pkg)
                else:
                    err = (proc.stderr or proc.stdout or "").strip()
                    if "unable to locate package" not in err.lower():
                        report["errors"].append(f"purging {pkg}: {err[:200]}")
            subprocess.run(
                ["apt-get", *_APT_LOCK_FLAGS, "autoremove", "-y", "-qq"],
                capture_output=True, text=True, check=False,
                timeout=_APT_INSTALL_TIMEOUT_S, env=env,
            )
        except (OSError, subprocess.SubprocessError) as e:
            report["errors"].append(f"apt purge: {e}")

    # Remove config and data paths.
    for raw in spec.get("paths", ()):
        path = Path(raw)
        try:
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
                report["paths_removed"].append(raw)
            elif path.exists() or path.is_symlink():
                path.unlink()
                report["paths_removed"].append(raw)
        except OSError as e:
            report["errors"].append(f"removing {raw}: {e}")

    # Reload systemd.
    try:
        _run(["systemctl", "daemon-reload"], 60)
        _run(["systemctl", "reset-failed"], 60)
    except (OSError, subprocess.SubprocessError) as e:
        report["errors"].append(f"daemon-reload: {e}")

    # Marker state after the purge.
    report["marker_after"] = bool(marker and os.path.exists(marker))
    return report
class _RoleAdapter(BaseSpoke):
    """Adapter that lets a non-BaseSpoke spoke (e.g. cppm's CPPMSpoke) be loaded
    as a role. Delegates handle_command/get_version to the inner instance and
    supplies a get_status fallback when the inner class doesn't implement it,
    so GenericAgent.get_status() delegation never AttributeErrors."""

    def __init__(self, inner):
        """Wrap a non-BaseSpoke spoke object.

        Args:
            inner: the spoke to wrap.
        """
        # Base set-up with the inner spoke's id and config.
        super().__init__(getattr(inner, "spoke_id", "role"), getattr(inner, "config", {}))
        self._inner = inner

    # RoleConnection wires the sub-spoke's control plane via
    # ``role_instance.control_plane = self``. Forward that write (and reads) to
    # the INNER spoke so its command handlers — e.g. cs's SPOKE_RELAY →
    # ``self.control_plane.approve_pending_agent`` — see the wired plane. Without
    # this, an adapter-wrapped spoke's inner ``control_plane`` stays None and
    # hosted-agent approval silently no-ops. Defense-in-depth alongside
    # _is_base_spoke (which avoids wrapping genuine BaseSpokes in the first place).
    @property
    def control_plane(self):
        """The inner spoke's control plane, or None."""
        inner = getattr(self, "_inner", None)
        return getattr(inner, "control_plane", None) if inner is not None else None

    @control_plane.setter
    def control_plane(self, value):
        """Set the control plane on the inner spoke (ignored if it refuses)."""
        if hasattr(self, "_inner"):
            try:
                self._inner.control_plane = value
            except Exception:  # noqa: BLE001 - inner may forbid the attr
                pass

    async def handle_command(self, command_type: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """Pass the command to the inner spoke and return its reply."""
        return await self._inner.handle_command(command_type, data)

    def get_version(self) -> str:
        """Return the inner spoke's version."""
        return self._inner.get_version()

    async def get_status(self) -> Dict[str, Any]:
        """Return the inner spoke's status, or a basic READY status if it has none."""
        try:
            return await self._inner.get_status()
        except AttributeError:
            # Inner spoke has no get_status (e.g. CPPMSpoke) — return a minimal
            # READY status so the hub sees the role as live.
            return {
                "spoke_id": getattr(self._inner, "spoke_id", self.spoke_id),
                "module":   getattr(self._inner, "module_type", "role"),
                "status":   "READY",
            }


_LLM_POST_INSTALL_RETRY_INTERVAL = 60


def _publish_new_file(target: Path, content: bytes, mode: int = 0o644) -> bool:
    """Create ``target`` holding ``content`` unless an entry already exists.

    Returns True when the file was created and False when something was
    already there. The bytes are written and synced to a hidden temporary
    file in the same directory, then hard-linked into place, so a failed or
    interrupted write never leaves a partial file at ``target``. That matters
    for systemd units: systemd reads an empty unit as masked, and staging
    never replaces an existing entry, so a partial unit would block every
    retry. ``os.link`` refuses to replace an existing entry, so a unit created
    by someone else in the meantime is kept.
    """
    # Write the whole file beside the target first.
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        # Publish it in one step, never over an existing entry.
        try:
            os.link(tmp, target)
        except FileExistsError:
            return False
        return True
    finally:
        # The temporary name was only a staging area.
        os.unlink(tmp)


class GenericAgent(BaseSpoke):
    """
    Morphable LM agent.

    Deployed on a bare server; the hub sends LOAD_ROLE to install
    the required service (unbound, kea, iperf3, …) and activate the role.
    On load the agent re-registers with the hub under the role's module_type.

    Roles live in the LM repo alongside the agent:
        /opt/lm/dns/  → DNSSpoke  (module_type "dns")
        /opt/lm/dhcp/ → DHCPSpoke (module_type "dhcp")
    """

    def __init__(self, spoke_id: str, config: Dict[str, Any]):
        """Set up role, deploy and install tracking, and make apt wait for its lock.

        Args:
            spoke_id: this agent's id.
            config: agent configuration.
        """
        # Base set-up.
        super().__init__(spoke_id, config)
        # Multi-role: the agent HOSTS zero or more role sub-spokes concurrently.
        # Each entry: {"instance": BaseSpoke, "conn": RoleConnection, "task": asyncio.Task}.
        # The base agent connection stays module_type "agent" (the Generic Node
        # control channel for LOAD/UNLOAD_ROLE); each role opens its own
        # RoleConnection under spoke_id {base}-{role} with the role's module_type.
        self._roles: Dict[str, Dict[str, Any]] = {}
        # Set by AgentControlPlane after registration so LOAD_ROLE can read
        # hub_url + .env helpers and spawn RoleConnection sub-spokes.
        self.control_plane = None
        # Background deployment state for deploy roles (e.g. ab, netbox-server,
        # dns-server, dhcp-server) — keyed by role name so hosting TWO deploy
        # roles at once (e.g. dns-server + dhcp-server on one node) tracks each
        # independently. A singular (non-keyed) attribute here overwrote the
        # first role's status/task the moment a second deploy role was loaded,
        # so the WebUI's "roles:" line only ever showed the LAST one installed.
        self._deploy_tasks: Dict[str, asyncio.Task] = {}
        self._deploy_status_by_role: Dict[str, Dict[str, Any]] = {}
        # Roles with an _install_role currently running (installs are offloaded
        # to threads, so a second LOAD_ROLE for the same role could otherwise
        # start a concurrent apt/pip run mid-install → double-spawn).
        self._role_installs_inflight: set = set()
        # True while an LLM post-install daemon-reload is pending.
        # Set before LLM staging; cleared only after staging + reload succeeds.
        self.llm_post_install_retry: bool = False
        # Last LLM post-install error text, or None once staging succeeds.
        # The retry repeats every minute, so it also keeps a permanent failure
        # from logging a warning on every attempt.
        self._llm_post_install_error: Optional[str] = None
        self._llm_post_install_retry_task: Optional[asyncio.Task] = None
        # Make apt wait for the dpkg lock rather than failing a deploy that
        # merely collided with another apt run. Cheap, idempotent, best-effort.
        # Make apt wait for the dpkg lock on this node.
        ensure_apt_lock_timeout()

    # ── Role loading ──────────────────────────────────────────────────────────

    def _lm_root(self) -> Path:
        """Return the lm repo root (three levels up from this file)."""
        return Path(__file__).parent.parent.parent

    def _load_role_class(self, role_name: str) -> Optional[type]:
        """Import a role's spoke class from its file.

        Args:
            role_name: key in _ROLE_MAP.

        Returns:
            the class, or None if unknown, missing or failing to import.
        """
        # Known role with an existing file.
        if role_name not in _ROLE_MAP:
            return None
        rel_path, cls_name, _, _ = _ROLE_MAP[role_name]
        role_file = self._lm_root() / rel_path
        if not role_file.exists():
            logger.error("Role file not found: %s", role_file)
            return None
        # Put the role's src dir on sys.path so FLAT imports resolve (e.g.
        # cppm's `from queries import CPPMQueries` / `from client import ...`).
        # Let the role's own modules import each other.
        role_src = str(role_file.parent)
        if role_src not in sys.path:
            sys.path.insert(0, role_src)
        # Load the spoke as a PACKAGE (submodule_search_locations=[role_src])
        # so RELATIVE imports resolve even when the role's src/ has no
        # __init__.py — e.g. ldap's `from .ldap_manager import LdapManager`.
        # Registering the package in sys.modules BEFORE exec_module is what
        # lets `from .helper import X` find its sibling during exec.
        # Import the file as a package so relative imports work.
        pkg_name = f"lm_role_{role_name}"
        spec = importlib.util.spec_from_file_location(
            pkg_name, role_file, submodule_search_locations=[role_src])
        mod = importlib.util.module_from_spec(spec)
        sys.modules[pkg_name] = mod
        try:
            spec.loader.exec_module(mod)
            self._warn_borrowed_modules(role_name, mod, role_src)
            return getattr(mod, cls_name)
        except Exception as e:
            logger.error("Failed to load role '%s': %s", role_name, e)
            sys.modules.pop(pkg_name, None)
            return None

    @staticmethod
    def _warn_borrowed_modules(role_name: str, mod, role_src: str) -> list:
        """Roles share one process and one ``sys.modules``, so a flat import
        (``from perf_store import PerfStore``) gets ANOTHER role's module when
        that role loaded a file of the same name first. Log each name the role
        uses that came from such a module; give role modules unique names.

        Returns the borrowed module names (for tests)."""
        own = {f.stem for f in Path(role_src).glob("*.py")}
        borrowed = set()
        for value in list(vars(mod).values()):
            name = value.__name__ if isinstance(value, types.ModuleType) \
                else getattr(value, "__module__", None)
            loaded = sys.modules.get(name) if name in own else None
            path = getattr(loaded, "__file__", None)
            if path and Path(path).resolve().parent != Path(role_src).resolve():
                borrowed.add(name)
        for name in sorted(borrowed):
            logger.error("Role '%s' imported '%s' from %s, not its own %s: two roles "
                         "have a module of that name", role_name, name,
                         sys.modules[name].__file__, Path(role_src) / f"{name}.py")
        return sorted(borrowed)

    def _sync_load_role(self, role_name: str, role_config: dict,
                        sub_spoke_id: str = None) -> Optional[BaseSpoke]:
        """Load a role class + instantiate it for the given sub-spoke id.

        Returns the (possibly ``_RoleAdapter``-wrapped) role instance, or None
        on load failure. The instance is constructed with the SUB-SPOKE id
        (``{base}-{role}``) so its get_status / reporting carries the right
        identity — NOT the base agent's spoke_id (multi-role: the base stays
        "agent" and the role lives on its own connection)."""
        # Load and create the role spoke.
        cls = self._load_role_class(role_name)
        if cls is None:
            return None
        inst = cls(sub_spoke_id or f"{self.spoke_id}-{role_name}", role_config)
        # Spokes that aren't BaseSpoke subclasses (cppm's CPPMSpoke) get wrapped
        # so handle_command/get_status delegation stays uniform. Use the
        # dual-import-safe check so a genuine BaseSpoke subclass (cs's CSSpoke,
        # built against core.src.base_spoke) is NOT needlessly wrapped — which
        # would strand its control_plane on the adapter (see _is_base_spoke).
        # Wrap spokes that are not BaseSpoke subclasses.
        if not _is_base_spoke(inst):
            inst = _RoleAdapter(inst)
        logger.info("Role loaded: %s (sub-spoke %s)", role_name,
                    sub_spoke_id or f"{self.spoke_id}-{role_name}")
        return inst

    async def _install_role(self, role_name: str) -> dict:
        """Clone the role repo (if external) and install its system + Python deps.

        The clone/apt/pip/installer subprocesses are offloaded via
        asyncio.to_thread — inline they froze the agent's event loop (and its
        heartbeats) for up to 600s on heavy roles. An in-progress guard rejects
        a second install of the same role while one runs (the offload means a
        concurrent LOAD_ROLE can now actually interleave here)."""
        # Known role, not already installing.
        if role_name not in _ROLE_MAP:
            return {"status": "ERROR", "message": f"Unknown role '{role_name}'"}
        if role_name in self._role_installs_inflight:
            return {"status": "ERROR",
                    "message": f"Install of role '{role_name}' already in progress"}
        # Mark in progress for the duration.
        self._role_installs_inflight.add(role_name)
        try:
            return await self._install_role_inner(role_name)
        finally:
            self._role_installs_inflight.discard(role_name)

    async def _install_role_inner(self, role_name: str) -> dict:
        """Clone the role repo if needed and install its packages, OS config and Python deps.

        Args:
            role_name: key in _ROLE_MAP.

        Returns:
            dict with status SUCCESS, or ERROR and a message.
        """
        # Role file location.
        rel_path, _, _, repo_url = _ROLE_MAP[role_name]
        role_file = self._lm_root() / rel_path

        # 1. Sibling repos (dns/dhcp ship inside lm → repo_url None → skip).
        #    Clone shallowly into <lm-root>/<first-path-segment> on first use so
        #    the spoke code is present on a bare generic node; idempotent on
        #    re-load (skips if the dir already exists).
        # External role: clone its repo if missing.
        if repo_url:
            clone_dir = self._lm_root() / rel_path.split("/")[0]
            if not clone_dir.exists():
                logger.info("Cloning role repo '%s' into %s…", role_name, clone_dir)
                try:
                    await asyncio.to_thread(
                        subprocess.run,
                        ["git", "clone", "--depth", "1", repo_url, str(clone_dir)],
                        check=True, timeout=300,
                    )
                except subprocess.CalledProcessError as e:
                    return {"status": "ERROR",
                            "message": f"git clone for role '{role_name}' failed: {e}"}
            else:
                # A checkout left by an earlier install or a template image can
                # be months old; update it so the role never starts on stale
                # code. Best-effort: if offline, load the code already there.
                logger.info("Updating role repo '%s' at %s…", role_name, clone_dir)
                pull = await asyncio.to_thread(
                    subprocess.run,
                    ["git", "-C", str(clone_dir), "pull", "--rebase", "--autostash", "-q"],
                    capture_output=True, text=True, timeout=300,
                )
                if pull.returncode != 0:
                    logger.warning("Could not update role repo %s (rc=%s): %s",
                                   clone_dir, pull.returncode, (pull.stderr or "").strip())

        # 2. System packages. Management-only roles such as dns/dhcp do not
        # install the services they coordinate; those belong to the separate
        # dns-server/dhcp-server deploy roles.
        # System packages some roles need.
        install_cmds = {
            "le":   ["apt-get", *_APT_LOCK_FLAGS, "install", "-y", "-qq", "certbot",
                     "python3-certbot-dns-cloudflare", "python3-certbot-dns-route53",
                     "openssl"],
            # ldap: BUILD deps for python-ldap (the pip wheel compiles against
            # these). Without them `pip install python-ldap` fails and the role
            # crashes on load with "No module named 'ldap.filter'" — the role
            # never loads. Must run BEFORE the pip step below. The slapd SERVER
            # (interactive debconf) is set up in _role_post_install, not here.
            "ldap": ["apt-get", *_APT_LOCK_FLAGS, "install", "-y", "-qq",
                     "libldap2-dev", "libsasl2-dev"],
        }
        # Install them in a thread.
        cmds = install_cmds.get(role_name)
        if cmds:
            logger.info("Installing system packages for role '%s'…", role_name)
            try:
                await asyncio.to_thread(subprocess.run, cmds, check=True,
                                        timeout=_APT_INSTALL_TIMEOUT_S)
            except subprocess.CalledProcessError as e:
                return {"status": "ERROR", "message": f"Package install failed: {e}"}

        # 2b. Module-specific OS bootstrapping for hosted roles that still own
        #     local infrastructure.
        #     Idempotent + best-effort; a config hiccup must not fail the load.
        #     Offloaded whole: it shells out (up to 600s for --infra-only).
        # Role-specific OS set-up.
        await asyncio.to_thread(self._role_post_install, role_name)

        # 3. Python deps. requirements.txt sits at role_file.parent.parent for
        #    every role (repo root for most; cs/lm-spoke/ for simulation).
        # Python deps from the role's requirements file.
        req_file = role_file.parent.parent / "requirements.txt"
        if req_file.exists():
            logger.info("Installing Python deps for role '%s'…", role_name)
            venv_pip = self._lm_root() / "agent" / "venv" / "bin" / "pip"
            try:
                await asyncio.to_thread(
                    subprocess.run,
                    [str(venv_pip), "install", "--quiet", "-r", str(req_file)],
                    check=True, timeout=120,
                )
            except subprocess.CalledProcessError as e:
                logger.warning("pip install for role '%s' failed: %s", role_name, e)

        return {"status": "SUCCESS"}

    @staticmethod
    def _stage_llm_service_units(
        lm_root: Path, unit_dir: Optional[Path] = None
    ) -> None:
        """Stage missing LLM service units and refresh drifted ones.

        The repo templates under ``agent/`` are the source of truth: a missing
        unit is installed, and an installed regular file whose content differs
        from the template is refreshed in place (then the service is restarted
        so a changed ``Environment=`` takes effect — this is how a self-update
        that changed a unit reaches the running worker without an installer
        re-run). Symlinks — including /dev/null masks and dangling ones — are
        deliberate operator intent and are never written through or replaced.
        Each unit is published whole (``_publish_new_file`` for new files,
        tmp+``os.replace`` for refreshes), so a failed write leaves nothing
        partial behind for the next retry to mistake for a unit. A file that
        appears between the pre-write snapshot and the publish is kept as-is.
        """
        # Resolve at call time so tests can redirect systemd's fixed directory.
        if unit_dir is None:
            unit_dir = Path("/etc/systemd/system")
        # Validate both templates before changing the systemd directory.
        names = ("lm-llm-ollama.service", "lm-llm-candidate.service")
        sources = [(lm_root / "agent" / name, unit_dir / name) for name in names]
        if any(not source.is_file() for source, _ in sources):
            missing = [str(source) for source, _ in sources if not source.is_file()]
            raise FileNotFoundError(f"LLM service-unit template missing: {', '.join(missing)}")
        contents = {source: source.read_bytes() for source, _ in sources}
        # Snapshot the pre-existing regular files BEFORE any write, so a unit
        # that lands mid-staging (an operator's file racing the publish) is
        # never refreshed away in the same pass.
        pre_existing = {}
        for source, target in sources:
            if target.is_symlink() or not target.is_file():
                continue
            try:
                pre_existing[target] = target.read_bytes()
            except OSError:
                continue
        # An entry is "missing" only when nothing exists at all (not a file,
        # not a symlink, not a dangling symlink).
        missing_units = [
            (source, target)
            for source, target in sources
            if not target.exists() and not target.is_symlink()
        ]
        if missing_units:
            unit_dir.mkdir(parents=True, exist_ok=True)
            for source, target in missing_units:
                if _publish_new_file(target, contents[source]):
                    logger.info("Installed missing LLM service unit %s", target.name)
        # Refresh drifted units: repo template wins over an installed regular
        # file whose content differs. Replace atomically, keeping owner/mode.
        refreshed = []
        for source, target in sources:
            current = pre_existing.get(target)
            if current is None or current == contents[source]:
                continue
            try:
                st = target.stat()
                tmp = target.with_name(target.name + ".lm-new")
                tmp.write_bytes(contents[source])
                os.chmod(tmp, st.st_mode & 0o777)
                os.chown(tmp, st.st_uid, st.st_gid)
                os.replace(tmp, target)
            except OSError as e:
                logger.warning("Could not refresh LLM service unit %s: %s",
                               target.name, e)
                continue
            refreshed.append(target)
            logger.info("Refreshed drifted LLM service unit %s from the repo "
                        "template", target.name)
        # Retry even when files exist: a previous daemon-reload may have failed.
        subprocess.run(["systemctl", "daemon-reload"], check=True,
                       capture_output=True, timeout=30)
        # A refreshed unit only takes effect once the service restarts.
        # try-restart is a no-op when the service is not running (the hub
        # starts the runtime separately via LLM_START_RUNTIME). Best-effort:
        # the unit file itself is already correct for the next natural restart.
        for target in refreshed:
            try:
                result = subprocess.run(["systemctl", "try-restart", target.name],
                                        capture_output=True, timeout=120)
                if result.returncode != 0:
                    logger.warning("try-restart %s after refresh failed: %s",
                                   target.name,
                                   (result.stderr or b"").decode(errors="replace").strip()[-200:])
            except Exception as e:  # noqa: BLE001
                logger.warning("try-restart %s after refresh failed: %s",
                               target.name, e)

    def _role_post_install(self, role_name: str) -> None:
        """Module-specific OS config the dedicated installers did, so a loaded
        role reaches parity. Idempotent + best-effort (never fails the load).
        DNS/DHCP create coordinator certificates, and LLM stages missing service
        units. Other pure management/API roles need nothing here.
        Runs as root (the lm-agent unit is User=root)."""
        # Best-effort; failures are only logged.
        try:
            # DNS/DHCP: make a self-signed coordinator cert if missing.
            if role_name in ("dns", "dhcp"):
                tls_dir = Path(f"/etc/lm-{role_name}/tls")
                cert = tls_dir / "coordinator.crt"
                key = tls_dir / "coordinator.key"
                tls_dir.mkdir(parents=True, exist_ok=True)
                if not (cert.is_file() and key.is_file()):
                    hostname = socket.getfqdn() or socket.gethostname() or f"lm-{role_name}"
                    subprocess.run(
                        [
                            "openssl", "req", "-x509", "-newkey", "rsa:2048",
                            "-nodes", "-days", "3650",
                            "-keyout", str(key), "-out", str(cert),
                            "-subj", f"/CN={hostname}",
                            "-addext", f"subjectAltName=DNS:{hostname}",
                        ],
                        check=True, capture_output=True, timeout=30,
                    )
                os.chmod(cert, 0o644)
                os.chmod(key, 0o600)
            elif role_name == "llm":
                # LLM can be loaded after an older installer omitted its units.
                self._stage_llm_service_units(self._lm_root())
                self._llm_post_install_error = None
            elif role_name in ("simulation", "proxmox"):
                # Heavy roles carry OS infra the dedicated installers set up (cs:
                # sim-client Kea/NIC + agent-listener cert; pxmx: agent-host prep).
                # Each installer exposes an idempotent, non-interactive --infra-only
                # mode that does JUST that host prep (no unit, no .env, no spoke
                # code) — invoke it. The role's runtime env (LM_CS_AGENT_LISTENER /
                # LM_PXMX_AGENT_LOOPBACK etc.) comes from the agent .env, inherited
                # by this in-process sub-spoke — see install_agent.sh.
                _script = {
                    "simulation": self._lm_root() / "cs" / "lm-spoke" / "install_cs.sh",
                    "proxmox":    self._lm_root() / "pxmx" / "install_pxmx.sh",
                }[role_name]
                if _script.exists():
                    logger.info("Running %s --infra-only for role '%s'…",
                                _script.name, role_name)
                    subprocess.run(["bash", str(_script), "--infra-only"],
                                   check=False, timeout=600)
        except Exception as e:  # noqa: BLE001
            # The LLM retry repeats a permanent failure (a missing template)
            # every minute: warn on the first or a changed error only.
            repeat = role_name == "llm" and str(e) == self._llm_post_install_error
            logger.log(logging.DEBUG if repeat else logging.WARNING,
                       "post-install OS config for role '%s' failed "
                       "(non-fatal): %s", role_name, e)
            if role_name == "llm":
                self._llm_post_install_error = str(e)

    def _schedule_llm_post_install_retry(self) -> None:
        """Retry failed LLM unit staging while its role remains loaded."""
        task = self._llm_post_install_retry_task
        if (self.llm_post_install_retry and "llm" in self._roles
                and (task is None or task.done())):
            self._llm_post_install_retry_task = asyncio.create_task(
                self._retry_llm_post_install())

    async def _retry_llm_post_install(self) -> None:
        """Retry LLM systemd setup without waiting for another hub command.

        This never starts Ollama. Only the hub sends ``LLM_START_RUNTIME``, and
        only to an approved, tenant-bound worker (``llm_pool._start_runtime``).
        After a repair the next status report re-checks the cause: a staged
        unit turns ``runtime_unit_missing`` into ``runtime_start_failed``,
        which the hub's gated start retry picks up."""
        while self.llm_post_install_retry and "llm" in self._roles:
            # Re-stage units and reload systemd off the event loop.
            await asyncio.sleep(_LLM_POST_INSTALL_RETRY_INTERVAL)
            if not self.llm_post_install_retry or "llm" not in self._roles:
                return
            await asyncio.to_thread(self._role_post_install, "llm")
            self.llm_post_install_retry = self._llm_post_install_error is not None

    # ── Background deployment (deploy roles) ──────────────────────────────────

    def _build_deploy_cmd(self, role_name: str, spec: dict, config: dict) -> list:
        """Build a deploy role's command, injecting per-load config.

        For netbox-server the LM WebUI collects the desired admin username +
        password on role load and passes them in LOAD_ROLE `config`; append them
        as install.sh args (shlex.quoted so any characters are safe). Without a
        password the installer auto-generates one, as before.
        """
        # Start from the role's base command.
        cmd = list(spec["cmd"])
        # NetBox: add admin user and password flags.
        if role_name == "netbox-server" and config:
            extra = ""
            user = config.get("admin_user") or config.get("admin_username")
            pw = config.get("admin_password")
            if user:
                extra += " --admin-user " + shlex.quote(str(user))
            if pw:
                extra += " --admin-password " + shlex.quote(str(pw))
            if extra and cmd and cmd[-1].rstrip().endswith("--infra-only"):
                cmd[-1] = cmd[-1] + extra
        elif role_name == "ldap-server":
            extra = self._ldap_server_install_args(config or {})
            if extra and cmd and cmd[-1].rstrip().endswith("--infra-only"):
                cmd[-1] = cmd[-1] + extra
        elif role_name in ("dns-server", "dhcp-server"):
            extra = self._service_worker_install_args(role_name, config or {})
            if extra and cmd and cmd[-1].rstrip().endswith("--infra-only"):
                cmd[-1] = cmd[-1] + extra
        elif role_name in ("zabbix-server", "zbxproxy", "zbxagent"):
            extra = self._zabbix_install_args(role_name, config or {})
            if extra and cmd and cmd[-1].rstrip().endswith("--infra-only"):
                cmd[-1] = cmd[-1] + extra
        elif role_name in ("syslog-collector", "syslog-graylog"):
            extra = self._syslog_install_args(role_name, config or {})
            if extra and cmd and cmd[-1].rstrip().endswith("--infra-only"):
                cmd[-1] = cmd[-1] + extra
        return cmd

    @staticmethod
    def _write_zabbix_tls(config: dict) -> dict:
        """Persist hub-issued PEMs under /etc/zabbix/tls (so the key never appears
        on a command line) and point the installer flags at the files."""
        return GenericAgent._write_tls_pems(config, "/etc/zabbix/tls")

    @staticmethod
    def _write_tls_pems(config: dict, directory: str) -> dict:
        """Write hub-issued PEMs (``tls_*_pem``) to ``directory`` as
        lm-{ca,cert,key}.pem and replace them in ``config`` with the file paths,
        so the private key never appears on a command line."""
        pems = {"tls_ca": config.pop("tls_ca_pem", None), "tls_cert": config.pop("tls_cert_pem", None),
                "tls_key": config.pop("tls_key_pem", None)}
        if not all(pems.values()):
            return config
        # Write each PEM; the key is private.
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        for key, pem in pems.items():
            path = d / f"lm-{key[4:]}.pem"
            path.write_text(pem)
            path.chmod(0o600 if key == "tls_key" else 0o644)
            config[key] = str(path)
        return config

    @staticmethod
    def _write_secret_files(config: dict, keys, directory: str) -> dict:
        """Write each set ``config[key]`` to ``directory/<key>`` (0600, in a 0700
        directory) and replace the value with the file path, so the secret
        never appears on an installer command line."""
        keys = [k for k in keys if config.get(k)]
        if not keys:
            return config
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o700)
        for key in keys:
            path = d / key
            # Create it 0600 before the secret is written.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(str(config[key]))
            os.chmod(path, 0o600)
            config[key] = str(path)
        return config

    @staticmethod
    def _zabbix_install_args(role_name: str, config: dict) -> str:
        """Project LOAD_ROLE config into zabbix installer flags (shlex-quoted)."""
        # Config key to installer flag, per role.
        flags = {"zabbix-server": (("db_host", "db-host"), ("db_port", "db-port"),
                                   ("db_name", "db-name"), ("db_user", "db-user"),
                                   ("db_pass", "db-pass"), ("server_name", "server-name"),
                                   ("tls_ca", "tls-ca"), ("tls_cert", "tls-cert"),
                                   ("tls_key", "tls-key")),
                 "zbxproxy": (("server", "server"), ("proxy_name", "proxy-name"),
                              ("tls_ca", "tls-ca"), ("tls_cert", "tls-cert"),
                              ("tls_key", "tls-key")),
                 "zbxagent": (("proxy", "proxy"), ("hostname", "hostname"),
                              ("tls_ca", "tls-ca"), ("tls_cert", "tls-cert"),
                              ("tls_key", "tls-key"))}[role_name]
        # Write TLS files, then warn if the proxy has no server.
        config = GenericAgent._write_zabbix_tls(dict(config))
        if role_name == "zbxproxy" and not config.get("server"):
            logger.error("zbxproxy: LOAD_ROLE config has no 'server'; the hub should supply it "
                         "from the Monitoring page setting")
        # Build the flags from set values.
        return "".join(" --" + flag + " " + shlex.quote(str(config[key]))
                       for key, flag in flags if config.get(key))

    @staticmethod
    def _syslog_install_args(role_name: str, config: dict) -> str:
        """Project LOAD_ROLE config into syslog installer flags (shlex-quoted).

        The hub supplies the tenant slug (collector), the generated Graylog
        passwords (graylog) and the hub-issued TLS PEMs (both). The PEMs and
        the passwords are written to files first (passwords 0600 under
        /etc/lm-syslog/secrets; the installer reads and deletes them), so only
        file paths reach the flags: a command line is visible to every local
        user in the process list."""
        # Config key to installer flag, per role.
        tls = (("tls_ca", "tls-ca"), ("tls_cert", "tls-cert"), ("tls_key", "tls-key"))
        flags = {"syslog-collector": (("tenant", "tenant"),) + tls,
                 "syslog-graylog": (("admin_password", "admin-password-file"),
                                    ("reader_password", "reader-password-file")) + tls}[role_name]
        # Write TLS files and password files, then build the flags from set values.
        config = GenericAgent._write_tls_pems(dict(config), "/etc/lm-syslog/tls")
        if role_name == "syslog-graylog":
            config = GenericAgent._write_secret_files(
                config, ("admin_password", "reader_password"), "/etc/lm-syslog/secrets")
        return "".join(" --" + flag + " " + shlex.quote(str(config[key]))
                       for key, flag in flags if config.get(key))

    @staticmethod
    def _service_worker_install_args(role_name, config: dict = None) -> str:
        """Project a dns-server/dhcp-server LOAD_ROLE ``config`` into the
        cluster-worker installer flags appended after ``--infra-only``.

        Present → the installer also lays down the ``lm-dns-worker`` /
        ``lm-dhcp-worker`` unit that dials the managing module's coordinator
        listener, which is what turns two independently-deployed service hosts
        into one managed cluster. Absent (the pre-existing single-host flow) →
        nothing is appended and the deploy is byte-identical to before."""
        # Old call style: only config was passed.
        if config is None:
            config = role_name
            role_name = "dns-server"
        # Need member id, coordinator and secret.
        member_id = config.get("member_id") or config.get("id")
        coordinator = config.get("coordinator") or config.get("coordinator_url")
        secret = config.get("worker_secret") or config.get("secret")
        if not (member_id and coordinator and secret):
            return ""
        # Base worker flags.
        parts = ["", *(" --" + flag + " " + shlex.quote(str(value))
                       for flag, value in (("member-id", member_id),
                                           ("coordinator", coordinator),
                                           ("worker-secret", secret)))]
        # Coordinator trust anchor: the worker VERIFIES the coordinator's cert
        # before sending its secret, so the installer refuses to run without one.
        # Coordinator CA: use the given path or write the PEM to a file.
        ca = config.get("ca_cert") or config.get("coordinator_ca")
        ca_pem = str(config.get("coordinator_ca_pem") or "").strip()
        if ca_pem:
            if ("-----BEGIN CERTIFICATE-----" not in ca_pem
                    or "-----END CERTIFICATE-----" not in ca_pem
                    or len(ca_pem) > 65536):
                raise ValueError("coordinator_ca_pem is not a valid PEM certificate")
            service = role_name.removesuffix("-server")
            ca_path = Path(f"/etc/lm-{service}-worker/coordinator-ca.pem")
            ca_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = ca_path.with_suffix(".tmp")
            tmp.write_text(ca_pem + "\n", encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, ca_path)
            ca = str(ca_path)
        # Add the CA flag.
        if ca:
            parts.append(" --ca-cert " + shlex.quote(str(ca)))
        # Kea HA channel: credentials + peer scope + mutual-TLS material. These
        # are per-node install-time inputs; without forwarding them the deploy
        # role produced a node that could never join its pair.
        # Write HA TLS PEMs and point config at them.
        if role_name == "dhcp-server":
            ha_tls_dir = Path(str(
                config.get("ha_tls_dir") or "/etc/kea/ha-tls"))
            pem_specs = (
                ("ha_ca_pem", "CERTIFICATE", ha_tls_dir / "ha-ca.pem", 0o644),
                ("ha_cert_pem", "CERTIFICATE", ha_tls_dir / "node.crt", 0o644),
                ("ha_key_pem", "PRIVATE KEY", ha_tls_dir / "node.key", 0o640),
            )
            for key, marker, path, mode in pem_specs:
                pem = str(config.get(key) or "").strip()
                if not pem:
                    continue
                if (f"-----BEGIN {marker}-----" not in pem
                        or f"-----END {marker}-----" not in pem
                        or len(pem) > 65536):
                    raise ValueError(f"{key} is not valid PEM")
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_suffix(path.suffix + ".tmp")
                tmp.write_text(pem + "\n", encoding="utf-8")
                os.chmod(tmp, mode)
                os.replace(tmp, path)
            if config.get("ha_ca_pem"):
                config["ha_ca"] = str(ha_tls_dir / "ha-ca.pem")
            if config.get("ha_cert_pem"):
                config["ha_cert"] = str(ha_tls_dir / "node.crt")
            if config.get("ha_key_pem"):
                config["ha_key"] = str(ha_tls_dir / "node.key")
        # HA flags from set values.
        for flag, key in (("ha-user", "ha_user"), ("ha-password", "ha_password"),
                          ("ha-port", "ha_port"), ("ha-ca", "ha_ca"),
                          ("ha-cert", "ha_cert"), ("ha-key", "ha_key")):
            value = config.get(key)
            if value:
                parts.append(" --" + flag + " " + shlex.quote(str(value)))
        # HA peers (list or comma-separated).
        peers = config.get("ha_peers") or config.get("ha_peer") or []
        if isinstance(peers, str):
            peers = [p.strip() for p in peers.split(",") if p.strip()]
        for peer in peers:
            parts.append(" --ha-peer " + shlex.quote(str(peer)))
        return "".join(parts)

    @staticmethod
    def _ldap_server_install_args(config: dict) -> str:
        """Project the ldap-server LOAD_ROLE ``config`` into install_ldap.sh flags
        appended after ``--infra-only``. The WebUI collects the topology
        (base-dn, admin-dn, server-id 1|2, peer ldaps:// URLs, server-url); the
        HUB injects the Entra creds (entra_tenant/client/cert/key from
        get_oidc_config). Flags accepted by the installer (finalized contract):
        --base-dn --admin-dn --admin-pw --server-id --peer(repeatable)
        --entra-tenant --entra-client --entra-cert --entra-key --entra-scope
        (default "openid") --server-url. Auto-generates --admin-pw when the WebUI
        didn't collect one. All values shlex-quoted."""
        # Flag parts.
        parts = []

        def _flag(name, value):
            """Add a quoted flag when the value is set."""
            if value not in (None, "", []):
                parts.append("--" + name + " " + shlex.quote(str(value)))

        # Base DN, admin DN and password (generated if missing), server id.
        _flag("base-dn", config.get("base_dn"))
        _flag("admin-dn", config.get("admin_dn"))
        pw = config.get("admin_pw") or config.get("admin_password")
        if not pw:
            import secrets as _secrets
            pw = _secrets.token_urlsafe(24)
        _flag("admin-pw", pw)
        _flag("server-id", config.get("server_id"))
        # --peer is repeatable, one per mirror peer (the OTHER node's ldaps:// URL).
        # Peer URLs.
        peers = config.get("peers") or config.get("peer") or []
        if isinstance(peers, str):
            peers = [peers]
        for p in peers:
            _flag("peer", p)
        # Server URL and Entra settings.
        _flag("server-url", config.get("server_url"))
        _flag("entra-tenant", config.get("entra_tenant"))
        _flag("entra-client", config.get("entra_client"))
        _flag("entra-cert", config.get("entra_cert"))
        _flag("entra-key", config.get("entra_key"))
        _flag("entra-scope", config.get("entra_scope") or "openid")
        return (" " + " ".join(parts)) if parts else ""

    async def _run_deploy(self, role_name: str, cmd: list) -> None:
        """Run a deploy role's install script in the background and track status.

        The deployed service connects to the Hub on its own once install.sh
        finishes; this method only monitors the install process. Status is
        keyed by ``role_name`` in ``_deploy_status_by_role`` so concurrent
        deploy roles (e.g. dns-server + dhcp-server) never clobber each other.
        """
        # Mark running and log the command and host facts.
        started = time.time()
        log_path = f"/var/log/lm/deploy-{role_name}.log"
        self._deploy_status_by_role[role_name] = {"state": "running", "role": role_name,
                                                  "started": started, "log_path": log_path}
        logger.info("Starting background deployment of role '%s'…", role_name)
        # Telemetry: what is being run and on what, so a failure is diagnosable
        # from the agent log alone.
        logger.info("deploy[%s] cmd: %s", role_name, _redact_cmd(cmd))
        logger.info("deploy[%s] host: %s", role_name, await asyncio.to_thread(_deploy_host_facts))
        # Proxy: log connectivity checks first.
        if role_name == "zbxproxy":
            for line in await asyncio.to_thread(_zbxproxy_preflight, cmd):
                logger.info("deploy[%s] preflight: %s", role_name, line)
        # Run the installer and collect output.
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            stdout, _ = await proc.communicate()
            rc = proc.returncode
            full = (stdout or b"").decode(errors="replace")
            tail = full[-6000:]
            duration = round(time.time() - started, 1)
            # Save the full output to the log file.
            try:
                os.makedirs(os.path.dirname(log_path), exist_ok=True)
                with open(log_path, "w") as fh:
                    fh.write(f"# {time.strftime('%Y-%m-%d %H:%M:%S')} rc={rc} duration={duration}s\n{full}")
            except OSError as e:
                logger.warning("deploy[%s] could not write %s: %s", role_name, log_path, e)
            # Record success or failure.
            if rc == 0:
                logger.info("Deployment of '%s' completed successfully in %ss.", role_name, duration)
                self._deploy_status_by_role[role_name] = {"state": "completed", "role": role_name,
                                       "returncode": rc, "tail": tail, "duration": duration,
                                       "log_path": log_path}
            else:
                # Dump the install script's own output to the log — without this
                # a failed deploy only recorded "rc=N" and the real cause (DNS,
                # apt, postgres, gunicorn…) lived only in _deploy_status["tail"],
                # which is lost the moment the agent reloads on a SPOKE_UPDATE.
                logger.error("Deployment of '%s' failed (rc=%s, %ss). Full log: %s. Install output (last 6KB):\n%s",
                             role_name, rc, duration, log_path, tail or "<no output captured>")
                self._deploy_status_by_role[role_name] = {"state": "failed", "role": role_name,
                                       "returncode": rc, "tail": tail, "duration": duration,
                                       "log_path": log_path}
        # Record an exception.
        except Exception as e:
            logger.exception("Deployment of '%s' raised: %s", role_name, e)
            self._deploy_status_by_role[role_name] = {"state": "error", "role": role_name, "error": str(e),
                                                      "log_path": log_path}
        # Drop the task either way.
        finally:
            self._deploy_tasks.pop(role_name, None)

    # ── Command dispatch ──────────────────────────────────────────────────────

    async def _provision_netbox_cert_helper(self) -> bool:
        """Self-heal a missing ``/usr/local/bin/lm-netbox-install-cert`` by
        re-running the netbox installer's ``--provision-cert-helper`` mode
        (helper + sudoers ONLY — no Postgres/Redis/gunicorn/nginx, no service
        restart). Reuses the same curl-pipe-bash the netbox-server role deploy
        uses (``_DEPLOY_ROLES["netbox-server"]``). The generic agent unit is
        ``User=root`` so this writes ``/usr/local/bin`` + ``/etc/sudoers.d``
        directly — no sudo. Idempotent. Returns True iff the helper exists
        afterward. Only called on the rare missing-helper path, not every
        cert install — so the GitHub-fetch dependency is the same as the
        initial role deploy, not on the hot path."""
        # Installer command for the helper only.
        cmd = ["bash", "-c",
               "exec </dev/null; curl -sSL "
               "https://raw.githubusercontent.com/lbockenstedt/netbox/main/install.sh "
               "| bash -s -- --provision-cert-helper"]
        # Run it with a time limit; check the helper exists after.
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=120.0)
            if proc.returncode != 0:
                logger.warning("[cert] netbox cert helper self-provision failed: %s",
                               (out or b"").decode(errors="replace")[-500:])
                return False
            return os.path.exists(_NETBOX_INSTALL_CERT_HELPER)
        except Exception as e:  # noqa: BLE001
            logger.warning("[cert] netbox cert helper self-provision exception: %s", e)
            return False

    async def _install_netbox_cert(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Install an LE cert onto this host's NetBox nginx via the root helper.
        Mirrors netbox_spoke's INSTALL_CERT: validate the fullchain+privkey pair
        in-process, then run /usr/local/bin/lm-netbox-install-cert <crt> <key>."""
        # Read and check the cert parts.
        domain = data.get("domain", "") or ""
        fullchain = data.get("fullchain", "") or ""
        privkey = data.get("privkey", "") or ""
        if not fullchain or not privkey:
            return {"status": "ERROR", "message": "missing cert material"}
        if "BEGIN CERTIFICATE" not in fullchain or "PRIVATE KEY" not in privkey:
            return {"status": "ERROR", "message": "fullchain/privkey not PEM"}
        # Self-heal: the netbox-server role provisions the cert helper at
        # install.sh --infra-only time, but if it's missing (deleted / drifted /
        # role reloaded partially) re-provision it on demand instead of failing
        # and requiring a manual reinstall. The generic agent unit is User=root
        # (install_agent.sh:476) so this can write /usr/local/bin + /etc/sudoers.d
        # directly — no sudo needed. Only hit on the rare missing-helper path.
        # Provision the helper if missing.
        if not os.path.exists(_NETBOX_INSTALL_CERT_HELPER):
            logger.info("[cert] %s → netbox-server: helper %s missing — "
                        "self-provisioning…", domain, _NETBOX_INSTALL_CERT_HELPER)
            ok = await self._provision_netbox_cert_helper()
            if not ok or not os.path.exists(_NETBOX_INSTALL_CERT_HELPER):
                logger.warning("[cert] %s → netbox-server: FAILED — helper missing "
                               "and self-provision failed", domain)
                return {"status": "ERROR",
                        "message": ("cert helper missing and self-provision failed "
                                    "(re-load the netbox-server role)")}
        # Write the PEMs to private temp files.
        crt_tmp = key_tmp = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".crt.pem", delete=False) as cf:
                cf.write(fullchain); crt_tmp = cf.name
            with tempfile.NamedTemporaryFile("w", suffix=".key.pem", delete=False) as kf:
                kf.write(privkey); key_tmp = kf.name
            os.chmod(crt_tmp, 0o600); os.chmod(key_tmp, 0o600)
            # Check the cert and key load together.
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(crt_tmp, key_tmp)
            except Exception as e:  # noqa: BLE001
                logger.warning("[cert] %s → netbox-server: FAILED — validation: %s", domain, e)
                return {"status": "ERROR", "message": f"cert validation failed (helper not called): {e}"}
            # sudo -n works whether the agent runs as root or an unprivileged
            # user with the netbox sudoers grant; the helper re-validates + swaps.
            # Run the helper with sudo and a time limit.
            try:
                proc = await asyncio.create_subprocess_exec(
                    "sudo", "-n", _NETBOX_INSTALL_CERT_HELPER, crt_tmp, key_tmp,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=20.0)
            except asyncio.TimeoutError:
                try: proc.kill()
                except (ProcessLookupError, UnboundLocalError): pass
                return {"status": "ERROR", "message": "cert-install helper timed out"}
            except Exception as e:  # noqa: BLE001
                return {"status": "ERROR", "message": f"cert-install helper invocation failed: {e}"}
            # OK output means installed; anything else is an error.
            out = (out_b or b"").decode(errors="replace").strip()
            err = (err_b or b"").decode(errors="replace").strip()
            if proc.returncode == 0 and out.startswith("OK"):
                logger.info("[cert] %s → netbox-server: installed — %s", domain, out[2:].strip() or out)
                return {"status": "SUCCESS", "message": out[2:].strip() or out or "installed on netbox-server"}
            msg = err or out or f"helper exit {proc.returncode}"
            logger.warning("[cert] %s → netbox-server: FAILED — %s", domain, msg)
            return {"status": "ERROR", "message": msg}
        finally:
            # Always remove the temp files.
            for p in (crt_tmp, key_tmp):
                if p:
                    try: os.unlink(p)
                    except OSError: pass

    async def _install_ldap_cert(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Install an LE cert onto this host's OpenLDAP (ldaps) via the root
        helper dropped by the ldap installer (--infra-only). Mirrors
        :meth:`_install_netbox_cert`: validate the fullchain+privkey pair
        in-process, then run ``sudo -n /usr/local/bin/lm-ldap-install-cert
        <crt> <key>`` which atomically swaps the slapd TLS material + reloads."""
        # Read and check the cert parts.
        domain = data.get("domain", "") or ""
        fullchain = data.get("fullchain", "") or ""
        privkey = data.get("privkey", "") or ""
        if not fullchain or not privkey:
            return {"status": "ERROR", "message": "missing cert material"}
        if "BEGIN CERTIFICATE" not in fullchain or "PRIVATE KEY" not in privkey:
            return {"status": "ERROR", "message": "fullchain/privkey not PEM"}
        # The helper must exist.
        if not os.path.exists(_LDAP_INSTALL_CERT_HELPER):
            return {"status": "ERROR",
                    "message": (f"cert helper {_LDAP_INSTALL_CERT_HELPER} missing — "
                                "is this the ldap-server host? (re-load the "
                                "ldap-server role)")}
        # Write the PEMs to private temp files.
        crt_tmp = key_tmp = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".crt.pem", delete=False) as cf:
                cf.write(fullchain); crt_tmp = cf.name
            with tempfile.NamedTemporaryFile("w", suffix=".key.pem", delete=False) as kf:
                kf.write(privkey); key_tmp = kf.name
            os.chmod(crt_tmp, 0o600); os.chmod(key_tmp, 0o600)
            # Check the cert and key load together.
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(crt_tmp, key_tmp)
            except Exception as e:  # noqa: BLE001
                logger.warning("[cert] %s → ldap-server: FAILED — validation: %s", domain, e)
                return {"status": "ERROR", "message": f"cert validation failed (helper not called): {e}"}
            # Run the helper with sudo and a time limit.
            try:
                proc = await asyncio.create_subprocess_exec(
                    "sudo", "-n", _LDAP_INSTALL_CERT_HELPER, crt_tmp, key_tmp,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=20.0)
            except asyncio.TimeoutError:
                try: proc.kill()
                except (ProcessLookupError, UnboundLocalError): pass
                return {"status": "ERROR", "message": "cert-install helper timed out"}
            except Exception as e:  # noqa: BLE001
                return {"status": "ERROR", "message": f"cert-install helper invocation failed: {e}"}
            # OK output means installed; anything else is an error.
            out = (out_b or b"").decode(errors="replace").strip()
            err = (err_b or b"").decode(errors="replace").strip()
            if proc.returncode == 0 and out.startswith("OK"):
                logger.info("[cert] %s → ldap-server: installed — %s", domain, out[2:].strip() or out)
                return {"status": "SUCCESS", "message": out[2:].strip() or out or "installed on ldap-server"}
            msg = err or out or f"helper exit {proc.returncode}"
            logger.warning("[cert] %s → ldap-server: FAILED — %s", domain, msg)
            return {"status": "ERROR", "message": msg}
        finally:
            # Always remove the temp files.
            for p in (crt_tmp, key_tmp):
                if p:
                    try: os.unlink(p)
                    except OSError: pass

    async def _install_zabbix_cert(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Install an LE cert on the Zabbix web frontend's nginx. The agent is
        root: validate the pair, back up the current files, write the new ones
        (keeping owner/group/mode), ``nginx -t`` (roll back on failure), then
        reload nginx."""
        # Read and check the cert parts.
        domain = data.get("domain", "") or ""
        fullchain = data.get("fullchain", "") or ""
        privkey = data.get("privkey", "") or ""
        if not fullchain or not privkey:
            return {"status": "ERROR", "message": "missing cert material"}
        if "BEGIN CERTIFICATE" not in fullchain or "PRIVATE KEY" not in privkey:
            return {"status": "ERROR", "message": "fullchain/privkey not PEM"}
        # Must be the Zabbix web host.
        if not is_zabbix_web_host():
            return {"status": "ERROR",
                    "message": (f"{_ZABBIX_NGINX_CONF} missing — is this the Monitoring "
                                "server host? (re-load the zabbix-server role)")}
        # Find the cert and key paths in the nginx config.
        try:
            conf = Path(_ZABBIX_NGINX_CONF).read_text()
        except OSError as e:
            return {"status": "ERROR", "message": f"cannot read {_ZABBIX_NGINX_CONF}: {e}"}
        crt_path, key_path = _zabbix_nginx_cert_paths(conf)
        if not crt_path or not key_path:
            return {"status": "ERROR",
                    "message": (f"{_ZABBIX_NGINX_CONF} has no ssl_certificate — the web UI "
                                "is HTTP-only (re-load zabbix-server with self_signed)")}
        # Write the PEMs to a private temp folder.
        tmpdir = tempfile.mkdtemp(prefix="lm-zbxcert-")
        try:
            tc, tk = os.path.join(tmpdir, "c.pem"), os.path.join(tmpdir, "k.pem")
            Path(tc).write_text(fullchain); Path(tk).write_text(privkey)
            os.chmod(tk, 0o600)
            # Check the cert and key load together.
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(tc, tk)
            except Exception as e:  # noqa: BLE001
                logger.warning("[cert] %s → zabbix-server: FAILED — validation: %s", domain, e)
                return {"status": "ERROR", "message": f"cert validation failed: {e}"}

            def _swap(path, content, default_mode):
                """Back up and replace a file, keeping its owner and mode.

                Args:
                    path: file to replace.
                    content: new text.
                    default_mode: mode used when the file did not exist.

                Returns:
                    True if the file existed before.
                """
                st = os.stat(path) if os.path.exists(path) else None
                if st:
                    shutil.copy2(path, path + ".lm-bak")
                os.makedirs(os.path.dirname(path), exist_ok=True)
                tmp = path + ".lm-new"
                Path(tmp).write_text(content)
                os.chmod(tmp, (st.st_mode & 0o777) if st else default_mode)
                if st:
                    os.chown(tmp, st.st_uid, st.st_gid)
                os.replace(tmp, path)
                return st is not None

            def _restore():
                """Put the backed-up cert and key files back."""
                for pth in (crt_path, key_path):
                    if os.path.exists(pth + ".lm-bak"):
                        os.replace(pth + ".lm-bak", pth)

            # Swap in the new files, then test the nginx config.
            had_crt = _swap(crt_path, fullchain, 0o644)
            had_key = _swap(key_path, privkey, 0o640)
            test = await asyncio.to_thread(
                subprocess.run, ["nginx", "-t"], capture_output=True, text=True, timeout=30)
            # Test failed: restore the old files.
            if test.returncode != 0:
                if had_crt and had_key:
                    _restore()
                msg = (test.stderr or test.stdout or "nginx -t failed").strip()[-400:]
                logger.warning("[cert] %s → zabbix-server: FAILED — nginx -t: %s (rolled back)",
                               domain, msg)
                return {"status": "ERROR", "message": f"nginx -t failed (rolled back): {msg}"}
            # Reload nginx.
            rl = await asyncio.to_thread(
                subprocess.run, ["systemctl", "reload", "nginx"],
                capture_output=True, text=True, timeout=30)
            if rl.returncode != 0:
                msg = (rl.stderr or rl.stdout or "reload failed").strip()[-400:]
                logger.warning("[cert] %s → zabbix-server: FAILED — nginx reload: %s", domain, msg)
                return {"status": "ERROR", "message": f"nginx reload failed: {msg}"}
            logger.info("[cert] %s → zabbix-server: installed %s and reloaded nginx",
                        domain, crt_path)
            return {"status": "SUCCESS",
                    "message": f"installed on Zabbix web UI ({crt_path}); nginx reloaded"}
        except Exception as e:  # noqa: BLE001
            logger.exception("[cert] %s → zabbix-server: FAILED", domain)
            return {"status": "ERROR", "message": f"install failed: {e}"}
        # Always remove the temp folder.
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def _render_netbox_sso_block(self, d: Dict[str, Any], cert_files: Optional[tuple] = None) -> str:
        """Build the sentinel-delimited SSO block for configuration.py (same
        sentinels as netbox/install.sh's LMSSOCFG helper, so either writer
        replaces the other's block in place).

        Uses the agent-owned ``lm_sso_backend`` module: its backend keeps the
        ``oidc`` name and authenticates with the hub's Entra certificate when
        ``cert_files`` is given, else with the client secret. Settings use
        ``SOCIAL_AUTH_*`` names because NetBox only forwards those (plus its
        own parameters) from configuration.py into Django settings."""
        import json as _json
        # Entra endpoint, group mapping, redirect URI and button label.
        tenant = str(d.get("tenant") or "")
        endpoint = "https://login.microsoftonline.com/%s/v2.0" % tenant
        group_map = d.get("group_map") or {}
        if not isinstance(group_map, dict):
            group_map = {}
        group_map = {str(k): str(v) for k, v in group_map.items()}
        su_groups = [str(g) for g in (d.get("superuser_groups") or []) if str(g).strip()]
        redirect_uri = str(d.get("redirect_uri") or "")
        label = str(d.get("login_button_label") or _NETBOX_SSO_LOGIN_LABEL)
        # Base settings.
        lines = [
            _NB_SSO_BEGIN,
            "# Do not edit by hand — managed by Lab Manager (Settings → Azure → NetBox SSO).",
            "REMOTE_AUTH_ENABLED = True",
            "REMOTE_AUTH_BACKEND = ['lm_sso_backend.EntraCertOIDCAuth']",
            "REMOTE_AUTH_AUTO_CREATE_USER = True",
            "REMOTE_AUTH_AUTO_CREATE_GROUPS = True",
            "SOCIAL_AUTH_OIDC_OIDC_ENDPOINT = %s" % repr(endpoint),
            "SOCIAL_AUTH_OIDC_KEY = %s" % repr(str(d.get("client_id") or "")),
            "SOCIAL_AUTH_OIDC_SECRET = %s" % repr("" if cert_files else str(d.get("client_secret") or "")),
        ]
        # Cert file paths in cert mode.
        if cert_files:
            lines += [
                "SOCIAL_AUTH_OIDC_CLIENT_CERT_FILE = %s" % repr(cert_files[0]),
                "SOCIAL_AUTH_OIDC_CLIENT_KEY_FILE = %s" % repr(cert_files[1]),
            ]
        # Scope, user name key, button label and group settings.
        lines += [
            "SOCIAL_AUTH_OIDC_SCOPE = ['openid', 'profile', 'email', 'offline_access']",
            "SOCIAL_AUTH_OIDC_USERNAME_KEY = 'preferred_username'",
            "SOCIAL_AUTH_BACKEND_ATTRS = {'oidc': (%s, 'microsoft')}" % repr(label),
            "SOCIAL_AUTH_LM_GROUP_MAP = %s" % _json.dumps(group_map),
            "SOCIAL_AUTH_LM_ALLOWED_GROUP = %s" % repr(str(d.get("allowed_group") or "")),
            "SOCIAL_AUTH_LM_SUPERUSER_GROUPS = %s" % _json.dumps(su_groups),
        ]
        # Note the redirect URI; HTTPS URIs need the HTTPS flag.
        if redirect_uri:
            lines.append("# Redirect URI registered in Entra: %s" % redirect_uri)
            if redirect_uri.lower().startswith("https://"):
                # NetBox sits behind nginx TLS; build https:// redirect URIs so
                # they match the one registered in Entra.
                lines.append("SOCIAL_AUTH_REDIRECT_IS_HTTPS = True")
        # Auth pipeline, then the end marker.
        lines += [
            "SOCIAL_AUTH_PIPELINE = (",
            "    'social_core.pipeline.social_auth.social_details',",
            "    'social_core.pipeline.social_auth.social_uid',",
            "    'social_core.pipeline.social_auth.auth_allowed',",
            "    'social_core.pipeline.social_auth.social_user',",
            "    'social_core.pipeline.user.get_username',",
            "    'social_core.pipeline.user.create_user',",
            "    'social_core.pipeline.social_auth.associate_user',",
            "    'social_core.pipeline.social_auth.load_extra_data',",
            "    'social_core.pipeline.user.user_details',",
            "    'lm_sso_backend.sync_entra_groups',",
            ")",
            _NB_SSO_END,
        ]
        return "\n".join(lines) + "\n"

    @staticmethod
    def _netbox_owner() -> tuple:
        """uid/gid NetBox runs as — taken from configuration.py's owner (the
        installer chowns the app tree to the service user)."""
        # Owner of configuration.py.
        st = os.stat(_NETBOX_CONFIG_PY)
        return st.st_uid, st.st_gid

    def _install_netbox_sso_files(self, data: Dict[str, Any]) -> Optional[tuple]:
        """Copy the backend module into NetBox and (when the hub sent its Entra
        cert) write the cert + key readable only by the NetBox user. Returns
        ``(cert_path, key_path)`` in cert mode, else ``None``. Raises OSError."""
        # Copy the backend module into NetBox, owned by the NetBox user.
        uid, gid = self._netbox_owner()
        with open(_NETBOX_SSO_BACKEND_SRC, "rb") as f:
            src = f.read()
        tmp = _NETBOX_SSO_BACKEND + ".lmtmp"
        with open(tmp, "wb") as f:
            f.write(src)
        os.chmod(tmp, 0o644)
        os.chown(tmp, uid, gid)
        os.replace(tmp, _NETBOX_SSO_BACKEND)

        # No cert sent: secret mode.
        cert_pem = str(data.get("client_cert_pem") or "")
        key_pem = str(data.get("client_key_pem") or "")
        if not (cert_pem.strip() and key_pem.strip()):
            return None
        # Private cert folder owned by the NetBox user.
        os.makedirs(_NETBOX_SSO_CERT_DIR, mode=0o700, exist_ok=True)
        os.chmod(_NETBOX_SSO_CERT_DIR, 0o700)
        os.chown(_NETBOX_SSO_CERT_DIR, uid, gid)
        # Write the cert and key files.
        paths = (os.path.join(_NETBOX_SSO_CERT_DIR, "client-cert.pem"),
                 os.path.join(_NETBOX_SSO_CERT_DIR, "client-key.pem"))
        for path, body in zip(paths, (cert_pem, key_pem)):
            tmp = path + ".lmtmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(body if body.endswith("\n") else body + "\n")
            os.chown(tmp, uid, gid)
            os.replace(tmp, path)
        return paths

    async def _apply_netbox_sso(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Write/replace/remove the Entra SSO block in NetBox's configuration.py
        and restart NetBox. Requires this to be a netbox-server host (deployed
        via netbox/install.sh --infra-only).

        Auth: the hub's Entra certificate (``client_cert_pem`` +
        ``client_key_pem``) when sent — the same app + cert the hub logs in
        with — else ``client_secret``. Older hubs send only a secret."""
        # Must be a NetBox host.
        enabled = bool(data.get("enabled", True))
        if not os.path.exists(_NETBOX_CONFIG_PY):
            return {"status": "ERROR",
                    "message": f"{_NETBOX_CONFIG_PY} not found — is this the netbox-server host?"}
        cert_files = None
        # Enabling: check fields and credentials, install files.
        if enabled:
            for f in ("tenant", "client_id"):
                if not str(data.get(f) or "").strip():
                    return {"status": "ERROR", "message": f"missing {f} (required to enable SSO)"}
            has_cert = bool(str(data.get("client_cert_pem") or "").strip()
                            and str(data.get("client_key_pem") or "").strip())
            if not has_cert and not str(data.get("client_secret") or "").strip():
                return {"status": "ERROR",
                        "message": "missing credentials — need the hub's Entra certificate or a client secret"}
            try:
                cert_files = self._install_netbox_sso_files(data)
            except OSError as e:
                return {"status": "ERROR", "message": f"cannot install SSO backend/cert: {e}"}
            # Ensure the OIDC extra is present (idempotent, best-effort).
            # Make sure the OIDC extra is installed.
            try:
                proc = await asyncio.create_subprocess_exec(
                    _NETBOX_VENV_PIP, "install", "social-auth-core[openidconnect]", "--no-cache-dir",
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
                await asyncio.wait_for(proc.wait(), timeout=120.0)
            except Exception as e:  # noqa: BLE001
                logger.warning("netbox-sso: pip extra install failed (continuing): %s", e)
        # Read the current config.
        try:
            with open(_NETBOX_CONFIG_PY, "r") as f:
                cur = f.read()
        except OSError as e:
            return {"status": "ERROR", "message": f"cannot read configuration.py: {e}"}
        # Splice out any existing sentinel block first.
        # Remove any existing SSO block.
        b = cur.find(_NB_SSO_BEGIN)
        without = cur
        if b != -1:
            e = cur.find(_NB_SSO_END, b)
            if e != -1:
                e_end = cur.find("\n", e)
                e_end = len(cur) if e_end == -1 else e_end + 1
                without = cur[:b].rstrip("\n") + "\n" + cur[e_end:]
        # Add the new block, or remove cert files when disabling.
        if enabled:
            new = without.rstrip() + "\n\n" + self._render_netbox_sso_block(data, cert_files)
        else:
            new = without  # disable = remove the block
            for name in ("client-cert.pem", "client-key.pem"):
                try:
                    os.unlink(os.path.join(_NETBOX_SSO_CERT_DIR, name))
                except OSError:
                    pass
        # No change: done.
        mode = "certificate" if cert_files else ("secret" if enabled else "off")
        if new == cur:
            return {"status": "SUCCESS", "message": "SSO config unchanged", "changed": False,
                    "auth_mode": mode}
        # Write the config, keeping owner and mode.
        try:
            st = os.stat(_NETBOX_CONFIG_PY)
            tmp = _NETBOX_CONFIG_PY + ".lmtmp"
            with open(tmp, "w") as f:
                f.write(new)
            os.chmod(tmp, st.st_mode & 0o777)
            os.chown(tmp, st.st_uid, st.st_gid)
            os.replace(tmp, _NETBOX_CONFIG_PY)
        except OSError as e:
            return {"status": "ERROR", "message": f"cannot write configuration.py: {e}"}
        # Restart NetBox.
        try:
            proc = await asyncio.create_subprocess_exec(
                "systemctl", "restart", "netbox", "netbox-rq",
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
            _, err_b = await asyncio.wait_for(proc.communicate(), timeout=60.0)
            if proc.returncode != 0:
                return {"status": "ERROR",
                        "message": f"config written but restart failed: {(err_b or b'').decode(errors='replace')[:200]}"}
        except Exception as e:  # noqa: BLE001
            return {"status": "ERROR", "message": f"config written but restart failed: {e}"}
        # Done.
        logger.info("netbox-sso: %s SSO on this NetBox host (auth=%s) + restarted.",
                    "ENABLED" if enabled else "DISABLED", mode)
        return {"status": "SUCCESS",
                "message": f"SSO {'enabled' if enabled else 'disabled'} on netbox-server + restarted",
                "changed": True, "auth_mode": mode}

    async def _test_netbox_sso(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Probe NetBox's OIDC begin URL (/oauth/login/oidc/) on localhost and
        confirm it redirects to Entra with the expected params. No browser / no
        real auth — just proves the backend is wired and the app values match."""
        import urllib.parse as _up
        # Must be a NetBox host; read expected values.
        if not os.path.exists(_NETBOX_CONFIG_PY):
            return {"status": "ERROR", "message": "not the netbox-server host"}
        exp_tenant = str(data.get("tenant") or "")
        exp_client = str(data.get("client_id") or "")
        exp_redirect = str(data.get("redirect_uri") or "")
        # Use the configured redirect host as the Host header so ALLOWED_HOSTS +
        # the generated redirect_uri match what a real login would produce.
        # Host header from the redirect URI.
        host_hdr = ""
        try:
            if exp_redirect:
                host_hdr = _up.urlparse(exp_redirect).netloc
        except Exception:  # noqa: BLE001
            host_hdr = ""

        def _probe():
            """Request the OIDC begin URL locally without following redirects.

            Returns:
                dict with HTTP code, Location header and any error.
            """
            # Imports and a context that skips cert checks for localhost.
            import ssl as _ssl, urllib.request as _ur, urllib.error as _ue
            ctx = _ssl._create_unverified_context()

            class _NoRedirect(_ur.HTTPRedirectHandler):
                """URL opener handler that does not follow redirects."""
                def redirect_request(self, *a, **k):  # noqa: ANN001
                    """Return None so the redirect is not followed."""
                    return None
            # Opener with no redirects; keep the Host header.
            opener = _ur.build_opener(_NoRedirect, _ur.HTTPSHandler(context=ctx))
            headers = {"Host": host_hdr} if host_hdr else {}
            # Try HTTPS then HTTP.
            for base in ("https://127.0.0.1", "http://127.0.0.1"):
                url = base + "/oauth/login/oidc/"
                try:
                    resp = opener.open(_ur.Request(url, headers=headers), timeout=8)
                    return {"code": resp.getcode(), "location": resp.headers.get("Location", "")}
                except _ue.HTTPError as e:
                    loc = e.headers.get("Location", "") if e.headers else ""
                    if e.code in (301, 302, 303, 307, 308) and loc:
                        return {"code": e.code, "location": loc}
                    # non-redirect HTTP error (e.g. 400 ALLOWED_HOSTS, 404 backend
                    # not mounted) — report it; try the other scheme first.
                    last = {"code": e.code, "location": "", "error": f"HTTP {e.code}"}
                    continue
                except Exception as ex:  # noqa: BLE001
                    last = {"code": 0, "location": "", "error": str(ex)}
                    continue
            # Last error, if any.
            return locals().get("last", {"code": 0, "location": "", "error": "no response"})

        # Run the probe in a thread.
        try:
            r = await asyncio.to_thread(_probe)
        except Exception as e:  # noqa: BLE001
            return {"status": "ERROR", "message": f"probe failed: {e}"}

        # Pull tenant, client and redirect URI from the Location header.
        loc = r.get("location") or ""
        to_entra = "login.microsoftonline.com" in loc
        found = {"authorize_url": loc.split("?")[0] if loc else "",
                 "tenant": "", "client_id": "", "redirect_uri": ""}
        if to_entra:
            try:
                parsed = _up.urlparse(loc)
                found["tenant"] = parsed.path.strip("/").split("/")[0]
                q = _up.parse_qs(parsed.query)
                found["client_id"] = (q.get("client_id") or [""])[0]
                found["redirect_uri"] = (q.get("redirect_uri") or [""])[0]
            except Exception:  # noqa: BLE001
                pass
        # Compare with expected values.
        matches = {
            "tenant": bool(exp_tenant) and found["tenant"] == exp_tenant,
            "client_id": bool(exp_client) and found["client_id"] == exp_client,
            "redirect_uri": (not exp_redirect) or found["redirect_uri"] == exp_redirect,
        }
        # Pick the message.
        ok = to_entra and matches["tenant"] and matches["client_id"] and matches["redirect_uri"]
        if ok:
            msg = "OK — NetBox redirects to Entra with the expected tenant, client ID and redirect URI."
        elif to_entra:
            bad = [k for k in ("tenant", "client_id", "redirect_uri") if not matches[k]]
            msg = "Redirects to Entra but mismatched: " + ", ".join(bad) + \
                  " (check the app registration / redirect URI)."
        elif r.get("code") in (301, 302, 303, 307, 308):
            msg = f"Login redirected to {loc[:120] or '(none)'} — not Entra. Is the OIDC backend enabled?"
        elif r.get("code") == 404:
            msg = "OIDC begin URL 404 — the social-auth backend isn't mounted (SSO block not applied?)."
        elif r.get("code") == 400:
            msg = "HTTP 400 (ALLOWED_HOSTS?) — NetBox rejected the Host; add the redirect host to ALLOWED_HOSTS."
        else:
            msg = r.get("error") or f"unexpected response (HTTP {r.get('code')})"
        # Reply.
        return {"status": "SUCCESS", "ok": ok, "redirects_to_entra": to_entra,
                "http_code": r.get("code"), "found": found, "matches": matches, "message": msg}

    async def handle_command(self, command_type: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """Dispatch an agent command (roles, deploys, certs, SSO, files) and return its reply.

        Args:
            command_type: command name (case-insensitive).
            data: command payload.

        Returns:
            reply dict with status and command-specific fields.
        """
        # Normalise the command.
        cmd = command_type.upper()

        # Version query.
        if cmd == "GET_VERSION":
            return {"status": "SUCCESS", "version": self.get_version()}

        if cmd == "AGENT_FIREWALL_SNMP":
            from firewall_snmp import poll_firewall
            return await poll_firewall(data)

        # ── Generic dumb-executor primitives ────────────────────────────────
        # The Agent runs whatever the spoke tells it — no product knowledge. The
        # spoke holds the logic; these are the hands. RUN_COMMAND (allowlist, or
        # allow_shell for spoke-trusted commands) + WRITE_FILE (place a file, e.g.
        # a TLS cert). Both return the raw runner/writer dict as ``result``.
        # Run a local command.
        if cmd == "RUN_COMMAND":
            from command_runner import run_local_command
            res = await asyncio.to_thread(
                run_local_command,
                data.get("command", ""),
                bool(data.get("allow_shell", False)),
                float(data.get("timeout", 30.0) or 30.0))
            return {"status": "SUCCESS" if res.get("ok") else "ERROR",
                    "result": res, "message": res.get("error", "")}

        # Write a local file.
        if cmd == "WRITE_FILE":
            from command_runner import write_local_file
            res = await asyncio.to_thread(
                write_local_file,
                data.get("path", ""),
                data.get("content", ""),
                b64=data.get("b64", ""),
                mode=int(data.get("mode", 0o600)),
                mkdirs=bool(data.get("mkdirs", True)),
                atomic=bool(data.get("atomic", True)))
            return {"status": "SUCCESS" if res.get("ok") else "ERROR",
                    "result": res, "message": res.get("error", "")}

        # Install a cert for LDAP, Zabbix or NetBox.
        if cmd == "INSTALL_CERT":
            # A generic agent host that ran a *-server deploy role holds the root
            # cert helper for that service. The hub tags the target service in the
            # payload (module_type), so route to the matching helper: ldap-server
            # → OpenLDAP/ldaps, else netbox-server → NetBox nginx (the historical
            # default). Both validate the pair in-process then hand 0600 temp
            # files to the root helper that atomically swaps + reloads the service.
            if (data or {}).get("module_type") == "ldap-server":
                return await self._install_ldap_cert(data)
            if (data or {}).get("module_type") == "zabbix-server":
                return await self._install_zabbix_cert(data)
            return await self._install_netbox_cert(data)

        # Test NetBox SSO.
        if cmd == "NETBOX_TEST_SSO":
            # Verify the SSO wiring without a browser: hit NetBox's OIDC begin
            # URL on localhost and confirm it 302s to Entra with the expected
            # tenant/client_id/redirect_uri. Catches most misconfig (backend not
            # loaded, wrong tenant, mismatched client_id/redirect) short of a
            # real user auth.
            return await self._test_netbox_sso(data)

        # Apply NetBox SSO settings.
        if cmd == "NETBOX_APPLY_SSO":
            # Apply (or remove) Entra ID OIDC SSO on this host's NetBox live —
            # the agent is root here and the netbox-server deploy already placed
            # the app + SSO pipeline. Writes the SAME sentinel block install.sh
            # --netbox-sso-* writes (so a later installer re-run stays in sync),
            # then restarts NetBox. Reuses the LM hub's Entra app (tenant +
            # client_id) with a client secret the hub supplies.
            return await self._apply_netbox_sso(data)

        # Read-only: each IPv4 address with its MAC and static/DHCP mode, so
        # the hub can reserve statically addressed hosts in DHCP.
        if cmd == "GET_HOST_ADDRESSING":
            addresses = await asyncio.to_thread(_host_addressing)
            if addresses is None:
                return {"status": "ERROR", "message": "could not read host addresses"}
            return {"status": "SUCCESS", "addresses": addresses}

        # Available, installed and active roles and deploy status.
        if cmd == "GET_AVAILABLE_ROLES":
            installed_deploy_roles = _installed_deploy_roles()
            active_deploy_roles = await asyncio.to_thread(
                _active_deploy_roles, installed_deploy_roles)
            configured_workers = _configured_service_workers()
            return {"status": "SUCCESS",
                    "roles": list(_ROLE_MAP.keys()),
                    "deploy_roles": list(_DEPLOY_ROLES.keys()),
                    "installed_deploy_roles": installed_deploy_roles,
                    "active_deploy_roles": active_deploy_roles,
                    "configured_worker_roles": [
                        item["role"] for item in configured_workers],
                    "configured_workers": configured_workers,
                    "service_addresses": _local_service_addresses(),
                    "deploy": (list(self._deploy_status_by_role.values()) or [{"state": "idle"}])[-1],
                    "deploys": list(self._deploy_status_by_role.values()),
                    "active": [{"role": r,
                                "sub_spoke_id": e["conn"].spoke_id,
                                "module_type": e["conn"].module_type}
                               for r, e in self._roles.items()]}

        # Confirm a sub-spoke id belongs to this agent.
        if cmd == "VOUCH_SUBSPOKE":
            # Parent attestation for parent-auto-approve (H3). The hub asks this
            # base agent — over the signed request_response channel — whether
            # <sub_spoke_id> is one of the role sub-spokes it actually spawned
            # and tracks. A signed yes lets the hub auto-approve + tenant-bind
            # the child WITHOUT trusting the child's self-claimed
            # parent_spoke_id (which is an unsigned WS-auth frame field); a no
            # (or an unknown id) leaves the child pending admin approval. This
            # closes the hostname-spoof sub-issue: identity is the parent's
            # signed vouch, not the child's string claim.
            #
            # Read-only over the in-memory role registry, so it's safe to
            # answer the moment the session key is pushed — the hub's vouch
            # request can land before this agent is fully approved, and signing
            # uses whatever current key the control plane holds. vouched=True
            # only for a sub_spoke_id this agent spawned (RoleConnection
            # registry keyed by sub_id = f"{base_id}-{role_name}").
            sub_id = (data or {}).get("sub_spoke_id", "")
            vouched = bool(sub_id) and any(
                e["conn"].spoke_id == sub_id for e in self._roles.values())
            return {"status": "SUCCESS",
                    "data": {"vouched": vouched, "sub_spoke_id": sub_id}}

        # Load a role.
        if cmd == "LOAD_ROLE":
            # Need a role name.
            role_name = data.get("role")
            if not role_name:
                return {"status": "ERROR", "message": "role is required"}
            # Deploy roles: run an external install script in the background.
            # The agent does not host a sub-spoke; the deployed service connects
            # separately under its own spoke_id.
            # Deploy role: refuse if running or already installed (unless forced), else start it.
            if role_name in _DEPLOY_ROLES:
                existing_task = self._deploy_tasks.get(role_name)
                if existing_task and not existing_task.done():
                    return {"status": "ERROR",
                            "message": f"A deployment of '{role_name}' is already running",
                            "deploy_status": self._deploy_status_by_role.get(role_name)}
                # Idempotent, mirroring the hosted-role no-op below: a deploy
                # role that is ALREADY installed is not re-installed. The hub
                # re-pushes LOAD_ROLE for every recorded role when an agent
                # reconnects, so without this a reboot re-ran the Kea/Unbound
                # installer every time. ``force`` keeps the deliberate
                # re-install/repair path available.
                if not data.get("force") and _deploy_role_installed(role_name):
                    return {"status": "SUCCESS", "role": role_name,
                            "module_type": _DEPLOY_ROLES[role_name]["module_type"],
                            "deploy": True, "already_installed": True,
                            "message": (f"Role '{role_name}' is already installed "
                                        f"— not re-deploying (pass force to re-run "
                                        f"the installer)")}
                spec = _DEPLOY_ROLES[role_name]
                deploy_cmd = self._build_deploy_cmd(role_name, spec,
                                                    data.get("config") or {})
                self._deploy_tasks[role_name] = asyncio.create_task(
                    self._run_deploy(role_name, deploy_cmd))
                return {"status": "SUCCESS", "role": role_name,
                        "module_type": spec["module_type"], "deploy": True,
                        "message": f"Deployment of '{role_name}' started in background"}
            # Unknown role.
            if role_name not in _ROLE_MAP:
                return {"status": "ERROR", "message": f"Unknown role '{role_name}'",
                        "available": list(_ROLE_MAP.keys()) + list(_DEPLOY_ROLES.keys())}
            # Idempotent: re-loading an already-hosted role is a no-op success
            # (boot _seed + a runtime LOAD could otherwise double-spawn).
            # Already loaded.
            if role_name in self._roles:
                if role_name == "llm" and self.llm_post_install_retry:
                    self._schedule_llm_post_install_retry()
                return {"status": "SUCCESS", "role": role_name,
                        "sub_spoke_id": self._roles[role_name]["conn"].spoke_id,
                        "module_type": _ROLE_MAP[role_name][2],
                        "message": f"Role '{role_name}' already loaded"}
            # Install, then load the role class.
            # Keep the retry pending until the role is registered so its repair
            # task can re-stage the units. It never starts Ollama; only the
            # hub does, with LLM_START_RUNTIME.
            if role_name == "llm":
                self.llm_post_install_retry = True
            install_result = await self._install_role(role_name)
            if install_result["status"] != "SUCCESS":
                return install_result
            # Staging + daemon-reload succeeded; clear the retry flag.
            if role_name == "llm":
                if self._llm_post_install_error is None:
                    self.llm_post_install_retry = False
            role_config = data.get("config", {})
            sub_spoke_id = f"{self.spoke_id}-{role_name}"
            inst = self._sync_load_role(role_name, role_config, sub_spoke_id)
            if inst is None:
                return {"status": "ERROR", "message": f"Could not load role '{role_name}'"}
            # Module type for the role.
            _, _, mtype, _ = _ROLE_MAP[role_name]
            # Spawn a RoleConnection sub-spoke: an independent hub connection
            # under {base}-{role} with the role's module_type. The hub routes
            # role commands to it via get_spoke_by_type and auto-approves it via
            # the parent agent (parent_spoke_id). The base agent does NOT morph
            # — it stays "agent" and hosts this sub-spoke alongside any others.
            # Need the control plane and RoleConnection.
            cp = getattr(self, "control_plane", None)
            if cp is None:
                return {"status": "ERROR",
                        "message": "Agent control plane not wired — cannot spawn role connection"}
            if RoleConnection is None:
                return {"status": "ERROR",
                        "message": "RoleConnection unavailable — control_plane module "
                                   "not fully loaded"}
            # Start the role's own hub connection and remember it.
            conn = RoleConnection(role_name, base_id=self.spoke_id,
                                  hub_url=cp.hub_url, role_instance=inst)
            # Back-reference so this role's SPOKE_UPDATE handler can reload just
            # itself instead of os._exit(3)ing every role hosted in this process.
            conn.agent_control_plane = cp
            task = asyncio.create_task(conn.run())
            self._roles[role_name] = {"instance": inst, "conn": conn, "task": task}
            if role_name == "llm" and self.llm_post_install_retry:
                self._schedule_llm_post_install_retry()
            self._persist_loaded_roles()
            return {"status": "SUCCESS", "role": role_name, "module_type": mtype,
                    "sub_spoke_id": sub_spoke_id,
                    "message": f"Role '{role_name}' hosted as sub-spoke {sub_spoke_id} ({mtype})"}

        # Deploy status.
        if cmd == "GET_DEPLOY_STATUS":
            # netbox_installed survives an agent reload (which clears the live
            # in-memory statuses), so the WebUI can persistently offer the
            # "reset NetBox admin password" knob on nodes that ran the
            # netbox-server role.
            #
            # ``deploys`` lists EVERY deploy role's status (keyed by role in
            # _deploy_status_by_role), not just the most-recently-loaded one —
            # a single ``deploy``/``active_role`` pair here used to clobber the
            # first deploy's tracking the moment a SECOND deploy role was
            # loaded (e.g. dns-server then dhcp-server), so the WebUI's
            # "roles:" badge line only ever showed the last one installed.
            # ``deploy``/``active_role`` are kept (most-recent-by-start) for
            # back-compat with any caller still reading the singular shape.
            # Latest deploy plus all deploy and role state.
            installed_deploy_roles = _installed_deploy_roles()
            deploys = list(self._deploy_status_by_role.values())
            last = deploys[-1] if deploys else {"state": "idle"}
            last_role = last.get("role") if deploys else None
            return {"status": "SUCCESS", "deploy": last,
                    "deploys": deploys,
                    "active_role": last_role,
                    "installed_deploy_roles": installed_deploy_roles,
                    "active_deploy_roles": await asyncio.to_thread(
                        _active_deploy_roles, installed_deploy_roles),
                    "netbox_installed": "netbox-server" in installed_deploy_roles}

        # Clear a finished deploy's status.
        if cmd == "CLEAR_DEPLOY_STATUS":
            # Dismiss a stuck "failed"/"error"/"completed" badge for one deploy
            # role. Only ever removes the IN-MEMORY tracking entry — it does
            # NOT touch the actual installed service, so this is purely a UI
            # acknowledgement, not a retry or uninstall. A "running" deploy
            # can't be cleared (nothing to acknowledge yet; wait for it to
            # finish). Re-loading the role starts a fresh entry regardless.
            # Need a role; refuse while it is still running.
            role_name = (data or {}).get("role")
            if not role_name:
                return {"status": "ERROR", "message": "role is required"}
            entry = self._deploy_status_by_role.get(role_name)
            if not entry:
                return {"status": "SUCCESS", "message": f"No deploy status for '{role_name}' to clear."}
            if entry.get("state") == "running":
                return {"status": "ERROR",
                        "message": f"Deploy of '{role_name}' is still running — wait for it to finish."}
            # Drop the entry.
            del self._deploy_status_by_role[role_name]
            return {"status": "SUCCESS", "message": f"Cleared deploy status for '{role_name}'."}

        # Reset the NetBox admin password.
        if cmd == "NETBOX_RESET_ADMIN_PASSWORD":
            # Reset the admin password on the NetBox app this agent deployed
            # (netbox-server role). Runs install.sh's fast --reset-admin-password
            # path (no reinstall) and returns the result inline for the WebUI.
            # Password and user name from the payload.
            pw = data.get("password") or (data.get("config") or {}).get("admin_password")
            user = (data.get("username") or (data.get("config") or {}).get("admin_user")
                    or "admin")
            if not pw:
                return {"status": "ERROR", "message": "password is required"}
            # Run the installer's reset option.
            reset_cmd = ["bash", "-c",
                         "exec </dev/null; curl -sSL "
                         "https://raw.githubusercontent.com/lbockenstedt/netbox/main/install.sh "
                         "| bash -s -- --reset-admin-password " + shlex.quote(str(pw))
                         + " --admin-user " + shlex.quote(str(user))]
            # Run it and report the result.
            try:
                proc = await asyncio.create_subprocess_exec(
                    *reset_cmd, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT)
                stdout, _ = await proc.communicate()
                rc = proc.returncode
                tail = (stdout or b"").decode(errors="replace")[-1500:]
                if rc == 0:
                    logger.info("NetBox admin password reset for '%s'.", user)
                    return {"status": "SUCCESS",
                            "message": f"Admin password reset for '{user}'.", "tail": tail}
                logger.error("NetBox admin password reset failed (rc=%s):\n%s", rc, tail)
                return {"status": "ERROR",
                        "message": f"Reset failed (rc={rc}) — is NetBox installed on this node?",
                        "tail": tail}
            except Exception as e:
                logger.error("NetBox admin password reset raised: %s", e)
                return {"status": "ERROR", "message": str(e)}

        # This host's primary IP and short host name.
        if cmd == "GET_PRIMARY_IP":
            # Address other hosts on this node's LAN reach it at (the hub uses it
            # to point a tenant's monitoring agents at the local proxy).
            def _primary_ip():
                """Return the local address used for outbound traffic (no packets are sent)."""
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
                    sk.connect(("192.0.2.1", 9))
                    return sk.getsockname()[0]
            # Run it in a thread.
            try:
                return {"status": "SUCCESS", "ip": await asyncio.to_thread(_primary_ip),
                        "hostname": socket.gethostname().split(".")[0]}
            except OSError as e:
                return {"status": "ERROR", "message": str(e)}

        # Uninstall a deploy role.
        if cmd == "UNINSTALL_ROLE":
            # The true inverse of a deploy-role install. UNLOAD_ROLE only stops
            # and disables the units, which leaves the node reporting the role
            # as "installed (stopped)" indefinitely because the installed badge
            # is driven by the service binary still being present. This removes
            # the packages, LM-authored sidecar units and config/state trees so
            # a decommissioned node stops advertising a role it no longer runs.
            # Only roles with a purge spec.
            role_name = data.get("role")
            if role_name not in _DEPLOY_ROLE_PURGE:
                return {
                    "status": "ERROR",
                    "message": (
                        f"Role '{role_name}' cannot be uninstalled "
                        f"(supported: {', '.join(sorted(_DEPLOY_ROLE_PURGE))})."
                    ),
                }
            # Leave non-LM software alone.
            if _deploy_role_foreign(role_name):
                self._deploy_status_by_role.pop(role_name, None)
                return _foreign_deploy_role_reply(role_name, "uninstalled")
            # Same guards as UNLOAD_ROLE, and for the same reasons — purging the
            # server out from under a live management sub-spoke or a running
            # deploy would leave both in an undefined state.
            # Refuse while the management role is loaded or a deploy runs.
            module_role = role_name.removesuffix("-server")
            if module_role in self._roles:
                return {
                    "status": "ERROR",
                    "message": (
                        f"Unload the '{module_role}' management role before "
                        f"uninstalling '{role_name}'."
                    ),
                }
            if (self._deploy_tasks.get(role_name)
                    and not self._deploy_tasks[role_name].done()):
                return {
                    "status": "ERROR",
                    "message": f"Deployment of '{role_name}' is still running.",
                }
            # Purge in a thread and drop its deploy status.
            report = await asyncio.to_thread(_purge_deploy_role, role_name)
            self._deploy_status_by_role.pop(role_name, None)
            # Marker still there: report a partial uninstall.
            if report.get("marker_after"):
                # The binary surviving the purge is the one outcome we must not
                # report as success: the hub would drop the role assignment
                # while the node still advertises the role as installed.
                return {
                    "status": "ERROR",
                    "role": role_name,
                    "deploy": True,
                    "report": report,
                    "message": (
                        f"Uninstall of '{role_name}' did not complete — "
                        f"{report.get('marker')} is still present. "
                        + ("; ".join(report.get("errors") or [])
                           or "the package may be held or owned by another source.")
                    ),
                }
            # Report success.
            removed = ", ".join(report.get("packages_purged") or []) or "no packages"
            return {
                "status": "SUCCESS",
                "role": role_name,
                "deploy": True,
                "report": report,
                "message": (
                    f"Role '{role_name}' uninstalled ({removed} purged, "
                    f"{len(report.get('paths_removed') or [])} path(s) removed)"
                ),
            }

        # Unload a role.
        if cmd == "UNLOAD_ROLE":
            # Deploy roles without units: just forget them (the software stays).
            role_name = data.get("role")
            if role_name in _DEPLOY_ROLES and role_name not in _DEPLOY_ROLE_UNITS:
                # Deploy roles with no managed units (netbox-server, ldap-server,
                # ab) had NO unload path at all: they fell through to the hosted-
                # role branch, which reported "Role 'netbox-server' is not loaded"
                # as an ERROR. The hub only forgets an assignment when UNLOAD_ROLE
                # does NOT error (see _track_role_rpc), so the role stayed on
                # record forever and was re-pushed on every reconnect — there was
                # no way to stop the hub trying to deploy NetBox to a node.
                # Nothing to stop here, so report success and let the hub drop the
                # assignment. The installed software is left alone: unloading the
                # role means "stop managing/deploying this", not "uninstall".
                if (self._deploy_tasks.get(role_name)
                        and not self._deploy_tasks[role_name].done()):
                    return {
                        "status": "ERROR",
                        "message": f"Deployment of '{role_name}' is still running.",
                    }
                self._deploy_status_by_role.pop(role_name, None)
                return {
                    "status": "SUCCESS",
                    "role": role_name,
                    "deploy": True,
                    "message": (
                        f"Role '{role_name}' unloaded — the hub will no longer "
                        f"deploy it to this host (installed software left in place)"
                    ),
                }
            # Leave non-LM software alone.
            if role_name in _DEPLOY_ROLE_UNITS and _deploy_role_foreign(role_name):
                self._deploy_status_by_role.pop(role_name, None)
                return _foreign_deploy_role_reply(role_name, "unloaded")
            # Deploy roles with units: stop and disable them.
            if role_name in _DEPLOY_ROLE_UNITS:
                # Refuse while the management role is loaded or a deploy runs.
                module_role = role_name.removesuffix("-server")
                if module_role in self._roles:
                    return {
                        "status": "ERROR",
                        "message": (
                            f"Unload the '{module_role}' management role before "
                            f"stopping '{role_name}'."
                        ),
                    }
                if (self._deploy_tasks.get(role_name)
                        and not self._deploy_tasks[role_name].done()):
                    return {
                        "status": "ERROR",
                        "message": f"Deployment of '{role_name}' is still running.",
                    }
                # Stop extra units, then the primary units.
                units = _DEPLOY_ROLE_UNITS[role_name]
                # Stop the cluster sidecars first (best-effort: a single-host
                # node has none). Leaving lm-*-worker running would keep a
                # removed node dialling its old coordinator, and kea-ha-agent
                # would keep the authenticated HA port open.
                extra = _DEPLOY_ROLE_EXTRA_UNITS.get(role_name, ())
                if extra:
                    await asyncio.to_thread(
                        subprocess.run,
                        ["systemctl", "disable", "--now", *extra],
                        capture_output=True, text=True, check=False, timeout=60,
                    )
                result = await asyncio.to_thread(
                    subprocess.run,
                    ["systemctl", "disable", "--now", *units],
                    capture_output=True, text=True, check=False, timeout=60,
                )
                # Report a stop failure.
                if result.returncode != 0:
                    error = (result.stderr or result.stdout or "").strip()
                    return {
                        "status": "ERROR",
                        "message": error or f"Could not stop '{role_name}'.",
                    }
                # Mark it unloaded.
                self._deploy_status_by_role[role_name] = {"state": "unloaded", "role": role_name}
                return {
                    "status": "SUCCESS",
                    "role": role_name,
                    "deploy": True,
                    "message": (
                        f"Role '{role_name}' unloaded "
                        f"({', '.join(units)} stopped and disabled)"
                    ),
                }
            # Backward-compat: no role arg + exactly one loaded role → that one.
            # No role given: use the only loaded one.
            if not role_name:
                if len(self._roles) == 1:
                    role_name = next(iter(self._roles))
                elif not self._roles:
                    return {"status": "SUCCESS", "message": "No active role"}
                else:
                    return {"status": "ERROR",
                            "message": "Multiple roles loaded; specify 'role' to unload",
                            "active": list(self._roles.keys())}
            # Must be loaded; stop it.
            if role_name not in self._roles:
                return {"status": "ERROR", "message": f"Role '{role_name}' is not loaded",
                        "active": list(self._roles.keys())}
            await self._stop_role(role_name)
            return {"status": "SUCCESS", "role": role_name,
                    "message": f"Role '{role_name}' unloaded (sub-spoke disconnected)"}

        # Replace the agent config.
        if cmd == "UPDATE_CONFIG":
            self.config = data
            return {"status": "SUCCESS"}

        # Role commands are NOT handled here: they arrive on each role's own
        # RoleConnection (routed by module_type), not on the base agent. The
        # base handles only its own commands above (+ deploy roles).

        # Anything else.
        return {"status": "ERROR",
                "message": f"Unknown agent command '{command_type}'. "
                           f"Loaded roles: {list(self._roles.keys()) or 'none'}"}

    async def _stop_role(self, role_name: str) -> None:
        """Tear down a loaded role: cancel its RoleConnection run loop (the
        async-with websockets.connect closes the socket on CancelledError),
        await cleanup, drop it from the registry, and persist LOADED_ROLES so
        the role is not re-spawned on the next boot."""
        # Remove it from the registry; nothing to do if absent.
        entry = self._roles.pop(role_name, None)
        if entry is None:
            return
        # Close its hub socket.
        conn = entry["conn"]
        task = entry["task"]
        try:
            ws = getattr(conn, "_hub_ws", None)
            if ws is not None:
                await ws.close()
        except Exception as e:
            logger.debug("close on unload of %s failed: %s", role_name, e)
        # Cancel and wait for its task.
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):
            pass
        # The run task owns only the hub connection. A cluster-hosting role
        # (dns/dhcp) also holds a /ws/agent listener + module background loops
        # on separate tasks; without this the port stays bound and the role
        # cannot be re-loaded. Awaited here, outside the cancelled context.
        # Run its shutdown hook if it has one.
        shutdown = getattr(conn, "shutdown", None)
        if callable(shutdown):
            try:
                await shutdown()
            except Exception as e:  # noqa: BLE001 — teardown is best-effort
                logger.warning("shutdown of role '%s' raised: %s", role_name, e)
        # Log and update the saved role list.
        logger.info("Role unloaded: %s (sub-spoke %s)", role_name, conn.spoke_id)
        self._persist_loaded_roles(remove={role_name})

    def _persist_loaded_roles(self, *, remove: Optional[set] = None) -> None:
        """Persist the desired-role set to .env (LOADED_ROLES) so runtime-loaded
        roles survive a self-update restart (the RoleConnection SPOKE_UPDATE
        handler exits the whole process; AgentControlPlane re-spawns every role
        in LOADED_ROLES on the next boot). No-op if the control plane isn't
        wired yet (e.g. construction-time).

        The persisted set is the UNION of the roles already in .env and the
        roles currently loaded — a load never SHRINKS the durable set. This is
        critical during boot-seeding: roles load sequentially, and each one used
        to overwrite LOADED_ROLES with only the subset loaded so far, so a
        self-update restart landing mid-seed (e.g. while a later role's pip
        install runs) would freeze the persisted set at that partial subset and
        permanently evict every not-yet-loaded role. Removal happens ONLY via an
        explicit UNLOAD_ROLE (``remove=``), never as a side effect of a load.

        An explicit removal is also durably recorded in ``UNLOADED_ROLES`` so
        ``_resolve_startup_roles`` can subtract it back out of a role baked
        into the unit's CLI ``--roles``/STARTUP_ROLES (install-time, never
        auto-dropped). Without this, a role an operator explicitly unloaded
        from a mis-provisioned host (e.g. a stray ``dhcp``/``dns`` coordinator
        role baked into that host's systemd ExecStart at install time) comes
        right back on the agent's very next restart — and this agent restarts
        itself on every self-update — making UNLOAD_ROLE look like a no-op on
        any host whose CLI roles still list it. A fresh explicit LOAD (the
        no-``remove`` call) clears the role back out of ``UNLOADED_ROLES`` —
        reloading a role is a deliberate override of any earlier exclusion."""
        # Need the control plane.
        cp = getattr(self, "control_plane", None)
        if cp is None:
            return
        # Save loaded roles: existing plus current, minus removed.
        try:
            existing = {r for r in cp._read_env_value("LOADED_ROLES").split(",")
                        if r.strip()}
            roles = (existing | set(self._roles.keys())) - (remove or set())
            cp._persist_secret_to_env("LOADED_ROLES", ",".join(sorted(roles)))
            # Save unloaded roles: add removed, drop loaded ones.
            unloaded = {r for r in cp._read_env_value("UNLOADED_ROLES").split(",")
                        if r.strip()}
            if remove:
                unloaded |= set(remove)
            unloaded -= set(self._roles.keys())
            cp._persist_secret_to_env("UNLOADED_ROLES", ",".join(sorted(unloaded)))
        except Exception as e:
            logger.warning("Could not persist LOADED_ROLES: %s", e)

    async def get_status(self) -> Dict[str, Any]:
        """Return agent status: hosted roles and their connection state, plus deploy status."""
        # One entry per hosted role.
        roles_status = []
        for role_name, entry in self._roles.items():
            conn = entry["conn"]
            roles_status.append({
                "role": role_name,
                "sub_spoke_id": conn.spoke_id,
                "module_type": conn.module_type,
                "connected": getattr(conn, "_hub_ws", None) is not None,
            })
        # Reply.
        return {
            "spoke_id": self.spoke_id,
            "module":   "generic-agent",
            "roles":    roles_status,
            "status":   "IDLE" if not self._roles else "HOSTING",
            "deploy":   list(self._deploy_status_by_role.values()),
        }

    def get_version(self) -> str:
        """Return the agent version from its VERSION file, or "unknown"."""
        try:
            return (self._lm_root() / "agent" / "VERSION").read_text().strip()
        except Exception:
            return "unknown"
