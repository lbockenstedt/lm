"""LLM-driven console device identification (hub-orchestrated).

When the built-in fingerprint profiles can't recognize a device, this pipeline
relays its console output to the LLM (via the AppBuilder agent's HELP_ASK path) and
asks it to either identify the device outright or propose READ-ONLY commands to
run. Any proposed commands are executed on the spoke through
``CONSOLE_LLM_COLLECT`` — which re-validates every command against the read-only
allowlist (``fingerprint.is_readonly_command``) before it touches the line — and
the outputs are fed back for a final identity extraction.

The whole feature is gated off by default: the hub endpoint checks
``LM_CONSOLE_LLM_IDENTIFY`` and the spoke checks its ``console_llm_identify``
config, so nothing runs until an operator explicitly enables both sides.
"""
# JSON parsing of the LLM replies.
import json
# Logging under the "Console" logger.
import logging
# Reads the LM_CONSOLE_LLM_IDENTIFY env default.
import os
# Regexes for scrubbing and for pulling JSON out of replies.
import re
# Type hints.
from typing import Any, Dict, List, Optional, Tuple

# Local fingerprint DB that remembers what worked for each prompt signature.
from . import console_learn

logger = logging.getLogger("Console")

# ── Privacy scrubber ───────────────────────────────────────────────────────────
# Everything sent to the (external) LLM for device identification passes through
# _ask_llm, so we redact sensitive site data here — the LLM only needs vendor/
# model/OS cues (banners, version strings, prompt shape), never the operator's
# addressing, credentials, or hostnames. Local fingerprinting (detect_vendor) runs
# on the RAW output on the spoke, so scrubbing never weakens built-in detection.
_RE_HASH = re.compile(r"\$[0-9a-zA-Z]{1,3}\$[^\s'\"]{3,}")            # $1$/$5$/$6$/$2y$ …
_RE_MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"
                     r"|\b(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\b")   # colon/dash or Cisco dotted
# IPv4 addresses, with an optional /prefix length.
_RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
                      r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:/\d{1,2})?\b")
# IPv6: ≥4 hextets (≥3 colons) or a ``::`` compressed form — avoids eating hh:mm:ss.
_RE_IPV6 = re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){3,}[0-9A-Fa-f]{1,4}\b"
                      r"|\b(?:[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:?)+\b")
# E-mail addresses.
_RE_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
# key/value secrets: redact the value after a secret-ish keyword.
_RE_SECRET = re.compile(
    r"(?i)\b(pass(?:word|wd|phrase)?|secret|pre-?shared-?key|psk|community|"
    r"wpa-?psk|auth(?:entication)?-?key|priv(?:acy)?-?key|snmp\S*community)\b"
    r"(\s*[:=]?\s*)(\S+)")
# hostname references (config directive OR inline banner text like
# "System hostname: edge-1") → redact the value, keep the keyword.
_RE_HOSTNAME = re.compile(r"(?i)\b(host-?name|sysname|switchname)\b(\s*[:=]?\s*)(\S+)")
# a bare device prompt line (``hostname#`` / ``hostname(config)#`` / ``hostname>``)
# → redact the hostname but keep the mode/terminator (the vendor cue).
_RE_PROMPT_HOST = re.compile(r"(?m)^([A-Za-z0-9][\w.\-]{0,63})(\([^)]*\))?\s*([>#])\s*$")

# Redaction markers; a field containing one of these is not a real value.
_PLACEHOLDERS = ("[IP]", "[IPV6]", "[MAC]", "[HOST]", "[EMAIL]", "[REDACTED")

# Terminal escape sequences (VT100/ANSI CSI cursor moves, OSC, scroll-region,
# show/hide-cursor) that pollute raw serial captures from full-screen menu CLIs
# (e.g. ArubaOS-Switch). Stripped before scrubbing so the LLM sees clean text.
_RE_ANSI_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_RE_ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_RE_ANSI_MISC = re.compile(r"\x1b[()#][0-9A-Za-z]|\x1b[=>78McDEHF]")
_RE_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _strip_ansi(text: str) -> str:
    """Remove terminal escape/control codes and normalise line endings."""
    s = _RE_ANSI_OSC.sub("", text)
    s = _RE_ANSI_CSI.sub("", s)
    s = _RE_ANSI_MISC.sub("", s)
    s = _RE_CTRL.sub("", s)
    return s.replace("\r\n", "\n").replace("\r", "\n")


def scrub_for_llm(text: Optional[str]) -> str:
    """Redact site-sensitive data (IPv4/IPv6, MACs, password/secret/community
    values, credential hashes, e-mail, and hostnames) from console output before
    it is sent to the LLM. Order matters: hashes and MACs are removed before the
    IPv4/IPv6 passes so their colon groups aren't mistaken for addresses."""
    if not text:
        return ""
    # Strip escapes, then replace each kind of sensitive data with a placeholder.
    s = _strip_ansi(str(text))
    s = _RE_HASH.sub("[REDACTED-HASH]", s)
    s = _RE_MAC.sub("[MAC]", s)
    s = _RE_IPV4.sub("[IP]", s)
    s = _RE_IPV6.sub("[IPV6]", s)
    s = _RE_EMAIL.sub("[EMAIL]", s)
    s = _RE_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2) or ' '}[REDACTED]", s)
    s = _RE_HOSTNAME.sub(lambda m: f"{m.group(1)}{m.group(2) or ' '}[HOST]", s)
    s = _RE_PROMPT_HOST.sub(lambda m: f"[HOST]{m.group(2) or ''}{m.group(3)}", s)
    return s

# System prompt: identify the device outright or ask for read-only commands.
_SYS_IDENTIFY = (
    "You are a network-device identification assistant. You are given raw console "
    "output captured from an UNKNOWN device on a serial line (boot log, banner, "
    "prompt, or partial text). Identify the vendor, model, OS, and device type.\n"
    "Respond with ONLY a single JSON object and no other text.\n"
    "- If you can already identify it, respond: {\"identified\": true, \"vendor\": "
    "\"...\", \"model\": \"...\", \"os\": \"...\", \"type\": \"...\", \"confidence\": "
    "0.0-1.0}. \"model\" should be the specific product (e.g. \"Aruba CX 6300M\", "
    "\"Aruba 2930F-24G\", \"Juniper SRX340\", \"Cisco Catalyst 9300\"); \"type\" is "
    "the role: one of Switch, Router, Firewall, Access Point, Gateway, Server, Load "
    "Balancer, or Other.\n"
    "- If you need more information, respond: {\"identified\": false, \"commands\": "
    "[\"show version\", ...]} listing up to 6 READ-ONLY commands (only show/"
    "display/get/cat style — NEVER configuration or state-changing commands) that "
    "would reveal the device identity. Prefer a small, broadly-compatible set."
)
# System prompt: identify the device from the command outputs.
_SYS_EXTRACT = (
    "You are a network-device identification assistant. Given the console output "
    "and the outputs of the read-only commands below, identify the device. Respond "
    "with ONLY a single JSON object and no other text: {\"identified\": bool, "
    "\"vendor\": \"...\", \"model\": \"...\", \"os\": \"...\", \"type\": \"...\", "
    "\"serial\": \"...\", \"hostname\": \"...\", \"ip\": \"...\", \"confidence\": 0.0-1.0}. \"model\" "
    "is the specific product (e.g. \"Aruba CX 6300M\", \"Juniper SRX340\"); \"type\" "
    "is the role: one of Switch, Router, Firewall, Access Point, Gateway, Server, "
    "Load Balancer, or Other. Use null for unknown fields."
)
# System prompt: suggest factory-default logins for a device stuck at login.
_SYS_CREDS = (
    "You are a network-device credential assistant. You are given raw console "
    "output from a device sitting at a login/password prompt whose stored "
    "credentials did not work. Propose the most likely FACTORY-DEFAULT or "
    "well-known login credentials for that device/vendor.\n"
    "Respond with ONLY a single JSON object and no other text: {\"credentials\": "
    "[{\"username\": \"...\", \"password\": \"...\"}, ...]} — up to 6 ordered "
    "guesses, most likely first. Use an empty string for a blank password. Do not "
    "propose destructive actions or commentary."
)
# System prompt: pick the device's management IP from a candidate list.
_SYS_PICK_IP = (
    "You are a network-device addressing assistant. A console fingerprint of ONE "
    "device found several candidate IPv4 addresses on it (e.g. one per addressed "
    "VLAN or interface). Pick the single candidate that is the device's own "
    "primary/management address — the one an operator would use to reach and "
    "manage it (a management VLAN/interface, mgmt/OOBM port, or loopback is "
    "usually preferred over a user/data VLAN).\n"
    "Respond with ONLY a single JSON object and no other text: {\"ip\": \"<one of "
    "the candidate values, copied exactly>\", \"confidence\": 0.0-1.0}. If the "
    "information given does not let you tell, respond {\"ip\": null}. Never answer "
    "with an address that is not in the candidate list."
)

# Identity fields we accept from the LLM.
_IDENTITY_FIELDS = ("model", "os", "type", "serial", "hostname", "ip", "confidence")


def hub_llm_identify_enabled(hub=None) -> bool:
    """Whether the hub side of LLM identify is switched on. A persisted hub
    setting (the admin UI toggle) is authoritative once set; otherwise fall back
    to the LM_CONSOLE_LLM_IDENTIFY env default (both default off)."""
    # The saved hub setting wins when present.
    if hub is not None:
        try:
            v = hub.state.system_state.get("console_llm_identify_enabled")
        except Exception:  # noqa: BLE001
            v = None
        if v is not None:
            return bool(v)
    # Otherwise use the env var (truthy spellings only).
    return str(os.getenv("LM_CONSOLE_LLM_IDENTIFY", "")).strip().lower() in (
        "1", "true", "yes", "on")


def find_ab(hub) -> Optional[str]:
    """The connected AppBuilder agent's spoke_id (the LLM relay), or None. ab
    registers as spoke_id 'ab'; else any connected id containing 'ab'."""
    # Prefer the spoke registered as "ab"; else any connected id containing "ab".
    conns = getattr(hub, "active_connections", {}) or {}
    try:
        if hub._primary_key("ab") in conns:
            return "ab"
    except Exception:  # noqa: BLE001
        pass
    for sid in conns:
        if "ab" in str(sid).lower():
            return sid
    return None


def _extract_json(text: str) -> Optional[Dict[str, Any]]:
    """Best-effort: pull the first JSON object out of an LLM reply (handles code
    fences and surrounding prose). Returns None if nothing parses."""
    if not text:
        return None
    s = text.strip()
    # Strip a ```json ... ``` (or bare ```) fence if present.
    m = re.search(r"```(?:json)?\s*(.+?)```", s, re.DOTALL | re.IGNORECASE)
    if m:
        s = m.group(1).strip()
    # Try the whole text as JSON first.
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, dict) else None
    except Exception:  # noqa: BLE001
        pass
    # Fall back to the first balanced {...} span.
    start = s.find("{")
    while start != -1:
        depth = 0
        for i in range(start, len(s)):
            if s[i] == "{":
                depth += 1
            elif s[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(s[start:i + 1])
                        return obj if isinstance(obj, dict) else None
                    except Exception:  # noqa: BLE001
                        break
        start = s.find("{", start + 1)
    return None


def _user_capture(capture: str) -> str:
    """Build the LLM user message from the capture (last 6000 chars)."""
    return "=== CAPTURED CONSOLE OUTPUT ===\n" + (capture or "(no output captured)")[-6000:]


def _user_outputs(capture: str, outputs: Dict[str, str]) -> str:
    """Build the LLM user message from the capture plus each command's output (last 3000 chars)."""
    parts = [_user_capture(capture), "\n=== COMMAND OUTPUTS ==="]
    for cmd, out in (outputs or {}).items():
        parts.append(f"\n$ {cmd}\n{(out or '')[-3000:]}")
    return "\n".join(parts)


def _finalize(result: Dict[str, Any], js: Dict[str, Any]) -> Dict[str, Any]:
    """Fold a parsed LLM identity object into the running result."""
    # Ignore anything that isn't a dict.
    if not isinstance(js, dict):
        return result
    # Keep only real (non-empty, non-placeholder) identity values.
    vendor = js.get("vendor")
    identity = {k: js[k] for k in _IDENTITY_FIELDS
                if js.get(k) not in (None, "")
                and not any(ph in str(js[k]) for ph in _PLACEHOLDERS)}
    # Copy what we got into the result.
    if vendor:
        result["vendor"] = vendor
    if identity:
        result["identity"] = identity
    if js.get("identified") or vendor or identity:
        result["identified"] = True
    return result


def _unwrap(res) -> Dict[str, Any]:
    """Return the spoke's inner data dict from a request_response result ({} if not a dict)."""
    if isinstance(res, dict):
        return res.get("payload", {}).get("data", res)
    return {}


async def _ask_llm(hub, agent, system: str, user: str, timeout: float = 90.0,
                   role: Optional[str] = None) -> str:
    """One tool-free LLM turn via the AppBuilder HELP_ASK relay → assistant text.
    The user content is scrubbed of site-sensitive data before it leaves the hub.
    ``role="final"`` asks AppBuilder for its most capable model (older agents
    ignore it)."""
    # Build the request with the scrubbed user text (and the model role, if asked).
    # AppBuilder ignores "system" when messages are given, so the instructions
    # lead the user turn instead.
    req = {"messages": [{"role": "user",
                         "content": f"{system}\n\n---\n{scrub_for_llm(user)}"}],
           "tools": None, "system": system}
    if role:
        req["role"] = role
    # Send it; anything other than SUCCESS is an error. Return the reply text.
    res = await hub.request_response(agent, "HELP_ASK", req, timeout=timeout)
    data = _unwrap(res)
    if not isinstance(data, dict) or data.get("status") != "SUCCESS":
        raise RuntimeError((data or {}).get("message") or "LLM relay error")
    return (data.get("assistant") or {}).get("content") or ""


async def _ask_llm_credentials(hub, agent, capture: str) -> List[Dict[str, str]]:
    """Ask the LLM for likely factory-default credentials for a device stuck at a
    login prompt. Returns an ordered list of ``{username, password}`` (best-effort;
    empty on any failure). These are tried once each — never re-hammered."""
    # Ask for guesses (any failure means none).
    try:
        content = await _ask_llm(hub, agent, _SYS_CREDS, _user_capture(capture))
    except Exception:  # noqa: BLE001
        return []
    # Keep up to 6 guesses that have a username.
    js = _extract_json(content) or {}
    out: List[Dict[str, str]] = []
    for c in (js.get("credentials") or [])[:6]:
        if isinstance(c, dict) and c.get("username") is not None:
            out.append({"username": str(c.get("username", "")),
                        "password": str(c.get("password", ""))})
    return out


async def resolve_ambiguous_ip(hub, agent: str, candidates: List[Any], context: str = "",
                               timeout: float = 90.0) -> Optional[Dict[str, Any]]:
    """Ask the LLM which of a fingerprinted device's candidate IPs is its own
    primary/management address. ``candidates`` are the distinct addresses the
    fingerprint found — plain strings, or ``{"ip": ..., "source": <line it came
    from>}`` dicts; ``context`` briefly describes the device (vendor/model).

    Returns ``{"ip": <a candidate, verbatim>, "confidence": float|None}``, or None
    when the LLM can't tell, answers with a non-candidate, or the relay fails
    (best-effort, like ``_ask_llm_credentials``)."""
    # Normalise the candidates to unique (ip, source) pairs; we need at least 2.
    cands: List[Tuple[str, str]] = []
    for c in candidates or []:
        if isinstance(c, dict):
            ip, src = str(c.get("ip") or "").strip(), str(c.get("source") or "")
        else:
            ip, src = str(c or "").strip(), ""
        if ip and ip not in (x for x, _ in cands):
            cands.append((ip, src))
    if len(cands) < 2:
        return None
    # Build the message: the device context, then each candidate and where it was seen.
    lines = ["=== DEVICE ===", scrub_for_llm(context) or "(unknown)",
             "", "=== CANDIDATE ADDRESSES ==="]
    for ip, src in cands:
        # The source line is scrubbed as usual (its own IPs/masks → [IP]); only
        # the candidate value itself goes out raw — see the exemption below.
        lines.append(f"- {ip}" + (f"    (seen on: {scrub_for_llm(src)[:200]})" if src else ""))
    user = "\n".join(lines)
    # DELIBERATE, NARROW PRIVACY EXEMPTION (user-approved 2026-09-22): this user
    # content is NOT routed through _ask_llm/scrub_for_llm, so the candidate IPv4
    # values reach the LLM unredacted — the LLM can't choose between addresses it
    # only sees as "[IP]". Everything else in the message (device context, source
    # lines) is still scrubbed above. This exemption is scoped to THIS function
    # only; never generalize it or reuse this raw-send pattern elsewhere — every
    # other LLM call in this module must keep going through _ask_llm.
    # Send it directly to the LLM; a relay failure gives None.
    try:
        res = await hub.request_response(
            agent, "HELP_ASK",
            {"messages": [{"role": "user", "content": user}],
             "tools": None, "system": _SYS_PICK_IP},
            timeout=timeout)
    except Exception as e:  # noqa: BLE001
        logger.warning("console LLM identify: ambiguous-ip resolve failed: %s", e)
        return None
    # Need a SUCCESS reply naming one of the candidates.
    data = _unwrap(res)
    if not isinstance(data, dict) or data.get("status") != "SUCCESS":
        return None
    js = _extract_json((data.get("assistant") or {}).get("content") or "") or {}
    ip = str(js.get("ip") or "").strip()
    if ip not in (x for x, _ in cands):
        return None  # "can't tell" (null) or an address we never offered
    # Read the confidence (None if missing or not a number).
    try:
        conf: Optional[float] = float(js.get("confidence"))
    except (TypeError, ValueError):
        conf = None
    return {"ip": ip, "confidence": conf}


async def orchestrate(hub, agent: str, sid: str, port_id: str,
                      cmd_cap: int = 6, expected_revision=None) -> Dict[str, Any]:
    """Run the LLM-guided identify for one port. Returns a result dict:
    ``{status, identified, vendor, identity, commands_run, rejected, rounds}``.
    ``status`` is OK / INCONCLUSIVE / ERROR.

    A locally-learned fingerprint DB (``console_learn``) is consulted first: if a
    device with this prompt signature has been seen before we reuse its known
    read-only commands (and vendor), skipping the first LLM round entirely. Every
    successful round teaches the DB, so identification gets faster over time."""
    # Start with an empty result.
    result: Dict[str, Any] = {"status": "OK", "identified": False, "vendor": None,
                              "identity": {}, "commands_run": [], "rejected": [],
                              "logged_in": False, "rounds": 0}

    # 1. Grab whatever the device has emitted (passive capture or last banner).
    cap_res = _unwrap(await hub.request_response(sid, "CONSOLE_GET_CAPTURE",
                                                 {"port_id": port_id, "expected_owner_revision": expected_revision},
                                                 timeout=15.0))
    if cap_res.get("status") == "ERROR":
        return {**result, "status": "ERROR", "message": cap_res.get("message") or "Capture unavailable"}
    revision = cap_res.get("owner_revision", "")
    if not isinstance(revision, str):
        return {**result, "status": "ERROR", "message": "Invalid port ownership revision"}
    capture = cap_res.get("capture") or ""
    sig = console_learn.signature(capture)
    learned = console_learn.lookup(hub, sig)

    # 2. Round one: reuse a learned fingerprint if we have one, otherwise ask the
    #    LLM to identify outright or propose read-only commands.
    cmds: List[str] = []
    if learned and learned.get("commands"):
        result["learned"] = True
        result["rounds"] = 0
        # A previously-resolved device with the same signature: short-circuit.
        if learned.get("vendor") or learned.get("identity"):
            result["vendor"] = learned.get("vendor")
            result["identity"] = learned.get("identity") or {}
            result["identified"] = True
        cmds = [c for c in learned["commands"] if isinstance(c, str) and c.strip()][:cmd_cap]
    else:
        # No learned entry: ask the LLM; if it identifies the device, learn, store and return.
        content = await _ask_llm(hub, agent, _SYS_IDENTIFY, _user_capture(capture))
        result["rounds"] = 1
        js = _extract_json(content) or {}
        if js.get("identified") and (js.get("vendor") or js.get("model")):
            _finalize(result, js)
            if not await _persist(hub, sid, port_id, capture, result, revision):
                return {**result, "status": "ERROR", "message": "Could not store console identity"}
            console_learn.learn_identity(hub, sig, result.get("vendor"),
                                         result.get("identity"))
            return result
        cmds = [c.strip() for c in (js.get("commands") or [])
                if isinstance(c, str) and c.strip()][:cmd_cap]

    # No commands to run -> inconclusive.
    if not cmds:
        result["status"] = "INCONCLUSIVE"
        return result

    # 3. Run the proposed/learned commands (spoke re-validates each read-only).
    coll = _unwrap(await hub.request_response(sid, "CONSOLE_LLM_COLLECT",
                                              {"port_id": port_id, "commands": cmds,
                                               "expected_owner_revision": revision},
                                              timeout=120.0))
    if coll.get("status") == "ERROR" or coll.get("error"):
        result["status"] = "ERROR"
        result["message"] = coll.get("message") or coll.get("error")
        return result
    if coll.get("owner_revision", "") != revision:
        return {**result, "status": "ERROR", "message": "Port ownership changed; retry"}

    # 3b. Stuck at a login prompt? The stored + factory-default credentials all
    #     failed, so ask the LLM for likely credentials and retry the collect once
    #     with those guesses before we give up on logging in.
    diag = coll.get("diag") or {}
    if (not coll.get("logged_in")
            and (diag.get("login_prompt_seen") or diag.get("password_prompt_seen"))):
        guesses = await _ask_llm_credentials(hub, agent, coll.get("banner") or capture)
        if guesses:
            result["llm_credentials_tried"] = len(guesses)
            retry = _unwrap(await hub.request_response(
                sid, "CONSOLE_LLM_COLLECT",
                {"port_id": port_id, "commands": cmds, "credentials": guesses,
                 "expected_owner_revision": revision},
                timeout=120.0))
            if retry.get("status") != "ERROR" and not retry.get("error"):
                if retry.get("owner_revision", "") != revision:
                    return {**result, "status": "ERROR", "message": "Port ownership changed; retry"}
                coll = retry

    # Record what ran, what was rejected and whether we logged in.
    outputs = coll.get("outputs") or {}
    result["commands_run"] = list(outputs.keys())
    result["rejected"] = coll.get("rejected") or []
    result["logged_in"] = bool(coll.get("logged_in"))
    capture = coll.get("banner") or capture

    # Learn: these commands drew output from a device with this signature.
    if outputs:
        console_learn.learn_commands(hub, sig, list(outputs.keys()), capture)

    # A learned+already-resolved device that just re-ran its commands is done.
    if result["identified"]:
        if not await _persist(hub, sid, port_id, capture, result, revision):
            return {**result, "status": "ERROR", "message": "Could not store console identity"}
        return result

    # 4. Final round: extract the identity from the command outputs.
    content2 = await _ask_llm(hub, agent, _SYS_EXTRACT, _user_outputs(capture, outputs))
    result["rounds"] = (result.get("rounds") or 0) + 1
    _finalize(result, _extract_json(content2) or {})
    if not result["identified"]:
        result["status"] = "INCONCLUSIVE"
        return result
    # Teach the DB the resolved identity so next time we skip straight to it.
    if not await _persist(hub, sid, port_id, capture, result, revision):
        return {**result, "status": "ERROR", "message": "Could not store console identity"}
    console_learn.learn_identity(hub, sig, result.get("vendor"), result.get("identity"))
    return result



async def _persist(hub, sid: str, port_id: str, banner: str, result: Dict[str, Any],
                   revision: str) -> bool:
    """Store the LLM-derived identity only under its captured owner revision."""
    # Send the identity and the last 2000 chars of the banner to the spoke.
    try:
        response = await hub.request_response(sid, "CONSOLE_LLM_STORE", {
            "port_id": port_id, "vendor": result.get("vendor"),
            "identity": result.get("identity") or {}, "banner": (banner or "")[-2000:],
            "logged_in": bool(result.get("logged_in")), "owner_revision": revision,
            "expected_owner_revision": revision,
        }, timeout=15.0)
        reply = _unwrap(response)
        if not isinstance(reply, dict) or reply.get("status") != "SUCCESS":
            logger.warning("console LLM identify: spoke rejected identity for %s/%s", sid, port_id)
            return False
        return True
    except Exception as e:  # noqa: BLE001
        logger.warning("console LLM identify: persist failed for %s/%s: %s", sid, port_id, e)
        return False
