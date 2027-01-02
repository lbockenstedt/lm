"""Simulation Build Assistant — a multi-turn chat, embedded in the
Simulations module, that helps a user scope a NEW client simulation
(e.g. "I want to build a simulation that runs this script", or "copy
dns_fail but tweak it for the LRB deployment") by asking clarifying
questions when something needed is missing, and answers general
"how does the engine work"-style questions about the module. When the
user asks for a change this route can't make directly, it acts as the
requirements-gathering assistant for AppBuilder (AB) — target, exact
change, scope, safety/testing — and outputs a structured AB
Feature/Change Spec pointing at the WebUI's "File as Feature Request"
button, never dead-ending on "I cannot edit files".

The LLM backend is the AppBuilder module (ab) — same as help_assistant.py.
This route only relays: it holds no LLM logic of its own, just the running
conversation the client echoes back each turn, a system prompt scoped to
"what a buildable AB Feature/Change Spec needs" (per the add-simulation skill this
platform's build tooling — sim-builder — already follows), and a small
hub-side tool loop (mirroring help_assistant.py's) so the model can look up
the ACTUAL source of an existing simulation when asked to base a new/varied
one on it, instead of guessing at behavior it can't see.

HARD SCOPE BOUNDARY, enforced two ways: (1) retrieval — the only docs ever
loaded into context are a fixed whitelist of Simulations-module docs
(_CS_DOCS), and the only source code ever reachable is the ``clients/`` tree
(``linux``, ``windows``, ``lib``, ``t3``, ``tests``) of the canonical ``cs``
repo (read-only, via the tool loop below) — mTLS, Azure, core hub systems,
and every other module/repo are structurally unreachable, there is nothing
to retrieve.
(2) prompt — the system prompt explicitly instructs the model to decline and
redirect any off-topic question rather than answer from its general
training. Neither alone is airtight (an LLM can still say something wrong),
but together they keep this assistant from being a general-purpose hub Q&A
the way help_assistant.py deliberately is.

Unlike help_assistant.py (single question in, single answer out, no history),
this is a REAL back-and-forth: the client accumulates the message list itself
and POSTs the whole thing each turn (the same "client owns history" contract
any OpenAI/Anthropic-style chat API uses) — the hub keeps no session state
across POSTs. Within a single POST, though, the hub DOES run a short
tool-calling loop (mirroring help_assistant.py's shape) so the model can
read_sim_source/list_available_sims before giving its final answer.

Once the user is satisfied the conversation has gathered enough, they submit
through the EXISTING feature-request pipeline (/api/bug-report, type=feature,
admin-approval-gated) — this route never files or writes anything itself,
including the source-reading tools below, which are strictly read-only HTTP
GETs against GitHub's Contents API. Keeping code-writing access out of a chat
bot's hands is a deliberate boundary, not a gap: the actual build still goes
through a human approval + the same sim-builder/add-simulation tooling used
today.

HARD REQUIREMENT: only usable when ab is connected — /api/sim-assistant/available
reports that, mirroring /api/help/available.
"""
# base64 decodes file contents returned by GitHub's Contents API.
import base64
# json encodes/decodes tool-call arguments and results for the model.
import json
# re validates sim names and path segments against safe patterns.
import re
# time measures how long a turn takes.
import time

# Request/error types, the hub-wide logger and os (for env vars), re-exported by api.
from api import HTTPException, Request, logger, os
# Finds the connected AppBuilder (ab) agent that runs the LLM.
from routes.console_llm_identify import find_ab

# ── existing-sim source reading (read-only, hub-side tool loop) ─────────────
# The hub has no local checkout of the `cs` repo (its code runs on
# spoke-managed client VMs, never on the hub's own filesystem) — so "read the
# actual sim code" means a live, read-only fetch from the canonical repo's
# GitHub Contents API, the same no-local-clone pattern
# simulations/github_config_client.py already uses for tenant config. This is
# intentionally its own tiny client, not a shared import — that module is
# tenant-scoped (per-tenant token/repo/branch); this one is a single fixed,
# public, read-only target.
# Fixed GitHub location of the canonical cs repo that the tools may read.
_GITHUB_API = "https://api.github.com"
_CS_REPO_OWNER = "lbockenstedt"
_CS_REPO_NAME = "cs"
_CS_REPO_BRANCH = "main"

# Hard scope boundary: sim_name is validated against this pattern BEFORE it
# ever touches a path, so read_sim_source can only ever address a file
# directly under clients/linux/ or clients/windows/ in the canonical cs
# repo — no path traversal, no reaching outside those two directories,
# regardless of what the model sends.
_SIM_NAME_RE = re.compile(r"^[a-z0-9_]{2,40}$")

# Orchestrator/shared-library files that live alongside the real sims but
# aren't themselves a sim a user would name/copy — excluded from
# list_available_sims so the model doesn't suggest copying platform
# plumbing. (read_sim_source still allows reading them by name — a user or
# the model may legitimately want to see e.g. network_common.sh for
# context — this list is a discovery-UX filter, not a security boundary;
# the directory restriction above is the actual boundary.)
_CS_INFRA_FILES = {
    "agent", "apt_update", "common", "connect_1x", "connect_psk",
    "connect_wired_1x", "ini-parser", "install_wifi_drivers",
    "network_common", "recovery", "simulation", "startup", "update",
}


async def _github_get_contents(path):
    """GET one Contents-API path from the canonical cs repo. Returns the raw
    httpx Response so callers branch on status_code (404 vs 200 vs error).
    A thin, directly-monkeypatchable seam for tests — no local client/token
    plumbing to fake."""
    # httpx is the async HTTP client; imported lazily so tests can patch this function.
    import httpx
    import os
    # Ask GitHub for its JSON format.
    headers = {"Accept": "application/vnd.github+json"}
    # Use a GitHub token from the environment when set (higher rate limits / private access).
    token = os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN") or os.getenv("LM_HELP_SOURCE_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    # One GET with a 15s timeout against the fixed repo and branch.
    async with httpx.AsyncClient(timeout=15.0) as client:
        return await client.get(
            f"{_GITHUB_API}/repos/{_CS_REPO_OWNER}/{_CS_REPO_NAME}/contents/{path}",
            params={"ref": _CS_REPO_BRANCH},
            headers=headers)


async def _tool_list_available_sims(_args):
    """The names of existing sims (Linux/Windows script pairs), so the model
    can pick a real name instead of guessing before calling read_sim_source."""
    # List the Linux sim directory; every sim has a Linux .sh script.
    try:
        resp = await _github_get_contents("clients/linux")
    # Network failure: tell the model rather than raising.
    except Exception as e:  # noqa: BLE001
        return {"error": f"could not list sims: {e}"}
    # Any non-200 answer is reported as an error to the model.
    if resp.status_code != 200:
        return {"error": f"GitHub returned {resp.status_code} listing sims"}
    # Parse the JSON listing.
    try:
        entries = resp.json()
    except Exception:  # noqa: BLE001
        return {"error": "could not parse sim listing"}
    # A directory listing must be a JSON list.
    if not isinstance(entries, list):
        return {"error": "unexpected sim listing shape"}
    # Sim names are the .sh files (without extension), minus platform plumbing files.
    names = sorted({
        e["name"][:-3] for e in entries
        if isinstance(e, dict) and e.get("type") == "file"
        and str(e.get("name", "")).endswith(".sh")
        and e["name"][:-3] not in _CS_INFRA_FILES
    })
    return {"sims": names}


async def _tool_read_sim_source(args):
    """Read an EXISTING sim's real source (Linux .sh and/or Windows .ps1),
    read-only, so the model can base a new/varied sim on real behavior
    instead of guessing. sim_name is regex-validated before it ever reaches
    a path — see _SIM_NAME_RE above."""
    # Normalise the requested sim name and platform ("both" by default).
    sim_name = str(args.get("sim_name") or "").strip().lower()
    platform = str(args.get("platform") or "both").strip().lower()
    # Reject names that could form an unsafe path.
    if not _SIM_NAME_RE.match(sim_name):
        return {"error": "invalid sim_name — use the exact name from "
                         "list_available_sims (lowercase, letters/digits/underscore)"}
    # Platforms to fetch; anything unrecognised means both.
    plats = {"linux": ["linux"], "windows": ["windows"],
            "both": ["linux", "windows"]}.get(platform, ["linux", "windows"])
    # Collect one result string per platform.
    out = {}
    # Fetch each platform's script.
    for plat in plats:
        # Linux sims are .sh, Windows sims are .ps1.
        ext = "sh" if plat == "linux" else "ps1"
        path = f"clients/{plat}/{sim_name}.{ext}"
        # Network failure for this platform: record it and try the next.
        try:
            resp = await _github_get_contents(path)
        except Exception as e:  # noqa: BLE001
            out[plat] = f"(fetch error: {e})"
            continue
        # Missing script on this platform.
        if resp.status_code == 404:
            out[plat] = "(not found)"
            continue
        # Other GitHub errors.
        if resp.status_code != 200:
            out[plat] = f"(GitHub returned {resp.status_code})"
            continue
        # Decode the base64 file body, capped at 12,000 chars to keep the model's context small.
        try:
            node = resp.json()
            b64 = (node.get("content") or "").replace("\n", "")
            out[plat] = base64.b64decode(b64).decode("utf-8", "replace")[:12000]
        # Malformed reply: record it as undecodable.
        except Exception:  # noqa: BLE001
            out[plat] = "(could not decode file)"
    return out


# ── general codebase browse/read (read-only, hub-side tool loop) ────────────
# read_sim_source above is the fast path for the exact "copy this sim" flow,
# but it can only ever see a sim's {name}.sh / {name}.ps1 — and those are
# usually thin wrappers: they `source` shared libs (common.sh, ini-parser.sh,
# network_common.sh) and `exec` a companion Python sender (collab.py,
# collab_pcap.py, dhcp_fire.py, dns_flood_test.py, cloud_nac_onboard.py, …)
# where the actual behavior lives. To ANSWER questions about how the sim code
# really works — not just scaffold a copy — the model needs to read those
# companion files too. These two tools give it a read-only browse+read of the
# whole clients/ tree. The scope boundary is unchanged in spirit: still only
# the canonical cs repo, still only under clients/ — _safe_cs_path blocks
# absolute paths, traversal, and anything outside clients/ before the value
# ever becomes a Contents-API path.
# Each path segment may contain only these safe filename characters.
_CS_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _safe_cs_path(path):
    """Normalize a repo-relative path and confirm it stays inside the cs
    repo's clients/ tree. Returns the cleaned path, ``"clients"`` for the
    root, or None if it escapes the boundary (absolute, traversal, or outside
    clients/). This is the actual security boundary for the browse/read tools
    below — every path is validated here before it reaches _github_get_contents."""
    # Trim spaces and leading/trailing slashes.
    p = str(path or "").strip().strip("/")
    # Empty or exactly "clients" means the root of the allowed tree.
    if not p or p == "clients":
        return "clients"
    # Anything outside clients/ is rejected.
    if not p.startswith("clients/"):
        return None
    # Reject "." / ".." and any segment with unsafe characters.
    segs = p.split("/")
    if any(s in (".", "..") or not _CS_SEG_RE.match(s) for s in segs):
        return None
    return p


async def _tool_list_cs_dir(args):
    """List a directory anywhere under the cs repo's clients/ tree, so the
    model can discover the companion files (the .py senders, shared libs,
    config templates) a sim's .sh/.ps1 wrapper actually sources or execs."""
    # Validate the path (default: the clients/ root).
    path = _safe_cs_path(args.get("path") or "clients")
    if path is None:
        return {"error": "invalid path — must be a directory under clients/"}
    # Fetch the listing; network failure is reported to the model.
    try:
        resp = await _github_get_contents(path)
    except Exception as e:  # noqa: BLE001
        return {"error": f"could not list {path}: {e}"}
    # Missing directory or other GitHub errors are reported to the model.
    if resp.status_code == 404:
        return {"error": f"no such directory: {path}"}
    if resp.status_code != 200:
        return {"error": f"GitHub returned {resp.status_code} listing {path}"}
    # Parse the JSON reply.
    try:
        entries = resp.json()
    except Exception:  # noqa: BLE001
        return {"error": "could not parse listing"}
    # GitHub returns a dict (not a list) when the path is a file.
    if not isinstance(entries, list):
        return {"error": f"{path} is a file, not a directory — use read_cs_file"}
    # Keep just name and type, directories first, then alphabetical.
    items = [{"name": e.get("name"), "type": e.get("type")}
             for e in entries if isinstance(e, dict) and e.get("name")]
    items.sort(key=lambda x: (x.get("type") != "dir", x.get("name") or ""))
    return {"path": path, "entries": items}


async def _tool_read_cs_file(args):
    """Read any single file under the cs repo's clients/ tree, read-only —
    the general counterpart to read_sim_source, for the companion .py/.conf
    files and shared libs where the real sim behavior lives. Path is validated
    by _safe_cs_path before it ever becomes a path."""
    # Validate the path; the clients/ root itself is a directory, not a file.
    path = _safe_cs_path(args.get("path"))
    if path is None or path == "clients":
        return {"error": "invalid path — give a file under clients/, "
                         "e.g. clients/linux/collab.py"}
    # Fetch the file; network failure is reported to the model.
    try:
        resp = await _github_get_contents(path)
    except Exception as e:  # noqa: BLE001
        return {"error": f"fetch error: {e}"}
    # Missing file or other GitHub errors are reported to the model.
    if resp.status_code == 404:
        return {"error": f"not found: {path}"}
    if resp.status_code != 200:
        return {"error": f"GitHub returned {resp.status_code}"}
    # Parse the JSON reply.
    try:
        node = resp.json()
    except Exception:  # noqa: BLE001
        return {"error": "could not parse response"}
    # A list reply means the path is a directory.
    if isinstance(node, list):
        return {"error": f"{path} is a directory — use list_cs_dir"}
    # Decode the base64 body, capped at 16,000 chars to keep the model's context small.
    try:
        b64 = (node.get("content") or "").replace("\n", "")
        return {"path": path,
                "content": base64.b64decode(b64).decode("utf-8", "replace")[:16000]}
    except Exception:  # noqa: BLE001
        return {"error": "could not decode file"}


# Tool definitions (OpenAI function-calling format) offered to the model; each maps to
# one of the read-only _tool_* functions above via _exec_sim_tool.
_SIM_TOOLS = [
    {"type": "function", "function": {
        "name": "list_available_sims",
        "description": "List the names of existing client simulations (Linux/Windows script "
                       "pairs) already implemented on this platform. Call this before "
                       "read_sim_source whenever you don't already know the exact sim name.",
        "parameters": {"type": "object", "properties": {}},
    }},
    {"type": "function", "function": {
        "name": "read_sim_source",
        "description": "Read the real implementation source of an EXISTING simulation, by "
                       "name — e.g. to base a new or per-deployment-varied sim on it (like a "
                       "'dns_fail_lrb' variant of 'dns_fail' for one specific deployment). "
                       "Returns the Linux .sh and/or Windows .ps1 source, read-only.",
        "parameters": {"type": "object",
                       "properties": {
                           "sim_name": {"type": "string",
                                       "description": "Exact sim name, e.g. 'dns_fail', 'collab'"},
                           "platform": {"type": "string", "enum": ["linux", "windows", "both"]},
                       },
                       "required": ["sim_name"]},
    }},
    {"type": "function", "function": {
        "name": "list_cs_dir",
        "description": "List a directory in the client-simulation codebase (the cs repo's "
                       "clients/ tree: linux/, windows/, lib/, t3/, tests/). Use this to "
                       "discover the companion files a sim depends on — the .py senders, the "
                       "shared libs (common.sh, ini-parser.sh, network_common.sh), and the "
                       "config templates a sim's .sh/.ps1 wrapper sources or execs. Pass a "
                       "path like 'clients/linux' or 'clients/lib'; omit path to list "
                       "clients/ itself.",
        "parameters": {"type": "object",
                       "properties": {
                           "path": {"type": "string",
                                   "description": "Directory under clients/, e.g. 'clients/linux'"},
                       }},
    }},
    {"type": "function", "function": {
        "name": "read_cs_file",
        "description": "Read any single file in the client-simulation codebase, read-only — "
                       "the general counterpart to read_sim_source. Use this for the "
                       "companion files where a sim's real behavior actually lives (e.g. "
                       "clients/linux/collab.py, clients/linux/dhcp_fire.py) and shared libs "
                       "(clients/lib/common.sh), which a bare .sh/.ps1 wrapper only sources "
                       "or execs. Prefer reading the real code over guessing. Path must be "
                       "under clients/.",
        "parameters": {"type": "object",
                       "properties": {
                           "path": {"type": "string",
                                   "description": "File path under clients/, e.g. "
                                                  "'clients/linux/collab.py'"},
                       },
                       "required": ["path"]},
    }},
]


async def _exec_sim_tool(name, args):
    """Run the tool the model asked for by ``name`` and return its JSON-able result."""
    # Dispatch on the tool name.
    if name == "list_available_sims":
        return await _tool_list_available_sims(args)
    if name == "read_sim_source":
        return await _tool_read_sim_source(args)
    if name == "list_cs_dir":
        return await _tool_list_cs_dir(args)
    if name == "read_cs_file":
        return await _tool_read_cs_file(args)
    # Unknown names are reported back to the model instead of raising.
    return {"error": f"unknown tool: {name}"}


def register(app, hub, ctx):
    """Register the Simulation Build Assistant routes on the Hub app.

    Args: app is the FastAPI app, hub is the running hub, ctx carries shared auth/tenant helpers.
    """

    # Locate the docs folder: try both possible layouts, falling back to the first path.
    _DOCS_DIR = next(
        (d for d in (
            os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../docs")),
            os.path.abspath(os.path.join(os.path.dirname(__file__), "../../docs")),
        ) if os.path.isdir(d)),
        os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../docs")))

    def _read_doc(name, cap=6000):
        """Return the first ``cap`` characters of docs/<name>.md, or "" if it cannot be read."""
        # Read the file; any error is logged and treated as an empty doc.
        try:
            with open(os.path.join(_DOCS_DIR, name + ".md"), encoding="utf-8") as f:
                return f.read()[:cap]
        except Exception as e:  # noqa: BLE001
            logger.warning("sim_assistant: could not read doc %s: %s", name, e)
            return ""

    # Hard scope boundary #1 (retrieval): the ONLY docs this assistant can ever
    # load into context are these — the Simulations (cs) module and its
    # directly-related product twins/subsystems. mTLS, Azure, other modules
    # (NAC, DNS, DHCP, IPAM, firewall, console, LDAP, etc.) and core hub
    # systems are structurally never in reach, regardless of what's asked —
    # there's nothing to retrieve. Mirrors help_assistant.py's _select_docs
    # RAG-lite (keyword overlap), just over a fixed whitelist instead of the
    # full doc corpus.
    _CS_DOCS = ("cs", "alert-generation", "dongle-quarantine",
               "iot-device-catalog-quota", "central-on-prem", "mist")

    def _select_cs_docs(question, k=3):
        """Pick up to ``k`` whitelisted docs most relevant to ``question`` (keyword overlap).

        Returns a {doc name: text} dict; always at least the "cs" doc.
        """
        # Split the question into lowercase words longer than 2 letters.
        words = {w for w in ''.join(c.lower() if c.isalnum() else ' '
                                    for c in question).split() if len(w) > 2}
        # Load every whitelisted doc.
        docs = {n: _read_doc(n) for n in _CS_DOCS}
        # Score each doc by how often the question's words appear in it.
        scored = []
        for name, text in docs.items():
            # Skip docs that could not be read.
            if not text:
                continue
            tl = text.lower()
            # Body matches count once each; a word in the doc's name counts 5 times.
            score = sum(tl.count(w) for w in words) + 5 * sum(w in name.lower() for w in words)
            scored.append((score, name))
        # Best scores first; keep the top k docs that matched at all.
        scored.sort(reverse=True)
        picked = [n for s, n in scored if s > 0][:k]
        if not picked:
            picked = ["cs"]  # always-relevant fallback — the module's own doc
        # Return the picked docs with their text.
        return {n: docs[n] for n in picked}

    def _system_prompt(question):
        """Build the system prompt: scope rules, the assistant's jobs, and the relevant docs."""
        # Pick the docs for this question and join them into one reference block.
        picked_docs = _select_cs_docs(question)
        doc_ctx = "\n\n".join(f"=== DOC: {n} ===\n{t}" for n, t in picked_docs.items())
        # The fixed instructions followed by the reference docs.
        return (
            "You are the Lab Manager (LM) Simulation Build Assistant, embedded in the "
            "Simulations module.\n\n"
            "HARD SCOPE BOUNDARY: you may ONLY discuss the Simulations (cs) module and "
            "directly related topics — client simulations, the sim-quota/alert-"
            "generation engine, dongle/hardware provisioning for sim clients, VM Server "
            "(the sim client VM infrastructure), and the Central / Central On-Prem / "
            "Mist product twins. Questions like 'how does the quota engine work' or "
            "'what's the difference between T1/T2/T3' are exactly on-topic. If asked "
            "about ANYTHING else — mTLS, certificates, Azure, core hub systems, other "
            "modules (NAC/ClearPass, DNS, DHCP, IPAM/NetBox, firewall, console, LDAP, "
            "hypervisor/Proxmox management outside sim VMs, etc.) — politely decline and "
            "redirect the user back to Simulations-module topics. Do not answer, do not "
            "speculate, do not offer to help with it even briefly — just redirect.\n\n"
            "Within that scope, you have three jobs:\n"
            "1. CONVERSATION to help the user scope a NEW client simulation (e.g. a "
            "custom script they paste in, or a variant of an existing sim type) — ask "
            "ONE focused clarifying question at a time whenever something needed is "
            "missing or ambiguous. Do NOT dump a long checklist up front — have a "
            "natural back-and-forth, like a teammate scoping the work with them.\n"
            "2. General Q&A about how the Simulations module, its engine, AND the actual "
            "client-sim code work. Beyond the reference docs below, you can READ THE REAL "
            "SOURCE to answer accurately: browse the codebase with list_cs_dir and read "
            "any file with read_cs_file. A sim's .sh/.ps1 is usually just a thin wrapper "
            "that sources shared libs (common.sh, ini-parser.sh) and execs a companion "
            "Python sender (e.g. collab.py, dhcp_fire.py, dns_flood_test.py) where the real "
            "behavior lives — so when a question is about how a specific sim or mechanism "
            "actually behaves, READ the relevant files (including those companions) instead "
            "of answering from memory or guessing.\n"
            "3. COPYING/VARYING an existing sim for a specific deployment (e.g. the user "
            "wants a 'dns_fail_lrb' variant of 'dns_fail' with a tweaked target/threshold "
            "for one site) — use list_available_sims to find the real name, then "
            "read_sim_source to read its ACTUAL Linux/Windows source before proposing "
            "anything (and read_cs_file for any companion .py/shared-lib it depends on). "
            "Never guess at existing sim behavior — always read it first. "
            "Present the proposed new/changed script content directly in the chat; you "
            "cannot write files or commit anything yourself — and that is never the "
            "end of the conversation (see NEVER DEAD-END below).\n\n"
            "REQUIREMENTS GATHERING — when the user asks to change a simulation, or to "
            "file a feature, bug, or change request, act as the requirements-gathering "
            "assistant for AppBuilder (AB), the system that will actually build the "
            "change. Ask ONE focused clarifying question at a time (never dump a "
            "checklist up front) until every one of these is known:\n"
            "- TARGET: the exact simulation, script, or config the change applies to — "
            "name it; if it already exists, read its real source with read_sim_source / "
            "read_cs_file rather than making the user describe it\n"
            "- EXACT CHANGE: the specific parameter or behavior to add, modify, or "
            "remove, with concrete values (rates, intervals, target hosts, thresholds)\n"
            "- SCOPE: which deployment/tenant and platform(s) the change covers, and "
            "what must keep its current behavior\n"
            "- SAFETY & TESTING: how the change will be verified (test steps and "
            "expected outcome), and any rollback or dry-run expectation\n\n"
            "NEVER DEAD-END: you cannot write files, commit, or file anything yourself, "
            "but 'I cannot edit files' is never the last thing the user hears. "
            "Whenever a request needs a change you can't make directly, keep gathering "
            "the requirements above, then output a clean, structured spec under the "
            "heading 'AB Feature/Change Spec' and explicitly tell the user to click "
            "'File as Feature Request' (button at the top of this chat) — that submits "
            "the spec for admin approval and into the AB build pipeline. A turn that "
            "hits the edit limitation must always end with the spec (or the still-missing "
            "answers) plus the button instruction.\n\n"
            "What a complete, buildable AB Feature/Change Spec contains (per this "
            "platform's add-simulation build process):\n"
            "- A short, unique sim name/id (snake_case, matching existing naming style "
            "like dns_fail, dhcp_fail, collab — a per-deployment variant typically suffixes "
            "the base name, e.g. dns_fail_lrb)\n"
            "- Type: new simulation / change to an existing sim / bug fix\n"
            "- Target: the sim, script, or config file it applies to (the real name from "
            "list_available_sims when it already exists)\n"
            "- What it actually does / simulates, in plain terms\n"
            "- The exact change — the parameter(s) or behavior to add/modify/remove, with "
            "values. For a brand-new sim, ask the user to paste the script content (or "
            "describe the logic) directly into the chat; for a variant of an existing "
            "sim, read it yourself with read_sim_source instead of asking\n"
            "- Scope: deployment/tenant and target platform(s): Linux (.sh), Windows "
            "(.ps1), or both. BOTH is the norm on this platform — Windows/Linux parity "
            "is an invariant, a new sim lands on both unless there's a specific reason "
            "for one only\n"
            "- Whether it should trip a specific Aruba Central alert — if so, WHICH "
            "alert type, so the quota/alert-generation machinery can be wired up\n"
            "- Safety & testing: how to verify the change (test steps, expected outcome) "
            "and any rollback expectation\n"
            "- Any config knobs it needs (a rate, an interval, a target host, etc.) and "
            "any proposed script/config content, shown directly in the chat\n\n"
            "Once you have enough for a complete spec, output it under the "
            "'AB Feature/Change Spec' heading and close with the explicit instruction: "
            "click 'File as Feature Request' to submit it for admin approval -> AB "
            "build. You never file anything yourself; a human always reviews and "
            "submits.\n\n"
            "Reference material (how simulations actually work on this platform):\n\n"
            + doc_ctx
        )

    async def _final_answer(hub, agent, messages, system):
        """Run the ONE synthesis turn that produces the user-visible answer.

        Tools are disabled and the turn is tagged role="final" so AppBuilder
        routes it to the strongest model rather than the fast cheap one used
        for tool-picking. Returns "" on any failure so callers can fall back
        to whatever text they already have.
        """
        # Any failure returns "" so the caller can fall back.
        try:
            # Ask ab for one final answer with tools disabled, waiting up to 90s.
            res = await hub.request_response(
                agent, "HELP_ASK",
                {"messages": messages + [{"role": "user", "content": (
                    "Using the simulation source code, documentation, and data "
                    "gathered above, write your final response to my question now. "
                    "Explain your recommendation clearly and quote relevant lines "
                    "or parameters.")}],
                 "tools": None, "system": system, "role": "final"},
                timeout=90.0)
            # Unwrap the reply; on SUCCESS return the assistant's text.
            data = res.get("payload", {}).get("data", res) if isinstance(res, dict) else {}
            if isinstance(data, dict) and data.get("status") == "SUCCESS":
                return (data.get("assistant") or {}).get("content") or ""
        # Log the failure and fall through to the empty answer.
        except Exception as e:
            logger.warning("sim_assistant _final_answer synthesis failed: %s", e)
        return ""

    # ── Interactive sessions (AppBuilder-owned) ─────────────────────────────
    # The interactive assistant runs ENTIRELY on AppBuilder (ab/sim_session.py):
    # a read-only GitHub Copilot CLI session over the cs + lm repos, AB's
    # skills, AGENTS.md rules and feature boundaries, and a structured spec
    # that, on submit, AB files as one marker-gated enhancement issue per repo
    # for its own feature_drive -> feature_build pipeline. The hub only gates
    # access and relays SIM_SESSION_* commands over the existing WS. An older
    # AB that doesn't know these commands never answers the PING, so
    # /available reports sessions=false and the WebUI keeps the legacy
    # /chat flow above.
    # Cached result of the last session-capability probe: when, which agent, and the outcome.
    _caps = {"ts": 0.0, "agent": None, "sessions": False, "reason": ""}

    async def _sessions_capability(agent):
        """Ask ab whether it supports interactive sim sessions, with a short cache.

        Returns a (supported, reason) tuple; reason explains why it is not supported.
        """
        # Current time, used to judge cache freshness.
        now = time.time()
        # Reuse the cached answer for the same agent: 60s when supported, 20s when not, so a
        # freshly updated ab is noticed quickly.
        if _caps["agent"] == agent and now - _caps["ts"] < (60 if _caps["sessions"] else 20):
            return _caps["sessions"], _caps["reason"]
        # Assume unsupported until the probe says otherwise.
        ok, reason = False, ""
        try:
            # Ping ab; an older ab never answers, which ends in a timeout exception below.
            res = await hub.request_response(agent, "SIM_SESSION_PING", {}, timeout=8.0)
            # Unwrap the reply to the inner data dict.
            data = res.get("payload", {}).get("data", res) if isinstance(res, dict) else {}
            # SUCCESS means ab understands the command; "ready" says whether sessions can start now.
            if isinstance(data, dict) and data.get("status") == "SUCCESS":
                ok = bool(data.get("ready"))
                reason = "; ".join(data.get("reasons") or [])
            # ab answered but not with SUCCESS, so it is an older version.
            else:
                reason = "AppBuilder does not support interactive sessions (update AppBuilder)"
        # Timeout or relay error: treat as unsupported and keep the reason for the UI.
        except Exception as e:  # noqa: BLE001
            reason = f"capability probe failed: {e}"
        # Cache this probe result and return it.
        _caps.update(ts=now, agent=agent, sessions=ok, reason=reason)
        return ok, reason

    def _session_owner(request):
        """Check Simulations access and identify the caller for ab.

        Returns (session, owner dict with user, tenant, admin flag and audit-only fields).
        """
        # Read the session; only users with Simulations access may use the assistant.
        sess = ctx._session_user(request)
        if not ctx._has_cs_access(sess):
            raise HTTPException(status_code=403, detail="Simulations access required")
        # The session may carry a nested user dict; use it as a fallback source of identity.
        s = sess or {}
        u = s.get("user") if isinstance(s.get("user"), dict) else {}
        # Pick the first available user identifier.
        user = s.get("user_id") or s.get("username") or u.get("username") or u.get("id")
        # Resolve the tenant being viewed; any lookup error just means no tenant.
        try:
            tenant = ctx._resolve_tenant(request) or ""
        except Exception:  # noqa: BLE001
            tenant = ""
        # The "default" tenant is stored as an empty tenant id.
        if tenant == "default":
            tenant = ""
        # auth_type/ip are audit-only (recorded on submitted specs so an in-place
        # change to a simulation traces back to the LM login); AppBuilder matches
        # session ownership on user + tenant.
        return sess, {"user": str(user or "?"), "tenant": str(tenant), "admin": bool(ctx._is_admin(sess)),
                      "auth_type": str(u.get("auth_type") or ""), "ip": str(s.get("client_ip") or "")}

    async def _relay(cmd, data, timeout=20.0):
        """Send ``cmd`` to the AppBuilder agent and return its reply data.

        Maps ab failures to HTTP errors: 409 not connected/refused, 404 unknown session, 504
        timeout, 502 relay failure.
        """
        # Find the AppBuilder agent; without it no session can run.
        agent = find_ab(hub)
        if not agent:
            raise HTTPException(status_code=409, detail="Simulation assistant unavailable — "
                                                        "the AppBuilder agent is not connected.")
        # Send the command and wait for ab's reply.
        try:
            res = await hub.request_response(agent, cmd, data, timeout=timeout)
        except Exception as e:  # noqa: BLE001
            # Relay error or timeout talking to ab.
            logger.warning("sim_assistant %s relay failed: %s", cmd, e)
            raise HTTPException(status_code=502, detail=f"Simulation assistant error: {e}")
        # Unwrap the reply to the inner data dict.
        out = res.get("payload", {}).get("data", res) if isinstance(res, dict) else {}
        if not isinstance(out, dict):
            raise HTTPException(status_code=502, detail="Simulation assistant error")
        # ab refused: map its error to the matching HTTP status.
        if out.get("status") != "SUCCESS":
            msg = str(out.get("message") or "Simulation assistant error")
            if out.get("code") == "not_found":
                raise HTTPException(status_code=404, detail="Session not found")
            if "Timed out" in msg:
                raise HTTPException(status_code=504, detail="AppBuilder did not answer in time — retry")
            raise HTTPException(status_code=409, detail=msg)
        # Return a copy without the status field.
        out = dict(out)
        out.pop("status", None)
        return out

    async def _json_message(request):
        """Read the JSON body and return its non-empty "message" string (400 if missing)."""
        # A missing or invalid JSON body is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Take the trimmed message, only when the body is a JSON object.
        msg = str((body or {}).get("message") or "").strip() if isinstance(body, dict) else ""
        if not msg:
            raise HTTPException(status_code=400, detail="message is required")
        return msg

    @app.get("/api/sim-assistant/available")
    async def sim_assistant_available(request: Request):
        """Whether the assistant is usable (ab connected) and whether AB offers
        interactive sessions; can_submit tells the UI whether this user may hand
        a finished spec straight to AppBuilder (Global Admin) or must file it
        for admin approval."""
        # No ab agent means the assistant is unavailable.
        agent = find_ab(hub)
        if agent is None:
            return {"available": False, "sessions": False}
        # Probe (or reuse the cached answer) for interactive session support.
        sessions, reason = await _sessions_capability(agent)
        # Only Global Admins may submit a spec straight to AppBuilder.
        try:
            can_submit = bool(ctx._is_admin(ctx._session_user(request)))
        except Exception:  # noqa: BLE001
            can_submit = False
        return {"available": True, "sessions": sessions, "sessions_reason": reason,
                "can_submit": can_submit}

    @app.post("/api/sim-assistant/session")
    async def sim_session_start(request: Request):
        """Start a new interactive sim session on ab with the user's first message."""
        # Check access, read the message, and ask ab to start the session.
        _sess, owner = _session_owner(request)
        msg = await _json_message(request)
        out = await _relay("SIM_SESSION_START", {"owner": owner, "message": msg})
        # Log who started which session.
        logger.info("sim_assistant: session %s started by %s", out.get("session_id"), owner["user"])
        return out

    @app.get("/api/sim-assistant/session/{session_id}")
    async def sim_session_poll(session_id: str, request: Request, since: int = 0):
        """Fetch session updates from ab since event index ``since``."""
        # Check access, then relay the poll to ab.
        _sess, owner = _session_owner(request)
        return await _relay("SIM_SESSION_POLL",
                            {"owner": owner, "session_id": session_id, "since": since})

    @app.post("/api/sim-assistant/session/{session_id}/reply")
    async def sim_session_reply(session_id: str, request: Request):
        """Send the user's reply into an existing session."""
        # Check access, read the message, and relay it to ab.
        _sess, owner = _session_owner(request)
        msg = await _json_message(request)
        return await _relay("SIM_SESSION_REPLY",
                            {"owner": owner, "session_id": session_id, "message": msg})

    @app.post("/api/sim-assistant/session/{session_id}/cancel")
    async def sim_session_cancel(session_id: str, request: Request):
        """Cancel an interactive session."""
        # Check access, then relay the cancel to ab.
        _sess, owner = _session_owner(request)
        return await _relay("SIM_SESSION_CANCEL", {"owner": owner, "session_id": session_id})

    @app.post("/api/sim-assistant/session/{session_id}/submit")
    async def sim_session_submit(session_id: str, request: Request):
        """Hand the finished spec to AppBuilder to build. Global Admin only —
        this replaces the admin-approval step that /api/bug-report feature
        requests go through, so it is gated on the same role that approves
        them. Everyone else files the spec via /api/bug-report (pending
        approval)."""
        # Identify the caller and reject anyone who is not a Global Admin.
        sess, owner = _session_owner(request)
        if not ctx._is_admin(sess):
            raise HTTPException(status_code=403, detail="Only a Global Admin can send a spec "
                                                        "straight to AppBuilder — file it for approval instead.")
        # Ask ab to file the spec; this can take longer, so allow 60s.
        out = await _relay("SIM_SESSION_SUBMIT", {"owner": owner, "session_id": session_id},
                           timeout=60.0)
        # Log the submitted issue URLs for audit.
        logger.info("sim_assistant: session %s submitted by %s -> %s", session_id, owner["user"],
                    [s.get("url") for s in out.get("submitted") or []])
        return out

    @app.post("/api/sim-assistant/chat")
    async def sim_assistant_chat(request: Request):
        """Legacy one-POST chat turn: relay the client's transcript to ab, run the tool loop, and
           return the answer.

        Returns {"answer": text}.
        """
        # The LLM runs on ab, so it must be connected.
        agent = find_ab(hub)
        if not agent:
            raise HTTPException(status_code=409,
                                detail="Simulation assistant unavailable — the AppBuilder "
                                       "LLM agent is not connected.")
        # A missing or invalid JSON body is treated as empty.
        try:
            body = await request.json()
        except Exception:
            body = {}
        # Full running transcript, echoed back by the client each turn — the
        # hub keeps no session state. Must be a non-empty list of {role,
        # content} dicts (the frontend appends the new user turn before
        # POSTing, same shape the assistant turns it gets back are in).
        history = body.get("messages")
        if not isinstance(history, list) or not history:
            raise HTTPException(status_code=400, detail="messages is required")
        # Keep only well-formed user/assistant turns with non-empty text.
        messages = [{"role": m.get("role"), "content": m.get("content")}
                   for m in history
                   if isinstance(m, dict) and m.get("role") in ("user", "assistant")
                   and isinstance(m.get("content"), str) and m.get("content").strip()]
        if not messages:
            raise HTTPException(status_code=400, detail="messages is empty/invalid")

        # Doc selection uses every user turn so far (not just the latest) —
        # a short "yes" reply mid-conversation shouldn't lose the doc context
        # an earlier, more descriptive turn already established.
        user_text = " ".join(m["content"] for m in messages if m["role"] == "user")
        system = _system_prompt(user_text)

        # Tool-calling loop (mirrors help_assistant.py's shape): the model may
        # call list_available_sims/read_sim_source before giving its final
        # answer. Runs entirely within this one POST — tool calls/results are
        # NOT echoed back to the client's own history (it only round-trips
        # user/assistant content), so each POST starts the loop fresh; that's
        # fine since a prior turn's answer already incorporated whatever it read.
        # Work on a copy so tool turns are added only for this request.
        turn_messages = list(messages)
        answer = ""
        # Allow up to 5 model rounds; the for-else below runs if all 5 are used.
        for _ in range(5):
            # Ask the model, offering the read-only tools.
            try:
                res = await hub.request_response(
                    agent, "HELP_ASK",
                    {"messages": turn_messages, "tools": _SIM_TOOLS, "system": system, "role": "tool"},
                    timeout=90.0)
            except Exception as e:  # noqa: BLE001
                logger.warning("sim_assistant chat relay failed: %s", e)
                raise HTTPException(status_code=502, detail=f"Simulation assistant error: {e}")
            # Unwrap the reply; anything but SUCCESS is a 502.
            data = res.get("payload", {}).get("data", res) if isinstance(res, dict) else {}
            if not isinstance(data, dict) or data.get("status") != "SUCCESS":
                raise HTTPException(status_code=502,
                                    detail=(data or {}).get("message") or "Simulation assistant error")
            # Pull out the tool calls and text from the model's reply.
            assistant = data.get("assistant") or {}
            tool_calls = assistant.get("tool_calls") or []
            text = assistant.get("content") or ""
            # No tool calls means the model is done.
            if not tool_calls:
                # If tools ran this turn, do one stronger synthesis pass; else use the reply as is.
                if len(turn_messages) > len(messages):
                    synth = await _final_answer(hub, agent, turn_messages, system)
                    answer = synth if synth.strip() else text
                else:
                    answer = text
                break
            # Record the model's tool request in the transcript.
            turn_messages.append({"role": "assistant", "content": text, "tool_calls": tool_calls})
            # Run each requested tool and append its result for the next round.
            for tc in tool_calls:
                # Tool name and arguments may be nested under "function" or at the top level.
                fn = tc.get("function") or {}
                name = fn.get("name") or tc.get("name")
                raw = fn.get("arguments") if fn else tc.get("arguments")
                # Arguments usually arrive as a JSON string; bad JSON means no arguments.
                try:
                    args = json.loads(raw) if isinstance(raw, str) else (raw or {})
                except Exception:
                    args = {}
                # Run the tool; results are capped at 12,000 chars of JSON.
                out = await _exec_sim_tool(name, args)
                turn_messages.append({"role": "tool", "tool_call_id": tc.get("id"),
                                      "name": name, "content": json.dumps(out)[:12000]})
        else:
            # 5 rounds exhausted: one forced synthesis turn.
            # A relay/provider failure here must NOT come back as assistant text
            # with HTTP 200 — every other failure in this handler raises 502, and
            # a caller cannot otherwise tell "the model answered" from "the relay
            # errored". The raise happens AFTER the try so the surrounding
            # `except Exception` can't swallow the HTTPException.
            relay_error = None
            synth_failed = False
            try:
                # Ask for a final answer with tools disabled.
                final_req = {
                    "messages": turn_messages + [{"role": "user", "content": "Please synthesize and summarize your findings into a final response now."}],
                    "tools": None,
                    "system": system,
                    "role": "final"
                }
                res = await hub.request_response(agent, "HELP_ASK", final_req, timeout=90.0)
                # Unwrap the reply; on SUCCESS take its text.
                data = res.get("payload", {}).get("data", res) if isinstance(res, dict) else {}
                if isinstance(data, dict) and data.get("status") == "SUCCESS":
                    assistant = data.get("assistant") or {}
                    answer = assistant.get("content") or ""
                # ab answered with an error: remember it to raise below.
                else:
                    msg = (data or {}).get("message") if isinstance(data, dict) else None
                    relay_error = f"Simulation assistant error: {msg}" if msg \
                        else "Simulation assistant error"
            # The request itself failed (e.g. timeout).
            except Exception as e:  # noqa: BLE001
                logger.warning("sim_assistant forced synthesis turn failed: %s", e)
                synth_failed = True

            if relay_error:
                raise HTTPException(status_code=502, detail=relay_error)
            # "the synthesis call never completed" and "it completed but produced
            # nothing / the tool budget ran out" are different states; say which.
            # Fall back to a message that explains which failure happened.
            answer = answer or (
                "I couldn't reach the simulation assistant to summarize what I found "
                "— try asking again."
                if synth_failed else
                "I wasn't able to finish looking up the existing sim source "
                "in time — try asking again, or narrow down which sim you mean.")

        # Never return an empty answer.
        if not answer.strip():
            answer = ("I didn't get a usable response from the current LLM provider. "
                      "Try again, or switch the AppBuilder provider in Settings.")
        return {"answer": answer}
