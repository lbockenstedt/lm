"""routes.sim_assistant — the multi-turn Simulation Build Assistant chat.

Mirrors help_assistant.py's HELP_ASK relay contract (same envelope shape,
same ab-agent gate, same tool-calling loop shape) but tests the actual
registered FastAPI routes (the route logic lives inline in register(), not
a separately-importable function) via TestClient, mirroring
test_cppm_tenant_routing.py's pattern.
"""
import asyncio
import base64
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient

import routes.sim_assistant as sim_assistant_module
from routes.sim_assistant import register


class _FakeHub:
    """``replies`` entries are either a plain string (a final content-only
    turn, no tool_calls — the common case) or a dict
    ``{"content": ..., "tool_calls": [...]}`` for scripting a tool-call turn
    in the agentic loop."""

    def __init__(self, connected=True, replies=None, fail=False):
        self.active_connections = {"ab": object()} if connected else {}
        self.replies = list(replies or [])
        self.fail = fail
        self.last_request = None
        self.all_requests = []

    def _primary_key(self, sid):
        return sid

    async def request_response(self, target, cmd, payload, timeout=None):
        self.last_request = (target, cmd, payload)
        self.all_requests.append((target, cmd, payload))
        if self.fail:
            raise RuntimeError("relay unreachable")
        assert cmd == "HELP_ASK"
        reply = self.replies.pop(0) if self.replies else ""
        if isinstance(reply, dict):
            assistant = {"content": reply.get("content", ""),
                        "tool_calls": reply.get("tool_calls") or []}
        else:
            assistant = {"content": reply}
        return {"payload": {"data": {"status": "SUCCESS", "assistant": assistant}}}


class _FakeGithubResp:
    def __init__(self, status_code, json_body=None):
        self.status_code = status_code
        self._json_body = json_body or {}

    def json(self):
        return self._json_body


def _b64(text):
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _build(hub):
    app = FastAPI()
    app.state.hub = hub
    register(app, hub, SimpleNamespace())
    return TestClient(app)


def test_available_true_when_ab_connected():
    c = _build(_FakeHub(connected=True))
    r = c.get("/api/sim-assistant/available")
    assert r.status_code == 200
    body = r.json()
    assert body["available"] is True
    # This fake AB only speaks HELP_ASK (like an AB that predates sessions),
    # so the interactive-session probe must report unsupported, not crash.
    assert body["sessions"] is False


def test_available_false_when_ab_not_connected():
    c = _build(_FakeHub(connected=False))
    r = c.get("/api/sim-assistant/available")
    assert r.json() == {"available": False, "sessions": False}


def test_chat_returns_assistant_reply():
    hub = _FakeHub(replies=["What platform should this target — Linux, Windows, or both?"])
    c = _build(hub)
    r = c.post("/api/sim-assistant/chat", json={
        "messages": [{"role": "user", "content": "I want to build a simulation from this script"}],
    })
    assert r.status_code == 200
    assert "platform" in r.json()["answer"]


def test_chat_forwards_the_full_message_history():
    hub = _FakeHub(replies=["Got it — anything else?"])
    c = _build(hub)
    history = [
        {"role": "user", "content": "I want a new sim"},
        {"role": "assistant", "content": "What does it simulate?"},
        {"role": "user", "content": "DNS timeouts on Windows"},
    ]
    c.post("/api/sim-assistant/chat", json={"messages": history})
    sent_messages = hub.last_request[2]["messages"]
    assert [m["content"] for m in sent_messages] == [h["content"] for h in history]


def test_chat_offers_the_sim_source_reading_tools():
    """The model can look up real sim source (list_available_sims /
    read_sim_source) and browse/read the wider codebase (list_cs_dir /
    read_cs_file) before answering — not the old tools:None single-shot."""
    hub = _FakeHub(replies=["ok"])
    c = _build(hub)
    c.post("/api/sim-assistant/chat", json={"messages": [{"role": "user", "content": "hi"}]})
    tools = hub.last_request[2]["tools"]
    names = {t["function"]["name"] for t in tools}
    assert names == {"list_available_sims", "read_sim_source",
                     "list_cs_dir", "read_cs_file"}


def test_chat_system_prompt_references_the_add_simulation_requirements():
    hub = _FakeHub(replies=["ok"])
    c = _build(hub)
    c.post("/api/sim-assistant/chat", json={"messages": [{"role": "user", "content": "hi"}]})
    system = hub.last_request[2]["system"]
    assert "Linux" in system and "Windows" in system
    assert "Aruba Central" in system or "alert" in system.lower()


def test_chat_requires_ab_connected():
    c = _build(_FakeHub(connected=False))
    r = c.post("/api/sim-assistant/chat", json={"messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 409


def test_chat_requires_nonempty_messages():
    c = _build(_FakeHub())
    r = c.post("/api/sim-assistant/chat", json={"messages": []})
    assert r.status_code == 400


def test_chat_requires_messages_field():
    c = _build(_FakeHub())
    r = c.post("/api/sim-assistant/chat", json={})
    assert r.status_code == 400


def test_chat_filters_out_malformed_history_entries():
    """A stray non-user/assistant role or missing content must not crash the
    relay — just get dropped before forwarding."""
    hub = _FakeHub(replies=["ok"])
    c = _build(hub)
    r = c.post("/api/sim-assistant/chat", json={"messages": [
        {"role": "system", "content": "should be dropped"},
        {"role": "user", "content": "real question"},
        {"role": "tool", "content": "also dropped"},
        {"notarole": True},
    ]})
    assert r.status_code == 200
    sent_messages = hub.last_request[2]["messages"]
    assert sent_messages == [{"role": "user", "content": "real question"}]


# ── requirements gathering & the "File as Feature Request" handoff ───────────
# When the user asks for a change the assistant can't make directly, the
# prompt must (1) gather the four requirement dimensions (target, exact
# change, scope, safety/testing), (2) never dead-end on "I cannot edit
# files", and (3) close with a structured AB Feature/Change Spec plus the
# explicit "File as Feature Request" instruction (wired in WebUI/sim-views.js
# -> /api/bug-report, admin-approval gated).

def _system_for(message):
    hub = _FakeHub(replies=["ok"])
    c = _build(hub)
    c.post("/api/sim-assistant/chat", json={"messages": [
        {"role": "user", "content": message}]})
    return hub.last_request[2]["system"]


def test_system_prompt_gathers_target_change_scope_and_safety():
    system = _system_for("I want to change the burst rate on dns_fail")
    low = system.lower()
    # All four requirement dimensions are named gathering items.
    assert "target:" in low
    assert "exact change:" in low
    assert "scope:" in low
    assert "safety & testing:" in low
    # The exact change must pin concrete values, not vague intent.
    assert "parameter" in low and "behavior" in low


def test_system_prompt_gathers_one_question_at_a_time():
    system = _system_for("file a feature request for me")
    low = system.lower()
    assert "one focused clarifying question at a time" in low
    assert "never dump a checklist" in low


def test_system_prompt_never_dead_ends_on_cannot_edit():
    system = _system_for("can you edit the dns_fail script for me?")
    low = system.lower()
    assert "never dead-end" in low
    # The limitation must be followed by the spec + button instruction, not a stop.
    assert "is never the last thing the user hears" in low


def test_system_prompt_outputs_structured_spec_and_points_at_the_button():
    system = _system_for("I want a new simulation")
    assert "AB Feature/Change Spec" in system  # exact heading the model must use
    assert "File as Feature Request" in system
    low = system.lower()
    # The handoff must name the downstream path: admin approval -> AB build.
    assert "admin approval" in low
    assert "ab build" in low or "appbuilder" in low


def test_system_prompt_spec_lists_the_required_fields():
    system = _system_for("spec please")
    low = system.lower()
    for field in ("name/id", "type:", "target:", "scope:", "safety & testing"):
        assert field in low, field


def test_chat_relay_failure_returns_502():
    c = _build(_FakeHub(fail=True))
    r = c.post("/api/sim-assistant/chat", json={"messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 502


def test_chat_empty_answer_gets_a_friendly_fallback():
    hub = _FakeHub(replies=[""])
    c = _build(hub)
    r = c.post("/api/sim-assistant/chat", json={"messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 200
    assert r.json()["answer"]  # non-empty fallback, not a blank string


# ── scope guardrail: cs-module only ──────────────────────────────────────────
# Two layers, both must hold: (1) retrieval — off-topic docs (mTLS, Azure,
# other modules) are never even readable by this route's doc pool, so there's
# nothing to leak into context; (2) prompt — an explicit instruction to
# decline and redirect off-topic questions rather than answer from general
# training.

def test_system_prompt_declares_hard_scope_boundary():
    hub = _FakeHub(replies=["ok"])
    c = _build(hub)
    c.post("/api/sim-assistant/chat", json={"messages": [{"role": "user", "content": "hi"}]})
    system = hub.last_request[2]["system"]
    assert "decline" in system.lower() and "redirect" in system.lower()
    # Named examples of what's explicitly out of scope.
    for term in ("mTLS", "Azure"):
        assert term in system


def test_system_prompt_allows_general_engine_questions_as_on_topic():
    hub = _FakeHub(replies=["ok"])
    c = _build(hub)
    c.post("/api/sim-assistant/chat", json={"messages": [
        {"role": "user", "content": "how does the quota engine work?"}]})
    system = hub.last_request[2]["system"]
    assert "quota engine" in system.lower() or "engine" in system.lower()


def test_doc_selection_never_includes_non_cs_docs():
    """Structural guarantee: only the cs-module whitelist is ever readable —
    an unrelated doc (e.g. security-pentest, entra-sso) can score highest by
    raw keyword overlap and STILL never appear, because it was never in the
    candidate pool to begin with."""
    hub = _FakeHub(replies=["ok"])
    c = _build(hub)
    c.post("/api/sim-assistant/chat", json={"messages": [
        {"role": "user", "content": "how do I configure mTLS client certs and Azure NSG rules?"}]})
    system = hub.last_request[2]["system"]
    # The mention of "mTLS"/"Azure" above is the REFUSAL instruction text
    # itself (checked in test_system_prompt_declares_hard_scope_boundary) —
    # what matters here is that no DOC content about them was pulled in, i.e.
    # no "=== DOC:" section outside the whitelist appears.
    for forbidden_doc in ("security-pentest", "entra-sso", "cppm", "nw", "dhcp",
                          "dns", "opnsense", "ldap", "console", "netbox", "pxmx"):
        assert f"=== DOC: {forbidden_doc} ===" not in system


def test_doc_selection_picks_a_relevant_cs_doc_for_engine_questions():
    hub = _FakeHub(replies=["ok"])
    c = _build(hub)
    c.post("/api/sim-assistant/chat", json={"messages": [
        {"role": "user", "content": "how does alert generation and the quota engine work?"}]})
    system = hub.last_request[2]["system"]
    assert "=== DOC: alert-generation ===" in system


def test_doc_selection_falls_back_to_cs_doc_when_nothing_scores():
    hub = _FakeHub(replies=["ok"])
    c = _build(hub)
    c.post("/api/sim-assistant/chat", json={"messages": [
        {"role": "user", "content": "xyzzy plugh qux"}]})
    system = hub.last_request[2]["system"]
    assert "=== DOC: cs ===" in system


def test_doc_selection_uses_earlier_turns_not_just_the_latest_message():
    """A short follow-up ("yes") shouldn't lose doc relevance an earlier,
    more descriptive turn already established."""
    hub = _FakeHub(replies=["first reply", "second reply"])
    c = _build(hub)
    history = [
        {"role": "user", "content": "tell me about the dongle quarantine system"},
        {"role": "assistant", "content": "first reply"},
        {"role": "user", "content": "yes"},
    ]
    c.post("/api/sim-assistant/chat", json={"messages": history})
    system = hub.last_request[2]["system"]
    assert "=== DOC: dongle-quarantine ===" in system


# ── existing-sim source reading (read-only tool loop) ────────────────────────
# The assistant has no local checkout of the cs repo — code reads are a live,
# read-only GitHub Contents API fetch, mirrored from
# simulations/github_config_client.py's no-local-clone pattern. Two things to
# verify: the tool loop actually round-trips (assistant calls a tool, hub
# executes it, feeds the result back, model gives a final answer using it),
# and the read-only/scope boundary holds even against a hostile sim_name.

def test_tool_loop_lists_available_sims(monkeypatch):
    async def fake_get(path):
        assert path == "clients/linux"
        return _FakeGithubResp(200, [
            {"type": "file", "name": "dns_fail.sh"},
            {"type": "file", "name": "collab.sh"},
            {"type": "file", "name": "simulation.sh"},  # orchestrator, must be filtered out
            {"type": "file", "name": "common.sh"},      # shared lib, must be filtered out
            {"type": "dir", "name": "some_subdir"},      # non-file entry, ignored
        ])
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    hub = _FakeHub(replies=[
        {"content": "", "tool_calls": [
            {"id": "1", "function": {"name": "list_available_sims", "arguments": "{}"}}]},
        "The existing sims are dns_fail and collab.",
    ])
    c = _build(hub)
    r = c.post("/api/sim-assistant/chat", json={"messages": [
        {"role": "user", "content": "what sims already exist?"}]})
    assert r.status_code == 200
    assert "dns_fail" in r.json()["answer"]
    # Second relay round must include the tool's result in the transcript.
    second_round_messages = hub.all_requests[1][2]["messages"]
    tool_msg = next(m for m in second_round_messages if m["role"] == "tool")
    assert "dns_fail" in tool_msg["content"] and "collab" in tool_msg["content"]
    assert "simulation" not in tool_msg["content"]  # orchestrator filtered out


def test_tool_loop_reads_sim_source_for_copying_a_variant(monkeypatch):
    """The concrete use case: 'copy dns_fail for a specific deployment'."""
    async def fake_get(path):
        if path == "clients/linux/dns_fail.sh":
            return _FakeGithubResp(200, {"content": _b64("#!/bin/bash\necho dns_fail linux")})
        if path == "clients/windows/dns_fail.ps1":
            return _FakeGithubResp(200, {"content": _b64("Write-Host 'dns_fail windows'")})
        raise AssertionError(f"unexpected path {path}")
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    hub = _FakeHub(replies=[
        {"content": "", "tool_calls": [
            {"id": "1", "function": {
                "name": "read_sim_source",
                "arguments": '{"sim_name": "dns_fail", "platform": "both"}'}}]},
        "Here's a dns_fail_lrb variant based on the real dns_fail source...",
    ])
    c = _build(hub)
    r = c.post("/api/sim-assistant/chat", json={"messages": [
        {"role": "user", "content": "copy dns_fail but for the LRB deployment"}]})
    assert r.status_code == 200
    second_round_messages = hub.all_requests[1][2]["messages"]
    tool_msg = next(msg for msg in second_round_messages if msg["role"] == "tool")
    assert "dns_fail linux" in tool_msg["content"]
    assert "dns_fail windows" in tool_msg["content"]


def test_read_sim_source_rejects_a_path_traversal_sim_name(monkeypatch):
    """sim_name is regex-validated BEFORE it ever becomes a path — a hostile
    value must never reach _github_get_contents at all."""
    called = []

    async def fake_get(path):
        called.append(path)
        return _FakeGithubResp(200, {})
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    result = asyncio.run(sim_assistant_module._tool_read_sim_source(
        {"sim_name": "../../etc/passwd", "platform": "linux"}))
    assert "error" in result
    assert not called  # never even attempted a fetch


def test_read_sim_source_only_ever_targets_clients_linux_or_windows(monkeypatch):
    """Even a syntactically-valid sim_name can only ever address a file
    directly under clients/linux/ or clients/windows/ — the directory
    prefix is hardcoded, not model-controlled."""
    seen_paths = []

    async def fake_get(path):
        seen_paths.append(path)
        return _FakeGithubResp(404)
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    asyncio.run(sim_assistant_module._tool_read_sim_source(
        {"sim_name": "dns_fail", "platform": "both"}))
    assert seen_paths == ["clients/linux/dns_fail.sh", "clients/windows/dns_fail.ps1"]


def test_system_prompt_instructs_reading_before_copying_a_variant():
    hub = _FakeHub(replies=["ok"])
    c = _build(hub)
    c.post("/api/sim-assistant/chat", json={"messages": [
        {"role": "user", "content": "I want to copy dns_fail for a specific deployment"}]})
    system = hub.last_request[2]["system"]
    assert "read_sim_source" in system
    assert "never guess" in system.lower() or "always read it first" in system.lower()


# ── general codebase browse/read (companion .py files, shared libs) ──────────
# read_sim_source only ever sees {name}.sh / {name}.ps1, but those are thin
# wrappers that source shared libs and exec companion Python senders where the
# real behavior lives. list_cs_dir / read_cs_file let the assistant reach that
# actual code to ANSWER questions — still hard-bounded to the cs repo clients/
# tree (traversal / outside-clients paths rejected before any fetch).

def test_tool_loop_reads_a_companion_python_file(monkeypatch):
    """The real ask: answering "how does collab actually work" needs the
    companion collab.py, which read_sim_source (only .sh/.ps1) can't reach."""
    async def fake_get(path):
        assert path == "clients/linux/collab.py"
        return _FakeGithubResp(200, {"content": _b64("import socket  # real collab sender")})
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    hub = _FakeHub(replies=[
        {"content": "", "tool_calls": [
            {"id": "1", "function": {
                "name": "read_cs_file",
                "arguments": '{"path": "clients/linux/collab.py"}'}}]},
        "collab.py opens a socket and sends traffic...",
    ])
    c = _build(hub)
    r = c.post("/api/sim-assistant/chat", json={"messages": [
        {"role": "user", "content": "how does the collab sim actually generate traffic?"}]})
    assert r.status_code == 200
    second_round_messages = hub.all_requests[1][2]["messages"]
    tool_msg = next(m for m in second_round_messages if m["role"] == "tool")
    assert "real collab sender" in tool_msg["content"]


def test_tool_loop_lists_a_codebase_directory(monkeypatch):
    async def fake_get(path):
        assert path == "clients/lib"
        return _FakeGithubResp(200, [
            {"type": "file", "name": "common.sh"},
            {"type": "file", "name": "ini-parser.sh"},
        ])
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    result = asyncio.run(sim_assistant_module._tool_list_cs_dir({"path": "clients/lib"}))
    assert result["path"] == "clients/lib"
    assert {e["name"] for e in result["entries"]} == {"common.sh", "ini-parser.sh"}


def test_list_cs_dir_defaults_to_the_clients_root(monkeypatch):
    seen = []

    async def fake_get(path):
        seen.append(path)
        return _FakeGithubResp(200, [{"type": "dir", "name": "linux"}])
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    asyncio.run(sim_assistant_module._tool_list_cs_dir({}))
    assert seen == ["clients"]


def test_read_cs_file_rejects_paths_outside_clients(monkeypatch):
    """The scope boundary: anything not under clients/ (other repos, hub
    source, secrets) must be rejected before any fetch is attempted."""
    called = []

    async def fake_get(path):
        called.append(path)
        return _FakeGithubResp(200, {"content": _b64("secret")})
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    for bad in ("core/src/main.py", "/etc/passwd", "clients/../.github/workflows/x.yml",
                "clients/linux/../../secrets.env", "..", ""):
        result = asyncio.run(sim_assistant_module._tool_read_cs_file({"path": bad}))
        assert "error" in result, bad
    assert not called  # no path outside clients/ ever reached a fetch


def test_read_cs_file_reads_a_valid_clients_path(monkeypatch):
    async def fake_get(path):
        assert path == "clients/lib/common.sh"
        return _FakeGithubResp(200, {"content": _b64("# shared helpers")})
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    result = asyncio.run(sim_assistant_module._tool_read_cs_file(
        {"path": "clients/lib/common.sh"}))
    assert result["path"] == "clients/lib/common.sh"
    assert "shared helpers" in result["content"]


def test_read_cs_file_on_a_directory_is_redirected_to_list(monkeypatch):
    async def fake_get(path):
        return _FakeGithubResp(200, [{"type": "file", "name": "collab.py"}])
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    result = asyncio.run(sim_assistant_module._tool_read_cs_file({"path": "clients/linux"}))
    assert "error" in result and "list_cs_dir" in result["error"]


def test_system_prompt_tells_the_model_it_can_read_the_real_code():
    hub = _FakeHub(replies=["ok"])
    c = _build(hub)
    c.post("/api/sim-assistant/chat", json={"messages": [
        {"role": "user", "content": "how does the collab sim work?"}]})
    system = hub.last_request[2]["system"]
    assert "read_cs_file" in system and "list_cs_dir" in system


def test_github_get_contents_injects_auth_header_when_token_present(monkeypatch):
    import httpx
    captured_headers = {}
    
    class FakeClient:
        def __init__(self, **kw):
            pass
        async def __aenter__(self):
            return self
        async def __aexit__(self, exc_type, exc_val, exc_tb):
            pass
        async def get(self, url, params=None, headers=None):
            captured_headers.update(headers or {})
            return _FakeGithubResp(200, {})
            
    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    monkeypatch.setenv("GITHUB_TOKEN", "fake_token_123")
    
    asyncio.run(sim_assistant_module._github_get_contents("some/path"))
    assert captured_headers.get("Authorization") == "Bearer fake_token_123"

def test_chat_passes_tool_role_on_intermediate_rounds(monkeypatch):
    async def fake_get(path):
        return _FakeGithubResp(200, {"content": _b64("# dns_fail.sh")})
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    hub = _FakeHub(replies=[
        {"content": "", "tool_calls": [
            {"id": "1", "function": {
                "name": "read_sim_source",
                "arguments": '{"sim_name": "dns_fail", "platform": "linux"}'}}]},
        "Intermediate draft",
        "Here's a dns_fail variant based on the real dns_fail source...",
    ])
    c = _build(hub)
    r = c.post("/api/sim-assistant/chat", json={"messages": [
        {"role": "user", "content": "hello"}]})
    assert r.status_code == 200
    assert len(hub.all_requests) == 3
    assert hub.all_requests[0][2].get("role") == "tool"
    assert hub.all_requests[1][2].get("role") == "tool"
    assert hub.all_requests[2][2].get("role") == "final"
    assert hub.all_requests[2][2].get("tools") is None
    assert "dns_fail variant" in r.json()["answer"]


def test_chat_passes_final_role_on_exhausted_budget(monkeypatch):
    async def fake_get(path):
        return _FakeGithubResp(200, {"content": _b64("# loop")})
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    tool_reply = {"content": "", "tool_calls": [
        {"id": "1", "function": {"name": "list_available_sims", "arguments": "{}"}}]}
    hub = _FakeHub(replies=[tool_reply, tool_reply, tool_reply, tool_reply, tool_reply, "Exhausted final summary"])
    c = _build(hub)
    r = c.post("/api/sim-assistant/chat", json={"messages": [{"role": "user", "content": "search deep"}]})
    assert r.status_code == 200
    assert hub.last_request[2].get("role") == "final"
    assert "Exhausted final summary" in r.json()["answer"]



# ── rounds-exhausted branch: a relay failure must not masquerade as an answer ──
# The forced synthesis turn used to fold a non-SUCCESS reply into the answer
# string and return HTTP 200 ("Simulation assistant error: ..."), while every
# other failure in the handler raises 502. A caller could not tell "the model
# answered" from "the relay errored", and because the error text was truthy it
# also made the budget-exhausted fallback message unreachable.

class _FakeHubFinalFails(_FakeHub):
    """Succeeds for the tool rounds, then returns a non-SUCCESS envelope on the
    forced ``role='final'`` synthesis turn."""

    def __init__(self, *a, final_message="provider quota exceeded", **kw):
        super().__init__(*a, **kw)
        self.final_message = final_message

    async def request_response(self, target, cmd, payload, timeout=None):
        if payload.get("role") == "final":
            self.last_request = (target, cmd, payload)
            self.all_requests.append((target, cmd, payload))
            body = {"status": "ERROR"}
            if self.final_message is not None:
                body["message"] = self.final_message
            return {"payload": {"data": body}}
        return await super().request_response(target, cmd, payload, timeout)


class _FakeHubFinalRaises(_FakeHub):
    """Succeeds for the tool rounds, then the synthesis turn's transport dies."""

    async def request_response(self, target, cmd, payload, timeout=None):
        if payload.get("role") == "final":
            raise RuntimeError("relay unreachable")
        return await super().request_response(target, cmd, payload, timeout)


def _exhausting_replies():
    tool_reply = {"content": "", "tool_calls": [
        {"id": "1", "function": {"name": "list_available_sims", "arguments": "{}"}}]}
    return [tool_reply] * 5


def _post_exhausted(c):
    return c.post("/api/sim-assistant/chat",
                  json={"messages": [{"role": "user", "content": "search deep"}]})


def test_exhausted_branch_relay_error_is_a_502_not_an_answer(monkeypatch):
    async def fake_get(path):
        return _FakeGithubResp(200, {"content": _b64("# loop")})
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    hub = _FakeHubFinalFails(replies=_exhausting_replies())
    r = _post_exhausted(_build(hub))
    assert r.status_code == 502
    assert "provider quota exceeded" in r.json()["detail"]


def test_exhausted_branch_non_success_without_a_message_still_502s(monkeypatch):
    async def fake_get(path):
        return _FakeGithubResp(200, {"content": _b64("# loop")})
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    hub = _FakeHubFinalFails(replies=_exhausting_replies(), final_message=None)
    r = _post_exhausted(_build(hub))
    assert r.status_code == 502
    assert "Simulation assistant error" in r.json()["detail"]


def test_exhausted_branch_transport_failure_says_it_could_not_reach(monkeypatch):
    """A transport failure still degrades to 200 (fail-soft), but its message
    must name THAT state, not 'I ran out of time looking things up'."""
    async def fake_get(path):
        return _FakeGithubResp(200, {"content": _b64("# loop")})
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    hub = _FakeHubFinalRaises(replies=_exhausting_replies())
    r = _post_exhausted(_build(hub))
    assert r.status_code == 200
    answer = r.json()["answer"]
    assert "couldn't reach the simulation assistant" in answer
    assert "wasn't able to finish looking up" not in answer


def test_exhausted_branch_empty_synthesis_keeps_the_budget_message(monkeypatch):
    """Synthesis succeeded but produced nothing: that IS the budget-exhausted
    state, and must keep its own wording."""
    async def fake_get(path):
        return _FakeGithubResp(200, {"content": _b64("# loop")})
    monkeypatch.setattr(sim_assistant_module, "_github_get_contents", fake_get)

    hub = _FakeHub(replies=_exhausting_replies() + [""])
    r = _post_exhausted(_build(hub))
    assert r.status_code == 200
    answer = r.json()["answer"]
    assert "wasn't able to finish looking up" in answer
    assert "couldn't reach the simulation assistant" not in answer
