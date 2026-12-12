"""OpenAI chat adapter, tenant scope and the worker's native tool protocol."""

import asyncio
import json
import os
import shutil
import socket
import subprocess
import threading
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import api_tokens
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from llm_chat import native_request, openai_message, valid_reply
from log_redaction import _redact
from routes import llm
from test_llm_pool import DIGEST, JOB, make_pool

TOOL = {"type": "function", "function": {"name": "lookup", "parameters": {
    "type": "object", "properties": {"key": {"type": "string"}}}}}
CALL = {"id": "call_1", "type": "function",
        "function": {"name": "lookup", "arguments": '{"key":"value"}'}}
CHAT = {"messages": [{"role": "user", "content": "synthetic"}], "tools": [TOOL]}


def test_tool_history_conversion_and_invalid_or_missing_results():
    """Round-trip tool arguments and IDs without discarding malformed histories."""
    messages = [*CHAT["messages"], {"role": "assistant", "content": None, "tool_calls": [CALL]},
                {"role": "tool", "content": "result", "tool_call_id": "call_1"}]
    native, tools = native_request({"messages": messages, "tools": [TOOL]})
    assert native[-2]["tool_calls"][0]["function"]["arguments"] == {"key": "value"}
    assert native[-1] == {"role": "tool", "content": "result", "tool_name": "lookup",
                          "tool_call_id": "call_1"}
    assert native[-2]["tool_calls"][0]["id"] == "call_1"
    assert tools[0]["function"]["parameters"] == TOOL["function"]["parameters"]
    assert "Full input schema:" in tools[0]["function"]["description"]
    history, _ = native_request({"messages": messages, "tools": []})
    assert history[-2]["tool_calls"][0]["function"]["name"] == "lookup"
    with pytest.raises(ValueError):
        native_request({"messages": messages[:-1], "tools": [TOOL]})
    with pytest.raises(ValueError):
        native_request({"messages": [*messages[:-1], {**messages[-1], "tool_call_id": "other"}]})
    invalid_args = {**CALL, "function": {**CALL["function"], "arguments": '{"key": NaN}'}}
    with pytest.raises(ValueError):
        native_request({"messages": [CHAT["messages"][0],
                                     {"role": "assistant", "content": None, "tool_calls": [invalid_args]},
                                     messages[-1]], "tools": [TOOL]})
    with pytest.raises(ValueError):
        native_request({"messages": [{"role": "user", "content": "\ud800"}]})
    surrogate_args = {**CALL, "function": {**CALL["function"], "arguments": '{"path":"\\ud800"}'}}
    with pytest.raises(ValueError):
        native_request({"messages": [CHAT["messages"][0],
                                     {"role": "assistant", "content": None, "tool_calls": [surrogate_args]},
                                     messages[-1]], "tools": [TOOL]})
    calls = [CALL, {**CALL, "id": "call_2"}]
    with pytest.raises(ValueError):
        native_request({"messages": [CHAT["messages"][0],
                                     {"role": "assistant", "content": None, "tool_calls": calls},
                                     {**messages[-1], "tool_call_id": "call_2"}], "tools": [TOOL]})
    unsupported = {"type": "function", "function": {"name": "lookup", "parameters": {
        "type": "object", "properties": {"key": {"type": "string", "minLength": 2}}}}}
    with pytest.raises(ValueError):
        native_request({"messages": CHAT["messages"], "tools": [unsupported]})
    result = {"done": True, "done_reason": "stop", "model": JOB["model"],
              "message": {"role": "assistant", "content": "", "tool_calls": [
                  {"function": {"name": "lookup", "arguments": {"key": "value"}}}]}}
    answer = openai_message(result, JOB["model"], tools)
    assert json.loads(answer["tool_calls"][0]["function"]["arguments"]) == {"key": "value"}
    result["message"]["tool_calls"][0]["function"]["name"] = "unadvertised"
    with pytest.raises(ValueError):
        openai_message(result, JOB["model"], tools)
    result["message"]["tool_calls"][0]["function"]["name"] = "lookup"
    result["remote_host"] = "remote"
    with pytest.raises(ValueError):
        openai_message(result, JOB["model"], tools)


@pytest.mark.parametrize("parameters", [
    {"type": "object", "properties": {}, "$defs": {"x": {"type": "string"}}},
    {"type": "object", "properties": {"x": {"$ref": "https://example.invalid/schema"}}},
    {"type": "object", "properties": {"x": {"type": "string", "pattern": "(a+)+"}}},
    {"type": "object", "properties": {}, "additionalProperties": {"type": "string"}},
    {"type": "object", "properties": {"x": {"type": "string", "enum": [{"nested": "a"}]}}},
    {"type": "object", "properties": {"x": {"type": "invented"}}},
    {"type": "object", "properties": {"x": {"type": ["string", "invented"]}}},
    {"type": "object", "properties": {"x": {"type": []}}},
    {"type": "object", "properties": {"x": {"type": None}}},
    {"type": "object", "properties": {"x": {"type": ["string", "string"]}}},
    {"type": "object", "properties": {"x": {"anyOf": []}}},
    {"type": "object", "properties": {"x": {"items": None}}},
    {"type": "object", "properties": {"x": {"description": 5}}},
    {"type": "object", "properties": {}, "required": ["x", "x"]},
])
def test_lossy_tool_schema_is_rejected(parameters):
    """Do not dispatch schemas outside the bounded, reference-free dialect."""
    tool = {"type": "function", "function": {"name": "example", "parameters": parameters}}
    with pytest.raises(ValueError):
        native_request({"messages": CHAT["messages"], "tools": [tool]})


def test_supported_nested_schema_is_accepted():
    """Keep qualified schema structures available while rejecting lossy forms."""
    tool = {"type": "function", "function": {"name": "example", "parameters": {
        "type": "object", "properties": {
            "x": {"type": "string", "enum": ["a", "b"]},
            "y": {"type": "array", "items": {"type": "integer"}},
            "z": {"type": "object", "properties": {"key": {"type": "boolean"}}, "required": ["key"]}}}}}
    assert native_request({"messages": CHAT["messages"], "tools": [tool]})[1][0]["function"]["parameters"] == tool["function"]["parameters"]


def test_projected_schema_keeps_constraints_for_hub_validation():
    """Renderer-incompatible constraints remain in the description and original schema."""
    schema = {"type": "object", "additionalProperties": False, "required": ["type", "paths"],
              "description": "Root instructions", "properties": {
                  "type": {"type": ["string", "null"]},
                  "paths": {"anyOf": [{"type": "string"}, {
                      "type": "array", "items": {"type": "string"}}]}}}
    tool = {"type": "function", "function": {"name": "lookup", "parameters": schema}}
    projected = native_request({"messages": CHAT["messages"], "tools": [tool]})[1][0]["function"]
    assert json.dumps(schema, ensure_ascii=True) in projected["description"]
    assert projected["parameters"]["properties"]["paths"]["type"] == "string"
    assert projected["parameters"]["properties"]["type"]["type"] == "string"
    def reply(arguments):
        """Build a worker response for the caller's original schema."""
        return {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_1", "type": "function",
             "function": {"name": "lookup", "arguments": json.dumps(arguments)}}]}
    assert valid_reply(reply({"type": None, "paths": ["one", "two"]}), [tool])
    assert not valid_reply(reply({"type": None, "paths": ["one", 2]}), [tool])
    assert not valid_reply(reply({"type": None, "paths": "one", "extra": True}), [tool])
    assert not valid_reply(reply({"paths": "one"}), [tool])


def test_rejects_excessive_schema_and_argument_complexity():
    """Bounds keep branching validation and deeply nested inputs finite."""
    deep = {"type": "string"}
    for _ in range(10):
        deep = {"type": "array", "items": deep}
    tool = {"type": "function", "function": {"name": "lookup", "parameters": {
        "type": "object", "properties": {"key": deep}}}}
    with pytest.raises(ValueError):
        native_request({"messages": CHAT["messages"], "tools": [tool]})
    branches = {"type": "string"}
    for _ in range(4):
        branches = {"anyOf": [branches, {"type": "integer"}]}
    tool["function"]["parameters"]["properties"]["key"] = branches
    with pytest.raises(ValueError):
        native_request({"messages": CHAT["messages"], "tools": [tool]})
    tool = {"type": "function", "function": {"name": "lookup", "parameters": {
        "type": "object", "properties": {"key": {"type": "array", "items": {"type": "integer"}}}}}}
    message = {"role": "assistant", "content": None, "tool_calls": [
        {"id": "call_1", "type": "function",
         "function": {"name": "lookup", "arguments": json.dumps({"key": [1] * 2049})}}]}
    assert not valid_reply(message, [tool])


@pytest.mark.parametrize(("arguments", "valid"), [
    ({"key": "a", "items": [1, 2]}, True),
    ({"items": [1]}, False),
    ({"key": "c", "items": [1]}, False),
    ({"key": "a", "items": ["1"]}, False),
    ({"key": 1, "items": [1]}, False),
])
def test_tool_reply_arguments_match_original_schema(arguments, valid):
    """Untrusted tool calls must satisfy the caller's schema on the hub."""
    tool = {"type": "function", "function": {"name": "lookup", "parameters": {
        "type": "object", "required": ["key", "items"], "properties": {
            "key": {"type": "string", "enum": ["a", "b"]},
            "items": {"type": "array", "items": {"type": "integer"}},
        }}}}
    message = {"role": "assistant", "content": None, "tool_calls": [
        {"id": "call_1", "type": "function",
         "function": {"name": "lookup", "arguments": json.dumps(arguments)}}]}
    assert valid_reply(message, [tool]) is valid


def test_pool_rejects_schema_invalid_worker_tool_call():
    """A compromised or mistaken worker cannot forward invalid tool arguments."""
    pool = make_pool()
    pool.hub.state.system_state["global_config"]["llm_task_models"] = {"coding": [
        {"model": JOB["model"], "digest": DIGEST}]}
    pool.report("a", pool.hub.active_connections["a"], {
        "status": "SUCCESS", "models": {JOB["model"]: DIGEST}, "available": True, "supports_chat_v1": True})
    tool = {"type": "function", "function": {"name": "lookup", "parameters": {
        "type": "object", "properties": {"key": {"type": "string"}}, "required": ["key"]}}}
    pool.hub.request_response.return_value = {"status": "SUCCESS", "message": {
        "role": "assistant", "content": None, "tool_calls": [
            {"id": "call_1", "type": "function",
             "function": {"name": "lookup", "arguments": '{"key": 42}'}}]}}
    result = asyncio.run(pool.complete("tenant-a", {
        "task": "coding", "format": "chat", "chat": {**CHAT, "tools": [tool]}}))
    assert result["code"] == "invalid_response"


def test_tool_schemas_are_isolated_between_requests():
    """The same tool name cannot borrow another request's schema."""
    integer = {"type": "function", "function": {"name": "lookup", "parameters": {
        "type": "object", "properties": {"key": {"type": "integer"}}}}}
    string = {"type": "function", "function": {"name": "lookup", "parameters": {
        "type": "object", "properties": {"key": {"type": "string"}}}}}
    message = {"role": "assistant", "content": None, "tool_calls": [
        {"id": "call_1", "type": "function",
         "function": {"name": "lookup", "arguments": '{"key": 42}'}}]}
    assert valid_reply(message, [integer])
    assert not valid_reply(message, [string])


def test_missing_validator_fails_chat_closed_without_blocking_startup(monkeypatch):
    """Missing or incompatible jsonschema is an explicit chat error."""
    import llm_chat
    from core.src import llm_chat as agent_chat
    from agent.src import llm_spoke

    def unavailable():
        """Simulate a missing validator installation."""
        raise llm_chat.SchemaValidatorUnavailable("synthetic")

    monkeypatch.setattr(llm_chat, "_schema_validator", unavailable)
    assert native_request({"messages": CHAT["messages"]})[0] == CHAT["messages"]
    pool = make_pool()
    pool.hub.llm_pool = pool
    result = asyncio.run(pool.complete("tenant-a", {"task": "coding", "format": "chat", "chat": CHAT}))
    assert result["code"] == "schema_validator_unavailable"
    pool.hub.request_response.assert_not_awaited()

    session = {"user": {"tenant_id": "tenant-a", "tenants": ["tenant-a"], "permissions": {"edit": True}}}
    monkeypatch.setattr(api_tokens, "bearer_session", lambda request: session)
    app = FastAPI()
    llm.register(app, pool.hub, SimpleNamespace(_session_user=api_tokens.bearer_session))
    with TestClient(app) as client:
        response = client.post("/api/llm/openai/tenant-a/v1/chat/completions",
                               json={"model": "task:coding", **CHAT})
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "schema_validator_unavailable"

    def worker_unavailable():
        """Simulate the worker's separately imported validator being unavailable."""
        raise agent_chat.SchemaValidatorUnavailable("synthetic")

    monkeypatch.setattr(agent_chat, "_schema_validator", worker_unavailable)
    worker = llm_spoke.LlmSpoke("test", {"models": {JOB["model"]: DIGEST}})
    worker._service_started = True
    result = asyncio.run(worker.handle_command("LLM_CHAT", {
        "model": JOB["model"], "digest": DIGEST, "chat": CHAT}))
    assert result["code"] == "schema_validator_unavailable"


def test_chat_worker_pinned_model_tools_and_old_completion(monkeypatch):
    """Chat uses native Ollama with tools and preserves old prompt completion behavior."""
    from agent.src import llm_spoke
    sent = []

    def request(path, body=None, timeout=None):
        """Return synthetic runtime responses and capture only the fixture."""
        if path == "/api/version":
            return {"version": "0.40.21"}
        if path == "/api/tags":
            return {"models": [{"name": JOB["model"], "digest": DIGEST}]}
        sent.append((path, body))
        if path == "/api/chat":
            return {"done": True, "done_reason": "stop", "model": JOB["model"],
                    "message": {"role": "assistant", "content": "", "tool_calls": [
                        {"function": {"name": "lookup", "arguments": {"key": "value"}}}]},
                    "prompt_eval_count": 3, "eval_count": 2}
        return {"done": True, "done_reason": "stop", "model": JOB["model"], "response": "ok"}

    monkeypatch.setattr(llm_spoke, "ollama_request", request)
    worker = llm_spoke.LlmSpoke("test", {"models": {JOB["model"]: DIGEST}})
    worker._service_started = True
    reply = asyncio.run(worker.handle_command("LLM_CHAT", {"model": JOB["model"], "digest": DIGEST, "chat": CHAT}))
    assert reply["status"] == "SUCCESS"
    assert reply["message"]["tool_calls"][0]["function"]["name"] == "lookup"
    assert sent[0][0] == "/api/chat"
    assert sent[0][1]["tools"] == native_request(CHAT)[1]
    assert sent[0][1]["think"] is False and sent[0][1]["options"]["num_gpu"] == 0
    assert sent[0][1]["truncate"] is False and sent[0][1]["shift"] is False
    assert asyncio.run(worker.handle_command("LLM_COMPLETE", JOB))["text"] == "ok"
    assert sent[1][0] == "/api/generate"
    assert asyncio.run(worker.handle_command("LLM_CHAT", {
        "model": JOB["model"], "digest": "b" * 64, "chat": CHAT}))["code"] == "model_unavailable"
    worker._runtime_version = "0.40.18"
    assert asyncio.run(worker.handle_command("LLM_CHAT", {
        "model": JOB["model"], "digest": DIGEST, "chat": CHAT}))["code"] == "unsupported_chat"
    assert _redact("LLM_CHAT", CHAT) == {"<redacted>": True}


@pytest.mark.parametrize(("change", "code"), [
    ("completion", "busy"), ("startup", "busy"), ("stopping", "busy"),
    ("service", "runtime_unavailable"), ("version", "unsupported_chat"),
])
def test_chat_rechecks_worker_state_after_preparation(monkeypatch, change, code):
    """Schema preparation cannot reserve a worker that changed state meanwhile."""
    from agent.src import llm_spoke

    entered, proceed = threading.Event(), threading.Event()

    def prepare(chat):
        """Hold preparation while another operation changes worker state."""
        entered.set()
        if not proceed.wait(5):
            raise TimeoutError("preparation did not resume")
        return [], []

    monkeypatch.setattr(llm_spoke, "native_request", prepare)
    worker = llm_spoke.LlmSpoke("test", {})
    worker._service_started = True
    worker._runtime_version = llm_spoke.CHAT_RUNTIME_VERSION

    async def run():
        """Change state while the chat request is suspended in a thread."""
        hold = asyncio.Event()

        async def running(*args):
            """Keep the other operation active until the assertion completes."""
            await hold.wait()
            return {"status": "SUCCESS"}

        async def unexpected_chat(*args):
            """Expose an incorrectly admitted chat without waiting for inference."""
            return {"status": "SUCCESS"}

        monkeypatch.setattr(worker, "_chat", unexpected_chat)
        monkeypatch.setattr(worker, "_complete", running)
        chat = asyncio.create_task(worker.handle_command(
            "LLM_CHAT", {"model": JOB["model"], "digest": DIGEST, "chat": CHAT}))
        other = None
        try:
            assert await asyncio.to_thread(entered.wait, 5)
            if change == "completion":
                other = asyncio.create_task(worker.handle_command("LLM_COMPLETE", JOB))
                await asyncio.sleep(0)
                assert worker._job is not None
            elif change == "startup":
                worker._startup = other = asyncio.create_task(running())
            elif change == "stopping":
                worker._stopping = True
            elif change == "service":
                worker._service_started = False
            else:
                worker._runtime_version = "0.40.18"
            proceed.set()
            result = await asyncio.wait_for(chat, 5)
            assert result == {"status": "ERROR", "code": code}
        finally:
            proceed.set()
            hold.set()
            await asyncio.gather(chat, *([other] if other else []), return_exceptions=True)

    asyncio.run(run())


def test_concurrent_chat_preparations_only_start_one_job(monkeypatch):
    """Two chat requests cannot both claim the single worker slot."""
    from agent.src import llm_spoke

    barrier = threading.Barrier(2)

    def prepare(chat):
        """Make both requests pass the initial admission check."""
        barrier.wait(timeout=5)
        return [], []

    monkeypatch.setattr(llm_spoke, "native_request", prepare)
    worker = llm_spoke.LlmSpoke("test", {})
    worker._service_started = True
    worker._runtime_version = llm_spoke.CHAT_RUNTIME_VERSION

    async def run():
        """Hold the admitted job until both requests have finished preparation."""
        release = asyncio.Event()
        started = []

        async def chat(*args):
            """Record and hold each inference job."""
            started.append(True)
            await release.wait()
            return {"status": "SUCCESS"}

        monkeypatch.setattr(worker, "_chat", chat)
        data = {"model": JOB["model"], "digest": DIGEST, "chat": CHAT}
        calls = [asyncio.create_task(worker.handle_command("LLM_CHAT", data)) for _ in range(2)]
        try:
            done, _ = await asyncio.wait(calls, timeout=5, return_when=asyncio.FIRST_COMPLETED)
            assert len(done) == 1
            assert next(iter(done)).result() == {"status": "ERROR", "code": "busy"}
        finally:
            release.set()
            results = await asyncio.gather(*calls, return_exceptions=True)
        assert len(started) == 1
        assert sum(result.get("status") == "SUCCESS" for result in results if isinstance(result, dict)) == 1

    asyncio.run(run())


@pytest.mark.parametrize("invalid", [None, "spoke", "hub", "tls"])
def test_chat_over_authenticated_websocket_rpc(monkeypatch, tmp_path, invalid):
    """Only mutually authenticated spokes receive signed chat commands over verified TLS."""
    import datetime
    import ipaddress
    import secrets
    import ssl
    from dataclasses import asdict

    import websockets
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    monkeypatch.syspath_prepend(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
    from agent.src import llm_spoke
    from hc_harness import Run, Script
    from security.key_manager import KeyManager, ManagedKey
    from security.signer import MessageSigner, encode_frame
    from test_handle_connection import BASE
    from test_request_response_event_wake import _Hub
    from test_spoke_command_concurrency import _ConcSpoke

    def runtime(path, body=None, timeout=None):
        """Return synthetic inventory and a tool call from the local runtime."""
        if path == "/api/version":
            return {"version": llm_spoke.CHAT_RUNTIME_VERSION}
        if path == "/api/tags":
            return {"models": [{"name": JOB["model"], "digest": DIGEST}]}
        assert path == "/api/chat"
        return {"done": True, "done_reason": "stop", "model": JOB["model"],
                "message": {"role": "assistant", "content": "", "tool_calls": [
                    {"function": {"name": "lookup", "arguments": {"key": "value"}}}]}}

    monkeypatch.setattr(llm_spoke, "ollama_request", runtime)

    async def idle(*args):
        """Replace unrelated telemetry loops in the connection fixture."""
        await asyncio.Event().wait()

    def certificate(key):
        """Create a short-lived synthetic CA/server certificate for loopback."""
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "loopback")])
        now = datetime.datetime.now(datetime.timezone.utc)
        return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=1))
                .not_valid_after(now + datetime.timedelta(hours=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                               critical=False)
                .sign(key, hashes.SHA256()))

    key = ec.generate_private_key(ec.SECP256R1())
    cert_path, key_path = tmp_path / "ca.pem", tmp_path / "key.pem"
    cert_path.write_bytes(certificate(key).public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    trust_path = cert_path
    if invalid == "tls":
        trust_path = tmp_path / "other-ca.pem"
        trust_path.write_bytes(certificate(ec.generate_private_key(ec.SECP256R1())).public_bytes(
            serialization.Encoding.PEM))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert_path, key_path)

    async def run():
        """Exchange a chat after real mutual authentication on a loopback socket."""
        worker = llm_spoke.LlmSpoke("test", {"models": {JOB["model"]: DIGEST}})
        worker._service_started = True
        worker._runtime_version = llm_spoke.CHAT_RUNTIME_VERSION
        session_secret, hub_secret = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        spoke = _ConcSpoke()
        spoke.spoke_id = "spoke-1"
        spoke.secret = secrets.token_urlsafe(32) if invalid == "spoke" else session_secret
        spoke.signer = MessageSigner(spoke.secret)
        spoke.hub_secrets = [secrets.token_urlsafe(32) if invalid == "hub" else hub_secret]
        spoke.modules = {"llm": worker}
        spoke.module_type = "llm"
        spoke.onboarding_psk = spoke.tenant_id_hint = spoke.install_uuid = spoke.hostname = None
        spoke._hub_secret_warned = False
        spoke._apply_tcp_keepalive = lambda ws: None
        spoke._touch_healthy_marker = lambda: None
        spoke._persist_session_secret = lambda secret: None
        spoke._extra_auth_fields = lambda: {}
        spoke._heartbeat_thread_target = lambda *args: None
        spoke._log_relay_task = spoke._health_heartbeat_task = idle
        spoke._create_spoke_tasks = lambda ws: []
        spoke._tls_verify = True
        spoke._tls_verify_mode = "on"
        spoke._tls_ca_cert = str(trust_path)
        spoke._present_client_cert = lambda ctx: ctx

        # Use the real hub phases and key checks with synthetic persistent state.
        harness = Run(Script(overrides=BASE))
        auth_hub = harness.hub
        auth_hub.approved_modules[spoke.spoke_id] = True
        keys = KeyManager.__new__(KeyManager)
        keys.hub_secrets = [hub_secret]
        keys._recovery_root = secrets.token_urlsafe(32)
        keys.keys = {spoke.spoke_id: ManagedKey("k1", session_secret, time.time(), time.time() + 300)}
        keys.history = {}
        verifications = []
        verify_signature = keys.verify_signature_source

        def verify(*args):
            """Record real hub signature verification for the worker reply."""
            result = verify_signature(*args)
            verifications.append(result)
            return result

        keys.verify_signature_source = verify
        auth_hub.key_manager = keys
        rpc = _Hub()
        auth_hub._route_spoke_reply = rpc._route_spoke_reply
        pool = make_pool()
        pool.hub.request_response = rpc.request_response
        pool.hub.state.system_state["global_config"]["llm_task_models"] = {"coding": [
            {"model": JOB["model"], "digest": DIGEST}]}
        hub_finished = asyncio.Event()

        async def serve(websocket):
            """Run the hub connection lifecycle and signal when cleanup finishes."""
            try:
                await auth_hub.handle_connection(websocket)
            finally:
                hub_finished.set()

        async with websockets.serve(serve, "127.0.0.1", 0, ssl=tls) as server:
            spoke.hub_url = f"wss://127.0.0.1:{server.sockets[0].getsockname()[1]}"
            client = asyncio.create_task(spoke._connect_and_serve())
            try:
                if invalid == "tls":
                    with pytest.raises(ssl.SSLCertVerificationError):
                        await asyncio.wait_for(client, 10)
                    assert not auth_hub.active_connections and not rpc.sent
                    return
                if invalid:
                    await asyncio.wait_for(client, 10)
                    await asyncio.wait_for(hub_finished.wait(), 10)
                    if invalid == "spoke":
                        assert any(c[0] == "_record_spoke_auth_failure" and c[1][2] == "invalid_secret"
                                   for c in harness.calls)
                    else:
                        assert any(c[0] == "_record_hub_identity_rejection" for c in harness.calls)
                    assert not any(c[0] == "record_spoke_event" and c[1][1] == "mutual_auth_complete"
                                   for c in harness.calls)
                    assert not rpc.sent
                    return

                # Wait until the hub has authenticated the spoke and the spoke has verified the hub.
                for _ in range(500):
                    socket = auth_hub.active_connections.get(spoke.spoke_id)
                    if socket and any(c[0] == "record_spoke_event" and c[1][1] == "mutual_auth_complete"
                                      for c in harness.calls):
                        break
                    if client.done():
                        await client
                        raise AssertionError("spoke disconnected before authentication")
                    await asyncio.sleep(.01)
                else:
                    raise AssertionError("mutual authentication timed out")
                pool.hub.active_connections["a"] = socket
                pool.report("a", socket, {"status": "SUCCESS", "models": {JOB["model"]: DIGEST},
                                          "available": True, "supports_chat_v1": True})

                async def send(message):
                    """Send the hub command over the authenticated socket."""
                    await socket.send(encode_frame(spoke.signer, asdict(message)))

                rpc.on_send = send
                result = await asyncio.wait_for(pool.complete("tenant-a", {
                    "task": "coding", "format": "chat", "chat": CHAT}), 10)
                assert result["status"] == "SUCCESS"
                call = result["message"]["tool_calls"][0]
                assert call["function"]["name"] == "lookup"
                assert json.loads(call["function"]["arguments"]) == {"key": "value"}
                assert len(rpc.sent) == 1 and rpc.sent[0].payload.type == "LLM_CHAT"
                assert "current" in verifications
                rpc.assert_clean()
            finally:
                client.cancel()
                await asyncio.gather(client, return_exceptions=True)

    asyncio.run(run())


@pytest.mark.parametrize(("detail", "code"), [
    ("the prompt is longer than the context length currently available", "context_too_large"),
    ('{"error":"request (17750 tokens) exceeds the available context size (8192 tokens), try increasing it"}', "context_too_large"),
    ("model does not support tools", "tools_unsupported"),
    ("synthetic private output", "inference_failed"),
])
def test_worker_classifies_known_runtime_errors_without_exposing_body(monkeypatch, detail, code):
    """Map known failures without forwarding an untrusted runtime error body."""
    from agent.src import llm_spoke

    def request(path, body=None, timeout=None):
        """Return synthetic inventory then a runtime failure."""
        if path == "/api/version":
            return {"version": "0.40.21"}
        if path == "/api/tags":
            return {"models": [{"name": JOB["model"], "digest": DIGEST}]}
        raise ValueError(detail)

    monkeypatch.setattr(llm_spoke, "ollama_request", request)
    worker = llm_spoke.LlmSpoke("test", {"models": {JOB["model"]: DIGEST}})
    worker._service_started = True
    result = asyncio.run(worker.handle_command("LLM_CHAT", {
        "model": JOB["model"], "digest": DIGEST, "chat": CHAT}))
    assert result == {"status": "ERROR", "code": code}


def test_chat_routing_requires_capability_and_never_replays_ambiguous_dispatch():
    """Old workers are skipped and a lost chat result is not replayed."""
    pool = make_pool()
    pool.hub.state.system_state["global_config"]["llm_task_models"] = {"coding": [
        {"model": JOB["model"], "digest": DIGEST}]}
    job = {"task": "coding", "format": "chat", "chat": CHAT}
    assert asyncio.run(pool.complete("tenant-a", job))["code"] == "unsupported_chat"
    pool.hub.request_response.assert_not_awaited()
    pool.report("a", pool.hub.active_connections["a"], {
        "status": "SUCCESS", "models": {JOB["model"]: DIGEST}, "available": True, "supports_chat_v1": True})
    pool.hub.request_response.side_effect = ConnectionError()
    assert asyncio.run(pool.complete("tenant-a", job))["code"] == "dispatch_outcome_unknown"
    assert pool.hub.request_response.await_count == 1
    assert pool.hub.request_response.call_args.args[1] == "LLM_CHAT"


def test_chat_own_pool_blocks_shared_and_invalid_worker_reply():
    """A tenant's old own pool never falls back to another tenant or Shared."""
    pool = make_pool()
    pool.hub.state.system_state["global_config"]["llm_task_models"] = {"coding": [
        {"model": JOB["model"], "digest": DIGEST}]}
    job = {"task": "coding", "format": "chat", "chat": CHAT}
    for key in ("c", "d"):
        pool.report(key, pool.hub.active_connections[key], {
            "status": "SUCCESS", "models": {JOB["model"]: DIGEST}, "available": True, "supports_chat_v1": True})
    assert asyncio.run(pool.complete("tenant-a", job))["code"] == "unsupported_chat"
    pool.hub.request_response.assert_not_awaited()
    pool.report("a", pool.hub.active_connections["a"], {
        "status": "SUCCESS", "models": {JOB["model"]: DIGEST}, "available": True, "supports_chat_v1": True})
    pool.hub.request_response.return_value = {"status": "SUCCESS", "text": "not a chat reply"}
    assert asyncio.run(pool.complete("tenant-a", job))["code"] == "invalid_response"


def test_chat_missing_capability_is_cleared_on_fresh_report():
    """A replacement or downgraded worker cannot inherit a prior socket's capability."""
    pool = make_pool()
    pool.report("a", pool.hub.active_connections["a"], {
        "status": "SUCCESS", "models": {JOB["model"]: DIGEST}, "available": True, "supports_chat_v1": True})
    assert "a" in pool.worker_chat
    pool.report("a", pool.hub.active_connections["a"], {
        "status": "SUCCESS", "models": {JOB["model"]: DIGEST}, "available": True})
    assert "a" not in pool.worker_chat


def test_chat_queue_does_not_block_legacy_only_worker():
    """A chat waiter only reserves workers actually able to handle chat."""
    pool = make_pool()
    pool.report("b", pool.hub.active_connections["b"], {
        "status": "SUCCESS", "models": {JOB["model"]: DIGEST}, "available": True, "supports_chat_v1": True})
    artifacts = [(JOB["model"], DIGEST, (0, 0), ())]
    pool.waiters.append({"waiting": True, "deadline": time.monotonic() + 60,
                         "tenant": "tenant-a", "artifacts": artifacts, "chat": True})
    assert not pool._older_waiter_wants("a", None)
    assert pool._older_waiter_wants("b", None)


def test_chat_jobs_never_retain_content_in_pool_metadata(caplog):
    """Prompts and replies are absent from durable job diagnostics and logs."""
    pool = make_pool()
    pool.hub.state.system_state["global_config"]["llm_task_models"] = {"coding": [
        {"model": JOB["model"], "digest": DIGEST}]}
    pool.report("a", pool.hub.active_connections["a"], {
        "status": "SUCCESS", "models": {JOB["model"]: DIGEST}, "available": True, "supports_chat_v1": True})
    pool.hub.request_response.return_value = {"status": "SUCCESS", "message": {
        "role": "assistant", "content": "synthetic-private-output"}}
    result = asyncio.run(pool.complete("tenant-a", {
        "task": "coding", "format": "chat",
        "chat": {"messages": [{"role": "user", "content": "synthetic-private-prompt"}]}}))
    assert result["status"] == "SUCCESS"
    records = str(pool.dashboard()) + caplog.text
    assert "synthetic-private-prompt" not in records
    assert "synthetic-private-output" not in records


def test_full_hub_middleware_accepts_user_bearer_only_in_own_tenant(monkeypatch, tmp_path):
    """Exercise the real hub middleware and token resolver, not only route fakes."""
    from test_auth_session_security import _build

    client, hub = _build(tmp_path=tmp_path)
    hub.state.get_tenant = lambda tenant: tenant in ("tenant-a", "tenant-b")
    hub.llm_pool = SimpleNamespace(complete=AsyncMock(return_value={
        "status": "SUCCESS", "model": JOB["model"], "message": {"role": "assistant", "content": "ok"}}))
    monkeypatch.setitem(api_tokens._access, api_tokens._hash("full-stack-token"), {
        "user_id": "fixture", "user": {"tenant_id": "tenant-a", "tenants": ["tenant-a"],
                                        "permissions": {"edit": True}},
        "expires": time.time() + 300, "created": time.time(), "family": "fixture"})
    path = "/api/llm/openai/tenant-a/v1/chat/completions"
    payload = {"model": "task:coding", **CHAT}
    assert client.post(path, json=payload).status_code == 401
    headers = {"Authorization": "Bearer full-stack-token", "X-Tenant-ID": "tenant-b"}
    assert client.post(path.replace("tenant-a", "tenant-b"), json=payload, headers=headers).status_code == 403
    assert client.post(path, json=payload, headers=headers).status_code == 200
    assert hub.llm_pool.complete.await_count == 1
    assert hub.llm_pool.complete.await_args.args[0] == "tenant-a"


def test_issued_api_token_can_call_chat_and_obeys_rotation_and_revocation(monkeypatch, tmp_path):
    """A real LM API token works for chat, then stops working when rotated or revoked."""
    import api as api_mod
    from test_auth_session_security import _build

    monkeypatch.setattr(api_tokens, "_access", {})
    monkeypatch.setattr(api_tokens, "_refresh", {})
    user = {"auth_type": "local", "password_hash": api_mod._hash_password("test-password"),
            "permissions": {"edit": True}, "tenants": ["tenant-a"], "protected": False}
    client, hub = _build(users={"fixture": user}, tmp_path=tmp_path)
    hub.state.get_tenant = lambda tenant: tenant == "tenant-a"
    hub.llm_pool = SimpleNamespace(complete=AsyncMock(return_value={
        "status": "SUCCESS", "model": JOB["model"], "message": {"role": "assistant", "content": "ok"}}))
    issued = client.post("/auth/token", json={"username": "fixture", "password": "test-password",
                                               "name": "CLI integration"})
    assert issued.status_code == 200
    pair = issued.json()
    path = "/api/llm/openai/tenant-a/v1/chat/completions"
    payload = {"model": "task:coding", **CHAT}
    headers = {"Authorization": "Bearer " + pair["access_token"]}
    assert client.post(path, json=payload, headers=headers).status_code == 200
    assert client.post(path, json=payload, headers={
        "Authorization": "Bearer " + pair["refresh_token"]}).status_code == 401
    refreshed = client.post("/auth/token/refresh", json={"refresh_token": pair["refresh_token"]})
    assert refreshed.status_code == 200
    assert client.post(path, json=payload, headers=headers).status_code == 401
    headers = {"Authorization": "Bearer " + refreshed.json()["access_token"]}
    assert client.post(path, json=payload, headers=headers).status_code == 200
    tokens = client.get("/auth/tokens", headers=headers).json()["tokens"]
    assert len(tokens) == 1
    assert client.post("/auth/token/revoke", json={"id": tokens[0]["id"]}, headers=headers).json()["status"] == "ok"
    assert client.post(path, json=payload, headers=headers).status_code == 401


@pytest.mark.parametrize("stream", [False, True])
def test_openai_auth_scope_tool_response_and_stream(monkeypatch, stream):
    """Only bearer-authenticated editors can invoke their own tenant's pool."""
    pool = make_pool()
    pool.hub.llm_pool = pool
    pool.hub.state.system_state["global_config"]["llm_task_models"] = {"coding": [
        {"model": JOB["model"], "digest": DIGEST}]}
    pool.report("a", pool.hub.active_connections["a"], {
        "status": "SUCCESS", "models": {JOB["model"]: DIGEST}, "available": True, "supports_chat_v1": True})
    pool.hub.request_response.return_value = {"status": "SUCCESS", "message": {
        "role": "assistant", "content": None, "tool_calls": [CALL]},
        "metrics": {"prompt_eval_count": 5, "eval_count": 2}}
    session = {"user": {"tenant_id": "tenant-a", "tenants": ["tenant-a"], "permissions": {"edit": True}}}
    monkeypatch.setattr(api_tokens, "bearer_session",
                        lambda req: session if req.headers.get("authorization") == "Bearer fixture" else None)
    app = FastAPI()
    llm.register(app, pool.hub, SimpleNamespace(_session_user=api_tokens.bearer_session))
    payload = {"model": "task:coding", **CHAT, "stream": stream}
    if stream:
        payload["stream_options"] = {"include_usage": True}
    with TestClient(app) as client:
        path = "/api/llm/openai/tenant-a/v1/chat/completions"
        assert client.post(path, json=payload).status_code == 401
        headers = {"Authorization": "Bearer fixture"}
        assert client.post(path.replace("tenant-a", "tenant-b"), json=payload, headers=headers).status_code == 403
        assert client.post(path, json=payload, headers={"Authorization": "Bearer invalid"},
                           cookies={"lm_session": "fixture"}).status_code == 401
        result = client.post(path, json=payload, headers=headers)
        assert result.status_code == 200 and result.headers["cache-control"] == "no-store"
        if stream:
            chunks = [json.loads(row[6:]) for row in result.text.splitlines()
                      if row.startswith("data: {")]
            assert chunks[0]["choices"][0]["delta"]["tool_calls"][0]["id"] == "call_1"
            assert chunks[-1]["usage"]["total_tokens"] == 7
            assert result.text.endswith("data: [DONE]\n\n")
        else:
            assert result.json()["choices"][0]["message"]["tool_calls"] == [CALL]
        assert client.post(path, json={**payload, "tool_choice": "required"}, headers=headers).status_code == 400
        assert client.post(path, json={**payload, "tools": [{
            "type": "function", "function": {"name": "bad", "parameters": {
                "type": "object", "$ref": "https://example.invalid/schema"}}}]}, headers=headers).status_code == 400
        session["user"]["permissions"] = {}
        assert client.post(path, json=payload, headers=headers).status_code == 403
        assert client.get(path.replace("/chat/completions", "/models"), headers=headers).status_code == 200


@pytest.mark.skipif(shutil.which("copilot") is None, reason="Copilot CLI not installed")
@pytest.mark.parametrize("stream", ["off", "on"])
def test_real_cli_round_trip_through_pool(monkeypatch, tmp_path, stream):
    """Run the actual offline CLI through the route, pool and synthetic Ollama worker."""
    import uvicorn

    from agent.src import llm_spoke

    fixture = tmp_path / "fixture.txt"
    fixture.write_text("synthetic fixture\n")
    pool = make_pool()
    pool.hub.llm_pool = pool
    pool.hub.state.system_state["global_config"]["llm_task_models"] = {"coding": [
        {"model": JOB["model"], "digest": DIGEST}]}
    worker = llm_spoke.LlmSpoke("test", {"models": {JOB["model"]: DIGEST}})
    worker._service_started = True
    received = []

    def runtime(path, body=None, timeout=None):
        """Emulate an installed local model and one tool-call conversation."""
        if path == "/api/version":
            return {"version": "0.40.21"}
        if path == "/api/tags":
            return {"models": [{"name": JOB["model"], "digest": DIGEST}]}
        received.append(body)
        if any(m.get("role") == "tool" for m in body["messages"]):
            message = {"role": "assistant", "content": "SYNTHETIC_DONE"}
        else:
            message = {"role": "assistant", "content": "", "tool_calls": [
                {"function": {"name": "view", "arguments": {"path": str(fixture)}}}]}
        return {"done": True, "done_reason": "stop", "model": JOB["model"],
                "message": message, "prompt_eval_count": 10, "eval_count": 3}

    async def relay(key, command, data, timeout=None):
        """Pass the hub command to the actual worker implementation."""
        return await worker.handle_command(command, data)

    monkeypatch.setattr(llm_spoke, "ollama_request", runtime)
    pool.hub.request_response = relay
    for key, ws in pool.hub.active_connections.items():
        pool.report(key, ws, {"status": "SUCCESS", "models": {JOB["model"]: DIGEST},
                              "available": True, "supports_chat_v1": True})
    monkeypatch.setitem(api_tokens._access, api_tokens._hash("synthetic-token"), {
        "user_id": "fixture", "user": {"tenant_id": "tenant-a", "tenants": ["tenant-a"],
                                        "permissions": {"edit": True}},
        "expires": time.time() + 300, "created": time.time(), "family": "fixture"})
    app = FastAPI()
    llm.register(app, pool.hub, SimpleNamespace(_session_user=api_tokens.bearer_session))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    port = listener.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="critical", access_log=False))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        assert server.started
        env = {k: v for k, v in os.environ.items() if not k.startswith("COPILOT_")}
        env.update(HOME=str(tmp_path), COPILOT_OFFLINE="true", COPILOT_PROVIDER_TYPE="openai",
                   COPILOT_PROVIDER_BASE_URL=f"http://127.0.0.1:{port}/api/llm/openai/tenant-a/v1",
                   LM_API_KEY="synthetic-token", COPILOT_PROVIDER_API_KEY_COMMAND="printenv LM_API_KEY",
                   COPILOT_MODEL="task:coding")
        proc = subprocess.run(
            ["copilot", "-p", "Read fixture.txt and reply SYNTHETIC_DONE.", "--no-custom-instructions",
             "--model", "task:coding", "--stream", stream, "--allow-tool", "view",
             "--available-tools", "view"],
            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=90, check=False)
        assert proc.returncode == 0 and "SYNTHETIC_DONE" in proc.stdout, proc.stderr[-1000:]
        assert len(received) == 2
        assert received[1]["messages"][-1]["role"] == "tool"
        assert received[1]["messages"][-1]["tool_name"] == "view"
        assert "synthetic fixture" in received[1]["messages"][-1]["content"]
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        listener.close()


@pytest.mark.skipif(shutil.which("copilot") is None, reason="Copilot CLI not installed")
def test_default_cli_tools_round_trip_through_adapter(monkeypatch, tmp_path):
    """Run default CLI tools through the hub, pool and synthetic worker."""
    import uvicorn

    from agent.src import llm_spoke

    version = subprocess.run(["copilot", "--version"], capture_output=True, text=True, timeout=30, check=False)
    if "CLI 1.0.121." not in version.stdout:
        pytest.skip("default tool schema capture is specific to Copilot CLI 1.0.121")
    fixture = tmp_path / "fixture.txt"
    fixture.write_text("synthetic fixture\n")
    pool = make_pool()
    pool.hub.llm_pool = pool
    pool.hub.state.system_state["global_config"]["llm_task_models"] = {"coding": [
        {"model": JOB["model"], "digest": DIGEST}]}
    worker = llm_spoke.LlmSpoke("test", {"models": {JOB["model"]: DIGEST}})
    worker._service_started = True
    received = []

    def runtime(path, body=None, timeout=None):
        """Return synthetic runtime metadata and a view tool round trip."""
        if path == "/api/version":
            return {"version": "0.40.21"}
        if path == "/api/tags":
            return {"models": [{ "name": JOB["model"], "digest": DIGEST}]}
        received.append(body)
        if any(message.get("role") == "tool" for message in body["messages"]):
            message = {"role": "assistant", "content": "SYNTHETIC_DONE"}
        else:
            message = {"role": "assistant", "content": "", "tool_calls": [
                {"function": {"name": "view", "arguments": {"path": str(fixture)}}}]}
        return {"done": True, "done_reason": "stop", "model": JOB["model"], "message": message}

    async def relay(key, command, data, timeout=None):
        """Deliver the hub's chat to the synthetic worker."""
        return await worker.handle_command(command, data)

    monkeypatch.setattr(llm_spoke, "ollama_request", runtime)
    pool.hub.request_response = relay
    for key, ws in pool.hub.active_connections.items():
        pool.report(key, ws, {"status": "SUCCESS", "models": {JOB["model"]: DIGEST},
                              "available": True, "supports_chat_v1": True})
    app = FastAPI()
    monkeypatch.setitem(api_tokens._access, api_tokens._hash("synthetic-token"), {
        "user_id": "fixture", "user": {"tenant_id": "tenant-a", "tenants": ["tenant-a"],
                                        "permissions": {"edit": True}},
        "expires": time.time() + 300, "created": time.time(), "family": "fixture"})
    requests, captured = [], []
    original = llm.native_request

    def inspect_chat(chat):
        """Capture the synthetic request before the production validator checks it."""
        captured.append(chat)
        return original(chat)

    monkeypatch.setattr(llm, "native_request", inspect_chat)
    llm.register(app, pool.hub, SimpleNamespace(_session_user=api_tokens.bearer_session))

    @app.post("/reference/v1/chat/completions")
    async def reference(request: Request):
        """Give the CLI a synthetic view call without invoking LM or an LLM."""
        data = await request.json()
        requests.append(data)
        if any(m.get("role") == "tool" for m in data["messages"]):
            message, finish = {"role": "assistant", "content": "SYNTHETIC_DONE"}, "stop"
        else:
            message, finish = {"role": "assistant", "content": None, "tool_calls": [{
                "id": "call_fixture", "type": "function",
                "function": {"name": "view", "arguments": json.dumps({"path": str(fixture)})}}]}, "tool_calls"
        return {"id": "chatcmpl-fixture", "object": "chat.completion", "created": 0,
                "model": "task:coding", "choices": [{"index": 0, "message": message,
                                                        "finish_reason": finish}]}

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    port = listener.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="critical", access_log=False))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.started
        env = {k: v for k, v in os.environ.items() if not k.startswith("COPILOT_")}
        env.update(HOME=str(tmp_path), COPILOT_OFFLINE="true", COPILOT_PROVIDER_TYPE="openai",
                   COPILOT_PROVIDER_API_KEY="synthetic-token", COPILOT_MODEL="task:coding")
        command = ["copilot", "-p", "Read fixture.txt and reply SYNTHETIC_DONE.", "--no-custom-instructions",
                   "--model", "task:coding", "--stream", "off", "--allow-tool", "view"]
        env["COPILOT_PROVIDER_BASE_URL"] = f"http://127.0.0.1:{port}/reference/v1"
        proc = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=90, check=False)
        assert proc.returncode == 0 and "SYNTHETIC_DONE" in proc.stdout, proc.stderr[-1000:]
        assert len(requests) == 2
        assert {"view", "bash"} <= {tool["function"]["name"] for tool in requests[0]["tools"]}
        schemas = {tool["function"]["name"]: tool["function"]["parameters"] for tool in requests[0]["tools"]}
        assert schemas["fetch_copilot_cli_documentation"]["additionalProperties"] is False
        assert "oneOf" in schemas["run_dynamic_workflow"]["description"]
        assert any(m.get("role") == "tool" and "synthetic fixture" in m.get("content", "")
                   for m in requests[1]["messages"])
        env["COPILOT_PROVIDER_BASE_URL"] = f"http://127.0.0.1:{port}/api/llm/openai/tenant-a/v1"
        proc = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=90, check=False)
        assert proc.returncode == 0 and "SYNTHETIC_DONE" in proc.stdout, proc.stderr[-1000:]
        assert captured[0]["tools"] == requests[0]["tools"]
        assert len(received) == 2
        assert received[1]["messages"][-1]["role"] == "tool"
        assert "synthetic fixture" in received[1]["messages"][-1]["content"]
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        listener.close()


@pytest.mark.asyncio
async def test_openai_routes_accept_friendly_tenant_name_and_emit_gateway_path(monkeypatch, tmp_path):
    """OpenAI gateway routes and LLM key issuance work with unique tenant display names."""
    import httpx
    import api as api_mod
    from test_auth_session_security import _build

    for attr in ("_durable_enabled", "_durable_store", "_normal_store", "_durable_lock", "_identity_lock"):
        monkeypatch.setattr(api_tokens, attr, getattr(api_tokens, attr))
    monkeypatch.setattr(api_tokens, "_access", {})
    monkeypatch.setattr(api_tokens, "_refresh", {})
    user = {"auth_type": "local", "password_hash": api_mod._hash_password("test-password"),
            "permissions": {"edit": True}, "tenants": ["t-acme", "t-dup-1", "t-hash"], "protected": False}
    client, hub = _build(users={"fixture": user}, tmp_path=tmp_path)
    hub.state.tenant_state = {"tenants": {
        "t-acme": {"name": "Acme Lab"},
        "t-other": {"name": "Other Lab"},
        "t-dup-1": {"name": "Duplicate"},
        "t-dup-2": {"name": "duplicate"},
        "t-hash": {"name": "Lab #2"},
        "shared": {"name": "Shared", "shared": True},
    }}
    hub.state.get_tenant = lambda tid: hub.state.tenant_state["tenants"].get(tid)
    hub.llm_pool = SimpleNamespace(
        complete=AsyncMock(return_value={
            "status": "SUCCESS", "model": JOB["model"],
            "message": {"role": "assistant", "content": "ok"}}),
        _job_models=lambda job: [{"model": JOB["model"], "digest": DIGEST}] if job.get("task") == "coding" else [],
    )
    hub.state.get_global_config = lambda: {"llm_task_models": {"coding": [{"model": JOB["model"], "digest": DIGEST}]}}

    await api_tokens.start_durable(hub)
    transport = httpx.ASGITransport(app=client.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
        # Regular bearer token works via URL-encoded friendly name and canonical ID, denies foreign/ambiguous/shared.
        issued = await http.post("/auth/token", json={"username": "fixture", "password": "test-password", "name": "cli"})
        assert issued.status_code == 200
        headers = {"Authorization": "Bearer " + issued.json()["access_token"]}
        payload = {"model": "task:coding", **CHAT}

        assert (await http.get("/api/llm/openai/Acme%20Lab/v1/models", headers=headers)).status_code == 200
        assert (await http.post("/api/llm/openai/acme%20lab/v1/chat/completions", json=payload, headers=headers)).status_code == 200
        assert hub.llm_pool.complete.await_args.args[0] == "t-acme"
        assert (await http.get("/api/llm/openai/Other%20Lab/v1/models", headers=headers)).status_code == 403
        assert (await http.get("/api/llm/openai/Duplicate/v1/models", headers=headers)).status_code == 403
        assert (await http.get("/api/llm/openai/Shared/v1/models", headers=headers)).status_code == 403

        # Interactive POST /auth/token/llm accepts friendly name and returns canonical tenant + openai_path.
        sid = "sess-friendly"
        api_mod._sessions[sid] = {
            "user_id": "fixture",
            "user": {"user_id": "fixture", "tenants": ["t-acme", "t-dup-1", "t-hash"], "permissions": {"edit": True}},
            "expires": time.time() + 300,
        }
        try:
            res_ok = await http.post("/auth/token/llm", json={"tenant": "Acme Lab", "name": "cli-llm"},
                                     cookies={"lm_session": sid})
            assert res_ok.status_code == 200
            body_ok = res_ok.json()
            assert body_ok["tenant"] == "t-acme"
            assert body_ok["openai_path"] == "/api/llm/openai/Acme%20Lab/v1"

            res_dup = await http.post("/auth/token/llm", json={"tenant": "t-dup-1", "name": "dup-llm"},
                                      cookies={"lm_session": sid})
            assert res_dup.status_code == 200
            assert res_dup.json()["openai_path"] is None

            res_hash = await http.post("/auth/token/llm", json={"tenant": "t-hash", "name": "hash-llm"},
                                       cookies={"lm_session": sid})
            assert res_hash.status_code == 200
            assert res_hash.json()["openai_path"] is None
        finally:
            api_mod._sessions.pop(sid, None)

        llm_headers = {"Authorization": "Bearer " + body_ok["access_token"]}
        assert (await http.get("/api/llm/openai/Acme%20Lab/v1/models", headers=llm_headers)).status_code == 200
        assert (await http.post("/api/llm/openai/Acme%20Lab/v1/chat/completions", json=payload, headers=llm_headers)).status_code == 200
        assert (await http.get("/api/llm/openai/t-acme/v1/models", headers=llm_headers)).status_code == 200
        assert (await http.get("/api/llm/openai/Other%20Lab/v1/models", headers=llm_headers)).status_code == 401
        assert (await http.get("/api/llm/openai/Duplicate/v1/models", headers=llm_headers)).status_code == 401

        # Encoded '#' in tenant name works for both regular and LLM keys because bearer_session reads ASGI scope["path"].
        hash_headers = {"Authorization": "Bearer " + res_hash.json()["access_token"]}
        assert (await http.get("/api/llm/openai/Lab%20%232/v1/models", headers=hash_headers)).status_code == 200
        assert (await http.get("/api/llm/openai/Lab%20%232/v1/models", headers=headers)).status_code == 200


@pytest.mark.parametrize(("message", "tools", "expected_content", "expect_calls"), [
    ({"role": "assistant", "content": "\n\nOK", "thinking": "chain of thought"}, [], "\n\nOK", False),
    ({"role": "assistant", "content": "OK", "thinking": None}, [], "OK", False),
    ({"role": "assistant", "content": "OK", "thinking": ""}, [], "OK", False),
    ({"role": "assistant", "content": "", "thinking": "plan",
      "tool_calls": [{"function": {"name": "lookup", "arguments": {"key": "v"}}}]}, [TOOL], None, True),
    ({"role": "assistant", "content": "  <think>step 1\nstep 2</think>\nOK"}, [], "OK", False),
    ({"role": "assistant", "content": "<think>plan</think>\n",
      "tool_calls": [{"function": {"name": "lookup", "arguments": {"key": "v"}}}]}, [TOOL], None, True),
])
def test_openai_message_drops_reasoning_thinking_without_leaking(message, tools, expected_content, expect_calls):
    """Reasoning models emitting thinking or leading <think> still return clean OpenAI messages."""
    result = {"done": True, "done_reason": "stop", "model": JOB["model"], "message": message}
    answer = openai_message(result, JOB["model"], tools)
    assert "thinking" not in answer
    assert answer["role"] == "assistant"
    assert answer["content"] == expected_content
    assert bool(answer.get("tool_calls")) is expect_calls
    assert valid_reply(answer, tools)


@pytest.mark.parametrize("bad_message", [
    {"role": "assistant", "content": "", "thinking": "only thought, no answer"},
    {"role": "assistant", "content": "   ", "thinking": "whitespace answer only"},
    {"role": "assistant", "content": "<think>only thought</think>   "},
    {"role": "assistant", "content": "OK", "thinking": 123},
    {"role": "assistant", "content": "OK", "thinking": ["list"]},
    {"role": "assistant", "content": "OK", "thinking": {"nested": "dict"}},
    {"role": "assistant", "content": "OK", "thinking": True},
])
def test_openai_message_rejects_empty_or_malformed_thinking(bad_message):
    """Thinking alone never counts as an answer, and non-string thinking is rejected."""
    result = {"done": True, "done_reason": "stop", "model": JOB["model"], "message": bad_message}
    with pytest.raises(ValueError):
        openai_message(result, JOB["model"], [])


def test_chat_worker_accepts_reasoning_model_thinking_field(monkeypatch):
    """LlmSpoke LLM_CHAT succeeds when Ollama returns message.thinking (e.g. deepseek-r1:70b)."""
    from agent.src import llm_spoke

    def request(path, body=None, timeout=None):
        """Return pinned inventory and a deepseek-r1 style reply with thinking."""
        if path == "/api/version":
            return {"version": "0.40.21"}
        if path == "/api/tags":
            return {"models": [{"name": JOB["model"], "digest": DIGEST}]}
        return {"done": True, "done_reason": "stop", "model": JOB["model"],
                "prompt_eval_count": 12, "eval_count": 34,
                "message": {"role": "assistant", "content": "\n\nOK", "thinking": "internal reasoning"}}

    monkeypatch.setattr(llm_spoke, "ollama_request", request)
    worker = llm_spoke.LlmSpoke("test", {"models": {JOB["model"]: DIGEST}})
    worker._service_started = True
    result = asyncio.run(worker.handle_command("LLM_CHAT", {
        "model": JOB["model"], "digest": DIGEST, "chat": CHAT}))
    assert result["status"] == "SUCCESS"
    assert result["message"] == {"role": "assistant", "content": "\n\nOK"}
    assert "thinking" not in result["message"]
    assert result["metrics"] == {"prompt_eval_count": 12, "eval_count": 34}


def test_strip_leading_think_shared_helper():
    """strip_leading_think drops one leading <think> block and leaves non-strings/mid-text intact."""
    from core.src.llm_chat import strip_leading_think

    assert strip_leading_think("  <think>step 1\nstep 2</think>\nOK") == "OK"
    assert strip_leading_think("Explain <think> tags here") == "Explain <think> tags here"
    assert strip_leading_think(None) is None


def test_openai_message_allows_long_thinking_within_cap_and_rejects_oversized_or_unclosed():
    """Long thinking does not trip MAX_REPLY_BYTES; runaway thinking, huge content, and unclosed <think> fail."""
    from core.src.llm_chat import MAX_REPLY_BYTES, MAX_THINKING_BYTES

    # Long thinking (> MAX_REPLY_BYTES) with a short answer succeeds and is dropped.
    long_thinking = "t" * (MAX_REPLY_BYTES + 16384)
    res_ok = {"done": True, "done_reason": "stop", "model": JOB["model"],
              "message": {"role": "assistant", "content": "OK", "thinking": long_thinking}}
    answer = openai_message(res_ok, JOB["model"], [])
    assert answer == {"role": "assistant", "content": "OK"}

    # Runaway thinking (> MAX_THINKING_BYTES) is still rejected.
    huge_thinking = "t" * (MAX_THINKING_BYTES + 1)
    res_huge_think = {"done": True, "done_reason": "stop", "model": JOB["model"],
                      "message": {"role": "assistant", "content": "OK", "thinking": huge_thinking}}
    with pytest.raises(ValueError):
        openai_message(res_huge_think, JOB["model"], [])

    # Unpaired surrogate in thinking is rejected.
    res_bad_utf = {"done": True, "done_reason": "stop", "model": JOB["model"],
                   "message": {"role": "assistant", "content": "OK", "thinking": "\ud800"}}
    with pytest.raises(ValueError):
        openai_message(res_bad_utf, JOB["model"], [])

    # Oversized answer content (> MAX_REPLY_BYTES) is still rejected.
    huge_content = "a" * (MAX_REPLY_BYTES + 1)
    res_huge_content = {"done": True, "done_reason": "stop", "model": JOB["model"],
                        "message": {"role": "assistant", "content": huge_content}}
    with pytest.raises(ValueError):
        openai_message(res_huge_content, JOB["model"], [])

    # Unclosed leading <think> is rejected rather than leaking chain-of-thought.
    res_unclosed = {"done": True, "done_reason": "stop", "model": JOB["model"],
                    "message": {"role": "assistant", "content": "  <think>unfinished reasoning"}}
    with pytest.raises(ValueError):
        openai_message(res_unclosed, JOB["model"], [])

    # Unclosed leading <think> alongside tool calls is also rejected.
    res_unclosed_tool = {
        "done": True, "done_reason": "stop", "model": JOB["model"],
        "message": {"role": "assistant", "content": "<think>unfinished",
                    "tool_calls": [{"function": {"name": "lookup", "arguments": {"key": "v"}}}]},
    }
    with pytest.raises(ValueError):
        openai_message(res_unclosed_tool, JOB["model"], [TOOL])

    # Mid-text mention of <think> in a real answer is preserved.
    res_mid = {"done": True, "done_reason": "stop", "model": JOB["model"],
               "message": {"role": "assistant", "content": "Use <think> carefully"}}
    assert openai_message(res_mid, JOB["model"], []) == {
        "role": "assistant", "content": "Use <think> carefully",
    }


def test_chat_worker_reads_long_thinking_trace_end_to_end(monkeypatch):
    """LlmSpoke._chat via real ollama_request accepts >256 KiB thinking and rejects oversized raw replies."""
    import http.client
    from agent.src import llm_spoke
    from core.src.llm_chat import MAX_REPLY_BYTES, MAX_THINKING_BYTES

    long_thinking = "t" * (MAX_REPLY_BYTES + 32768)
    chat_body = json.dumps({
        "done": True, "done_reason": "stop", "model": JOB["model"],
        "prompt_eval_count": 10, "eval_count": 20,
        "message": {"role": "assistant", "content": "OK", "thinking": long_thinking},
    }).encode("utf-8")
    tags_body = json.dumps({"models": [{"name": JOB["model"], "digest": DIGEST}]}).encode("utf-8")
    ver_body = json.dumps({"version": "0.40.21"}).encode("utf-8")

    class _FakeReply:
        def __init__(self, payload):
            self.status = 200
            self._buf = payload
            self.length = len(payload)

        def read(self, n=-1):
            chunk = self._buf[:n] if n >= 0 else self._buf
            self._buf = self._buf[len(chunk):]
            self.length = len(self._buf)
            return chunk

    class _FakeConn:
        def __init__(self, host, port, timeout=None):
            self._path = None

        def request(self, method, path, body=None, headers=None):
            self._path = path

        def getresponse(self):
            if self._path == "/api/version":
                return _FakeReply(ver_body)
            if self._path == "/api/tags":
                return _FakeReply(tags_body)
            return _FakeReply(chat_body)

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPConnection", _FakeConn)
    worker = llm_spoke.LlmSpoke("test", {"models": {JOB["model"]: DIGEST}})
    worker._service_started = True
    result = asyncio.run(worker.handle_command("LLM_CHAT", {
        "model": JOB["model"], "digest": DIGEST, "chat": CHAT}))
    assert result["status"] == "SUCCESS"
    assert result["message"] == {"role": "assistant", "content": "OK"}

    # Raw /api/chat payload exceeding MAX_CHAT_RESPONSE_BYTES still fails closed.
    chat_body = json.dumps({
        "done": True, "done_reason": "stop", "model": JOB["model"],
        "message": {"role": "assistant", "content": "OK", "thinking": "t" * (MAX_THINKING_BYTES + 65536)},
    }).encode("utf-8")
    res_too_big = asyncio.run(worker.handle_command("LLM_CHAT", {
        "model": JOB["model"], "digest": DIGEST, "chat": CHAT}))
    assert res_too_big == {"status": "ERROR", "code": "inference_failed"}
