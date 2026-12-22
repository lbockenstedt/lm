"""Tests for LLM queue status notifications across LlmPool, OpenAI HTTP, and Hub WebSocket."""

import asyncio
import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import api_tokens
import llm_pool
from fastapi import FastAPI
from fastapi.testclient import TestClient
from routes import llm
from test_llm_pool import DIGEST, JOB, make_pool

CHAT = {"messages": [{"role": "user", "content": "hello"}]}


def _set_worker(pool, key, *, available):
    """Report one worker's chat-capable inventory and availability into LlmPool."""
    pool.report(key, pool.hub.active_connections[key], {
        "status": "SUCCESS",
        "available": available,
        "supports_chat_v1": True,
        "models": {JOB["model"]: DIGEST},
    })


def _configure_pool(tmp_path, *, busy=False, reply_fn=None):
    """Build a test LlmPool with tenant-a workers supporting chat and temp data_dir."""
    pool = make_pool()
    pool.hub.llm_pool = pool
    pool.hub.state.data_dir = str(tmp_path)
    pool.hub.state.system_state["global_config"]["llm_task_models"] = {
        "coding": [{"model": JOB["model"], "digest": DIGEST}],
    }
    pool.hub.state.system_state["global_config"]["llm_queue_wait_s"] = 10
    _set_worker(pool, "a", available=not busy)
    _set_worker(pool, "b", available=not busy)
    if reply_fn is not None:
        pool.hub.request_response = AsyncMock(side_effect=reply_fn)
    else:
        pool.hub.request_response = AsyncMock(return_value={
            "status": "SUCCESS",
            "message": {"role": "assistant", "content": "OK"},
            "metrics": {"prompt_eval_count": 3, "eval_count": 2},
        })
    return pool


def test_pool_queue_emits_status_and_supports_fail_fast(monkeypatch, tmp_path):
    """LlmPool emits queued->running callbacks while waiting and fails fast when max_wait_s=0."""
    monkeypatch.setattr(llm_pool, "QUEUE_POLL_S", 0.02)
    monkeypatch.setattr(llm_pool, "QUEUE_NOTIFY_INTERVAL_S", 0.03)
    pool = _configure_pool(tmp_path, busy=True)

    # max_wait_s=0 fails fast with busy=True and retry_after_s instead of blocking.
    fast = asyncio.run(pool.complete(
        "tenant-a", {"task": "coding", "format": "chat", "chat": CHAT}, max_wait_s=0,
    ))
    assert fast["status"] == "ERROR" and fast["code"] == "no_capacity"
    assert fast.get("busy") is True and fast.get("retry_after_s") == 15

    # Normal wait emits queued (position=1) and then running once a worker becomes available.
    events = []

    async def _run():
        async def _free_worker():
            await asyncio.sleep(0.06)
            _set_worker(pool, "a", available=True)

        t = asyncio.create_task(_free_worker())
        res = await pool.complete(
            "tenant-a", {"task": "coding", "format": "chat", "chat": CHAT},
            on_status=lambda info: events.append(info),
        )
        await t
        return res

    res = asyncio.run(_run())
    assert res["status"] == "SUCCESS"
    assert any(e.get("state") == "queued" and e.get("position") == 1 for e in events)
    assert any(e.get("state") == "running" for e in events)


def test_openai_sse_emits_queue_keepalives_before_completion(monkeypatch, tmp_path):
    """Streaming /v1/chat/completions yields : lm-status SSE comments while queued, then chunks."""
    monkeypatch.setattr(llm_pool, "QUEUE_POLL_S", 0.02)
    monkeypatch.setattr(llm, "SSE_KEEPALIVE_S", 0.03)
    pool = _configure_pool(tmp_path, busy=True)

    orig_complete = pool.complete

    async def _complete_with_delay(tenant, data, *, on_status=None, max_wait_s=None):
        async def _free():
            await asyncio.sleep(0.08)
            _set_worker(pool, "a", available=True)

        t = asyncio.create_task(_free())
        try:
            return await orig_complete(tenant, data, on_status=on_status, max_wait_s=max_wait_s)
        finally:
            await t

    monkeypatch.setattr(pool, "complete", _complete_with_delay)

    session = {"user_id": "u1", "user": {"tenant_id": "tenant-a", "tenants": ["tenant-a"],
                                         "permissions": {"edit": True}}}
    monkeypatch.setattr(api_tokens, "bearer_session",
                        lambda req: session if req.headers.get("authorization") == "Bearer tok" else None)
    app = FastAPI()
    llm.register(app, pool.hub, SimpleNamespace(_session_user=api_tokens.bearer_session))
    with TestClient(app) as client:
        resp = client.post(
            "/api/llm/openai/tenant-a/v1/chat/completions",
            json={"model": "task:coding", **CHAT, "stream": True},
            headers={"Authorization": "Bearer tok"},
        )
    assert resp.status_code == 200
    assert resp.headers.get("x-accel-buffering") == "no"
    status_lines = [json.loads(line[len(": lm-status "):]) for line in resp.text.splitlines()
                    if line.startswith(": lm-status ")]
    data_chunks = [json.loads(line[6:]) for line in resp.text.splitlines()
                   if line.startswith("data: {")]
    assert any(s.get("state") == "queued" and s.get("position") == 1 for s in status_lines)
    assert any(s.get("state") == "running" for s in status_lines)
    assert data_chunks[0]["choices"][0]["delta"]["content"] == "OK"
    assert resp.text.endswith("data: [DONE]\n\n")


def test_openai_async_202_poll_and_fail_fast_headers(monkeypatch, tmp_path):
    """Prefer: respond-async returns 202 + tenant/user-bound poll URL; X-LM-Queue-Wait: 0 fails fast."""
    monkeypatch.setattr(llm_pool, "QUEUE_POLL_S", 0.02)
    pool = _configure_pool(tmp_path, busy=True)

    sessions = {
        "Bearer u1": {"user_id": "u1", "user": {"tenant_id": "tenant-a", "tenants": ["tenant-a"],
                                                "permissions": {"edit": True}}},
        "Bearer u2": {"user_id": "u2", "user": {"tenant_id": "tenant-a", "tenants": ["tenant-a"],
                                                "permissions": {"edit": True}}},
        "Bearer other-t": {"user_id": "u1", "user": {"tenant_id": "tenant-b", "tenants": ["tenant-b"],
                                                     "permissions": {"edit": True}}},
    }
    monkeypatch.setattr(api_tokens, "bearer_session",
                        lambda req: sessions.get(req.headers.get("authorization")))
    app = FastAPI()
    llm.register(app, pool.hub, SimpleNamespace(_session_user=api_tokens.bearer_session))
    with TestClient(app) as client:
        path = "/api/llm/openai/tenant-a/v1/chat/completions"

        # Invalid X-LM-Queue-Wait returns 400.
        bad = client.post(path, json={"model": "task:coding", **CHAT},
                          headers={"Authorization": "Bearer u1", "X-LM-Queue-Wait": "abc"})
        assert bad.status_code == 400

        # X-LM-Queue-Wait: 0 returns immediate 503 with Retry-After + busy metadata.
        fast = client.post(path, json={"model": "task:coding", **CHAT},
                           headers={"Authorization": "Bearer u1", "X-LM-Queue-Wait": "0"})
        assert fast.status_code == 503
        assert fast.headers.get("retry-after") == "15"
        assert fast.json()["error"]["busy"] is True

        # Prefer: respond-async returns 202 immediately with poll_url.
        sub = client.post(path, json={"model": "task:coding", **CHAT},
                          headers={"Authorization": "Bearer u1", "Prefer": "respond-async"})
        assert sub.status_code == 202
        body = sub.json()
        assert body["object"] == "chat.completion.async"
        poll_url = body["poll_url"]
        assert sub.headers.get("location") == poll_url
        assert sub.headers.get("retry-after") == "5"

        # Another user in the same tenant cannot read u1's async receipt (404).
        other_user = client.get(poll_url, headers={"Authorization": "Bearer u2"})
        assert other_user.status_code == 404

        # Another tenant is forbidden (403).
        other_tenant = client.get(poll_url, headers={"Authorization": "Bearer other-t"})
        assert other_tenant.status_code == 403

        # Free worker and poll until 200 OK returns the standard OpenAI completion.
        _set_worker(pool, "a", available=True)
        final = None
        for _ in range(250):
            polled = client.get(poll_url, headers={"Authorization": "Bearer u1"})
            if polled.status_code == 200:
                final = polled.json()
                break
            assert polled.status_code == 202
            time.sleep(0.02)
        assert final is not None
        assert final["object"] == "chat.completion"
        assert final["choices"][0]["message"]["content"] == "OK"


def test_ab_complete_status_and_hub_progress_opt_in(monkeypatch, tmp_path):
    """ab_complete exposes live queue_state in RequestJournal status and optional HUB_PROGRESS frames."""
    monkeypatch.setattr(llm_pool, "QUEUE_POLL_S", 0.02)
    pool = _configure_pool(tmp_path, busy=True)
    pool.hub.state.system_state["global_config"]["llm_ab_work"] = {
        "tenant": "tenant-a", "tasks": ["coding"],
    }
    pool.hub.request_response = AsyncMock(return_value={"status": "SUCCESS", "text": "DONE"})

    req_id = f"{int(time.time()):010d}-{'a' * 32}"
    progress_events = []

    async def _run():
        job_task = asyncio.create_task(pool.ab_complete(
            {"task": "coding", "prompt": "hi", "request_id": req_id},
            ["ab.lab.local"],
            on_status=lambda info: progress_events.append(info),
        ))
        for _ in range(40):
            if progress_events:
                break
            await asyncio.sleep(0.01)
        status_reply = await pool.ab_complete(
            {"task": "coding", "request_id": req_id, "operation": "status"},
            ["ab.lab.local"],
        )
        assert status_reply["code"] == "request_running"
        assert status_reply.get("queue_state") == "queued"
        assert "position" not in status_reply
        assert status_reply.get("queued") == 1
        assert status_reply.get("queue_scope") == "tenant"
        journal_key = next(iter(pool.ab_requests.live_status_seen))
        pool.ab_requests.live_status_seen[journal_key] -= 25
        cached = await pool.ab_complete(
            {"task": "coding", "request_id": req_id, "operation": "status"},
            ["ab.lab.local"],
        )
        assert 25 <= cached["queue_age_s"] < 26

        _set_worker(pool, "a", available=True)
        return await job_task

    done = asyncio.run(_run())
    assert done["status"] == "SUCCESS" and done["text"] == "DONE"
    assert any(e.get("state") == "queued" for e in progress_events)
    assert any(e.get("state") == "running" for e in progress_events)


def test_ab_worker_progress_is_correlated_scoped_and_expires(monkeypatch, tmp_path):
    """Only the live assigned worker can provide fresh telemetry for its owner's receipt."""
    import llm_requests

    pool = _configure_pool(tmp_path)
    pool.hub.state.system_state["global_config"]["llm_ab_work"] = {
        "tenant": "tenant-a", "tasks": ["coding"],
    }
    pool.hub.state.system_state["module_metadata"]["a"].update(
        display_name="Worker Alpha", display_name_source="operator")
    started, finish = asyncio.Event(), asyncio.Event()
    events = []
    sent = {}

    async def dispatch(key, command, data, **kwargs):
        sent.update(key=key, token=data["execution_id"])
        started.set()
        await finish.wait()
        return {"status": "SUCCESS", "text": "DONE"}

    pool.hub.request_response = AsyncMock(side_effect=dispatch)
    req_id = f"{int(time.time()):010d}-{'c' * 32}"
    request = {"task": "coding", "prompt": "hi", "request_id": req_id}

    async def run():
        job = asyncio.create_task(pool.ab_complete(request, ["ab"], on_status=events.append))
        await started.wait()
        key, token = sent["key"], sent["token"]
        socket = pool.hub.active_connections[key]
        status_request = {"task": "coding", "request_id": req_id, "operation": "status"}
        pre = await pool.ab_complete(status_request, ["ab"])
        assert pre["queue_state"] == "running"
        assert "model" not in pre and "worker_state" not in pre
        await pool.report_execution(key, object(), {"execution_id": token})
        await pool.report_execution(key, socket, {"execution_id": "0" * 32})
        assert len(events) == 1
        await pool.report_execution(key, socket, {"execution_id": token})
        current = await pool.ab_complete(status_request, ["ab"])
        assert current["worker_state"] == "executing"
        assert current["worker_name"] == "Worker Alpha" and current["model"] == JOB["model"]
        journal_key = next(iter(pool.ab_requests.live_status_seen))
        pool.ab_requests.live_status_seen[journal_key] -= 25
        cached = await pool.ab_complete(status_request, ["ab"])
        assert 25 <= cached["worker_age_s"] < 26
        other = await pool.ab_complete(status_request, ["other"])
        assert other["request_state"] == "unknown" and "worker_name" not in other
        foreign = await pool.ab_requests.request(status_request, "tenant-b", ["ab"], lambda: None)
        assert foreign["code"] == "request_mismatch" and "worker_name" not in foreign
        pool.hub.state.system_state["module_metadata"][key]["tenant_id"] = "tenant-b"
        revoked = await pool.ab_complete(status_request, ["ab"])
        assert "worker_name" not in revoked and "model" not in revoked
        pool.hub.state.system_state["module_metadata"][key]["tenant_id"] = "tenant-a"
        real_monotonic = llm_requests.time.monotonic
        monkeypatch.setattr(llm_requests.time, "monotonic", lambda: real_monotonic() + 91)
        stale = await pool.ab_complete(status_request, ["ab"])
        assert "queue_state" not in stale and "worker_name" not in stale
        monkeypatch.undo()
        finish.set()
        assert (await job)["status"] == "SUCCESS"
        count = len(events)
        await pool.report_execution(key, socket, {"execution_id": token})
        assert len(events) == count
        assert (await pool.ab_complete(status_request, ["ab"]))["request_state"] == "done"

    asyncio.run(run())


def test_ab_queued_count_does_not_disclose_other_tenants(monkeypatch, tmp_path):
    """Pending count excludes other tenants and does not claim eligible-worker rank."""
    monkeypatch.setattr(llm_pool, "QUEUE_POLL_S", 0.02)
    pool = _configure_pool(tmp_path, busy=True)
    pool.hub.state.system_state["global_config"]["llm_ab_work"] = {
        "tenant": "tenant-a", "tasks": ["coding"],
    }
    pool.waiters.append({"waiting": True, "tenant": "tenant-b", "deadline": time.monotonic() + 60,
                         "artifacts": [], "chat": False})
    events = []

    async def run():
        job = asyncio.create_task(pool.ab_complete(
            {"task": "coding", "prompt": "hi"}, ["ab"], on_status=events.append))
        while not events:
            await asyncio.sleep(0.01)
        assert events[0]["queued"] == 1 and events[0]["queue_scope"] == "tenant"
        assert "position" not in events[0]
        job.cancel()
        try:
            await job
        except asyncio.CancelledError:
            pass

    asyncio.run(run())


def test_ab_worker_change_discards_old_assignment(tmp_path):
    """A refused first worker cannot continue to identify the second worker's job."""
    pool = _configure_pool(tmp_path)
    pool.hub.state.system_state["global_config"]["llm_ab_work"] = {
        "tenant": "tenant-a", "tasks": ["coding"],
    }
    for key in ("a", "b"):
        pool.hub.state.system_state["module_metadata"][key].update(
            display_name=f"Worker {key.upper()}", display_name_source="operator")
    events, attempts = [], []
    second_started, finish = asyncio.Event(), asyncio.Event()

    async def dispatch(key, command, data, **kwargs):
        token = data["execution_id"]
        attempts.append((key, token))
        await pool.report_execution(key, pool.hub.active_connections[key], {"execution_id": token})
        if len(attempts) == 1:
            return {"status": "ERROR", "code": "busy"}
        second_started.set()
        await finish.wait()
        return {"status": "SUCCESS", "text": "DONE"}

    pool.hub.request_response = AsyncMock(side_effect=dispatch)

    async def run():
        job = asyncio.create_task(pool.ab_complete(
            {"task": "coding", "prompt": "hi"}, ["ab"], on_status=events.append))
        await second_started.wait()
        proofs = [item["worker_name"] for item in events if item.get("worker_state") == "executing"]
        assert proofs == ["Worker A", "Worker B"]
        count = len(events)
        key, token = attempts[0]
        await pool.report_execution(key, pool.hub.active_connections[key], {"execution_id": token})
        assert len(events) == count
        finish.set()
        assert (await job)["status"] == "SUCCESS"

    asyncio.run(run())


def test_worker_progress_rejects_untrusted_names_and_revoked_workers():
    """Telemetry never substitutes a raw identifier or address for an authorized label."""
    pool = make_pool()
    events = []
    socket = pool.hub.active_connections["a"]
    pool.worker_progress["a"] = {
        "id": "a" * 32, "socket": socket, "tenant": "tenant-a",
        "model": JOB["model"], "waited_s": 0, "callback": events.append,
    }

    async def run():
        for name in ("192.0.2.1", "https://node.example", "12345678-1234-1234-1234-123456789abc",
                     "a" * 32, "Worker 12345678-1234-1234-1234-123456789abc"):
            pool.hub.state.system_state["module_metadata"]["a"].update(
                display_name=name, display_name_source="operator")
            await pool.report_execution("a", socket, {"execution_id": "a" * 32})
            assert "worker_name" not in events[-1]
        pool.hub.state.system_state["module_metadata"]["a"]["tenant_id"] = "tenant-b"
        count = len(events)
        await pool.report_execution("a", socket, {"execution_id": "a" * 32})
        assert len(events) == count
        pool.hub.state.system_state["module_metadata"]["a"]["tenant_id"] = "tenant-a"
        pool.hub.approved_modules["a"] = False
        await pool.report_execution("a", socket, {"execution_id": "a" * 32})
        assert len(events) == count

    asyncio.run(run())


def test_worker_job_reaches_ab_progress_via_hub_handler(monkeypatch, tmp_path):
    """A real worker role reports its matching job through the hub to the AB receipt."""
    from pathlib import Path
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2]))
    from agent.src.llm_spoke import LlmSpoke
    from main import LabManagerHub

    pool = _configure_pool(tmp_path)
    pool.hub.state.system_state["global_config"]["llm_ab_work"] = {
        "tenant": "tenant-a", "tasks": ["coding"],
    }
    pool.hub.state.system_state["module_metadata"]["a"].update(
        display_name="Worker Alpha", display_name_source="operator")
    worker = LlmSpoke("a", {})
    worker._service_started = True
    hub = LabManagerHub.__new__(LabManagerHub)
    hub.llm_pool = pool
    events = []
    started, finish, observed = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def send(kind, data):
        assert kind == "LLM_WORKER_PROGRESS"
        conn = SimpleNamespace(pk="a", websocket=pool.hub.active_connections["a"])
        await hub._spoke_msg_llm_worker_progress(conn, {}, {"data": data}, None)
        observed.set()
        return True

    async def complete(*args):
        started.set()
        await finish.wait()
        return {"status": "SUCCESS", "text": "DONE"}

    async def dispatch(key, command, data, **kwargs):
        assert key == "a"
        return await worker.handle_command(command, data)

    worker.control_plane = SimpleNamespace(send_to_hub=send)
    worker._complete = complete
    pool.hub.request_response = AsyncMock(side_effect=dispatch)

    async def run():
        job = asyncio.create_task(pool.ab_complete(
            {"task": "coding", "prompt": "hi"}, ["ab"], on_status=events.append))
        await started.wait()
        await asyncio.wait_for(observed.wait(), 1)
        assert any(e.get("worker_state") == "executing" and e.get("worker_name") == "Worker Alpha"
                   and e.get("model") == JOB["model"] for e in events)
        assert all("_worker_key" not in e and "_worker_proof" not in e for e in events)
        finish.set()
        assert (await job)["status"] == "SUCCESS"

    asyncio.run(run())


def test_hub_handle_hub_request_sends_hub_progress_only_when_opted_in():
    """Hub._handle_hub_request pushes HUB_PROGRESS only when notify_progress=True (older AB safe)."""
    import main as hub_main

    sent = []

    async def fake_ab_complete(req, _ident, *, on_status=None):
        if callable(on_status):
            await on_status({"state": "queued", "position": 2, "queued": 3, "waited_s": 0.0})
        return {"status": "SUCCESS", "text": "OK"}

    sock = object()
    hub = hub_main.LabManagerHub.__new__(hub_main.LabManagerHub)
    hub.active_connections = {"ab": sock}
    hub._primary_key = lambda sid: sid
    hub._hub_request_authorized = lambda sid, ident: True
    hub.llm_pool = SimpleNamespace(ab_complete=fake_ab_complete)
    hub.send_to_spoke = AsyncMock(side_effect=lambda msg: sent.append(msg))

    # Opted in: HUB_PROGRESS is sent before HUB_RESPONSE.
    asyncio.run(hub._handle_hub_request(
        "ab", {"header": {"message_id": "m1"}},
        {"data": {"type": "LLM_COMPLETE", "task": "coding", "request_id": "r1", "notify_progress": True}},
        ["ab.lab.local"], reply_socket=sock,
    ))
    types_sent = [m.payload.type for m in sent]
    assert types_sent == ["HUB_PROGRESS", "HUB_RESPONSE"]
    assert sent[0].payload.data["correlation_id"] == "m1"
    assert sent[0].payload.data["position"] == 2
    assert sent[0].payload.data["queued"] == 3

    # Default (older AB, no notify_progress): only HUB_RESPONSE is sent.
    sent.clear()
    asyncio.run(hub._handle_hub_request(
        "ab", {"header": {"message_id": "m2"}},
        {"data": {"type": "LLM_COMPLETE", "task": "coding", "request_id": "r2"}},
        ["ab.lab.local"], reply_socket=sock,
    ))
    assert [m.payload.type for m in sent] == ["HUB_RESPONSE"]


def test_llm_scoped_bearer_token_allows_async_request_poll_path(monkeypatch):
    """LLM-scoped API keys allow GET /api/llm/openai/<tenant>/v1/requests/<valid_id>."""
    valid_id = f"{int(time.time()):010d}-{'b' * 32}"
    token = "tok-llm-poll"
    tok_hash = api_tokens._hash(token)
    hub_stub = SimpleNamespace(state=SimpleNamespace(
        tenant_key=lambda t: "tenant-a" if t == "tenant-a" else None,
        get_tenant=lambda t: {"id": "tenant-a"} if t == "tenant-a" else None,
        system_state={"tenants": {"tenant-a": {"id": "tenant-a", "name": "Tenant A"}}},
    ))
    monkeypatch.setattr(api_tokens, "_durable_enabled", True)
    monkeypatch.setattr(api_tokens, "_durable_store",
                        SimpleNamespace(ready=True, hub=hub_stub, binding="ok"))
    import api_token_store
    monkeypatch.setattr(api_token_store, "backend", lambda _h: "ok")
    monkeypatch.setitem(api_tokens._access, tok_hash, {
        "scope": "llm", "llm_tenant": "tenant-a", "user_id": "u1",
        "user": {"tenant_id": "tenant-a", "tenants": ["tenant-a"], "permissions": {"edit": True}},
        "family": "fam1", "expires": None, "created": time.time(),
    })

    req_ok = SimpleNamespace(
        headers={"Authorization": "Bearer " + token},
        scope={"path": f"/api/llm/openai/tenant-a/v1/requests/{valid_id}"},
    )
    assert api_tokens.bearer_session(req_ok) is not None

    req_bad = SimpleNamespace(
        headers={"Authorization": "Bearer " + token},
        scope={"path": "/api/llm/openai/tenant-a/v1/requests/not-a-valid-id"},
    )
    assert api_tokens.bearer_session(req_bad) is None


def test_openai_stream_preserves_http_503_on_fail_fast_and_no_workers(monkeypatch, tmp_path):
    """stream:true still returns HTTP 503 JSON (with Retry-After when busy) on immediate no_capacity."""
    pool = _configure_pool(tmp_path, busy=True)
    session = {"user_id": "u1", "user": {"tenant_id": "tenant-a", "tenants": ["tenant-a"],
                                         "permissions": {"edit": True}}}
    monkeypatch.setattr(api_tokens, "bearer_session",
                        lambda req: session if req.headers.get("authorization") == "Bearer tok" else None)
    app = FastAPI()
    llm.register(app, pool.hub, SimpleNamespace(_session_user=api_tokens.bearer_session))
    path = "/api/llm/openai/tenant-a/v1/chat/completions"
    with TestClient(app) as client:
        # Busy workers + X-LM-Queue-Wait: 0 returns HTTP 503 with Retry-After, not 200 SSE.
        fast = client.post(
            path,
            json={"model": "task:coding", **CHAT, "stream": True},
            headers={"Authorization": "Bearer tok", "X-LM-Queue-Wait": "0"},
        )
        assert fast.status_code == 503
        assert fast.headers.get("retry-after") == "15"
        assert fast.json()["error"]["code"] == "no_capacity"
        assert fast.json()["error"]["busy"] is True

        # No workers at all returns HTTP 503 JSON (not 200 SSE) even with normal queue wait.
        pool.inventory.clear()
        empty = client.post(
            path,
            json={"model": "task:coding", **CHAT, "stream": True},
            headers={"Authorization": "Bearer tok"},
        )
        assert empty.status_code == 503
        assert empty.json()["error"]["code"] == "no_capacity"
        assert "busy" not in empty.json()["error"]
