"""Inference receipts preserve identity and fail closed across lost connections/restarts."""
import asyncio
import hashlib
import json
import time
import uuid

import pytest

from llm_requests import RequestJournal
from test_llm_pool import DIGEST, JOB, make_pool


def request():
    """Create one synthetic logical inference identity."""
    return {"task": "coding", "prompt": "fixture",
            "request_id": f"{int(time.time())}-{uuid.uuid4().hex}"}


def test_duplicate_joins_and_disconnect_does_not_cancel(tmp_path):
    """Two callers share exactly one dispatch even after the first loses its socket."""
    async def scenario():
        """Drive inference boundaries explicitly, without timing sleeps."""
        journal = RequestJournal(lambda: str(tmp_path))
        started, finish = asyncio.Event(), asyncio.Event()
        calls = []

        async def run():
            """Keep the worker busy while caller sockets come and go."""
            calls.append(True)
            started.set()
            await finish.wait()
            return {"status": "SUCCESS", "text": "finished"}

        payload = request()
        first = asyncio.create_task(journal.request(payload, "shared", ["ab"], run))
        await started.wait()
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        assert (await journal.request({**payload, "operation": "status"}, "shared", ["ab"], run))[
            "request_state"] == "running"
        second = asyncio.create_task(journal.request(payload, "shared", ["ab"], run))
        finish.set()
        result = await second
        assert result["text"] == "finished" and len(calls) == 1
        restored = RequestJournal(lambda: str(tmp_path))
        assert (await restored.request(payload, "shared", ["ab"], run))["text"] == "finished"
        assert len(calls) == 1
        for overrides, tenant, identities in [
                ({}, "another", ["ab"]), ({}, "shared", ["foreign"]),
                ({"task": "review"}, "shared", ["ab"]),
                ({"prompt": "changed"}, "shared", ["ab"])]:
            result = await restored.request({**payload, **overrides, "operation": "status"}
                                            if identities == ["foreign"] else {**payload, **overrides},
                                            tenant, identities, run)
            assert result["request_state"] == "unknown"
        assert len(calls) == 1

    asyncio.run(scenario())


def test_request_identity_binds_the_selected_model(tmp_path):
    """A completed receipt cannot be replayed as a request for another artifact."""
    async def scenario():
        """Check model binding and the existing task-only receipt shape."""
        journal = RequestJournal(lambda: str(tmp_path))
        payload = {**request(), "selected_model": {"model": "first", "digest": "a" * 64}}
        calls = []

        async def run():
            """Record each admitted job."""
            calls.append(True)
            return {"status": "SUCCESS", "text": "done"}

        assert (await journal.request(payload, "shared", ["ab"], run))["status"] == "SUCCESS"
        changed = {**payload, "selected_model": {"model": "second", "digest": "b" * 64}}
        assert (await journal.request(changed, "shared", ["ab"], run))["code"] == "request_mismatch"
        assert len(calls) == 1

    asyncio.run(scenario())


def test_chat_receipt_binds_messages_and_tools_without_redispatch(tmp_path):
    """A changed chat body cannot reuse another conversation's result."""
    async def scenario():
        """Check a live request, its completed receipt and status lookup."""
        journal = RequestJournal(lambda: str(tmp_path))
        started, finish = asyncio.Event(), asyncio.Event()
        calls = []
        chat = {"messages": [{"role": "user", "content": "first"}],
                "tools": [{"name": "read_file"}]}
        payload = {**request(), "format": "chat", "chat": chat}

        async def run():
            """Keep the original request in flight until the test releases it."""
            calls.append(True)
            started.set()
            await finish.wait()
            return {"status": "SUCCESS", "text": "done"}

        original = asyncio.create_task(journal.request(payload, "shared", ["ab"], run))
        await started.wait()
        changed_requests = [
            asyncio.create_task(journal.request({**payload, "chat": changed}, "shared", ["ab"], run))
            for changed in (
                {**chat, "messages": [{"role": "user", "content": "second"}]},
                {**chat, "tools": [{"name": "different"}]})]
        await asyncio.sleep(0)
        finish.set()
        assert (await original)["text"] == "done"
        for result in await asyncio.gather(*changed_requests):
            assert result["code"] == "request_mismatch"
        assert (await journal.request(payload, "shared", ["ab"], run))["text"] == "done"
        status = {"task": payload["task"], "request_id": payload["request_id"], "operation": "status"}
        assert (await journal.request(status, "shared", ["ab"], run))["text"] == "done"
        assert len(calls) == 1

    asyncio.run(scenario())


def test_legacy_chat_receipt_fails_closed_but_status_is_available(tmp_path):
    """A pre-change chat fingerprint is never mistaken for a validated chat body."""
    async def scenario():
        """Simulate a legacy completed row and ensure retries never dispatch."""
        journal = RequestJournal(lambda: str(tmp_path))
        payload = {**request(), "format": "chat",
                   "chat": {"messages": [{"role": "user", "content": "first"}], "tools": []}}
        key = hashlib.sha256(json.dumps([["ab"], payload["request_id"]]).encode()).hexdigest()
        legacy = [payload["task"], payload["prompt"], "chat"]
        row = {"tenant": "shared", "task": payload["task"], "state": "done",
               "fingerprint": hashlib.sha256(json.dumps(legacy, sort_keys=True).encode()).hexdigest(),
               "result": {"status": "SUCCESS", "text": "done"}}
        journal._write(key, row)
        calls = []

        async def run():
            """Detect an unexpected dispatch."""
            calls.append(True)
            return {"status": "SUCCESS"}

        assert (await journal.request(payload, "shared", ["ab"], run))["code"] == "request_mismatch"
        status = {"task": payload["task"], "request_id": payload["request_id"], "operation": "status"}
        assert (await journal.request(status, "shared", ["ab"], run))["text"] == "done"
        assert not calls

    asyncio.run(scenario())


def test_selected_model_receipt_preserves_attestation_on_status(tmp_path):
    """A recovered result still proves which approved artifact was selected."""
    async def scenario():
        """Dispatch once and retrieve its durable result without sending its prompt."""
        pool = make_pool()
        pool.hub.state.data_dir = str(tmp_path)
        pool.hub.state.system_state["global_config"].update({
            "llm_ab_work": {"tenant": "tenant-a", "certificate": "ab", "tasks": ["coding"]},
            "llm_task_models": {"coding": [{"model": JOB["model"], "digest": DIGEST}]},
        })
        pool.hub.request_response.return_value = {"status": "SUCCESS", "text": "finished"}
        selected = {"model": JOB["model"], "digest": DIGEST}
        payload = {**request(), "selected_model": selected}
        result = await pool.ab_complete(payload, ["ab"])
        status = await pool.ab_complete({"task": "coding", "request_id": payload["request_id"],
                                         "operation": "status"}, ["ab"])
        assert result["selection_protocol"] == status["selection_protocol"] == "ab-task-model-v1"
        assert result["selected_model"] == status["selected_model"] == selected
        assert status["request_state"] == "done"
        assert pool.hub.request_response.await_count == 1

    asyncio.run(scenario())


def test_restart_running_and_expired_identity_never_dispatch(tmp_path):
    """A missing live task is unknown, not an invitation to start the same work."""
    async def scenario():
        """Retain a durable running row while simulating a new hub process."""
        journal = RequestJournal(lambda: str(tmp_path))
        started, finish = asyncio.Event(), asyncio.Event()

        async def run():
            """Pause the original worker at a deterministic boundary."""
            started.set()
            await finish.wait()
            return {"status": "SUCCESS", "text": "done"}

        payload = request()
        waiter = asyncio.create_task(journal.request(payload, "shared", ["ab"], run))
        await started.wait()
        restored = RequestJournal(lambda: str(tmp_path))
        assert (await restored.request(payload, "shared", ["ab"], run))["request_state"] == "unknown"
        expired = {**payload, "request_id": f"{int(time.time()) - journal.TTL - 10}-{uuid.uuid4().hex}"}
        assert (await restored.request(expired, "shared", ["ab"], run))["code"] == "request_expired"
        finish.set()
        await waiter

    asyncio.run(scenario())


def test_failed_admission_write_never_starts_inference(tmp_path, monkeypatch):
    """No inference is dispatched when its durable identity cannot be recorded."""
    journal = RequestJournal(lambda: str(tmp_path))

    def fail(*args):
        """Simulate a full state volume."""
        raise OSError("full")

    async def run():
        """This must not be reached without a durable admission receipt."""
        pytest.fail("unrecorded inference dispatched")

    monkeypatch.setattr(journal, "_write", fail)
    with pytest.raises(OSError):
        asyncio.run(journal.request(request(), "shared", ["ab"], run))


@pytest.mark.parametrize("kind", ["malformed", "future", "expired"])
@pytest.mark.parametrize("operation", [None, "status"])
def test_invalid_identity_is_not_an_expired_uncertain_request(tmp_path, kind, operation):
    """Distinguish refused identity input from valid old work whose receipt may have expired."""
    async def scenario():
        """Check status and submission classification without dispatch or a receipt write."""
        journal = RequestJournal(lambda: str(tmp_path))
        payload = request()
        if kind == "malformed":
            payload["request_id"] = "not-a-request-id"
        else:
            offset = 600 if kind == "future" else -journal.TTL - 600
            payload["request_id"] = f"{int(time.time()) + offset}-{uuid.uuid4().hex}"
        if operation:
            payload["operation"] = operation

        async def run():
            """Neither invalid nor expired identities may start a model."""
            pytest.fail("invalid identity dispatched inference")

        result = await journal.request(payload, "shared", ["ab"], run)
        if kind == "expired":
            assert result["code"] == "request_expired" and result["request_state"] == "unknown"
        else:
            assert result["code"] == "invalid_request" and "request_state" not in result
        assert not list(tmp_path.iterdir())

    asyncio.run(scenario())


@pytest.mark.parametrize("receipt", [{}, None])
@pytest.mark.parametrize("operation", [None, "status"])
def test_corrupt_receipt_never_becomes_a_new_admission(tmp_path, receipt, operation):
    """Empty objects and non-object JSON are corruption, not missing durable identity."""
    async def scenario():
        """Exercise both submission and status without permitting worker execution."""
        journal = RequestJournal(lambda: str(tmp_path))
        payload = request()
        if operation:
            payload["operation"] = operation
        key = hashlib.sha256(json.dumps([["ab"], payload["request_id"]]).encode()).hexdigest()
        journal._write(key, receipt)

        async def run():
            """Corruption never authorizes inference, even for an otherwise valid ID."""
            pytest.fail("corrupt receipt dispatched inference")

        with pytest.raises(ValueError):
            await journal.request(payload, "shared", ["ab"], run)
        assert json.loads((tmp_path / (key + ".json")).read_text()) == receipt

    asyncio.run(scenario())


def test_malformed_terminal_envelope_is_a_cached_failure_not_uncertainty(tmp_path):
    """A completed invalid worker envelope is not a lost task or a journal-write failure."""
    async def scenario():
        """Use the public pool path to verify the reported failure and cached status."""
        pool = make_pool()
        pool.hub.state.data_dir = str(tmp_path)
        pool.hub.state.system_state["global_config"]["llm_ab_work"] = {
            "tenant": "shared", "tasks": ["coding"], "certificate": "ab"}
        calls = []

        async def complete(*args):
            """Simulate a returned, but malformed, scheduler envelope."""
            calls.append(True)
            return None

        pool.complete = complete
        payload = request()
        for data in (payload, payload, {**payload, "operation": "status"}):
            result = await pool.ab_complete(data, ["ab"])
            assert result["status"] == "ERROR" and result["code"] == "invalid_response"
            assert result["request_state"] == "done"
        assert len(calls) == 1

    asyncio.run(scenario())


def test_failed_terminal_write_keeps_unknown_not_replayable(tmp_path, monkeypatch):
    """Losing completion persistence cannot turn a spent inference into a new request."""
    async def scenario():
        """Fail only the second fsync boundary."""
        journal = RequestJournal(lambda: str(tmp_path))
        write = journal._write
        calls = []

        def persist(key, row):
            """Persist admission but reject the terminal write."""
            if row["state"] == "done":
                raise OSError("full")
            write(key, row)

        async def run():
            """Return one completed synthetic inference."""
            calls.append(True)
            return {"status": "SUCCESS", "text": "done"}

        monkeypatch.setattr(journal, "_write", persist)
        payload = request()
        with pytest.raises(OSError):
            await journal.request(payload, "shared", ["ab"], run)
        assert (await journal.request(payload, "shared", ["ab"], run))["request_state"] == "unknown"
        assert len(calls) == 1

    asyncio.run(scenario())


def test_journal_full_rejects_admission_and_reuses_cached_done(tmp_path):
    """Fresh admission returns no_capacity; cached done is reused without another call."""
    async def scenario():
        """Exercise full-journal rejection and restored-cache reuse."""
        journal = RequestJournal(lambda: str(tmp_path))
        journal.pruned_at = time.time()
        journal.receipts = 5000
        calls = []

        async def run():
            """Count admissions without dispatching a real model."""
            calls.append(True)
            return {"status": "SUCCESS", "text": "done"}

        payload = request()
        result = await journal.request(payload, "shared", ["ab"], run)
        assert result["code"] == "no_capacity"
        assert result["reason"] == "request_journal_full"
        assert "request_state" not in result
        assert len(calls) == 0
        assert list(tmp_path.iterdir()) == []

        status = await journal.request({**payload, "operation": "status"}, "shared", ["ab"], run)
        assert status["request_state"] == "unknown"
        assert len(calls) == 0

        journal.receipts = 4999
        result = await journal.request(payload, "shared", ["ab"], run)
        assert result["request_state"] == "done"
        assert len(calls) == 1
        json_files = list(tmp_path.glob("*.json"))
        assert len(json_files) == 1

        restored = RequestJournal(lambda: str(tmp_path))
        restored.pruned_at = time.time()
        restored.receipts = 5000
        dup = await restored.request(payload, "shared", ["ab"], run)
        assert dup["request_state"] == "done"
        assert len(calls) == 1
        dup_status = await restored.request(
            {**payload, "operation": "status"}, "shared", ["ab"], run)
        assert dup_status["request_state"] == "done"
        assert len(calls) == 1

    asyncio.run(scenario())


def test_allowlist_checked_before_receipt_disclosure(tmp_path):
    """The existing task and certificate policy also protects cached completions."""
    async def scenario():
        """Use the real AB-facing pool handler and receipt implementation."""
        pool = make_pool()
        pool.hub.state.data_dir = str(tmp_path)
        pool.hub.state.system_state["global_config"]["llm_ab_work"] = {
            "tenant": "shared", "tasks": ["coding"], "certificate": "ab"}
        calls = []

        async def complete(*args):
            """Replace only the worker scheduler boundary."""
            calls.append(True)
            return {"status": "SUCCESS", "text": "done"}

        pool.complete = complete
        payload = request()
        assert (await pool.ab_complete(payload, ["ab"]))["request_state"] == "done"
        status = {**payload, "operation": "status"}
        assert (await pool.ab_complete(status, ["foreign"]))["code"] == "not_configured"
        assert (await pool.ab_complete({**status, "task": "review"}, ["ab"]))["code"] == "not_configured"
        assert len(calls) == 1

    asyncio.run(scenario())
