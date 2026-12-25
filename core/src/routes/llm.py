"""Scoped API for the local inference pool."""

import ast
import asyncio
import json
import re
import time
from urllib.parse import quote
import uuid

from fastapi import HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from access import (read_scope, request_effective_tenant, resolve_openai_tenant,
                    safe_external_url, same_tenant, tenant_is_shared, write_scope)
import api_tokens
import instance_vault
from llm_chat import MAX_CHAT_BYTES, SchemaValidatorUnavailable, native_request
from llm_cloud import TOKEN_LIMIT_FIELDS, valid_endpoint
from llm_candidates import CANDIDATES
from llm_pool import HARDWARE_LIMITS, QUEUE_WAIT_MAX, queue_wait, SAMPLING_LIMITS, diagnostic, model_minimums, model_sampling, valid_model


POOL_SETTINGS = ("llm_task_models", "llm_ab_pr_repos", "llm_qualification_candidates",
                 "llm_queue_wait_s", "llm_auto_provision", "llm_ab_work", "llm_cloud_profiles")
SSE_KEEPALIVE_S = 15  # emit SSE comment keepalives while queued or running so clients/proxies do not time out
TASK_KEY = r"[A-Za-z0-9_\-]{1,64}"
REPO_KEY = r"[A-Za-z0-9_.\-]{1,100}/[A-Za-z0-9_.\-]{1,100}"
SAN_LIMIT = 255
# The dashboard's jobs list shows in-flight jobs plus FAILED jobs from the last
# 24 hours only: successfully completed jobs are noise on this dashboard (the
# per-model metrics carry the success side). The admin-ops llm-jobs surface reads
# llm_pool.dashboard() directly and keeps the full history.
FAILED_JOBS_WINDOW_S = 86_400.0

ROUTING_FORM_SCHEMA = {
    "addModel": [
        {"name": "task", "label": "Task", "required": True, "pattern": TASK_KEY, "placeholder": "pr_summary"},
        {"name": "artifact", "label": "Approved model", "required": True,
         "source": "models", "placeholder": "Select a reported model"},
        {"name": "vcpus", "label": "Minimum vCPUs", "type": "number", "maximum": HARDWARE_LIMITS["vcpus"]},
        {"name": "ram", "label": "Minimum RAM (bytes)", "type": "number", "maximum": HARDWARE_LIMITS["ram_bytes"]},
        {"name": "temperature", "label": "Temperature (blank = default)", "type": "number",
         "maximum": SAMPLING_LIMITS["temperature"], "step": 0.05},
        {"name": "top_p", "label": "Top-p (blank = default)", "type": "number",
         "maximum": SAMPLING_LIMITS["top_p"], "step": 0.05},
        {"name": "top_k", "label": "Top-k (blank = default)", "type": "number",
         "maximum": SAMPLING_LIMITS["top_k"], "step": 1},
        {"name": "repeat_penalty", "label": "Repeat penalty (blank = default)", "type": "number",
         "maximum": SAMPLING_LIMITS["repeat_penalty"], "step": 0.05},
        {"name": "num_ctx", "label": "Context tokens (blank = default)", "type": "number",
         "maximum": SAMPLING_LIMITS["num_ctx"], "step": 1},
        {"name": "num_predict", "label": "Max reply tokens (blank = 1024)", "type": "number",
         "maximum": SAMPLING_LIMITS["num_predict"], "step": 1},
    ],
    "repo": [
        {"name": "repo", "label": "Repository", "required": True, "pattern": REPO_KEY, "placeholder": "owner/repo"},
        {"name": "tenant", "label": "Tenant", "required": True, "source": "tenants", "placeholder": "Select a tenant"},
        {"name": "certificate", "label": "AppBuilder certificate SAN", "required": True, "maxlength": SAN_LIMIT},
        {"name": "overflow", "label": "Allow cloud overflow for public PRs", "type": "checkbox"},
    ],
}


def cloud_profile_reference(row):
    """Project a profile onto fields safe to store or return to the browser."""
    ref = row.get("vault_credential") if isinstance(row, dict) else None
    if not isinstance(ref, dict) or not valid_endpoint(row.get("url")):
        return None
    if not all(isinstance(row.get(key), str) for key in ("tenant", "model", "task")):
        return None
    if not all(isinstance(ref.get(key), str) for key in ("bucket", "name")):
        return None
    limit_field = row.get("token_limit_field", "max_tokens")
    if limit_field not in TOKEN_LIMIT_FIELDS:
        return None
    return {**{key: row[key] for key in ("url", "tenant", "model", "task")},
            "token_limit_field": limit_field,
            "vault_credential": {key: ref[key] for key in ("bucket", "name")}}


def validate_pool_config(hub, config):
    """Validate routing and qualification policy before storing it."""
    if "llm_task_models" in config:
        tasks = config["llm_task_models"]
        if not isinstance(tasks, dict) or len(tasks) > 32 or any(
                not re.fullmatch(TASK_KEY, task)
                or not isinstance(models, list) or len(models) > 8
                or any(not isinstance(row, dict) or not valid_model(row.get("model"), row.get("digest"))
                       or model_minimums(row) is None
                       or model_sampling(row) is None
                       or row.keys() - {"model", "digest", "min_vcpus", "min_ram_bytes", *SAMPLING_LIMITS}
                       for row in models)
                for task, models in tasks.items()):
            raise HTTPException(400, "Task profiles require ordered lists of pinned model artifacts")
    if "llm_queue_wait_s" in config:
        wait = config["llm_queue_wait_s"]
        # Reject rather than clamp on save; queue_wait still clamps stored values at use.
        if type(wait) is not int or not 0 <= wait <= QUEUE_WAIT_MAX:
            raise HTTPException(400, f"Queue wait must be a whole number of seconds, 0 to {QUEUE_WAIT_MAX}")
    if "llm_auto_provision" in config and type(config["llm_auto_provision"]) is not bool:
        raise HTTPException(400, "Auto-provision must be true or false")
    if "llm_ab_pr_repos" in config:
        repos = config["llm_ab_pr_repos"]
        if not isinstance(repos, dict) or len(repos) > 256 or any(
                not re.fullmatch(REPO_KEY, name)
                or not isinstance(row, dict) or not isinstance(row.get("tenant"), str)
                or tenant_is_shared(row["tenant"]) or not hub.state.get_tenant(row["tenant"])
                or not isinstance(row.get("certificate"), str)
                or not 0 < len(row["certificate"].strip()) <= SAN_LIMIT
                or not isinstance(row.get("allow_public_cloud", False), bool)
                or row.keys() - {"tenant", "certificate", "allow_public_cloud"}
                for name, row in repos.items()):
            raise HTTPException(400, "Repository policies require a tenant and a pinned certificate SAN")
    if "llm_ab_work" in config:
        rule = config["llm_ab_work"]
        if (not isinstance(rule, dict) or rule.keys() - {"tenant", "certificate", "tasks"}
                or not isinstance(rule.get("tenant"), str) or not rule["tenant"].strip()
                or not (tenant_is_shared(rule["tenant"]) or hub.state.get_tenant(rule["tenant"]))
                or not (rule.get("certificate") is None or (isinstance(rule["certificate"], str)
                        and len(rule["certificate"].strip()) <= SAN_LIMIT))
                or not isinstance(rule.get("tasks"), list) or len(rule["tasks"]) > 32
                or any(not isinstance(t, str) or not re.fullmatch(TASK_KEY, t) for t in rule["tasks"])):
            raise HTTPException(400, "AppBuilder work requires a tenant and task names")
    if "llm_qualification_candidates" in config:
        candidates = config["llm_qualification_candidates"]
        if not isinstance(candidates, dict) or len(candidates) > 32 or any(
                not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", key)
                or not isinstance(row, dict) or not isinstance(row.get("worker"), str)
                or not 0 < len(row["worker"]) <= 255 or not isinstance(row.get("label"), str)
                or not 0 < len(row["label"].strip()) <= 100
                or row.keys() - {"worker", "label"}
                for key, row in candidates.items()):
            raise HTTPException(400, "Candidate profiles require a key, worker and label")


async def validate_cloud_profiles(hub, profiles, session):
    """Project cloud settings onto Vault-only, same-tenant configuration records."""
    if not isinstance(profiles, list) or len(profiles) > 32:
        raise HTTPException(400, "Provide a list of at most 32 cloud profiles")
    output = []
    for supplied in profiles:
        row = cloud_profile_reference(supplied)
        if row is None or not safe_external_url(row["url"]):
            raise HTTPException(400, "A public cloud chat-completions HTTPS URL is required")
        tenant, model = row.get("tenant"), row.get("model")
        ref = row.get("vault_credential")
        if (not isinstance(tenant, str) or not hub.state.get_tenant(tenant)
                or not isinstance(model, str) or not 0 < len(model) <= 200
                or row.get("task") != "pr_summary" or not isinstance(ref, dict)
                or not isinstance(ref.get("bucket"), str)
                or not same_tenant(ref["bucket"], tenant)
                or not isinstance(ref.get("name"), str) or not ref["name"].strip()):
            raise HTTPException(400, "Supply a model, PR summary task, and same-tenant Vault reference")
        try:
            await instance_vault.validate_ref(
                hub, row, session, is_admin=True, storage_key="llm_cloud_profiles")
        except HTTPException as exc:
            raise HTTPException(400, "Cloud credential could not be validated") from exc
        output.append(row)
    return output


def register(app, hub, ctx):
    """Register the exact-model local inference endpoint."""

    def require_admin(request):
        """Restrict fleet diagnostics and synthetic jobs to global admins."""
        session = ctx._session_user(request)
        if not session:
            raise HTTPException(401, "Authentication required")
        if not ctx._is_admin(session):
            raise HTTPException(403, "Global administrator required")
        return session

    @app.get("/api/llm/admin/settings")
    async def settings(request: Request, response: Response):
        """Return fleet routing policies and Vault references, never secret values."""
        require_admin(request)
        response.headers["Cache-Control"] = "no-store"
        config = hub.state.get_global_config()
        cloud = config.get("llm_cloud_profiles")
        workers = hub.state.system_state.get("module_metadata", {})
        # The queue wait is a scalar: report the effective value, defaults included.
        return {**{key: config.get(key, {}) for key in POOL_SETTINGS[:-1]
                   if key not in ("llm_queue_wait_s", "llm_auto_provision")},
                "llm_queue_wait_s": queue_wait(config),
                "llm_auto_provision": config.get("llm_auto_provision", True) is not False,
                "routing_form_schema": ROUTING_FORM_SCHEMA,
                "public_candidates": [{"key": key, "label": row["label"], "model": row["model"],
                                       "digest": row["digest"], "options": row["options"]}
                                      for key, row in CANDIDATES.items()],
                "llm_cloud_profiles": [row for item in (cloud if isinstance(cloud, list) else [])
                                       if (row := cloud_profile_reference(item)) is not None],
                "test_workers": [{"key": key, "label": hub.state.get_module_name(key)}
                                 for key, row in workers.items() if isinstance(row, dict)
                                 and row.get("module_type") == "llm"
                                 and tenant_is_shared(row.get("tenant_id"))
                                 and hub.approved_modules.get(key)]}

    @app.post("/api/llm/admin/settings")
    async def save_settings(request: Request, data: dict):
        """Validate and save only the supplied LLM settings."""
        session = require_admin(request)
        if not data or data.keys() - set(POOL_SETTINGS):
            raise HTTPException(400, "Only LLM settings can be saved here")
        validate_pool_config(hub, data)
        if "llm_cloud_profiles" in data:
            data["llm_cloud_profiles"] = await validate_cloud_profiles(
                hub, data["llm_cloud_profiles"], session)
        hub.state.system_state.setdefault("global_config", {}).update(data)
        hub.state._mark_dirty()
        return {"status": "ok"}

    @app.get("/api/llm/admin/dashboard")
    async def dashboard(request: Request, response: Response):
        """Read worker inventory and bounded prompt-free metrics.

        The jobs list is filtered to a failures-only view: in-flight jobs
        (running/queued — they have not completed, successfully or otherwise)
        plus FAILED jobs from the last FAILED_JOBS_WINDOW_S (24 hours).
        Completed, no-capacity and cancelled history rows are hidden here;
        the per-model metrics still carry the success side, and the
        admin-ops llm-jobs surface (which reads llm_pool.dashboard()
        directly) keeps the full history."""
        require_admin(request)
        response.headers["Cache-Control"] = "no-store"
        d = hub.llm_pool.dashboard()
        cutoff = time.time() - FAILED_JOBS_WINDOW_S
        d["jobs"] = [j for j in d.get("jobs") or []
                     if j.get("state") in ("running", "queued")
                     or (j.get("state") == "failed" and j.get("finished_at", 0) >= cutoff)]
        return d

    @app.post("/api/llm/admin/jobs/clear")
    async def clear_jobs(request: Request):
        """Remove finished job rows; running jobs and the per-model metrics are kept."""
        require_admin(request)
        return {"status": "cleared", "removed": hub.llm_pool.clear_finished_jobs()}

    @app.post("/api/llm/admin/qualify", status_code=202)
    async def start_qualification(request: Request, data: dict):
        """Start qualification only on its configured Shared worker."""
        require_admin(request)
        candidate = data.get("candidate")
        if not isinstance(candidate, str) or not hub.llm_pool.start_qualification(candidate):
            raise HTTPException(409, "Candidate is not configured or its worker is unavailable")
        return {"status": "accepted"}

    @app.post("/api/llm/admin/prepare", status_code=202)
    async def prepare(request: Request, data: dict):
        """Stage a public CPU candidate only on an approved, idle Shared-tenant LLM worker."""
        require_admin(request)
        if data.keys() != {"worker", "candidate"} or not await hub.llm_pool.start_bootstrap(
                data.get("worker"), data.get("candidate")):
            raise HTTPException(409, "Candidate or LLM worker is unavailable")
        return {"status": "accepted"}

    @app.post("/api/llm/admin/activate", status_code=202)
    async def activate(request: Request, data: dict):
        """Explicitly activate a previously prepared candidate on a Shared-tenant LLM worker."""
        require_admin(request)
        if data.keys() != {"worker", "candidate"} or not hub.llm_pool.start_activation(
                data.get("worker"), data.get("candidate")):
            raise HTTPException(409, "Candidate or LLM worker is unavailable")
        return {"status": "accepted"}

    def scoped_tenant(request, tenant, run=False, session=None):
        """Require a session in a concrete tenant; running a job also needs write access.

        Inference holds a CPU slot that other users, possibly in other tenants on
        Shared workers, are waiting for, so it is an action: a view-only member may
        list models but not run them.
        """
        if session is None:
            session = ctx._session_user(request)
        if not session:
            raise HTTPException(401, "Authentication required")
        effective = request_effective_tenant(session, request, tenant)
        if (not effective or tenant_is_shared(effective)
                or (tenant and not same_tenant(tenant, effective))
                or not hub.state.get_tenant(effective)
                or read_scope(session, effective) != "full"):
            raise HTTPException(403, "Select a tenant you can access")
        if run and write_scope(session, effective) != "full":
            raise HTTPException(403, "Running LLM jobs requires edit access to this tenant")
        return effective

    @app.get("/api/llm/models")
    async def models(request: Request, response: Response, tenant: str = None):
        """Return the caller's cached catalog without querying any worker."""
        effective = scoped_tenant(request, tenant)
        response.headers["Cache-Control"] = "no-store"
        return {"models": hub.llm_pool.models_for(effective),
                "issues": hub.llm_pool.diagnostics_for(effective)}

    @app.post("/api/llm/complete")
    async def complete(request: Request, response: Response, data: dict, tenant: str = None):
        """Run a bounded completion in the caller's selected tenant."""
        response.headers["Cache-Control"] = "no-store"
        return await hub.llm_pool.complete(scoped_tenant(request, tenant, run=True), data)

    def _openai_auth_session(request, tenant, run=False):
        """Require a user bearer token, authorize the explicit tenant, and return (tenant, session)."""
        session = api_tokens.bearer_session(request)
        if session is None:
            raise HTTPException(401, "A valid user API bearer token is required")
        resolved = resolve_openai_tenant(hub.state, tenant)
        if resolved is None:
            raise HTTPException(403, "Select a tenant you can access")
        return scoped_tenant(request, resolved, run=run, session=session), session

    def openai_auth(request, tenant, run=False):
        """Require a user bearer token and authorize the explicit tenant, never a header."""
        return _openai_auth_session(request, tenant, run=run)[0]

    def _openai_actor_identities(effective, session):
        """Bind async OpenAI receipts to the resolved tenant and authenticated caller."""
        user = session.get("user") if isinstance(session, dict) else None
        actor = (
            (session.get("user_id") if isinstance(session, dict) else None)
            or (user.get("id") or user.get("username") or user.get("email") if isinstance(user, dict) else None)
            or (session.get("sid") if isinstance(session, dict) else None)
        )
        if not actor:
            return None
        return [f"tenant:{effective}", f"actor:{actor}"]

    def openai_error(message, status=400, code="invalid_request", extra=None, headers=None):
        """Return a content-free OpenAI-style failure without echoing input."""
        err = {"message": message, "type": "invalid_request_error", "code": code}
        if isinstance(extra, dict):
            err.update(extra)
        hdrs = {"Cache-Control": "no-store"}
        if isinstance(headers, dict):
            hdrs.update(headers)
        return JSONResponse({"error": err}, status_code=status, headers=hdrs)

    def _parse_max_wait(request):
        """Parse optional X-LM-Queue-Wait header (non-negative integer seconds) or None."""
        raw_val = request.headers.get("X-LM-Queue-Wait") or request.headers.get("x-lm-queue-wait")
        if raw_val is None or not str(raw_val).strip():
            return None
        text = str(raw_val).strip()
        if not re.fullmatch(r"[0-9]{1,5}", text):
            raise ValueError("invalid X-LM-Queue-Wait header")
        return int(text)

    def _wants_async(request):
        """True when the caller opted into HTTP 202 async queueing via Prefer: respond-async."""
        prefer = request.headers.get("Prefer") or request.headers.get("prefer") or ""
        return any(part.strip().lower() == "respond-async" for part in prefer.split(","))

    def _format_openai_result(result, model, options):
        """Convert one pool completion result into (http_status, body_dict, headers_dict, usage, message, finish)."""
        # Map pool errors (including fail-fast busy capacity) to OpenAI error payloads + Retry-After.
        if result.get("status") != "SUCCESS":
            code = result.get("code", "inference_failed")
            status = 503 if code in ("no_capacity", "schema_validator_unavailable") else 400
            extra, hdrs = {}, {}
            if result.get("busy"):
                extra["busy"] = True
                extra["queued"] = int(result.get("queued") or 0)
            if result.get("retry_after_s"):
                extra["retry_after_s"] = int(result["retry_after_s"])
                hdrs["Retry-After"] = str(int(result["retry_after_s"]))
            body = {"error": {"message": "Local inference failed: " + str(code),
                              "type": "invalid_request_error", "code": str(code), **extra}}
            return status, body, hdrs, None, None, None
        # Compute optional token usage and enforce stream_options.include_usage.
        metrics = result.get("metrics", {})
        if "prompt_eval_count" in metrics and "eval_count" in metrics:
            usage = {"prompt_tokens": metrics["prompt_eval_count"], "completion_tokens": metrics["eval_count"],
                     "total_tokens": metrics["prompt_eval_count"] + metrics["eval_count"]}
        else:
            usage = None
        if options.get("include_usage") and usage is None:
            body = {"error": {"message": "Worker did not report token usage",
                              "type": "invalid_request_error", "code": "invalid_response"}}
            return 400, body, {}, None, None, None
        # Wrap the normalized assistant message in an OpenAI chat.completion envelope.
        ident, created, message = "chatcmpl-" + uuid.uuid4().hex, int(time.time()), result["message"]
        finish = "tool_calls" if message.get("tool_calls") else "stop"
        common = {"id": ident, "created": created, "model": model}
        body = {**common, "object": "chat.completion",
                "choices": [{"index": 0, "message": message, "finish_reason": finish}],
                "usage": usage}
        return 200, body, {}, usage, message, finish

    @app.get("/api/llm/openai/{tenant}/v1/models")
    async def openai_models(request: Request, tenant: str):
        """List the configured task aliases available to the authenticated tenant."""
        openai_auth(request, tenant)
        config = hub.state.get_global_config().get("llm_task_models")
        tasks = {"summary", "docs", "pr_summary", "coding", "scout", "reasoning", "review", "review_deep"}
        if isinstance(config, dict):
            tasks.update(key for key in config if isinstance(key, str) and re.fullmatch(TASK_KEY, key))
        return JSONResponse({"object": "list", "data": [
            {"id": "task:" + task, "object": "model", "created": 0, "owned_by": "lm"}
            for task in sorted(tasks) if hub.llm_pool._job_models({"task": task})
        ]}, headers={"Cache-Control": "no-store"})

    async def _handle_openai_async(effective, session, tenant, task_name, model, chat, options, max_wait):
        """Admit one Prefer: respond-async chat request into the caller-bound journal and return HTTP 202."""
        # Require an authenticated caller identity so async receipts are tenant- and user-scoped.
        identities = _openai_actor_identities(effective, session)
        if not identities:
            return openai_error("Caller identity required for async chat requests", 403, "forbidden")
        req_id = f"{int(time.time()):010d}-{uuid.uuid4().hex}"
        journal = hub.llm_pool.openai_request_journal()
        key_box = [None]

        async def _async_status(info):
            """Mirror live queue/running progress into the OpenAI RequestJournal."""
            if key_box[0] is not None:
                journal.set_live_status(key_box[0], info)

        async def _run_async():
            """Execute local chat completion and persist its formatted HTTP outcome."""
            res = await hub.llm_pool.complete(
                effective, {"task": task_name, "format": "chat", "chat": chat},
                on_status=_async_status, max_wait_s=max_wait)
            status, body, hdrs, _u, _m, _f = _format_openai_result(res, model, options)
            return {"http_status": status, "body": body, "headers": hdrs}

        try:
            admitted = await journal.submit(
                req_id, task_name, effective, identities, _run_async,
                initial_status={"state": "queued", "waited_s": 0.0},
                on_admit=lambda k: key_box.__setitem__(0, k),
            )
        except (OSError, ValueError):
            return openai_error("Async chat receipt storage unavailable", 503, "request_journal_unavailable")
        if admitted.get("status") != "ACCEPTED":
            return openai_error("Could not queue async request", 503,
                                str(admitted.get("code") or "no_capacity"),
                                headers={"Retry-After": "15"})
        poll_url = f"/api/llm/openai/{quote(tenant, safe='')}/v1/requests/{req_id}"
        body = {
            "id": req_id, "object": "chat.completion.async",
            "status": admitted.get("queue_state", "queued"),
            "poll_url": poll_url,
        }
        for field in ("position", "queued", "waited_s"):
            if admitted.get(field) is not None:
                body[field] = admitted[field]
        return JSONResponse(body, status_code=202, headers={
            "Cache-Control": "no-store", "Location": poll_url, "Retry-After": "5",
        })

    async def _stream_openai_chat(effective, task_name, model, chat, options, max_wait):
        """Wait for either an immediate pre-dispatch failure (HTTP 4xx/5xx) or the first status event, then stream SSE."""
        status_q = asyncio.Queue()
        last_status = {"state": "queued", "waited_s": 0.0}
        running_started = [False]

        def _push_status(info):
            """Record latest status, track dispatch transition, and wake the SSE loop immediately."""
            if info.get("state") == "running":
                running_started[0] = True
            last_status.clear()
            last_status.update(info)
            status_q.put_nowait(dict(info))

        def _consume_detached(task):
            """Consume exceptions from an in-flight task shielded past client disconnect."""
            if not task.cancelled():
                task.exception()

        def _emit_completion_chunks(body, usage, message, finish):
            """Yield standard OpenAI chat.completion.chunk frames for a completed response."""
            common = {"id": body["id"], "created": body["created"], "model": model}
            delta = dict(message)
            if "tool_calls" in delta:
                delta["tool_calls"] = [{**call, "index": index}
                                       for index, call in enumerate(delta["tool_calls"])]
            for choice in ({"index": 0, "delta": delta, "finish_reason": None},
                           {"index": 0, "delta": {}, "finish_reason": finish}):
                yield "data: " + json.dumps({**common, "object": "chat.completion.chunk",
                                              "choices": [choice], "usage": None}) + "\n\n"
            if options.get("include_usage"):
                yield "data: " + json.dumps({**common, "object": "chat.completion.chunk",
                                              "choices": [], "usage": usage}) + "\n\n"
            yield "data: [DONE]\n\n"

        # Race completion against the first queue/running event so pre-dispatch failures
        # (no_capacity, X-LM-Queue-Wait: 0, invalid_request) still return HTTP 503/400 JSON.
        started = time.monotonic()
        comp_task = asyncio.create_task(hub.llm_pool.complete(
            effective, {"task": task_name, "format": "chat", "chat": chat},
            on_status=_push_status, max_wait_s=max_wait))
        first_waiter = asyncio.create_task(status_q.get())
        try:
            done, _ = await asyncio.wait(
                {comp_task, first_waiter}, return_when=asyncio.FIRST_COMPLETED,
            )
        except BaseException:
            first_waiter.cancel()
            if not comp_task.done():
                comp_task.cancel()
            raise
        if comp_task in done and first_waiter not in done:
            first_waiter.cancel()
            try:
                await first_waiter
            except asyncio.CancelledError:
                pass
            result = await comp_task
            status, body, hdrs, usage, message, finish = _format_openai_result(result, model, options)
            if status != 200:
                return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store", **hdrs})

            async def _immediate_chunks():
                """Emit SSE chunks for a completion that finished before any queue event."""
                for chunk in _emit_completion_chunks(body, usage, message, finish):
                    yield chunk

            return StreamingResponse(_immediate_chunks(), media_type="text/event-stream",
                                     headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

        initial_event = first_waiter.result()

        async def chunks():
            """Emit SSE queue-status keepalives while waiting, then the completed OpenAI chunks."""
            waiter = None
            try:
                yield ": lm-status " + json.dumps(initial_event, sort_keys=True) + "\n\n"
                while not comp_task.done():
                    waiter = asyncio.create_task(status_q.get())
                    done, _ = await asyncio.wait(
                        {comp_task, waiter}, timeout=SSE_KEEPALIVE_S, return_when=asyncio.FIRST_COMPLETED,
                    )
                    if waiter in done:
                        item = waiter.result()
                        waiter = None
                        yield ": lm-status " + json.dumps(item, sort_keys=True) + "\n\n"
                    else:
                        waiter.cancel()
                        try:
                            await waiter
                        except asyncio.CancelledError:
                            pass
                        waiter = None
                        if not comp_task.done():
                            hb = {**last_status, "waited_s": round(time.monotonic() - started, 1)}
                            yield ": lm-status " + json.dumps(hb, sort_keys=True) + "\n\n"
                result = await comp_task
            finally:
                if waiter is not None and not waiter.done():
                    waiter.cancel()
                if not comp_task.done():
                    if running_started[0]:
                        # Once dispatched to a worker, let the worker reservation finish cleanly.
                        comp_task.add_done_callback(_consume_detached)
                    else:
                        comp_task.cancel()

            # Drain any status updates queued right before completion, then emit the final reply.
            while not status_q.empty():
                yield ": lm-status " + json.dumps(status_q.get_nowait(), sort_keys=True) + "\n\n"
            status, body, _hdrs, usage, message, finish = _format_openai_result(result, model, options)
            if status != 200:
                yield "data: " + json.dumps(body) + "\n\n"
                yield "data: [DONE]\n\n"
                return
            for chunk in _emit_completion_chunks(body, usage, message, finish):
                yield chunk

        return StreamingResponse(chunks(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    @app.post("/api/llm/openai/{tenant}/v1/chat/completions")
    async def openai_chat(request: Request, tenant: str):
        """Run an authenticated, tenant-scoped local chat; never replay ambiguous dispatches."""
        # Authenticate, enforce tenant edit scope, and parse bounded request payload.
        effective, session = _openai_auth_session(request, tenant, run=True)
        raw = bytearray()
        async for part in request.stream():
            if len(raw) + len(part) > MAX_CHAT_BYTES:
                return openai_error("Request exceeds the local chat size limit", 413)
            raw.extend(part)
        try:
            max_wait = _parse_max_wait(request)
            data = json.loads(raw)
            if (not isinstance(data, dict)
                    or data.keys() - {"model", "messages", "tools", "stream", "stream_options"}
                    or not isinstance(data.get("model"), str)
                    or type(data.get("stream", False)) is not bool):
                raise ValueError("unsupported request")
            options = data.get("stream_options", {})
            if (not isinstance(options, dict) or options.keys() - {"include_usage"}
                    or ("include_usage" in options and type(options["include_usage"]) is not bool)
                    or (options and not data.get("stream", False))):
                raise ValueError("unsupported stream options")
            model = data["model"]
            if not model.startswith("task:") or not re.fullmatch(TASK_KEY, model[5:]):
                raise ValueError("invalid task")
            chat = {"messages": data.get("messages"), "tools": data.get("tools", [])}
            await asyncio.to_thread(native_request, chat)
        except SchemaValidatorUnavailable:
            return openai_error("Tool schema validation is unavailable", 503, "schema_validator_unavailable")
        except (ValueError, TypeError, RecursionError, UnicodeError):
            return openai_error(
                "Unsupported chat request: use text messages, ordered function results, "
                "and supported tool schemas; see the LLM documentation")

        # Dispatch to async 202, sync JSON, or SSE-with-keepalives according to request headers/body.
        task_name = model[5:]
        if not data.get("stream", False) and _wants_async(request):
            return await _handle_openai_async(effective, session, tenant, task_name, model, chat, options, max_wait)
        if not data.get("stream", False):
            result = await hub.llm_pool.complete(
                effective, {"task": task_name, "format": "chat", "chat": chat}, max_wait_s=max_wait)
            status, body, hdrs, _u, _m, _f = _format_openai_result(result, model, options)
            return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store", **hdrs})
        return await _stream_openai_chat(effective, task_name, model, chat, options, max_wait)

    @app.get("/api/llm/openai/{tenant}/v1/requests/{request_id}")
    async def openai_request_status(request: Request, tenant: str, request_id: str):
        """Poll a tenant- and caller-scoped async OpenAI chat request."""
        # Authenticate caller and require both tenant edit scope and a caller identity.
        effective, session = _openai_auth_session(request, tenant, run=True)
        identities = _openai_actor_identities(effective, session)
        if not identities:
            return openai_error("Caller identity required for async chat requests", 403, "forbidden")
        # Query the caller-bound OpenAI RequestJournal.
        journal = hub.llm_pool.openai_request_journal()
        try:
            outcome = await journal.poll(request_id, effective, identities)
        except (OSError, ValueError):
            return openai_error("Async chat receipt storage unavailable", 503, "request_journal_unavailable")
        # Return completed response, live 202 queue progress, or 404/410 terminal miss.
        if outcome.get("status") == "DONE":
            stored = outcome["result"]
            hdrs = {"Cache-Control": "no-store", **(stored.get("headers") or {})}
            return JSONResponse(stored["body"], status_code=int(stored.get("http_status") or 200), headers=hdrs)
        if outcome.get("status") == "PENDING":
            poll_url = f"/api/llm/openai/{quote(tenant, safe='')}/v1/requests/{request_id}"
            body = {
                "id": request_id, "object": "chat.completion.async",
                "status": outcome.get("queue_state", "running"),
                "poll_url": poll_url,
            }
            for field in ("position", "queued", "waited_s"):
                if outcome.get(field) is not None:
                    body[field] = outcome[field]
            return JSONResponse(body, status_code=202, headers={
                "Cache-Control": "no-store", "Retry-After": "5",
            })
        code = str(outcome.get("code") or "request_unknown")
        status = 410 if code == "request_expired" else 404
        return openai_error("Async chat request not found: " + code, status, code)

    @app.post("/api/llm/check")
    async def check(request: Request, response: Response, data: dict, tenant: str = None):
        """Replay a synthetic regression fixture through an exact model in the pool."""
        effective = scoped_tenant(request, tenant, run=True)
        response.headers["Cache-Control"] = "no-store"
        fixture = data.get("fixture")
        if fixture == "indentation":
            expected = "def classify(value):\n    if value > 0:\n        return 1\n    return 0\n"
            prompt = "Return this exact Python source, with no Markdown or explanation:\n" + expected
            output_format = "python"
        elif fixture == "json":
            expected = {"items": [{"label": "CPU", "count": 2}]}
            prompt = "Return only this exact JSON object:\n" + json.dumps(expected)
            output_format = "json"
        else:
            raise HTTPException(400, "Choose the json or indentation fixture")

        # Never use user data as a diagnostic prompt or return the raw test output.
        if "task" in data and ("model" in data or "digest" in data):
            raise HTTPException(400, "Choose a task or an exact model, not both")
        target = ({"task": data["task"]} if "task" in data
                  else {"model": data.get("model"), "digest": data.get("digest")})
        result = await hub.llm_pool.complete(effective, {
            **target, "prompt": prompt, "format": output_format,
        })
        if result.get("status") != "SUCCESS":
            return result
        text = result.pop("text")
        try:
            matches = (ast.dump(ast.parse(text)) == ast.dump(ast.parse(expected))
                       if fixture == "indentation" else json.loads(text) == expected)
        except (SyntaxError, ValueError, RecursionError):
            matches = False
        if not matches:
            result.update(status="ERROR", **diagnostic("fixture_mismatch"))
        return {"fixture": fixture, **result}
