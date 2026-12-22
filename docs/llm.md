# Local LLM workers

`llm` is a loadable Linux agent role. It starts a pre-provisioned, dedicated
Ollama service after approval and tenant assignment. The hub routes to an idle
worker in the caller's tenant, or to explicitly Shared workers if the tenant
has no approved pool. A busy reply can move to another worker; an ambiguous
disconnect is not automatically replayed. Direct inference requests are local-only.
Loading the role restores missing service-unit files and reloads systemd, but
does not itself install the Ollama bundle or download models.

## Provision a worker VM

Provision the approved Ollama 0.40.21 runtime at `/opt/lm-llm/bin/ollama` and
stage approved, CPU-compatible weights in `/var/lib/lm-llm/models`. The agent
installer stages the dedicated unit without enabling it independently. It binds
loopback port 11438, disables cloud, and uses one slot with no artificial CPU
cap. The port is fixed rather than a setting: it never leaves the VM, and
keeping off Ollama's default 11434 means a system Ollama is never mistaken for
the worker's runtime. For either runtime, obtain the correct Linux architecture release from
the approved distribution channel, verify the archive against an independently
trusted SHA-256, and stage the full extracted bundle (including runtime libraries)
in a root-owned, non-writable-by-service directory. Do not use an unversioned
install script or overwrite the serving binary to run a trial.
Load **LLM Worker (CPU)** in the agent role picker. Unloading the role
drains active work and stops its service without deleting models.

On a fresh worker, pass `--llm-bundle /path/to/serving.tar --llm-bundle-sha256 <trusted-sha256>` to the agent installer. The offline archive contains executable `bin/ollama`, its runtime libraries under `lib/`, a digest catalog `llm-models.json`, and the approved `models/manifests/` and `models/blobs/`. Use regular files, not links: Ollama 0.40.16 writes `models/manifests-v2/` entries as links, so ship the regular-file `models/manifests/` tree instead. The installer verifies the archive, stages a read-only model store, and never replaces an existing runtime. The serving unit sets `OLLAMA_NOPRUNE=1`, because Ollama's startup pruning exits when it cannot remove an empty directory or unused blob from that store. The bundle catalog is used only if neither the role config nor `/etc/lm/llm-models.json` supplies a catalog.

Set `/etc/lm/llm-models.json` to a JSON object mapping exact installed model
names, including the tag, to their approved 64-character lowercase digests.
An explicit role `config.models` object overrides the file. Only stage
CPU-compatible artifacts whose licenses and provenance you have checked.
The current shortlist (updated 2026-12-11): `gemma4-12b-64k` for summaries and
docs, `qwen4-35b-a3b-64k` for coding, review, and scouting. These are CLI
aliases, not automatically approved Ollama artifacts.
GPU results do not qualify those same weights or context sizes for a CPU VM.
The role never tracks new Ollama releases on its own. When the owner-pinned
release changes, preparation supersedes an older provisioner-managed runtime:
the previous tree is renamed aside (keeping its old release digest in the name)
for rollback instead of being deleted, and a symlinked or unmanaged tree is
still never touched.
After Linux CPU qualification and review of open regressions, VM provisioning
can set `LM_LLM_OLLAMA_VERSION` in the `lm-agent` service environment to pin
the vetted replacement. The role rejects mismatched or invalid pins instead
of serving with an unapproved version.

## API and diagnostics

- `GET /api/llm/models?tenant=…` returns the selected tenant's model digests
  and readiness issues from current reports. Any member of the tenant can read it.
- `POST /api/llm/complete` and `POST /api/llm/check` run a job on a CPU slot,
  so they need edit access to the tenant (a write user, tenant admin, or global
  admin); a view-only member gets 403. AppBuilder uses its own
  certificate-bound path, not these routes.
- `POST /api/llm/complete?tenant=…` accepts `model`, `digest`, `prompt`, and
  optional `format` (`text`, `json`, or `python`). JSON must be an object or
  array. Python drafts are syntax-checked but never executed. Outputs are
  advisory, not verified for correctness. A prompt may be up to 192 KiB (the workers'
  64k-token context); a larger one is `invalid_request`. See [llm-sizing-and-context-rules.md](llm-sizing-and-context-rules.md)
  for empirical fleet slice sizing distributions (p10–p95), PR review panel diff budgets, and local context window headroom rules.
- Alternatively, supply `task` instead of `model` and `digest`. With no
  configuration the hub uses a built-in task map (updated 2026-12-11):
  `summary` and `docs` → Gemma 4 12B; `pr_summary` → Gemma 4 12B, then Qwen 4;
  `coding` → Qwen 4 35B (best performer: 26.44s avg, 100% success rate);
  `scout` → Qwen 4 35B; `reasoning` → DeepSeek R1 70B, then Qwen 4;
  `review` → Qwen 4 35B (review pass 1: reliable, detailed responses);
  `review_deep` → DeepSeek R1 70B only (review pass 2: third-party cross-check);
  `orchestrator` → Qwen 4 35B (coordinator work: triage, diagnose, dispatch).
  Each entry carries the candidate's pinned digest and sampling options. The
  optional `llm_task_models` setting in `POST /setup/config` overrides it per
  task with ordered lists of `{model, digest}` records; an operator entry for
  a task replaces that task's default. The hub tries the next artifact only
  when the preferred one cannot accept the job. A task with neither an
  override nor a default is rejected as `invalid_request`.
- On the certificate-authorized AppBuilder `LLM_COMPLETE` path, `operation:
  models` discovers only the mapped task's approved model names and digests.
  An optional `selected_model` pins a subsequent request to that approved
  artifact; the response attests the selection. Same-digest aliases are used
  only when their resource minimums and sampling options also match. Older
  task-only requests remain supported. Deploy this hub support before the
  corresponding AppBuilder model-aware retry change.
- **Routing.** Among the tenant's workers that can take the job, the hub picks
  the one dispatched to least recently (workers never used go first), so idle
  workers win and load spreads. When no worker is free but a connected,
  approved worker holds the model and is only busy or provisioning, the job
  waits in state `queued` (visible in the jobs list) and is retried every 2
  seconds, then becomes `running` when dispatched. It waits up to
  `llm_queue_wait_s` seconds (an integer 0–3600, default 600, set through
  `POST /api/llm/admin/settings` or `POST /setup/config`, both global-admin
  only; it has no dashboard field because the Settings panel is removed by the simplified-dashboard change (owner decision: routing is automatic); 0 disables waiting), then returns `no_capacity`. Waiting jobs are served oldest first: each worker claim is refused to a newer job while an older waiter could use that worker, but a job no older waiter can serve is not held back. At most 64 jobs wait at
  once; more get `no_capacity` immediately. A job returns `no_capacity`
  immediately, without waiting, when no connected worker could ever serve it.
- `POST /api/llm/check?tenant=…` accepts either an exact `model` and `digest`
  or a `task`, plus a `fixture` (`json` or `indentation`). A task check uses
  the task's configured model order and options. It runs a synthetic pool smoke test,
  checks that the output kept the expected structure and content, and reports
  timings or a recommended fix without returning the generated text.

The native Ollama call disables thinking and streaming, loads one model on
demand, and allows up to two hours for CPU inference (slow reviews are fine; premature timeouts are not). Successful replies
include Ollama timing counters when present (nanoseconds and token count).
Compare load, prompt processing, and generation separately. Slow valid
responses pass, with an advisory at ten minutes; timeouts, output-token truncation, malformed JSON, and
invalid Python receive distinct error codes with suggested resolutions.
Replay synthetic JSON and indentation fixtures on the target CPU VM before
approving a model. Test candidate runtimes side by side on a spare port and
check open regressions before changing the pin. No prompts or completions are
written to the pool's metadata or offline mailbox.

Worker completion replies include optional validated metrics: `done_reason` (`stop` or `length`), effective `num_predict`, `eval_count`, `prompt_eval_count`, and `response_chars`, including on inference-output errors. Older workers omit them; missing values are unknown, not zero. The hub forwards only allowlisted metrics and no generated text on errors.

## OpenAI chat adapter for Copilot CLI

The hub exposes `GET /api/llm/openai/{tenant}/v1/models` and
`POST /api/llm/openai/{tenant}/v1/chat/completions`. Both require an LM user
API **Bearer access token**, not an AB certificate or a browser cookie. Use
HTTPS and the hub's verified certificate. Ordinary `/auth/token` access tokens
expire after four hours and rotate through `/auth/token/refresh`.

The `{tenant}` path segment (and the `tenant` field in `POST /auth/token/llm`)
accepts either a concrete non-Shared tenant ID or that tenant's unique display
name (case- and surrounding-whitespace-insensitive; URL-encode spaces, e.g.
`Acme%20Lab`). Tenant IDs take precedence over display names. Duplicate display
names and the Shared tenant fail closed; if a tenant is renamed or another
tenant adopts the same display name, friendly URLs stop resolving (401/403)
while the canonical tenant ID keeps working. The UI omits the friendly base URL
when a tenant's display name is ambiguous, `.` / `..`, or contains `/`, `\`,
`%`, `?`, `#`, or control characters.

Under **Settings → API Tokens**, select **Create LLM key**, choose an
authorized concrete non-Shared tenant and optionally name the key. An
interactive, non-impersonating user with full access to the tenant can also
call `POST /auth/token/llm` with `tenant` and `name`. The non-expiring key works
only on that tenant's LLM models and chat routes. It is shown once alongside
the ready-to-copy OpenAI-compatible base URL (when the tenant has a unique,
URL-safe display name); store the key securely. Revoke it from the API Tokens
list.

The key's hash is stored in the enabled Azure or OCI vault, or
Fernet-encrypted on the hub when no cloud vault is enabled. No human vault
passphrase is needed. A vault change disables LLM keys until a Global Admin
confirms **Reset LLM key storage**, which revokes all LLM keys and binds their
store to the current vault. Recreate the keys afterward; ordinary API tokens
are unaffected by this reset. Old encrypted vault snapshots are not deleted
automatically and accumulate; their removal requires explicit confirmation.
If the vault is temporarily unavailable, restore it and restart the hub to
retry loading the existing keys. An interrupted revocation is completed on
restart; a reset revokes all LLM keys instead.
Ordinary API tokens can still be revoked while the LLM store is unavailable;
LLM-key revocation returns an error until its store can be checked.

Set the CLI's OpenAI provider base URL to
`https://<hub>/api/llm/openai/<tenant>/v1`, its bearer token to the LM access
token, and its model to `task:pr_summary` (or another task listed by the models
route). For example, with `COPILOT_PROVIDER_BASE_URL` and `LM_API_KEY` already
exported securely, have the CLI read the key from `LM_API_KEY` for each request:

```sh
env -u COPILOT_PROVIDER_BEARER_TOKEN -u COPILOT_PROVIDER_API_KEY \
  COPILOT_PROVIDER_TYPE=openai COPILOT_PROVIDER_API_KEY_COMMAND='printenv LM_API_KEY' COPILOT_MODEL=task:pr_summary \
  copilot --available-tools view
```

The alias uses exactly the local `llm_task_models` profile and pinned artifacts
used by the pool, including the built-in `pr_summary` profile when not
overridden. It never uses AB's certificate authority or public-cloud overflow.
Own workers still exclude Shared workers; unavailable or old workers without
the advertised chat capability are not sent chat jobs. Queueing, one-slot
capacity, no replay after an ambiguous dispatch, the two-hour worker timeout,
and prompt-free job metadata are the same as for `/api/llm/complete`.

This is a **subset**, not full OpenAI parity. It supports text system, user and
assistant messages, function tools, assistant tool calls and ordered tool
results. The request including messages and tools is limited to 192 KiB; the
reply is limited to 256 KiB. The worker requests Ollama with context truncation
and shifting disabled, so an oversized context should fail rather than drop
conversation history; qualify this behavior with the target CPU model and
runtime. One default-tool CLI request used 17,750 tokens and exceeded an
8,192-token context; size and qualify the task profile's `num_ctx` for the
workload and worker memory. Task-profile sampling and output limits apply;
request-level sampling, token limits, `tool_choice`, images, audio and other unsupported fields return
an error. A model must itself support the requested tool calls. The adapter
accepts a bounded, reference-free subset of JSON Schema: types, properties,
required, items, descriptions, primitive enums, `anyOf`, and boolean
`additionalProperties`. Other keywords, including `$ref` and `$defs`, are
rejected. Schemas are limited to 128 nodes, depth 8, and a branching product of
8; tool arguments are limited to 2,048 nodes and depth 16.
If the JSON Schema validator is unavailable, tool chat fails with
`schema_validator_unavailable` rather than preventing hub startup.

In a synthetic offline capture, CLI 1.0.121 advertised 19 default tools;
`fetch_copilot_cli_documentation` included root `additionalProperties: false`,
and `run_dynamic_workflow` included a root schema description encoding a
`oneOf`. Against Ollama 0.40.16 and `gemma4-12b-64k`, debug rendering of the
former tool retained function and property description markers but omitted
both `additionalProperties` and a root-description marker. A second synthetic
render omitted a root `$defs` marker, rendered a union type as a single string,
and omitted an `anyOf` combining a string and a typed array. Gemma's renderer
also skips properties named `type`, `description`, `properties`, `required` or
`nullable`, and only renders string-valued enums on string properties. Its
[tool parameter types](https://github.com/ollama/ollama/blob/v0.40.16/api/types.go)
do not include `additionalProperties` or root descriptions; the
[Gemma renderer](https://github.com/ollama/ollama/blob/v0.40.16/model/renderers/gemma4.go)
also drops information that the decoder accepts. The same runtime and model selected `view` from
the captured default tool set (with synthetic description markers) in a
synthetic inference, but that does not make the lost constraints safe. The
adapter projects a renderer-compatible shape and includes the original schema
in the function description. Before returning a tool call, the hub validates
its arguments against that request's original schema using Draft 2020-12.
The `jsonschema` dependency avoids reimplementing these validation semantics.
An invalid call fails rather than executing. Projection can make the model
less reliable at choosing a valid call; it does not guarantee a correct call.
Schema validation is not authorization: retain the CLI's tool permission
checks and qualify each model. A synthetic CLI test covers the default tool set
through the adapter and a simulated worker. A local GPU run also completed a
default-tool CLI `view` round trip through the hub, an in-process worker and
Ollama 0.40.16/Gemma; it simulated worker status and transport. A CPU-mode
local run also completed `view` with all 19 default tools through loopback
mutual authentication and signed WebSocket RPC at a 32,768-token context; its
hub state and inventory were synthetic. A separate loopback test also uses
verified TLS and synthetic certificates. Deployed Linux workers and production
TLS still need qualification.

Both nonstreaming responses and SSE are supported, but SSE is **buffered**:
the worker completes the entire inference before the hub emits the response.
It is not token-by-token inference streaming. While a streaming request (`stream: true`)
is queued behind busy workers or waiting on inference, the hub starts the SSE response
immediately (with `X-Accel-Buffering: no`) and emits standard SSE comment keepalives
(`: lm-status {"state": "queued"|"running", "position": N, "queued": M, "waited_s": ...}`)
on enqueue, whenever queue position changes, and every 15 seconds so reverse proxies and
OpenAI clients do not time out waiting for headers. Non-streaming clients can opt into
asynchronous queueing by sending `Prefer: respond-async`, which returns HTTP `202 Accepted`
with `Retry-After` and a caller- and tenant-bound `poll_url`
(`/api/llm/openai/<tenant>/v1/requests/<request_id>`, also accepted by LLM-scoped bearer
tokens); polling returns `202` with live queue/running progress until the final OpenAI
completion (`200`) or error is stored. Callers can also send `X-LM-Queue-Wait: <seconds>`
(clamped to `0..llm_queue_wait_s`; `0` for fail-fast) to shorten their wait and receive
an immediate `503` with `Retry-After` and queue depth when all workers are busy. On the
Hub WebSocket path (`LLM_COMPLETE`), setting `notify_progress: true` opts into signed
`HUB_PROGRESS` queue/running updates carrying `correlation_id`, `request_id`, `state`,
and `waited_s`. Queued updates include `queue_scope: "tenant"` and the tenant's pending count, but no eligible-worker rank. Running updates may include `worker_state: "executing"`, an actual selected `model`, and an operator-set safe `worker_name` only when the matching worker reports its active job; this does not prove model inference. Workers refresh this proof every 20 seconds; older workers leave it unknown.
`RequestJournal` `operation="status"` replies expose the same live fields as `queue_state`, include `worker_age_s` or `queue_age_s` for cached observations, and expire observations after 90 seconds; terminal results do not carry live progress. A requested
usage record is sent only when the worker reports token counts. Update both hub and worker
before use; existing prompt-only calls remain compatible with older workers.
A dropped `message.thinking` reasoning trace of up to 2 MiB is accepted on `/api/chat`
alongside a 256 KiB reply, and malformed unclosed leading `<think>` content is rejected.

On the hub–worker wire, `LLM_WORKER_STATUS` advertises `supports_chat_v1`.
Only a worker that reports it receives `LLM_CHAT` with `model`, `digest`,
profile `options`, and the bounded `chat` messages and tools. It returns a
`SUCCESS` message and optional token counters, or an `ERROR` code without
runtime output. An eligible old worker is reported as `unsupported_chat`;
an unsupported command from a purportedly capable worker also requests an
update. `LLM_CHAT` uses the live request/reply path and full payload
redaction, not the durable mailbox.
Chat capability is currently limited to the pinned Ollama 0.40.21 release;
an operator-pinned replacement continues to serve prompt completions but cannot
serve chat until its no-truncation and tool behavior is qualified and the
capability pin is updated.

## AppBuilder and cloud routing

Opt advisory PR summaries in by listing exact `owner/repo` names in AB's
`pr_review_lm_summary_repos` setting. In hub `POST /setup/config`, map each
repository under `llm_ab_pr_repos` to its `tenant` and pinned AB SAN
(`certificate`). The `pr_summary` task uses the built-in default map unless `llm_task_models` overrides it.
This does not change validation, final review, builds, or log triage. An
unavailable hub summary is omitted rather than sent through AB's own providers.

Other AB work uses the `LLM_COMPLETE` hub request (same AppBuilder client
certificate). In the WebUI, LLM → Dashboard → **AppBuilder work** edits this rule
(tenant and ticked tasks; tenant groups are not offered). The API equivalent is setting `llm_ab_work` in `POST /api/llm/admin/settings` to
`{tenant, tasks}`: the tenant may be the shared tenant (AppBuilder is shared; it then uses the shared workers), and `tasks` is the allowlist of task names AB may run
(for example `scout`, `review`, `review_deep`, `coding`). With no rule saved, AppBuilder uses the shared workers for `scout`, `summary`, `pr_summary`, `coding`, `reasoning`, `review`, `review_deep` and `orchestrator`; saving a rule (even with no tasks) replaces that default. The tenant comes only from this
setting, never from the request. The caller is the AppBuilder certificate marked in the LE module (`ab_cert_identities`); an optional `certificate` in the rule narrows it to one SAN. A task outside the list, or a different
certificate, returns `not_configured`; up to 16 AppBuilder jobs run on the pool at once over AppBuilder's single connection (more get `no_capacity`); a busy pool returns `no_capacity`, and
AB retries it (or, with `lm_pool_only` off in AB, uses its own providers for eligible non-review tasks).
Enabled reviews run zero-cost filter passes ahead of the cloud frontier
reviewer: when AB's `openrouter_free_first` setting is on (default),
available OpenRouter `:free` models (Nemotron priority) run first and fall
back to the configured `review` (Qwen) and `review_deep` (DeepSeek) pool
filters when OpenRouter `:free` seats are exhausted or cooling down (with
`openrouter_free_first` off, reviews go straight to the pool filters). AB's
cloud frontier reviewer's verdict alone passes a ladder panel.
Findings go back to the coder and through the same
ladder until they are fixed or rounds stop making progress.

AB's `LM_REPO_TOOLS` setting (on by default) enables bounded source reads for local fixes/reviews and guarded edits for local feature builds, through JSON `LLM_COMPLETE` turns (`format=json`). Inference stays on the configured pool; AB executes only the offered repository tools, never a shell or worker-side code. The host still runs the existing tests and reviews. Feature proposals save their exact base, binary patch including new files, conversation, total iteration counters, classification and guard stage in processed-issue JSON (8 MiB per checkpoint, never truncated). Busy capacity pauses as `awaiting_local`; a fresh private checkout restores the proposal without regenerating completed stages. Changed request identity refuses a stale checkpoint. Turning the setting off restores prompt-only fixes/reviews and existing nonlocal feature builders.

Scoped AB fix/review/build calls optionally send `request_id` on the existing authenticated `LLM_COMPLETE` request. IDs are registered durably in AB before dispatch. The hub saves running and terminal JSON receipts under its state directory; duplicate live requests join the same task and a caller disconnect does not cancel inference. `operation: "status"` with the same ID and task queries only, without inference. Existing certificate, tenant and task checks protect both dispatch and receipt access. AB caches recovered terminal results and queues known running work. A hub restart without a live task, or a missing, expired or corrupt receipt, remains unknown: it never authorizes replay. Receipts expire after 48 hours and expired IDs cannot execute again. This does not provide worker-side reconciliation; an old hub can finish a new request but cannot reconcile a lost one. Existing untracked human holds stay held. Retry refuses known running work; an unknown request requires independent confirmation that it stopped before an explicit acknowledgement discards only that operation's receipt. Labels are not automatically cleared.
AB retains returned results until the owner consumes them: feature checkpoints durably include request acknowledgements with their patch and conversation; parsed issue/PR responses remain protected by the existing unfinished-host markers. A repeated observation of one receipt does not count as another coding failure.
Corrupt receipts never admit new work, including empty JSON objects. A returned non-object inference envelope is a cached terminal `invalid_response`, not restart uncertainty. AB distinguishes unavailable status lookups from confirmed running or unknown outcomes; unavailable and running work deliberately share its `awaiting_local` queue while keeping their distinct reasons and receipts.
Malformed or excessively future-dated request IDs return `invalid_request`; valid expired IDs remain `request_expired` with unknown outcome.
When the 5,000-receipt journal is full, a new submission returns `no_capacity` with reason `request_journal_full`: no receipt is admitted and no inference starts, so AB can use its existing local-capacity retry queue. Existing receipts remain queryable; a status lookup for a missing ID still reports unknown and never starts inference.

Cloud coding is allowed only after two completed local failures without improvement, using AB's existing `fix_frontier_last_attempt` switch for saved-setting compatibility (now labelled **Cloud model when local coding stalls**). Advancing a validation gate or reducing the reported failing-test count resets stagnation. Busy capacity, missing hubs, uncertain dispatches and host/storage failures do not count. This applies to issue fixes, PR fix loops and feature correction loops; local reviews remain filters and the final frontier approval threshold is unchanged. Servers and models still come from the existing pool configuration, not hardcoded hosts. See AB's `docs/ab.md` for tool limits and recovery controls.

To replay old AB work against the local models from an operator session, POST
`{tenant, task, prompt, format}` to the loopback `POST /admin/ops/llm-complete`
(same token as the other `/admin/ops` levers). It runs `llm_pool.complete` for
that non-shared tenant and returns the pool's answer, so a past review or triage
prompt can be compared against what the cloud reviewers said. AB's
`scripts/lm_replay.py` wraps this.

Optional cloud overflow is limited to explicitly opted-in **public** repositories
(`allow_public_cloud: true` on the hub repo mapping, plus confirmed public GitHub
visibility from AB). Enable only for repositories cleared for that provider.
Cloud runs only after local no-capacity, never for a private repository or after
an ambiguous inference failure. `llm_cloud_profiles` accepts ordered records
with `task: "pr_summary"`, `tenant`, `model`, `url` (public HTTPS
`/chat/completions` endpoint), and `vault_credential: {bucket, name}` from that
tenant's Vault bucket. Select `max_tokens` (default) or `max_completion_tokens`
according to the endpoint and model. LM sends one capped request, never
resubmitting to negotiate this field. Cloud profiles do not expose or store inline keys.
The hub does not re-check repository visibility itself; it relies on the AB
client bound to that certificate, so enable `allow_public_cloud` only on
certificate mappings held by an AB you trust to report it.

## Qualification and fleet telemetry

Global admins can use **LLM** to inspect worker readiness, active jobs, and the latest 200 finished attempts. The dashboard JSON is available at `GET /api/llm/admin/dashboard`; it contains no prompts, generated text, credentials, or provider URLs. History resets on hub restart; export it to a downstream system for longer-term analysis.

Global admins can clear finished rows with **Clear finished jobs** on the Jobs table, or `POST /api/llm/admin/jobs/clear` (no body; returns `{"status": "cleared", "removed": n}`). The route is admin-only. It removes only finished attempts: running qualification and active jobs are left alone. The per-model metrics are kept separately, so clearing rows does not reset them (both reset when the hub restarts). Finished rows also expire on their own seven days after they finished; the metrics are not affected.

The **LLM** dashboard is deliberately simple. The **Workers** section is a table with one row per worker: name (with a "Qualification only" note), tenant name (`Shared` for the shared tenant), status badge, hardware, a chip per model, and issue codes. Ready, Busy, Provisioning (with the model being provisioned, when the hub reports it), Offline, Needs attention, Pending approval or Draining. Hover the badge to see the worker's CPU, RAM, models and any issue codes. The Models cell of each worker lists every catalog model with an explicit state taken from the worker and hub, not from job history, so clearing finished jobs never changes it: green is serving, blue is being prepared or activated, red failed (hover for the code, for example `fixture_mismatch`; the hub keeps it in memory until the next successful attempt), grey is not loaded, or too small for this worker. The dashboard API returns this as `catalog` on each worker. A failed fixture line in Jobs also shows the model's `done_reason` and token count. The **Jobs** table shows a Kind column (bootstrap, activation, qualification, inference) only while the list mixes kinds. It has **Refresh** and **Clear finished jobs**; its states are Queued, Running, Passed, Failed and No capacity. The **Metrics** table keeps the per-model counts and mean elapsed time for performance evaluation. The dashboard has no settings or qualification controls: model routing, AppBuilder repository bindings, qualification candidates and cloud overflow profiles are managed through the hub settings API (`/api/llm/admin/settings`), which is unchanged. The worker restarts its serving daemon after three failed idle API health probes, at most once in five minutes; it does not interrupt an active inference or qualification.

Workers report CPU mode, CPU model when available, CPU architecture, logical vCPUs and total guest RAM in bytes, even before Ollama is ready. These are VM totals, not free memory or service cgroup limits. An `llm_task_models` entry can set `min_vcpus` and `min_ram_bytes` from qualification results: the hub skips narrower or unreported capacity for that entry, then tries the next ordered artifact without bypassing tenant boundaries. Entries without minima retain older-worker compatibility. An entry can also set `temperature` (0–2), `top_p` (0–1), integer `top_k` (0–256), `repeat_penalty` (>0–2), integer `num_ctx` (1–131072), and integer `num_predict` (1–16384, the longest reply in tokens; the worker caps a reply at 1024 when it is blank, and a longer reply is rejected as `truncated_response`) in the `llm_task_models` settings; leave them blank for Ollama's defaults. The built-in defaults set `num_predict` to 8192 for `coding`, 4096 for `scout`, `review`, `review_deep` and `reasoning`, and 2048 for `summary` and `docs`; a worker must be updated to advertise `num_predict` before it receives these profiles. The hub sends them only with that artifact, and the worker rejects any other option or out-of-range value. Workers advertise supported options; a worker that omits this field retains compatibility with the earlier `temperature` and `top_p` profile options, but cannot receive the newer options until it advertises them. Still older workers may ignore those earlier options, so update workers before relying on exact sampling. Workers never choose sampling from a model's name; the CLI trials capped Gemma drafts at temperature 0.7 and top-p 0.8, so set those values on a Gemma entry. A 65,536-token context can require substantial CPU VM memory and must be tested on that VM.

Workers report lifecycle status every 30 seconds. Start failures distinguish a
missing service unit (`runtime_unit_missing`), missing Ollama binary
(`runtime_binary_missing`), and other start failures (`runtime_start_failed`).
A unit or binary that exists but is unusable (for example a directory in place
of the unit, or a binary without execute permission) is `runtime_start_failed`,
not missing: unit staging never overwrites an existing entry, so inspect it on
the worker. The bundle installer never replaces an existing `/opt/lm-llm`, so
for `runtime_binary_missing` on a partial runtime, remove that directory before
reinstalling. An invalid or masked service-unit symlink is reported as
`runtime_unit_symlink`; inspect its target before changing it. If unit staging
or `systemctl daemon-reload` fails during role load, the agent retries once a
minute while the LLM role remains loaded, without requiring another hub
command. That retry only repairs the units; it never starts Ollama. The hub
requests runtime starts only on approved workers bound to a tenant; explicit
candidate activation may also start the serving runtime. The hub retries
transient runtime-start failures every two minutes, which covers a
worker whose units were just repaired. Missing binaries and masked or broken
unit links remain visible for operator repair.
The agent logs the first repair failure, and any change in its error, as a
warning; identical repeats are logged at debug level. The worker's runtime
start and restart results (logger `LLMSpoke`) appear in the hub's agent logs
under the LLM sub-spoke (`<agent>-llm`), not the base agent.
Stopped workers keep the `runtime_not_started` status code for compatibility
with older hubs and include the current, re-evaluated cause in `detail_code`:
`runtime_unit_missing`, `runtime_unit_symlink`, `runtime_binary_missing` or
`runtime_start_failed`. The hub ignores any other `detail_code`, so no other
code can end the start retry.
The hub logs issue transitions and recovery once per change, and the admin
dashboard exposes the same stable codes without retaining raw systemd output.
Hub log lines name the worker by its display name with its key in parentheses
(the key alone if it has no display name). A start reply with a stable code is
logged as `runtime start rejected: <code>`. A timeout, an updating spoke, a
busy worker or an unrecognised reply is logged as
`runtime start outcome unknown` instead, because it says nothing about the
runtime; the next status report decides any retry.

The routing settings validate their field constraints against the hub settings
schema. Model choices must come from reporting workers, and repository bindings
accept only non-Shared tenants.

For a first Shared worker, **Prepare and test** selects an owner-approved public
CPU candidate and downloads the pinned x86_64 Ollama 0.40.21 release and model
on the worker, not through the hub. The worker needs access to GitHub's release
assets and the Ollama registry, plus disk space for the 1.68 GB runtime archive,
model download, and a second model copy during activation. On a Debian-family
worker missing `zstd`, preparation installs it through apt before downloading
the runtime; the package manager and configured repositories must be usable.
Other architectures,
changed model tags, or a symlinked or unmanaged existing runtime fail instead
of being silently substituted; a provisioner-managed runtime of a different
release is superseded aside (kept for rollback) and the pinned release is
staged in its place. The dashboard shows runtime, pull and fixture phases, not
byte-level download progress. An interrupted preparation is retried after an
authorized hub reconnect. It runs two synthetic fixtures with thinking disabled;
passing them is **not certification**. After inspecting the result, use
**Activate** to publish that exact artifact. If the pinned runtime release
differs from the installed serving tree, activation first stops the serving
service, supersedes the older managed tree aside for rollback, and publishes
the new release before verifying readiness. An operator-managed catalog or
role catalog override blocks automatic activation. Activation does not configure
or enable a task profile. Once the serving catalog confirms the model, the worker
removes that model's copy from the candidate store to avoid doubling disk use
(blobs shared with another candidate model are kept); to activate it again,
run **Prepare and test** to pull it again.

### Automatic provisioning

Every approved LLM worker of any tenant automatically gets all four pinned
catalog models (Gemma 4 12B, Qwen 3.8 27B, Qwen 3.6 coding, DeepSeek R1 70B),
with no clicks and no Shared test worker. Once a minute the hub checks each
approved, connected worker that has a fresh inventory report and a fresh
hardware report (a worker with no hardware report yet is skipped). Models the
worker does not already serve (same name and digest) are prepared and then
activated **one at a time, smallest first**; at most two workers pull at once
hub-wide. The hub never re-pulls a model the worker already serves. A worker whose runtime is merely restarting (`runtime_not_started`, for example after an update) is not re-provisioned: the hub restarts the runtime and provisions only what is still missing once the worker reports its models. A model that fails its fixtures (`fixture_mismatch`) is not retried for six hours, and that window is saved on the hub (`llm_provision_unfit`), so a hub restart does not rerun the bootstrap. A failure is not always permanent (a slow CPU worker can miss the token cap once and pass later), so an operator can lift the window with `POST /admin/ops/llm-retry` (loopback, admin token; body `{"target": "<llm spoke id>"}`, or empty for every worker); the next provisioning pass retries the missing models. `GET /admin/ops/llm-jobs` lists recent inference jobs with the worker that ran each, without prompts.

- **RAM minimums.** A model is skipped when the worker reports less RAM than
  its minimum (conservative weights plus 64k KV cache estimates): 16 GiB
  Gemma, 32 GiB Qwen 3.8, 40 GiB Qwen 3.6, 64 GiB DeepSeek. The dashboard
  shows "Too small for <model>".
- **Backoff.** A failed step stops that worker's pass and delays a retry of
  that model by 15 minutes, doubling per failure up to 6 hours; success resets
  it. The worker shows **Needs attention** with the failure code and model.
- **Status.** While a model is prepared or activated the worker shows
  **Provisioning** and routing treats it as busy.
- **Cleanup.** After activation passes, the saved preparation row
  (`llm_worker_preparations`) is removed so a reconnect cannot re-pull a model
  whose candidate copy the agent has pruned. To re-activate a model, pull it
  again (Prepare, then Activate, or remove it from the worker and let the
  provisioner pull it).
- **Knob.** The global config `llm_auto_provision` (default `true`); set it to
  `false` to stop automatic provisioning. It is saved through
  `POST /api/llm/admin/settings` (a boolean) and returned by `GET` of the same
  route; the simplified dashboard has no field for it. The manual routes keep
  working.
- **Tenant scope.** Only the hub's own reconciler and reconnect replay manage
  every approved LLM worker. The admin Prepare/Activate routes still reach
  Shared-tenant workers only, so a superadmin cannot remote-control a tenant's
  spoke.
- Workers listed in `llm_qualification_candidates` also serve inference now.
  Tenant scoping is unchanged: a tenant's own pool beats the Shared one.

The public candidates use a 65,536-token context. Gemma 4 12B uses temperature
0.7, top-p 0.8 and top-k 64; Qwen 3.6 coding uses 0.6, 0.95, 20 and repeat
penalty 1; Qwen 3.8 scouting uses 1, 0.95, 20 and repeat penalty 1; DeepSeek R1 70B
(`deepseek-r1:70b`, a ~42 GB download) uses 0.6 and 0.95 only. The Gemma
values include the tested proxy overrides; Qwen values are observed alias
defaults, not verified per-request overrides. These public artifacts are
candidates, not necessarily the same weights or format tested on the Macs.
Selecting an exact candidate artifact in a task profile prefills these options;
they can be changed, and blank fields use Ollama defaults. Benchmark correctness and timing on the
target worker before routing real work. The previous shadow review backtest
did not establish local models as replacements for AB's cloud voting panels.

`POST /api/llm/admin/qualify` accepts `{"candidate":"trial"}` and returns 202 when scheduled. Set the hub's `llm_qualification_candidates.trial` to `{"worker":"<Shared LLM registration ID>","label":"CPU trial"}`; that worker is excluded from tenant inference. On the dedicated VM, stage the vetted candidate at `/opt/lm-llm-candidate/bin/ollama`, or on a fresh install pass `--llm-candidate-bundle /path/to/candidate.tar --llm-candidate-bundle-sha256 <trusted-sha256>`. That archive holds only `bin/ollama` and `lib/` as regular files; the installer verifies it like the serving bundle, rejects a bundled model store, and never replaces an existing candidate (remove the old one by hand first). The installer supplies a disabled candidate unit; the role starts it for the job on loopback port 11439 and stops it afterward. It uses `/var/lib/lm-llm-candidate/models`, not the baseline store on port 11438. Set the root-managed `/etc/lm/llm-qualification.json` to `{"trial":{"model":"<public tag>","digest":"<64 hex>","version":"<x.y.z>","baseline":{"model":"<installed tag>","digest":"<64 hex>","version":"<x.y.z>"}}}`. Only the candidate service pulls a model, and only when the pinned digest is not already in its store (a retry or hub restart skips the pull and starts at the fixtures phase). A failed fixture also logs the head and tail of the model's reply, its `done_reason` and token count to the worker log (`/var/log/lm/lm-agent.log`); the fixture prompts are synthetic, so no job data is involved. Both runtimes run fixed CPU JSON and indentation fixtures with the same options; inspect correctness and timing separately. The hub waits up to 15,000 seconds, including up to two hours for a pull and up to an hour per tuned fixture. A qualification test does not automatically activate an artifact or upgrade Ollama. Check open release regressions before staging the candidate.

On the first Shared test worker, where no baseline exists, the root-managed manifest can instead use `"bootstrap": true` and an `"options"` object containing `num_ctx` and any other intended sampling settings; omit `baseline`. The candidate alone runs the two fixtures with those options, CPU-only and thinking disabled. `bootstrap_smoke_passed` means only those fixtures passed, not that the model is certified or usable for real work. For this operator-managed qualification path the candidate runtime and manifest must be staged by an operator; a passing smoke test does not publish the model. Activation re-verifies the pulled manifest: it must hash to the pinned digest, or be the rewritten manifest newer Ollama clients store, which is accepted only when it references the pinned registry manifest (present in the store and hashing to the pin) and carries exactly that manifest's config and layers. Task checks use the eligible tenant pool, not necessarily a particular worker.
