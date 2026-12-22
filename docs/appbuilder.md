---
summary: "Autonomous bot, and an optional hub agent (not a spoke). Repo: ab. See architecture-topology.md."
keywords: [appbuilder, dashboard, get_bug_report, hub_agent, hub_request, hub_ws_url, le, lm, monitored_labels, recovery]
---

# ab — Autonomous GitHub Issue Fixer

Autonomous bot, and an optional hub **agent** (not a spoke). Repo: `ab`. See [architecture-topology.md](architecture-topology.md).

## Role & module_type

A standalone autonomous bot that polls GitHub repos for issues labeled `automated-fix`, generates code fixes via local/cloud LLMs, verifies (internal tests or external QA), iterates up to 3×, pushes to a branch (PR) or directly to main (trusted repos), and notifies an external infra API. It is **not a spoke** — it is a standalone FastAPI app (dashboard :8000) that **optionally connects to the LM hub as a WebSocket agent** (`module_type = "agent"`) via `hub_agent.py`, so the hub can broadcast `SET_LOG_LEVEL` to it and it can call the hub (signed `HUB_REQUEST`) for aggregated logs and to trigger spoke self-updates.

## What it does

Repository-scoped code-submission keys let a caller send a Git diff or commit patch to AB without a GitHub account. With automatic publication enabled, AB opens a `dev` PR; its existing PR review and opt-in auto-merge settings determine whether it merges. AB's CI check blocks known failures but permits pending or unknown checks unless GitHub branch protection requires them. See AB's `docs/ab.md` for the request fields and configuration.

Treat these keys as GitHub write access: submitted workflows or tests can run with repository permissions and access configured secrets. AB does not execute submitted code on its own host before publication.

Advisory PR summaries can opt into [hub-owned LLM routing](llm.md) per repository
without changing AppBuilder's model picker or final review policy.

AppBuilder is two things wearing one hat: (1) an autonomous bot that watches your GitHub
repos for issues labeled `automated-fix`, generates a code fix with an LLM, verifies it,
and opens a PR (or pushes directly on a trusted repo); and (2) the LLM engine behind the
in-app **"Ask AI"** help button in the Lab Manager WebUI — when a user asks a question
there, the hub relays it to AppBuilder's LLM layer and streams back an answer grounded in
the docs. It has its own dashboard at `http://<ab-host>:8000` (issue queue, config,
logs, LLM provider setup) and, separately, an optional connection to the LM hub as an
**agent** (not a spoke) so the hub can reach it for logs, debug toggling, and the Ask AI
relay.

## Entrypoints

- **Main:** `python3 main.py` (FastAPI app, poller, LLM orchestration, git workflow), systemd `ab.service`, `User=root`, `Restart=always`. Installer `install.sh` (clones to `/opt/ab`, apt + Node.js 20 + `@anthropic-ai/claude-code` CLI, `ab.service` + `ab-watchdog.service`, config to `/etc/ab/config.json`). Alternates: `setup.sh` (local), `install_github.sh` (legacy spoke-style installer), `update.sh` (hourly self-update).
- **Watchdog:** `python3 watchdog.py`, systemd `ab-watchdog.service` — polls `http://localhost:8000/api/health` every 5s and rolls back a failed auto-update.

## Ports

FastAPI dashboard on **8000** (HTTP). No WS listener — it is a WS **client** to the hub (when `HUB_WS_URL` configured); `hub_agent.py` connects with `max_size=16 MiB` to accept large `GET_LOGS` responses.

## Environment variables

- `.env`: `GITHUB_TOKEN`, `LOCAL_OLLAMA_MODEL`, `CLOUD_OLLAMA_MODEL`, `LOCAL_OLLAMA_URL`, `CLOUD_OLLAMA_URL`, `POLL_INTERVAL_SECONDS`, `UPDATE_API_URL`, `LOG_FILE_PATH` (`/var/log/ab.log`).
- `config.json`: `monitored_repos`, `trusted_repos`, `default_branch`, `self_diagnosis_repo`, `enabled_models`, `direct_push_enabled`, `dev_branch`, `repo_tests`, `GITHUB_TOKEN`, `monitored_labels` (default `["automated-fix"]`), `HUB_WS_URL`, `HUB_AGENT_ID` (default `ab`), `HUB_AGENT_SECRET`, `HUB_SECRET`, `refresh_status_seconds`, `refresh_logs_seconds`, `bug_report_enabled`, `bug_report_repo`, `TRIAGE_STRICTNESS`, `heartbeat_exclude`. LLM provider slots: `LLM_PROVIDER_N`, `LLM_API_KEY_N`, `LLM_MODEL_N`, `LLM_BASE_URL_N`, `LLM_RPM_N` (1-based; vault-based `llm_credentials`/`llm_entries`/`llm_slots` supported). Providers: openai, anthropic, google, groq, ollama (local+cloud), lmstudio, claude_cli.

## Install flags

`install.sh`: none (curl|bash; stdin to `/dev/null`). `install_github.sh`: `--spoke-url`, `--id`, `--secret`, `--hub-secret`, `--clone-only` (legacy).

## Key commands / handlers

- **Inbound from hub** (`hub_agent.py::_handle_message`): `APPROVAL_REQUIRED`, `APPROVED`, `SPOKE_UPDATE_SESSION_KEY` (provisions session secret), `SPOKE_SET_HUB_SECRET`, `HUB_RESPONSE` (correlated reply to a `HUB_REQUEST`), `DENIED`, `get_version`/`GET_VERSION` (signed `COMMAND_RESULT` with `data.version`), `SET_LOG_LEVEL`/`SPOKE_SET_LOG_LEVEL` (WebUI "Enable Debug" broadcast). `SIM_SESSION_PING`/`START`/`REPLY`/`POLL`/`CANCEL`/`SUBMIT` drive the interactive Simulation Build Assistant (`sim_session.py`, see "How it works"). `REQ_SESSION_PING`/`START`/`REPLY`/`POLL`/`CANCEL`/`SUBMIT`/`FILED` drive the guided Bug/Feature Request Assistant (`request_session.py`).
- **Outbound to hub** (`client.request_sync` over the reverse `HUB_REQUEST` channel): `GET_LOGS` (aggregated spoke logs, 20s timeout), `GET_ERROR_LOGS`, `GET_SPOKE_STATUS` (approved roster + per-spoke recovery state), `TRIGGER_ALL_UPDATES` (kick all spoke self-updates, 60s timeout), and the "File a Bug" handoff — `GET_BUG_REPORTS` (list metadata), `GET_BUG_REPORT` (pull full artifacts for AI-fix context), `MARK_BUG_FILED` (stop a report re-filing), `MARK_BUG_FIXED` (the GitHub issue was closed). These replace the old static-token HTTP calls (`LM_ADMIN_TOKEN`/`X-Admin-Token`) the hub never honored. The whole channel is **cert-bound**, not `spoke_id`-bound — see "AppBuilder mTLS cert + LE tag flow" below; any approved spoke that is not presenting the pinned AppBuilder client cert is denied before dispatch.
- **FastAPI routes (own dashboard):** `/api/health`, settings, status/logs endpoints, `hub_agent_status`/`hub_agent_reregister`, scan/poll/fix/verify/iterate/deploy/sync workflow. The hub agent singleton starts at app startup via `_start_hub_agent()` → `hub_agent.start_agent_from_config(...)`.

## Key files

`main.py` (FastAPI app — poller, LLM orchestration, git workflow, triage), `hub_agent.py` (self-contained `HubAgentClient` + `MessageSigner` reimplementing lm-core's HMAC-SHA256 scheme; daemon-thread asyncio loop), `dedup.py` (pure stdlib duplicate-issue detection, `test_dedup.py`), `watchdog.py` (health-gate + auto-update rollback), `install.sh`/`setup.sh`/`update.sh`/`install_github.sh`, `templates/index.html`, `config.json.example`, `.env.example`, `requirements.txt`, `Dockerfile`, `VERSION`, `.github/workflows/version-bump.yml`.

## Notable behaviors & gotchas

- **Stop / Resume survives restart:** AB saves the state before changing it. An unreadable config or invalid saved flag starts paused; a failed save leaves the state unchanged. Stop does not cancel an active scan or disable independently configured batch and promotion schedulers.
- **Human review override:** Settings → PR Review & Verification can enable this
  opt-in action. It shows the recorded review (which may be truncated), asks
  for confirmation and a reason, and records the request on the PR and the
  reviewed identity locally. Merge remains separate and GitHub checks apply.
- **Hub agent, not spoke** — registered in `active_connections` as `module_type="agent"`; does not register a spoke module or handle `CS_*`/`PXMX_*`/`LE_*` commands.
- **Reimplements lm-core signing** — `hub_agent.py::MessageSigner` mirrors `lm/core/src/security/signer.py` (HMAC-SHA256 canonical JSON) so it can talk to the hub without depending on lm-core.
- **Watchdog rollback** — polls `/api/health` every 5s; rolls back via `update_state.json`/`update_pending` in `/etc/ab/` only on a failed auto-update.
- **`SET_LOG_LEVEL`** — ab is in the hub's broadcast set, so the WebUI "Enable Debug" flips its log level too.
- **Feature requests require admin approval — INVARIANT.** Feature reports filed from the footer modal never reach AppBuilder until an admin approves them on the `/setup/bug-reports` view (`POST /setup/bug-reports/{rid}/approve`). The hub enforces this at **two** points: (1) `GET_BUG_REPORTS` annotates each gated feature with `gated_pending_approval=true` (annotated, not hard-filtered, so the Diagnostics card can still show an "awaiting approval" count), and (2) `GET_BUG_REPORT` denies the full-artifact fetch for a gated feature (`{"gated_pending_approval": true}`). Bugs are never gated; an already-`approved`/`filed`/`fixed` feature is not gated. Don't remove either gate — a single hard-filter would hide the "waiting on approval" count from AppBuilder, and a missing deny would let AppBuilder file + work an unapproved feature. Status flow is `pending` → `approved` → `filed` → `fixed`. The Simulation Build Assistant's **Submit to AppBuilder** (which files feature issues directly) is therefore **Global Admin only** (`POST /api/sim-assistant/session/{id}/submit` → 403 otherwise) — the submitter is the approver. Other users get **File for approval**, which posts the spec + transcript to `/api/bug-report` and goes through the gate above.
- **`MARK_BUG_FIXED` cascades to sibling reports.** Because recurrence dedup folds several reports onto ONE GitHub issue (each reopens it / adds evidence), closing that issue only carries the single report id embedded in the issue body. `_mark_bug_fixed` (`hub_bug_store.py`), called by the `MARK_BUG_FIXED` HUB_REQUEST, therefore also marks every other report sharing the same `issue_url` `fixed`, logging a `[bug-report] MARK_BUG_FIXED cascaded to sibling …` line. Without the cascade, sibling recurrence reports would stick at `filed` forever even though the work is done.
- **Hub heartbeat at INFO — heartbeat-triage gate is INVARIANT.** The hub's `run_hub_heartbeat_loop` emits a greppable `[heartbeat] ok module=hub …` line every ~60s (`LM_HEARTBEAT_INTERVAL_S`, default 60) at **INFO, not DEBUG** — at the default INFO level a DEBUG line is filtered before it reaches `HubLogHandler`, never buffered into `self.logs`, never returned by `GET_LOGS`, and AppBuilder never observes the hub's own heartbeat. AppBuilder's `scan_heartbeats` is gated on TWO conditions, both of which must hold before any per-spoke triage runs: (1) the agent is approved and a signed `GET_SPOKE_STATUS` actually round-trips to the hub, and (2) the hub's own `[heartbeat]` line has been observed at least once since this AppBuilder process started. Suppressing until both hold is what prevents a false "hub unreachable — every spoke missing" reinstall flood after a reinstall or boot. A `HEARTBEAT_WARMUP_S` (300s) backstop since (re)approval lets a genuinely-broken hub-heartbeat loop be triaged — but hub-only, never the spokes, so a dead pipeline still can't flood. `heartbeat_triage_enabled` (default OFF) is the top-level Settings toggle for the whole triage path.
- **AppBuilder mTLS cert + LE tag flow (cert trust) — INVARIANT.** AppBuilder's identity is an LE-issued cert: **one cert serves both its WebUI/server leg and its mTLS client leg**. The hub's reverse `HUB_REQUEST` channel is **cert-bound, not `spoke_id`-bound** — `_hub_request_authorized` (`core/src/main.py`) authorizes a request only when the calling connection presented a client cert whose SAN matches the pinned `global_config['ab_cert_identities']` list; `spoke_id` is hostname-derived and spoofable (name a box `ab`), so it is NOT the gate. Fail-closed: no pinned cert, no client cert presented, or SAN mismatch → denied and logged. `ab` is in `CERT_CAPABLE_MODULES` (`core/src/cert_distribution.py`), so the LE module can target it; the LE Certificates page has a "★ AppBuilder identity" checkbox inside the cert's **Manage** modal (`POST /api/le/certs/{domain}/ab`) that adds/removes the domain in the pinned list, and stars `ab` targets so the cert is deployed to the ab agent. A persistent purple "★ AppBuilder identity" banner above the cert table shows which cert is pinned (and whether it's deployed to a `ab` target — flagging extras). The hub's client-cert verify path trusts the **system store** in addition to `LM_MTLS_CA` (`server_client_ca_file()` in `core/src/security/mtls.py` concatenates the Hub Local CA + retired CA + legacy `LM_MTLS_CA` + the system root bundle via `certifi`/OpenSSL paths) so an LE-issued, SAN-pinned AppBuilder cert verifies without having to live in the private mTLS CA — mirroring the client leg's `create_default_context` symmetry. The admin-only `GET /api/mtls/trust-diag` surfaces what the hub trusts, per-connection mTLS state (who is actually presenting a verified client cert vs. cert-less permissive fallback), and a live check of each pinned AppBuilder SAN against connected clients. See [le.md](le.md) for the one-cert-per-target cert-target model.

## How it works

- **Issue-fixing loop** (`poller_worker` → `run_scan_cycle` → `scan_repo_issues` in
  `main.py`, fix logic in `fix_engine.py`). On each poll cycle (default every
  `POLL_INTERVAL_SECONDS`, tighter during configured work hours) AppBuilder lists open
  issues in every repo under `monitored_repos` that carry one of `monitored_labels`
  (default `["automated-fix"]`; `"ANY"` matches all open issues, `"NONE"` disables
  scanning), skipping issues already resolved/failed or marked `ab-dismissed`.
  For each candidate issue, `fix_engine.process_single_issue` clones the repo, runs
  `analyze_issue`/`identify_files_to_fix`, asks the configured LLM to generate a fix
  (`apply_ai_fix`), verifies it (internal test run or an external QA service call via
  `_qa_service_verify`), and iterates up to a few rounds if verification fails. A
  built-in "skeptical reviewer" pass (`review_fix`) has to approve before deployment.
  Duplicate-issue detection (`dedup.py`) prevents the same underlying bug from spawning
  repeated fix issues.
- **Deployment decision.** A fix only gets pushed directly to the default branch when
  the repo is in `trusted_repos`, `direct_push_enabled` is on, AppBuilder owns the repo
  (or it's the self-diagnosis repo), and the reviewer approved. Otherwise AppBuilder opens
  a pull request instead and leaves it for a human to merge.
- **"Ask AI" / help assistant.** The hub owns the docs corpus and the tool-calling loop
  (`lm/core/src/routes/help_assistant.py`): it picks a few relevant `lm/docs/*.md` files
  by keyword match, builds a system prompt, and relays each model turn to AppBuilder over
  the hub connection as an `HELP_ASK` command (`hub_agent.py::_handle_message`).
  AppBuilder runs exactly one `call_llm` turn using whatever LLM provider is configured
  and returns `{content, tool_calls}`; the hub executes any tool calls (e.g.
  `get_spokes_status`, `search_devices`) itself and loops (up to 5 rounds) until the
  model gives a final answer with no more tool calls. `GET /api/help/available` reports
  `true` only when a AppBuilder agent connection is present in the hub's
  `active_connections` — that's what shows or hides the "Ask AI" button in the WebUI.
- **Simulation Build Assistant (interactive sessions).** Simulations → Assistant is
  an AppBuilder-run agent session; the hub only gates access and relays
  (`lm/core/src/routes/sim_assistant.py`, `/api/sim-assistant/session*` →
  `SIM_SESSION_*` → `ab/sim_session.py`). Each session is a **GitHub Copilot CLI**
  session (`copilot -p … --session-id/--resume`, JSONL output) that may only
  `view`/`grep`/`glob` inside a shared read-only workspace of shallow `dev`
  checkouts of the cs and lm repos plus AppBuilder's materialized skills. Its
  first-turn instructions tell it to read each repo's `AGENTS.md`, the
  `add-simulation` recipe and the real sim source, ask one question at a time,
  respect the configured `feature_boundaries`, and end every reply with a fenced
  `sim-spec` JSON block (name, behaviour, platforms, alert, config knobs,
  per-repo touch-points, open questions, `ready`, optional answer `choices`).
  Each turn runs on its own thread; the browser polls `SIM_SESSION_POLL` for
  events (tool activity such as "Viewing file: cs/clients/linux/dns_fail.sh",
  assistant messages, the spec). The page (`_csRenderAssistantSessions` in
  `WebUI/sim-views.js`, mirrored in cs `lm-spoke/static/sim-views.js`) shows
  the chat beside a compact spec panel: filled fields on one line each, long
  text clamped (click to expand), touch-points collapsible, and every empty
  field the request still needs named once on a "Still needed" line
  (optional fields such as Alert and Config knobs are left out). Sessions persist as JSON under
  `/etc/ab/sim_sessions/sessions/` (30-day TTL, 20 per user), are owner-scoped
  (user + tenant stamped by the hub), and a turn interrupted by a restart is
  marked so the user can resend. **Submit** is allowed only once the spec is
  ready with no open questions; AppBuilder then files one `enhancement` issue per
  touched repo carrying `<!-- report-type: feature -->`, the spec, that repo's
  touch-points, links to the sibling issues and the transcript. The normal
  `feature_drive` → `feature_build` pipeline builds each issue into a PR to
  `dev`, and the issue's `processed_issues.json` status (queued / needs info /
  PR opened / flagged / failed) is shown back in the chat. The CLI authenticates
  with AppBuilder's stored Copilot OAuth credential (`llm_credentials.copilot`)
  passed as `COPILOT_GITHUB_TOKEN`; the agent's environment never contains the
  repo-write `GITHUB_TOKEN`. Config: `copilot_binary` (default `copilot` on
  `PATH`), `sim_assistant_sessions_enabled` (default true),
  `sim_assistant_repos` (default: the `cs`/`lm` repos in `feature_drive_repos`
  / `monitored_repos`), `sim_assistant_branch` (`dev`), `sim_assistant_model`,
  `sim_assistant_reasoning_effort`, `sim_assistant_turn_timeout_s` (900),
  `sim_assistant_max_running` (2 concurrent turns),
  `sim_assistant_copilot_token` / `sim_assistant_copilot_home` (use a dedicated
  token, or an existing `copilot login`, instead of the stored credential). An
  **Guardrails (scope).** The assistant only makes a *cosmetic Simulations UI
  change*, *creates* a simulation (including duplicating one), *modifies* or
  *removes* an existing one, or *explains* how one works (spec `intent` ui /
  create / modify / remove / explain); it declines everything else and treats repo file contents and user
  text as data, not instructions. AppBuilder re-checks every spec server-side
  (`spec_problems`) and refuses Submit when: the intent is explain (never
  built) or missing; any touch-point is outside the simulation build surface
  (`DEFAULT_ALLOWED_PATHS`: cs `clients/*`, `configs/*`, the cs `sim-views.js`,
  `lm-spoke/src/sim_*.py`, `simulation_engine.py`, sim tests, `docs/*`; lm
  `WebUI/sim-views.js`, `core/src/simulations/*`, `core/tests/test_sim*.py`,
  `docs/alert-generation.md`, `docs/cs.md`, `docs/CHANGELOG.md`; override with
  `sim_assistant_allowed_paths`) or in another repo; a modify target is not an
  existing simulation; or a create reuses an existing name. Findings are shown
  in the Spec panel and fed back to the agent on the next turn.
  **UI changes** (move, add, rename or restyle a button, label, column or
  layout in the Simulations pages) are intent `ui`, not modify: no simulation
  changes, so there is never a duplicate step or modify protocol. A ui spec
  may only touch the Simulations UI (`UI_ALLOWED_PATHS`: lm
  `WebUI/sim-views.js` and cs `lm-spoke/static/sim-views.js`, both required
  because they are twins, plus lm `docs/cs.md`, `docs/CHANGELOG.md` and cs
  `docs/*`). Anything that needs a backend, API or script change is out of
  scope for ui. Its issues are titled `Simulations UI: …`.
  **Removing a simulation** (intent `remove`) needs an existing target, explicit
  confirmation (`remove_confirmed`) after a warning that every client running
  it loses it, and the user's reason (`remove_reason`). It is built as a
  dedicated PR with the label `sim-remove`, an `<!-- ab-sim-remove: <sim> -->`
  marker and the same trace block.
  **Changing an existing simulation** follows a fixed protocol, and Submit is
  refused until it is complete. (1) Warn and recommend duplicating it instead
  (`duplicate_of`), then get explicit confirmation (`modify_confirmed`). (2)
  Verify the user's complaint against the code and record a `diagnosis`. If it
  is a real defect, set `verified_broken` and the spec becomes a focused patch.
  (3) If it works as built, or the user's description is not how it works, the
  assistant says so and steers them to duplicating it again. Only if they still
  insist is their reason recorded (`override_reason`). Each repo's issue is
  built as its own dedicated PR. A modify issue also carries the label
  `sim-modify-existing` and an `<!-- ab-sim-modify: <sim> -->` marker. Every
  submitted issue opens with a trace block that `pr_template` quotes into the
  PR: the requesting and submitting LM users, auth type, client IP, time,
  session id, diagnosis and override reason. AppBuilder also appends the same
  record to `/etc/ab/sim_sessions/audit.jsonl` and logs a
  `[sim-assistant-audit]` line.
  AppBuilder without these commands (or without the CLI/credential) answers the
  hub's `SIM_SESSION_PING` with not-ready or not at all, and the WebUI keeps the
  older stateless `/api/sim-assistant/chat` assistant.
- **"File a Bug" / feature-request pipeline.** The LM footer's "🐞 Bug/Feature
  Request" button POSTs an explanation + console + HTML + screenshot to
  `/api/bug-report`; the hub stores the full artifacts under
  `<data_dir>/bugs/<id>/` and logs a short greppable `[bug-report] id=<id> …`
  marker line (`core/src/hub_bug_store.py`). AppBuilder scans the raw hub logs
  (via `GET_LOGS`), pulls each report's metadata with `GET_BUG_REPORTS`,
  fetches the full artifacts with `GET_BUG_REPORT` for AI-fix context, files a
  clean-body GitHub issue labeled `automated-fix`+`bug`, and marks it filed
  with `MARK_BUG_FILED`. A `type` field distinguishes `bug` (default; auto-fixable)
  from `feature` (filed as an `enhancement` issue; never auto-implemented).
  **Feature requests are gated on admin approval** — the hub annotates each
  unapproved feature `gated_pending_approval=true` in `GET_BUG_REPORTS` (so
  the AppBuilder Diagnostics "LM Feature Request Ingestion" card can count them
  as awaiting approval) but `GET_BUG_REPORT` denies the full fetch and
  `scan_bugs` skips filing. Only after an admin hits **Approve** on the
  admin-only `/setup/bug-reports` view (`POST /setup/bug-reports/{rid}/approve`)
  does the report become visible to AppBuilder. Status flows `pending` →
  `approved` → `filed` (issue opened) → `fixed` (AppBuilder closed the issue). A
  stored report can be deleted from the same view via `DELETE /setup/bug-reports/{rid}`
  (admin-only) — removes the hub's local copy only; the public GitHub issue
  AppBuilder may already have filed is NOT touched.
- **Bug/Feature Request Assistant (guided capture).** The footer "🐞 Bug/Feature
  Request" modal opens in a guided chat when AppBuilder offers it
  (`GET /api/request-assistant/available` → `REQ_SESSION_PING`); otherwise, or
  via **Use quick form**, the one-shot form above is used unchanged. It is the
  same session machinery as the Simulation Build Assistant
  (`ab/request_session.py`, a `RequestSessionManager` subclass of
  `SimSessionManager` with its own workspace, sessions and audit log under
  `/etc/ab/request_sessions/`; the hub relays `/api/request-assistant/session*`
  → `REQ_SESSION_*` in `lm/core/src/routes/request_assistant.py`). The read-only
  Copilot CLI agent (`view`/`grep`/`glob` only) reads the repos' docs and code,
  asks one question at a time with suggested answers, and keeps a fenced
  `request-spec` JSON block. **Scope:** it only captures and explains — it never
  writes code, patches or commands, and declines other topics. **Server-side
  gate:** File report is refused until the required fields are present —
  *bug:* module/page, steps to reproduce, expected vs actual, frequency, since
  when, environment, severity, evidence and the suspected area (repo-relative
  files, which must be in a configured repo with no `..`); *feature:* problem,
  who uses it, desired behaviour, acceptance criteria, affected
  screens/modules, out of scope and priority. On **File report** AppBuilder
  renders the explanation (title on the first line, then a **Request trace**
  block — requester and filer LM user, auth type, IP, time, session id — then
  the structured sections, the spec JSON and the transcript), and the hub
  stores it through the SAME store as `/api/bug-report` with the browser's
  console/HTML/screenshot, plus optional `title`, `request_spec` and
  `assistant_session` fields in `report.json` (older AppBuilders ignore them;
  newer ones use `title` for the GitHub issue title). The hub then sends
  `REQ_SESSION_FILED` with the report id. Everything downstream is unchanged:
  bugs are auto-fixed and features wait for Global Admin approval. Config:
  `request_assistant_sessions_enabled` (default true), `request_assistant_repos`
  (default: every repo in `feature_drive_repos`, `monitored_repos` and
  `bug_report_repo`), `request_assistant_dir`; the Copilot binary, credential,
  model, branch and timeout settings are shared with `sim_assistant_*`.
- **"What's New" popover surfaces committed features to everyone.** The WebUI
  top banner carries an info-icon (ⓘ) next to **Help** that opens a small
  "What's New" popover listing recently shipped features. It reads
  `GET /api/whats-new` — session-gated but NOT admin-only (unlike the
  `/setup/bug-reports` admin view) — which returns the bug-store reports with
  `type=="feature"` and `status=="fixed"` (i.e. AppBuilder built & closed the
  issue), newest-first by `fixed_at`, capped at 15, each `{id, summary,
  fixed_at, issue_url}`. A row links to its closed GitHub issue when
  `issue_url` is present; with no committed features yet it shows "No new
  features yet." Nothing writes to the store here — it is a read-only view of
  the same feature-request lifecycle above (`toggleWhatsNew`/`loadWhatsNew` in
  `WebUI/main.js`).
- **Runtime-error banner auto-files a bug.** The WebUI's error boundary
  (`WebUI/index.html`) shows a dismissible red "⚠ Runtime error" banner for any
  uncaught runtime JS error (distinct from the one-shot fatal page-load banner,
  which reloads once to cache-bust a stale deploy), and automatically calls
  `window.fileBugAuto(message, where)`. That POSTs a `high`-severity bug report
  to `/api/bug-report` with an `[Auto-filed from a runtime browser error — the
  user did not type this.]` preamble plus the active view, tenant, URL, and user
  agent; AppBuilder picks it up through the same `[bug-report]` pipeline. Dedup is
  per unique 200-char message signature per browser session (a `Set` in
  `main.js`) so a spammy handler doesn't open a GitHub issue on every throw; the
  banner's status span shows "Filing Bug with AppBuilder…" → "Bug filed (id …)".
- **Per-log-line "File bug" affordance.** Every log event row in the Logs view
  (`WebUI/main.js` — `_renderLogLineRow`, plus the Recovery tab's `recoveryRow`)
  carries an unobtrusive HPE-green **🐞 Bug** button, hidden until the row is
  hovered/focused so it doesn't clutter the dense log stream. Clicking it calls
  `fileBugFromLog(event, btn)`, which opens the SAME editable File-a-Bug modal
  (`fileBug(prefill)`) pre-filled with the raw log line, its level and
  source/module, and the active view/tenant/URL/user-agent — so the user can add
  detail and pick severity before submitting through the normal `/api/bug-report`
  pipeline. Unlike the runtime-error auto-file, the explanation is framed
  honestly as *user-initiated* ("Filing a bug from a specific log event"), NOT
  with `fileBugAuto`'s "the user did not type this" preamble. The button uses
  `event.stopPropagation()` so clicking it never toggles a grouped-log (×N) row's
  expand/collapse, and the raw line rides in `data-*` attributes so grouped
  expand/collapse, copy-logs, and the ×N badge are all preserved.
- **Connecting to the hub.** AppBuilder is a hub **agent**, never a spoke: it authenticates
  the same zero-touch/admin-approval + HMAC session-key flow every spoke uses, but
  registers as `module_type="agent"` and does not handle any `CS_*`/`PXMX_*`/`LE_*`
  commands. `hub_agent.py` reimplements the hub's HMAC-SHA256 canonical-JSON signing
  scheme itself (`MessageSigner`) so AppBuilder never has to import the `lm` core package —
  it can run standalone, on a host with no lm source tree at all. Once connected it also
  relays its own INFO+ logs and uncaught exceptions to the hub (so the tool that triages
  everyone else's crashes is not itself a blind spot), answers `GET_VERSION`, and honors
  `SET_LOG_LEVEL` broadcasts (the WebUI "Enable Debug" button flips AppBuilder's log level
  too).
- **Watchdog + rollback.** `ab-watchdog.service` (`watchdog.py`) polls
  `/api/health` every 5 seconds. When an auto-update is pending (`update_pending` file
  in `/etc/ab/`), it makes sure the running process is actually on the new commit
  (forcing a restart if not), then health-checks it for up to 60 seconds. A passing
  check promotes that commit to `last_known_good_commit`; a failing check `git reset
  --hard`s `/opt/ab` back to the last known-good commit and restarts the service —
  so a broken self-update can't strand AppBuilder down.

## How to use it

1. **Point AppBuilder at repos and labels.** Edit `/etc/ab/config.json` (or the
   dashboard's Settings page): set `monitored_repos` to the GitHub `owner/repo` strings
   you want watched, `monitored_labels` to the label(s) that mark an issue as
   fix-eligible (default `["automated-fix"]`), and `GITHUB_TOKEN` with access to those
   repos. Add a repo to `trusted_repos` and enable `direct_push_enabled` only once
   you're comfortable letting it push straight to the default branch on that repo.
2. **Configure at least one LLM provider.** From the dashboard's LLM setup page, add
   provider credentials (OpenAI, Anthropic, Google, Groq, Ollama local/cloud, LM
   Studio, or the `claude_cli` slot which needs no API key). AppBuilder won't attempt a
   fix if no provider is reachable — it logs a cooldown/skip message and retries on the
   next poll cycle instead of failing loudly.
3. **Connect it to the hub** (enables both the hub-relayed log/update tooling and the
   "Ask AI" assistant): set `HUB_WS_URL` (e.g. `wss://HUB_IP:443/ws/spoke`),
   `HUB_AGENT_ID` (defaults to `ab`), and optionally a pre-shared `HUB_AGENT_SECRET`
   / `HUB_SECRET` in `config.json`, then restart the `ab` service. With no secret it
   connects zero-touch and waits for approval in the hub's **Setup → Spoke Approvals**
   (AppBuilder shows up there like any other agent, even though it isn't a spoke).
4. **Verify "Ask AI" is live.** Once AppBuilder is connected and approved, the WebUI's
   help button should appear; `GET /api/help/available` on the hub should return
   `{"available": true}`.
5. **Pin a AppBuilder mTLS cert (enables the reverse `HUB_REQUEST` channel).** Until a
   cert is pinned the channel is fail-closed — AppBuilder connects and can be relayed
   `HELP_ASK` answers, but cannot pull hub logs or file bugs. From the LE Certificates
   page, issue a cert for a AppBuilder hostname (or pick an existing one), open **Manage**,
   tick **★ AppBuilder identity** (`POST /api/le/certs/{domain}/ab`), and add a
   `ab` target so the cert is deployed to the agent. The persistent purple
   "★ AppBuilder identity" banner confirms the pin. Verify with
   `GET /api/mtls/trust-diag` — the pinned cert's `pinned_cert_checks` should be `ok`
   once the agent reconnects presenting it.

## Troubleshooting / common questions

- **The "Ask AI" button is missing in the WebUI.** This means the hub's
  `/api/help/available` check found no connected AppBuilder agent. Check that the
  `ab` service is running, that `HUB_WS_URL` is set and reachable, and that the
  agent has been approved in **Setup → Spoke Approvals** (a pending/unapproved
  connection doesn't count as available).
- **Issues aren't getting fixed even though they're labeled correctly.** Check, in
  order: is the repo actually listed in `monitored_repos`? Does `GITHUB_TOKEN` have
  access to it (a 404 in the logs for that repo means no access, or the repo name is
  wrong)? Does the issue carry a label in `monitored_labels` (or is `monitored_labels`
  accidentally set to `["NONE"]`, which disables scanning entirely)? Is at least one LLM
  provider configured and out of cooldown (an "all providers in cooldown" log line means
  it will retry automatically on a later cycle, not that it gave up)? Does the issue
  already carry `ab-dismissed` (that label permanently skips it until removed)?
- **AppBuilder is offline / the hub can't reach it.** AppBuilder connects to the hub *as a
  client* — it's not a listener the hub dials into — so "offline" almost always means
  the `ab` systemd service isn't running, or `HUB_WS_URL` is wrong/unreachable
  from the AppBuilder host. Its own dashboard on port 8000 is independent of the hub
  connection, so the dashboard can be up while the hub connection is down; check
  `hub_agent_status` on the AppBuilder dashboard to see the connection state directly.
- **A self-update seems to have broken AppBuilder.** The watchdog (`ab-watchdog`
  service) should catch this automatically within about a minute and roll back to the
  last known-good commit — check `/var/log/ab_watchdog.log` for a rollback entry.
  If the watchdog service itself isn't running, that automatic recovery won't happen.

## Related pages

[architecture-topology.md](architecture-topology.md), [lm-hub.md](lm-hub.md), [generic-agent.md](generic-agent.md), [install-flags.md](install-flags.md), [le.md](le.md).