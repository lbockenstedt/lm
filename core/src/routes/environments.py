"""Developer Portal routes — tenant-scoped dev environments (/api/environments).

An ENVIRONMENT is one developer's slice of the portal: a git branch, the UI
preview served from it, and the test stream that validates it. The hub only
owns the REGISTRY (name, branch, tenant, status, timestamps) — the three
integrations below are STUBS with explicit status transitions and TODOs:

  * git-branch  — queued -> provisioning: create/refresh the branch in the
                  tenant's repo.            TODO: wire to the repo provider.
  * UI-preview  — provisioning -> preview:  build + serve the branch's UI.
                                             TODO: wire to the preview host.
  * test-stream — preview -> testing -> ready: run the branch's tests and
                  stream results.           TODO: wire to the test runner.

Auth: the whole namespace is gated by the ``developer`` right OR Global Admin
(api.py middleware + ``_guard``); CREATE and DELETE are Developer Only
(``access.has_developer_write``) — the tenant-admin tier does NOT auto-pass.
Every route is tenant-scoped: a non-admin only ever sees/mutates environments
of their effective tenant (``access.request_effective_tenant``); a Global
Admin sees all (and may act on any tenant's environment).
"""
# Postpone evaluation of type hints (allows "str | None" on older Pythons).
from __future__ import annotations

# Branch-name grammar + the created/updated timestamps.
import re
import time
# Server-issued ids.
import uuid as _uuid

# Shared Hub helpers: HTTP error type, request and logger.
from api import HTTPException, Request, logger
# Tenant scoping + the Developer rights (module access vs Developer Only write).
import access

# The states an environment moves through, and the transitions each allows.
# A new environment starts QUEUED; any state may fail; READY is terminal
# (TODO: allow ready -> provisioning once re-deploys replace re-creation).
STATUS_TRANSITIONS: dict[str, list[str]] = {
    "queued":       ["provisioning", "failed"],
    "provisioning": ["preview", "failed"],       # TODO: git-branch integration lands here
    "preview":      ["testing", "failed"],       # TODO: UI-preview integration lands here
    "testing":      ["ready", "failed"],         # TODO: test-stream integration lands here
    "ready":        [],
    "failed":       [],
}

# The stored fields of one environment record (anything else in a POST is
# ignored — the client never assigns ids, tenants or timestamps).
_NAME_MAX = 64
_BRANCH_MAX = 200
# A git-branch-shaped ref: starts alphanumeric, then alphanumerics + . _ / -.
# TODO(git-branch): tighten to the provider's full grammar (reject "..", "@{",
# leading/trailing "/" or ".", ".." sequences) when the integration lands.
_BRANCH_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-/]{0,199}")


def _envs(gc: dict) -> list:
    """The environment registry from ``global_config`` (a list, maybe absent)."""
    rows = gc.get("dev_environments")
    return rows if isinstance(rows, list) else []


def _public(row: dict) -> dict:
    """One stored record as the browser sees it (no server-internal fields)."""
    return {k: row.get(k) for k in ("id", "name", "branch", "tenant_id",
                                    "status", "created_at", "created_by",
                                    "updated_at")}


def _visible(row: dict, sess, request: Request) -> bool:
    """True when this caller may see ``row``: a Global Admin sees every
    environment; everyone else only their effective tenant's (a tenantless
    non-admin sees nothing — the tenantless safety net)."""
    if access.is_admin(sess):
        return True
    tid = access.request_effective_tenant(sess, request)
    return bool(tid) and access.same_tenant(tid, row.get("tenant_id"))


def _find(hub, env_id: str) -> dict | None:
    """The stored environment with this id (None if there isn't one)."""
    gc = hub.state.system_state.get("global_config", {})
    return next((r for r in _envs(gc) if r.get("id") == env_id), None)


def _save(hub, rows: list) -> None:
    """Store ``rows`` as the registry and mark hub state for saving."""
    gc = hub.state.system_state.setdefault("global_config", {})
    gc["dev_environments"] = rows
    hub.state._mark_dirty()


def register(app, hub, ctx):
    """Register the Developer Portal routes on the Hub app."""
    # Session + tier helpers from the shared route context.
    _session_user = ctx._session_user

    def _sess(request: Request):
        """The session user for ``request``, or a 401 when there is none."""
        sess = _session_user(request)
        if not sess:
            raise HTTPException(status_code=401, detail="Not authenticated")
        return sess

    def _guard(request: Request):
        """Return the session user, or raise 403 if they lack the module.
        Reads follow the ``developer`` right (or admin/tenant-admin, which
        auto-pass the module gate — see access.has_developer_access)."""
        sess = _sess(request)
        if not access.has_developer_access(sess):
            raise HTTPException(status_code=403, detail="Developer Portal module access required")
        return sess

    def _require_developer(request: Request):
        """Developer Only gate for CREATE/DELETE: Global Admin or an explicit
        ``developer`` right. The tenant-admin tier deliberately does NOT pass
        (access.has_developer_write) — mutating the portal is a developer
        act, not a tenant-administrative one."""
        sess = _sess(request)
        if not access.has_developer_write(sess):
            raise HTTPException(
                status_code=403,
                detail="Developer access required to create or delete environments")
        return sess

    # ── List ──────────────────────────────────────────────────────────────────
    @app.get("/api/environments")
    async def list_environments(request: Request):
        """The caller's environments, newest first. Tenant-scoped: a Global
        Admin lists every tenant's; anyone else only their effective
        tenant's."""
        sess = _guard(request)
        # Filter the registry down to what this caller may see, newest first.
        rows = [r for r in _envs(hub.state.system_state.get("global_config", {}))
                if _visible(r, sess, request)]
        rows.sort(key=lambda r: r.get("created_at") or 0, reverse=True)
        return {"environments": [_public(r) for r in rows]}

    # ── Create (Developer Only) ──────────────────────────────────────────────
    @app.post("/api/environments")
    async def create_environment(request: Request):
        """Create an environment for the caller's tenant (status ``queued``).

        TODO(git-branch): once the repo-provider integration lands, this
        should also kick off the branch creation (queued -> provisioning is
        driven by that worker, not by a client)."""
        sess = _require_developer(request)
        # Read the body; only name + branch are client-supplied.
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001 — a malformed body is a 400
            body = None
        body = body if isinstance(body, dict) else {}
        name = str(body.get("name") or "").strip()
        branch = str(body.get("branch") or "").strip()
        # Validate: a display name and a git-branch-shaped ref, both bounded.
        if not name or len(name) > _NAME_MAX or not access.valid_display_name(name):
            raise HTTPException(status_code=400,
                                detail=f"Enter a name of 1-{_NAME_MAX} characters")
        if (not branch or len(branch) > _BRANCH_MAX or ".." in branch
                or not _BRANCH_RE.fullmatch(branch)):
            raise HTTPException(status_code=400, detail="Enter a git branch name")
        # The acting tenant: a Global Admin's session tenant (or the selected
        # ?tenant=), a non-admin their effective tenant. A tenantless
        # non-admin cannot file environments anywhere.
        tenant_id = access.request_effective_tenant(sess, request) or ""
        if not access.is_admin(sess) and not tenant_id:
            raise HTTPException(status_code=400, detail="Select a tenant first")
        now = time.time()
        row = {"id": str(_uuid.uuid4()), "name": name, "branch": branch,
               "tenant_id": tenant_id, "status": "queued",
               "created_at": now, "created_by": sess.get("user", {}).get("user_id", ""),
               "updated_at": now}
        # Append + save, then log.
        rows = _envs(hub.state.system_state.get("global_config", {}))
        rows.append(row)
        _save(hub, rows)
        logger.info("dev-portal: environment %s created for tenant %r (branch %s)",
                    row["id"], tenant_id, branch)
        return {"status": "ok", "environment": _public(row)}

    # ── Delete (Developer Only) ──────────────────────────────────────────────
    @app.delete("/api/environments/{env_id}")
    async def delete_environment(env_id: str, request: Request):
        """Delete one environment. Developer Only; 404 when the id is unknown
        OR belongs to another tenant (no existence leak across tenants).

        TODO(ui-preview): tear the preview deployment down here.
        TODO(test-stream): cancel any test stream still attached to it."""
        sess = _require_developer(request)
        rows = _envs(hub.state.system_state.get("global_config", {}))
        row = next((r for r in rows if r.get("id") == env_id), None)
        # Unknown, or not the caller's tenant, is a 404.
        if row is None or not _visible(row, sess, request):
            raise HTTPException(status_code=404, detail="Environment not found")
        rows[:] = [r for r in rows if r.get("id") != env_id]
        _save(hub, rows)
        logger.info("dev-portal: environment %s deleted by %s",
                    env_id, sess.get("user", {}).get("user_id", ""))
        return {"status": "ok", "message": f"Environment {row.get('name')} deleted."}

    # ── Status transition ────────────────────────────────────────────────────
    @app.post("/api/environments/{env_id}/status")
    async def set_environment_status(env_id: str, request: Request):
        """Move one environment to a new status (``{"status": "..."}``).

        Only the transitions in STATUS_TRANSITIONS are accepted: 400 for an
        unknown target, 409 for a move the environment's current state does
        not allow (e.g. queued -> ready skips the whole pipeline). The
        transitions themselves are stubs — each state change is recorded and
        logged; the integration that would DRIVE it is the TODO named in
        STATUS_TRANSITIONS (git-branch / UI-preview / test-stream)."""
        sess = _guard(request)
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001 — a malformed body is a 400
            body = None
        body = body if isinstance(body, dict) else {}
        target = str(body.get("status") or "").strip()
        rows = _envs(hub.state.system_state.get("global_config", {}))
        row = next((r for r in rows if r.get("id") == env_id), None)
        # Unknown, or not the caller's tenant, is a 404 (same rule as delete).
        if row is None or not _visible(row, sess, request):
            raise HTTPException(status_code=404, detail="Environment not found")
        # An unknown target state is a 400; an allowed-but-not-from-here move
        # is a 409 so the UI can say which state it expected.
        if target not in STATUS_TRANSITIONS:
            raise HTTPException(status_code=400,
                                detail=f"Unknown status '{target}'")
        current = row.get("status") or "queued"
        if target not in STATUS_TRANSITIONS.get(current, []):
            raise HTTPException(
                status_code=409,
                detail=f"An environment in '{current}' cannot move to '{target}'")
        # Record the move + save.
        row["status"] = target
        row["updated_at"] = time.time()
        _save(hub, rows)
        logger.info("dev-portal: environment %s moved %s -> %s", env_id, current, target)
        return {"status": "ok", "environment": _public(row)}