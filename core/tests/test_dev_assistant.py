"""Smoke test: Developer Portal -> AB Assistant (commit 012905da).

The "Dev->AB Assistant" feature ships as one unit: the Developer Portal
(`/api/environments`, routes/environments.py + the ``developer`` right in
access.py) plus the help-drawer mapping that hands the view to the AB
assistant's knowledge base (help.js ``LM_DOC_REGISTRY`` -> docs/
developer-portal.md). This is a SMOKE test — one happy path per surface,
proving the pieces register, gate, and talk to each other; the granular
tier/scoping/transition matrix lives in test_webui_dev_portal.py.

Covers:
- the routes register on the app and the module gate answers (403 vs 200),
- the full environment lifecycle through the real routes: create (queued)
  -> provisioning -> preview -> testing -> ready -> delete,
- the AB assistant wiring: the help drawer maps the devportal view to the
  developer-portal doc, the doc ships, and api.py gates + registers the
  namespace (source-level).
"""
import os
import sys
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

import access  # noqa: E402
from routes import environments  # noqa: E402
from webui_src import WEBUI  # noqa: E402


# ── Fixtures (same shape as test_webui_dev_portal.py) ─────────────────────────

def _client(sess):
    """A TestClient over the real routes with a fake hub holding one env."""
    app = FastAPI()
    rows = [{"id": "e1", "name": "alpha", "branch": "feat/alpha",
             "tenant_id": "acme", "status": "queued", "created_at": 1000.0,
             "created_by": "dev@x", "updated_at": 1000.0}]
    gc = {"dev_environments": rows}
    hub = SimpleNamespace(state=SimpleNamespace(system_state={"global_config": gc},
                                                 _mark_dirty=lambda: None))
    environments.register(app, hub, SimpleNamespace(_session_user=lambda req: sess))
    return TestClient(app), hub


def _sess(perms, tenant_id="acme", user_id="dev@x"):
    return {"user": {"permissions": dict(perms), "user_id": user_id,
                     "tenants": ["acme"], "tenant_id": tenant_id}}


DEV = _sess({"developer": True})
PLAIN = _sess({})


# ── Smoke 1: the namespace registers and the gate answers ─────────────────────

def test_routes_register_and_module_gate_answers():
    """The Developer Portal routes land on the app, and the module gate
    (``developer`` right OR admin) lets a developer in and a plain user out."""
    c, _ = _client(DEV)
    r = c.get("/api/environments")
    assert r.status_code == 200
    assert [e["name"] for e in r.json()["environments"]] == ["alpha"]
    c, _ = _client(PLAIN)
    assert c.get("/api/environments").status_code == 403


# ── Smoke 2: the full environment lifecycle, end to end ──────────────────────

def test_environment_lifecycle_smoke():
    """Create -> walk the whole status pipeline -> delete, through the real
    routes: one happy path proving the stubbed integrations' state machine
    and the registry storage all line up."""
    c, hub = _client(DEV)
    # Create: Developer Only, stored queued under the acting tenant.
    r = c.post("/api/environments", json={"name": "gamma", "branch": "feat/gamma"})
    assert r.status_code == 200
    env = r.json()["environment"]
    assert env["status"] == "queued" and env["tenant_id"] == "acme"
    assert env["id"]  # server-issued id
    # Walk the pipeline: queued -> provisioning -> preview -> testing -> ready.
    for target in ("provisioning", "preview", "testing", "ready"):
        r = c.post(f"/api/environments/{env['id']}/status", json={"status": target})
        assert r.status_code == 200, f"{target} move failed: {r.text}"
        assert r.json()["environment"]["status"] == target
    # Ready is terminal: a further move is a 409, not a crash.
    assert c.post(f"/api/environments/{env['id']}/status",
                  json={"status": "queued"}).status_code == 409
    # Delete: the registry shrinks back and the id reads as gone.
    assert c.delete(f"/api/environments/{env['id']}").status_code == 200
    stored = hub.state.system_state["global_config"]["dev_environments"]
    assert [e["id"] for e in stored] == ["e1"]
    # The list no longer carries the deleted environment.
    names = [e["name"] for e in c.get("/api/environments").json()["environments"]]
    assert "gamma" not in names


# ── Smoke 3: the Dev->AB Assistant wiring ─────────────────────────────────────

def test_help_drawer_maps_devportal_to_the_assistant_doc():
    """The AB assistant answers from the help drawer's doc registry; the
    commit must map the devportal view to the developer-portal doc, and the
    doc itself has to ship."""
    help_src = (WEBUI / "help.js").read_text(encoding="utf-8")
    assert "devportal: 'developer-portal'" in help_src
    doc = WEBUI.parent / "docs" / "developer-portal.md"
    assert doc.is_file()
    text = doc.read_text(encoding="utf-8")
    assert "Developer Portal" in text and "/api/environments" in text


def test_api_py_gates_and_registers_the_namespace():
    """api.py must gate /api/environments on the developer right and register
    the route module — the smoke-level proof the feature is wired into the
    hub app, not just importable in isolation."""
    api_src = (os.path.join(os.path.dirname(__file__), "..", "src", "api.py"))
    src = open(api_src, encoding="utf-8").read()
    assert 'path == "/api/environments"' in src
    assert "_has_developer_access(sess)" in src
    assert "environments as environments_routes" in src
    assert "environments_routes.register(app, hub, ctx)" in src
    # The rights the gate reads exist in access.py.
    assert "developer" in access.ENFORCED_RIGHTS
    assert "developer" in access.MODULE_RIGHTS
    assert access.has_developer_access(DEV) and not access.has_developer_access(PLAIN)
    assert access.has_developer_write(DEV) and not access.has_developer_write(PLAIN)