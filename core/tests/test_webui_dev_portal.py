"""Developer Portal (core/src/routes/environments.py + WebUI/js/views/dev-portal.js).

Two levels:
- Routes, against a real FastAPI app with a fake hub: the module gate (the
  ``developer`` right OR admin), Developer Only create/delete (the tenant-admin
  tier does NOT auto-pass), tenant scoping of list/delete/status, and the
  status transitions (valid move, unknown target, illegal move).
- WebUI wiring, at the source level: the index.html module tag, the main.js
  routing (VIEW_SUBMENUS / VIEW_LABEL / VIEW_LOADERS / setView guard / nav),
  the view module's registration + safeHtml + stale-render guard, the group
  editor's Developer label, the access.py rights, and the module doc.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

import access  # noqa: E402
from routes import environments  # noqa: E402
from webui_src import WEBUI  # noqa: E402

NODE = shutil.which("node")

VIEW = (WEBUI / "js" / "views" / "dev-portal.js")


# ── Route fixtures ─────────────────────────────────────────────────────────────

def _row(env_id, name, tenant, status="queued", branch=None):
    """One stored environment record, as the registry holds it."""
    return {"id": env_id, "name": name, "branch": branch or f"feat/{name}",
            "tenant_id": tenant, "status": status, "created_at": 1000.0,
            "created_by": "dev@x", "updated_at": 1000.0}


def _client(rows=None, sess=None):
    """A TestClient over the real routes with a fake hub holding ``rows``."""
    app = FastAPI()
    gc = {"dev_environments": list(rows or [])}
    hub = SimpleNamespace(state=SimpleNamespace(system_state={"global_config": gc},
                                                 _mark_dirty=lambda: None))
    app.state.hub = hub
    environments.register(app, hub, SimpleNamespace(_session_user=lambda req: sess))
    return TestClient(app), hub


def _sess(perms, tenants=("acme",), tenant_id="acme", user_id="dev@x"):
    """A session record: permissions + the tenant assignment the scoping reads."""
    return {"user": {"permissions": dict(perms), "user_id": user_id,
                     "tenants": list(tenants), "tenant_id": tenant_id}}


ADMIN = _sess({"admin": True, "role": "admin"}, tenants=(), tenant_id="", user_id="admin@x")
DEV = _sess({"developer": True})
TENANT_ADMIN = _sess({"role": "tenant_admin"})
PLAIN = _sess({})

ROWS = [_row("e1", "alpha", "acme"), _row("e2", "beta", "other")]


# ── Module gate + tenant scoping ──────────────────────────────────────────────

def test_list_is_tenant_scoped():
    """A tenant user lists only their own environments; an admin lists all."""
    c, _ = _client(ROWS, DEV)
    assert [e["name"] for e in c.get("/api/environments").json()["environments"]] == ["alpha"]
    c, _ = _client(ROWS, ADMIN)
    assert {e["name"] for e in c.get("/api/environments").json()["environments"]} == {"alpha", "beta"}


def test_user_without_the_right_is_refused():
    """A plain user (no ``developer`` right) cannot reach the namespace."""
    c, _ = _client(ROWS, PLAIN)
    assert c.get("/api/environments").status_code == 403


def test_tenant_admin_passes_the_module_gate_but_not_create():
    """The tenant-admin tier auto-passes the module gate (reads) but NOT the
    Developer Only create/delete tier."""
    c, _ = _client(ROWS, TENANT_ADMIN)
    assert c.get("/api/environments").status_code == 200
    assert c.post("/api/environments", json={"name": "g", "branch": "feat/g"}).status_code == 403
    assert c.delete("/api/environments/e1").status_code == 403


# ── Create (Developer Only) ────────────────────────────────────────────────────

def test_create_needs_the_developer_right():
    c, _ = _client(ROWS, PLAIN)
    assert c.post("/api/environments", json={"name": "g", "branch": "feat/g"}).status_code == 403
    c, hub = _client(ROWS, DEV)
    r = c.post("/api/environments", json={"name": "gamma", "branch": "feat/gamma"})
    assert r.status_code == 200 and r.json()["environment"]["status"] == "queued"
    # Stored under the acting tenant, with a server-issued id.
    stored = hub.state.system_state["global_config"]["dev_environments"]
    assert stored[-1]["tenant_id"] == "acme" and stored[-1]["name"] == "gamma"


def test_create_validates_name_and_branch():
    c, _ = _client(ROWS, DEV)
    assert c.post("/api/environments", json={"name": "", "branch": "feat/g"}).status_code == 400
    assert c.post("/api/environments", json={"name": "g", "branch": ""}).status_code == 400
    # Not a git-branch-shaped ref, and ".." is never allowed.
    assert c.post("/api/environments", json={"name": "g", "branch": "feat g"}).status_code == 400
    assert c.post("/api/environments", json={"name": "g", "branch": "feat..g"}).status_code == 400


def test_tenantless_nonadmin_cannot_create():
    """A developer-right user with no tenant cannot file an environment."""
    c, _ = _client(ROWS, _sess({"developer": True}, tenants=(), tenant_id=""))
    assert c.post("/api/environments", json={"name": "g", "branch": "feat/g"}).status_code == 400


# ── Delete (Developer Only) ────────────────────────────────────────────────────

def test_delete_is_developer_only_and_tenant_scoped():
    c, _ = _client(ROWS, DEV)
    # Another tenant's environment reads as 404 (no existence leak).
    assert c.delete("/api/environments/e2").status_code == 404
    assert c.delete("/api/environments/missing").status_code == 404
    assert c.delete("/api/environments/e1").status_code == 200
    c, _ = _client(ROWS, PLAIN)
    assert c.delete("/api/environments/e1").status_code == 403


# ── Status transitions ─────────────────────────────────────────────────────────

def test_status_transitions():
    """A legal move lands; an unknown target is 400; an illegal move is 409."""
    rows = [_row("e1", "alpha", "acme")]
    c, _ = _client(rows, DEV)
    r = c.post("/api/environments/e1/status", json={"status": "provisioning"})
    assert r.status_code == 200 and r.json()["environment"]["status"] == "provisioning"
    # queued is gone; ready from here would skip the whole pipeline -> 409.
    assert c.post("/api/environments/e1/status", json={"status": "ready"}).status_code == 409
    assert c.post("/api/environments/e1/status", json={"status": "bogus"}).status_code == 400
    # Another tenant's environment is a 404, whatever the move.
    assert c.post("/api/environments/e2/status", json={"status": "provisioning"}).status_code == 404


def test_every_state_names_a_terminal_or_forward_moves():
    """The transition table itself: every state is reachable, ``failed`` and
    ``ready`` are terminal, and no state allows a move to itself."""
    t = environments.STATUS_TRANSITIONS
    assert set(t) == {"queued", "provisioning", "preview", "testing", "ready", "failed"}
    assert t["ready"] == [] and t["failed"] == []
    for state, moves in t.items():
        assert state not in moves
        for m in moves:
            assert m in t


# ── access.py: the rights ──────────────────────────────────────────────────────

def test_developer_rights_are_wired():
    assert "developer" in access.ENFORCED_RIGHTS
    assert "developer" in access.MODULE_RIGHTS
    assert set(access.MODULE_RIGHTS) < set(access.ENFORCED_RIGHTS)
    # Module gate: admin/tenant-admin auto-pass; else the explicit right.
    assert access.has_developer_access(ADMIN) and access.has_developer_access(TENANT_ADMIN)
    assert access.has_developer_access(DEV) and not access.has_developer_access(PLAIN)
    # Developer Only: NO tenant-admin auto-pass.
    assert access.has_developer_write(ADMIN) and access.has_developer_write(DEV)
    assert not access.has_developer_write(TENANT_ADMIN) and not access.has_developer_write(PLAIN)


# ── WebUI wiring (source level) ────────────────────────────────────────────────

def _read(path):
    return path.read_text(encoding="utf-8")


def test_index_html_loads_the_module():
    html = _read(WEBUI / "index.html")
    assert 'src="js/views/dev-portal.js?v=__WEBUI_VERSION__"' in html


def test_main_js_routes_the_view():
    src = _read(WEBUI / "main.js")
    # The tab strip, the header label, the loader, the view container...
    assert "devportal: ['Environments']" in src
    assert "devportal: 'Developer'" in src
    assert "lmViews.devPortal(document.getElementById('devportal-content')" in src
    assert "case 'devportal':" in src
    # ...the module-right gate for the nav + the setView deep link...
    assert "'Developer': 'developer'" in src
    assert "canSeeModule('Developer')" in src
    assert "viewId === 'devportal'" in src
    # ...and the nav item itself.
    assert "_devPortalNavHtml" in src and "setView('devportal')" in src


def test_view_module_follows_the_conventions():
    src = _read(VIEW)
    # safeHtml + delegate, no escaping bypasses, no inline handlers, no window
    # globals, and the stale-render guard reads the live view/subview.
    assert "import { safeHtml } from '../core/safe-html.js';" in src
    assert "import { createView, delegate } from '../core/view.js';" in src
    assert "escapeHtml(" not in src
    assert "rawHtml(" not in src
    assert not re.search(r"\son[a-z]+=[\"']", src)
    assert not re.search(r"^\s*window\.\w+\s*=[^=]", src, re.M)
    assert "currentView === 'devportal'" in src and "currentSubView === 'Environments'" in src
    # Every fetch checks r.ok and surfaces body.detail.
    assert "if (!r.ok)" in src and "j.detail" in src
    # The entry point registers itself for the classic router.
    assert "lmViews.devPortal = renderDevPortal;" in src


def test_group_editor_labels_the_right():
    src = _read(WEBUI / "js" / "fleet-admin.js")
    assert "developer: 'Developer'" in src


def test_module_doc_ships():
    doc = WEBUI.parent / "docs" / "developer-portal.md"
    assert doc.is_file()
    text = _read(doc)
    assert "Developer Portal" in text and "has_developer_write" in text


@pytest.mark.skipif(not NODE, reason="node not installed")
def test_module_imports_and_registers_under_node():
    """The ES module parses and registers its entry point (lmViews.devPortal —
    module-local, like budget.js: the classic router reaches it only through
    the registry)."""
    js = ("globalThis.lmViews = {};\n"
          f"await import({json.dumps(VIEW.as_uri())});\n"
          "console.log(JSON.stringify({reg: typeof lmViews.devPortal}));")
    out = subprocess.run([NODE, "--input-type=module", "-e", js],
                         capture_output=True, text=True, check=True)
    assert json.loads(out.stdout) == {"reg": "function"}