# LabManager Core: Developer Portal

## Overview

The **Developer Portal** is a built-in hub-side view (left nav **Developer**) where
developers register **environments**: one git branch each, with the UI preview
served from that branch and the test stream that validates it.

The hub owns only the environment **registry** (name, branch, tenant, status,
timestamps). The three integrations behind the lifecycle are **stubs** with
explicit status transitions and `TODO` markers in `core/src/routes/environments.py`:

| Transition | Integration | Status |
|---|---|---|
| `queued → provisioning` | git-branch — create/refresh the branch in the tenant's repo | stubbed |
| `provisioning → preview` | UI-preview — build and serve the branch's UI | stubbed |
| `preview → testing → ready` | test-stream — run the branch's tests and stream results | stubbed |

Any state may move to `failed`; `ready` is terminal for now.

---

## RBAC & Module Visibility

- **Module right `developer`** (`access.ENFORCED_RIGHTS` / `MODULE_RIGHTS`,
  `access.has_developer_access`): gates the nav item, the `setView('devportal')`
  deep link, and the whole `/api/environments` namespace (api.py middleware).
  Global Admin and tenant-admin auto-pass the module gate.
- **Developer Only (create/delete):** `POST`/`DELETE /api/environments` are
  stricter — `access.has_developer_write` requires a Global Admin or an explicit
  `developer` right. The tenant-admin tier does **not** auto-pass: environments
  are developer tooling, not tenant infrastructure.
- The WebUI mirrors both tiers (`canDevelop()` in `js/views/dev-portal.js` hides
  the create form and delete buttons); the server enforces regardless.

---

## Tenant Scoping

Every route is tenant-scoped:

- A **Global Admin** sees and may mutate every tenant's environments.
- Anyone else sees only the environments of their **effective tenant**
  (`access.request_effective_tenant`, honoring the `?tenant=` picker); a
  tenantless non-admin is denied creation.
- An id belonging to another tenant reads as **404** on delete/status (no
  existence leak across tenants).

Storage: `global_config.dev_environments` in hub state (one record per
environment; server-issued UUID ids — ids are never shown in the UI, names
only).

---

## API

| Method | Path | Tier | Purpose |
|---|---|---|---|
| `GET` | `/api/environments` | module | List the caller's environments (newest first) |
| `POST` | `/api/environments` | Developer Only | Create (`{"name", "branch"}` → status `queued`) |
| `DELETE` | `/api/environments/{id}` | Developer Only | Delete one environment |
| `POST` | `/api/environments/{id}/status` | module | Move status (`{"status": "..."}`); 400 unknown target, 409 illegal move |

---

## WebUI

- View module: `WebUI/js/views/dev-portal.js` (ES module, `safeHtml` +
  `delegate`, stale-render guard via the page-generation token).
- Routing: `VIEW_SUBMENUS.devportal = ['Environments']`, `VIEW_LOADERS.devportal`,
  `VIEW_LABEL.devportal = 'Developer'`, nav item gated by
  `canSeeModule('Developer')` (`MODULE_RIGHT['Developer'] = 'developer'`).
- The help drawer maps the view to this doc (`help.js` `LM_DOC_REGISTRY`).

## Tests

`core/tests/test_webui_dev_portal.py` covers the route tiers (module gate,
Developer Only create/delete, tenant scoping, status transitions) and the
WebUI wiring (module tag, routing, registration, guards).