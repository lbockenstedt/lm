=== JOB job-1797476145032 (nvidia/nemotron-3-ultra-550b-a55b:free via openrouter - 92.85s) ===
# LabManager Core: Budget Feature

## Overview

The **Budget** feature is a built-in core component of the LabManager (LM) hub — not an installable module. It provides a complete purchase-request workflow with APOC approval tracking, a shared global parts catalog, per-site stock/inventory tracking, notifications, CSV round-trip import/export, and spend reporting.

**Budget is tracking-only.** There is no over-budget blocking, warnings, or thresholds anywhere in the system. Requests can exceed allocated budgets; the system records and reports spend but never prevents submission, approval, or ordering based on budget limits.

Key capabilities:
- Purchase-request lifecycle: `submitted → approved | rejected → ordered → received → closed`
- APOC (Account Purchase Order Code) approval tracking with deep-link integration
- Global parts catalog shared across all tenants
- Per-site stock/inventory tracking referencing NetBox sites
- In-app notifications with email delivery (graceful fallback)
- CSV export/import for all major entities
- Spend reporting by APOC (cross-tenant) and by tenant (quarterly + fiscal year)
- Full audit trail on all state changes and administrative actions

---

## RBAC & Module Visibility

### Global Role: `budget_admin`

- **Orthogonal to `tenant_admin`** — not tenant-scoped; acts across all tenants
- **Self-approval allowed** — a `budget_admin` can approve their own requests
- **Bootstrapped** onto `admin@orange-tme.com` at first run via `budget_init.py`
- **Global `admin`** implicitly passes all `budget_admin` authorization gates

### Module Right: `"budget"`

- Registered in `ENFORCED_RIGHTS` and `MODULE_RIGHTS` (`core/src/access.py`)
- Gates navigation visibility and all `/api/budget/*` routes via middleware (`core/src/api.py`)
- Users without the `"budget"` right see no Budget nav item and receive `403` on all Budget API endpoints

### Module Enable/Disable Knob

- Setting: `module_enabled` (default `true`)
- UI toggle: **System → General settings**
- **When disabled:**
  - Navigation item hidden
  - All `/api/budget/*` routes return `403`
  - Notifications and nags pause (no evaluation, no delivery)
- **On re-enable:**
  - All timers re-base from re-enable timestamp
  - No backlog replay, no auto-close burst, no catch-up notifications
- **Disabling never deletes data** — all requests, catalog, stock, audit, and attachments persist

---

## Encrypted Data Layer & Persistence

Budget uses dedicated encrypted JSON files under `<LM_STATE_DIR>/budget/`, separate from `system.json` and `tenants.json`.

### File Layout

| File | Scope | Contents |
|------|-------|----------|
| `system.json` | Global (shared) | Module settings, shared parts catalog, global per-site stock counts, editable email templates, `module_enabled` knob |
| `tenant_<tenant_id>.json` | Per-tenant | Purchase requests, budgets, in-app messages, audit entries, attachment metadata |
| `attachments/<tenant_id>/<request_id>/` | Per-request | Binary attachment files (quotes, invoices, receipts) |

### Attachment Constraints

- **Max file size:** 10 MB per file
- **Per-tenant quota:** 500 MB default (configurable in `system.json`)
- **Filenames:** Sanitized against path traversal (no `..`, no absolute paths, restricted charset)
- **Serving:** Only via authenticated, tenant-scoped routes (`/api/budget/attachments/...`)

### Docker Compose Persistence

**Mount `<LM_STATE_DIR>/budget/` (including `attachments/`) on a persistent Docker volume** so uploaded quotes/invoices survive container recreations.

```yaml
volumes:
  - lm_budget_data:/app/state/budget
```

### Tenant Deletion

Deleting a tenant purges:
- `tenant_<tenant_id>.json`
- `attachments/<tenant_id>/` directory tree

`system.json` (catalog, stock, templates, settings) is **never** affected by tenant deletion.

---

## Workflow, Fiscal Year & Costing

### Request States

```
submitted → approved | rejected → ordered → received → closed
                ↑
                └─ cancelled (requester-only, only while submitted)
```

- **`rejected`** — editable by requester; can be resubmitted (new `submitted` instance, new ID)
- **`override`** — `budget_admin` can force any transition; fully audited with actor, timestamp, reason
- **`closed`** — terminal; read-only; catalog fields snapshotted at close time

### Request Identity

- **4–7 digit unique system-wide request ID** (e.g., `1234`, `9876543`)
- Generated sequentially at submission time; never reused

### Approval Requirements

Approval (`submitted → approved`) requires **all three**:
1. `budget_admin` actor
2. Valid APOC number (validated against `apoc_url_template` if configured)
3. Cost confirmation (unit cost × quantity matches request)

### APOC Deep-Link

- Configurable `apoc_url_template` in `system.json` (e.g., `https://erp.example.com/apoc/{apoc}`)
- If set: APOC rendered as URL-encoded deep-link in UI and notifications
- If unset: bare APOC number displayed

### Fiscal Year Tag (`FY<year>-Q<n>`)

- **Immutable** — derived **once at approval time**, never recomputed
- **Timezone:** US Pacific Time (`America/Los_Angeles`, DST-aware)
- **Configurable:** `fiscal_year_start_month` (default `11` = November)
  - Q1: Nov–Jan → labeled with **ending year** (e.g., 2026-11-01 → `FY2027-Q1`)
  - Q2: Feb–Apr
  - Q3: May–Jul
  - Q4: Aug–Oct
- Stored on request at approval; used for all spend reporting

### Receipt & Stock Update

- **One receipt** completes an order: requires `receiver` (user) + NetBox `location`
- If `stock_item=true` on the request line, received quantity is **added to global stock** for that `(item, location)` pair
- No partial/split deliveries — a single receipt closes the order line

### Auto-Close

- Configurable `auto_close_period_days` (default `90`)
- Evaluated daily at first login (Pacific Time)
- Requests in `received` state older than threshold → `closed`
- **Snapshots catalog fields** (unit cost, description, part number) at close so closed requests are read-only and never recompute costs

### Manual Purge

- `budget_admin` only
- Permanently deletes closed/archived requests and their attachments
- Fully audited (actor, timestamp, request IDs, reason)

---

## Catalog, Per-Site Stock & Spend Reporting

### Global Parts Catalog

- **Write:** `budget_admin` only
- **Read:** All tenant users (read-only)
- **Live unit cost updates:** Active non-closed requests reflect current catalog unit cost
- **Deletion blocked** while any active (non-closed) request references the item
- Fields: part number, description, unit cost, default vendor, `stock_item` flag, category, notes

### Global Per-Site Stock

- Keyed by `(item_id, location_id)` where `location_id` references a **NetBox site**
- Stock counts stored **only in Budget JSON** — never written to NetBox
- **Bulk "Confirm all inventory numbers"** attestation:
  - Single action confirms all stock lines for a tenant
  - No per-item confirm workflow
  - Records attestor, timestamp, prior counts
- Configurable `inventory_cadence_days` (default `90`) drives overdue nag

### APOC Spend Tracker (Cross-Tenant)

Aggregated per APOC across **all tenants**:
- Order count
- Total spend (sum of `approved` + `ordered` + `received` + `closed` line totals)
- First order date, last order date
- Deep-link via `apoc_url_template` (if configured)

### Tenant Spend Summary

Per tenant, for **current quarter + fiscal year**:
- Total committed (approved + ordered)
- Total received
- Total closed
- Breakdown by category (from catalog)

---

## Notifications & CSV Round-Trip

### Delivery Channels

- **In-app inbox** (always available)
- **Email** via `core/src/notifications.py`
- **Graceful fallback:** If email unconfigured, in-app only — no errors, no retries

### Admin-Editable Email Templates

Stored in `system.json`, per notification kind:
- `new_request` — sent to `budget_admin` group on submission
- `state_change` — sent to requester on any state transition
- `receipt_nag` — daily nag for `ordered` requests awaiting receipt
- `overdue_inventory` — sent to all tenant users when stock confirmation overdue

### Nag Scheduling (Pacific Time)

| Nag | Trigger | Frequency | Recipients |
|-----|---------|-----------|------------|
| Receipt nag | Request in `ordered` > 0 days | Daily at first login | Requester + `budget_admin` |
| Overdue inventory | Last confirmation > `inventory_cadence_days` | Daily at first login | All tenant users |

- Evaluated at **first login each day** (Pacific Time)
- No background scheduler — login-driven only
- Disabled module pauses all nags; re-enable re-bases from that moment

### CSV Round-Trip

| Entity | Export | Import |
|--------|--------|--------|
| Spend report | ✅ | ❌ |
| Stock | ✅ | ✅ (all-or-nothing validation) |
| Catalog | ✅ | ✅ (all-or-nothing validation) |
| Requests | ✅ | ✅ (all-or-nothing validation) |

- **Import semantics:** All-or-nothing transaction; any validation error rolls back entire import
- **Imported requests** start in `submitted` state with **no FY tag** (tag assigned at approval)
- CSV headers match export format exactly; template files available via API

---

## API Endpoints Summary

All endpoints under `/api/budget/` — require `"budget"` module right and enabled module.

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/settings` | Get global settings (`system.json` subset) |
| `PATCH` | `/settings` | Update settings (`budget_admin`) |
| `GET` | `/module-toggle` | Get `module_enabled` state |
| `PATCH` | `/module-toggle` | Toggle module on/off (`budget_admin`) |
| `GET` | `/requests` | List requests (filter: state, tenant, APOC, FY, date range) |
| `POST` | `/requests` | Create request (`submitted`) |
| `GET` | `/requests/{id}` | Get request detail (with snapshots if closed) |
| `PATCH` | `/requests/{id}` | Update request (requester: only while `submitted`/`rejected`; `budget_admin`: any field) |
| `POST` | `/requests/{id}/approve` | Approve (requires APOC + cost confirm; `budget_admin`) |
| `POST` | `/requests/{id}/reject` | Reject with reason (`budget_admin`) |
| `POST` | `/requests/{id}/order` | Mark ordered (`budget_admin`) |
| `POST` | `/requests/{id}/receive` | Receive (receiver + location; `budget_admin` or requester) |
| `POST` | `/requests/{id}/close` | Manual close (`budget_admin`) |
| `POST` | `/requests/{id}/cancel` | Cancel (requester only, only while `submitted`) |
| `POST` | `/requests/{id}/override` | Force transition (`budget_admin`, audited) |
| `GET` | `/requests/{id}/attachments` | List attachments |
| `POST` | `/requests/{id}/attachments` | Upload attachment (max 10 MB) |
| `GET` | `/requests/{id}/attachments/{aid}` | Download attachment |
| `DELETE` | `/requests/{id}/attachments/{aid}` | Delete attachment |
| `GET` | `/catalog` | List catalog items |
| `POST` | `/catalog` | Create catalog item (`budget_admin`) |
| `PATCH` | `/catalog/{id}` | Update catalog item (`budget_admin`) |
| `DELETE` | `/catalog/{id}` | Delete catalog item (`budget_admin`, blocked if referenced) |
| `GET` | `/stock` | List stock lines (filter: tenant, location, item) |
| `POST` | `/stock/confirm-all` | Bulk confirm all stock for tenant (attestation) |
| `GET` | `/stock/overdue` | List overdue stock lines (past `inventory_cadence_days`) |
| `GET` | `/messages` | List in-app messages for current user |
| `PATCH` | `/messages/{id}/read` | Mark message read |
| `GET` | `/email-templates` | List all templates |
| `PATCH` | `/email-templates/{kind}` | Update template (`budget_admin`) |
| `GET` | `/budgets` | List tenant budgets |
| `POST` | `/budgets` | Create/update budget (`budget_admin`) |
| `GET` | `/spend-summary` | Tenant spend summary (current quarter + FY) |
| `GET` | `/apoc-tracker` | APOC spend tracker (cross-tenant) |
| `GET` | `/csv/export/{entity}` | Export CSV (entity: `spend`, `stock`, `catalog`, `requests`) |
| `POST` | `/csv/import/{entity}` | Import CSV (all-or-nothing) |
| `GET` | `/audit` | List audit entries (filter: request, actor, action, date range) |
| `POST` | `/purge` | Manual purge closed requests (`budget_admin`) |

---

## Known Limitations

1. **Stock correction concurrency is last-write-wins** — no optimistic locking or conflict resolution on simultaneous stock adjustments.
2. **Single currency only** — all costs stored and reported in one currency; no multi-currency support.
3. **Item cost only** — no tax, shipping, handling, or fee modeling; unit cost × quantity = line total.
4. **No partial or split deliveries** — one receipt completes an order line; received quantity must match ordered quantity.
5. **Audit logs and per-tenant files have no automatic compaction** — only archive purge (`/purge`) and tenant deletion remove data; `tenant_<id>.json` grows unbounded.
6. **Attachments require a persistent filesystem/Docker volume** at `<LM_STATE_DIR>/budget/attachments` — ephemeral storage will lose uploaded files on container recreate.
