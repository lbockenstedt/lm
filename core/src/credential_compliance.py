"""Tenant GreenLake credential inventory and explicit, single-attempt deletion."""
import asyncio
import copy
import hashlib
import logging
import os
import time
import uuid

from account_compliance import DAY, GreenLakeRequestError, GreenLakeUsers
from cache_core import JsonCacheFile
from fastapi import HTTPException
from sync_loop import run_sync_loop

logger = logging.getLogger(__name__)
# Owner-approved integration: HPE's documented workspace credential-management API.
CREDENTIALS_URL = "https://global.api.greenlake.hpe.com/workspaces/v1/credentials"
MAX_CREDENTIALS = 10000


def identifier(value):
    """Accept only a vendor UUID, never a URL or caller-controlled path."""
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(502, "Invalid GreenLake credential identifier") from None


def oauth_identity(value):
    """Identify only the OAuth client actually selected by the shared transport."""
    secret = value.get("client_secret") or value.get("api_secret")
    client_id = value.get("client_id") or (value.get("api_key") if secret else None)
    if not (isinstance(secret, str) and secret and isinstance(client_id, str) and client_id):
        return None
    try:
        return identifier(client_id), identifier(value.get("workspace_id"))
    except HTTPException:
        return None


def project_credential(value):
    """Allowlist public metadata; never retain client secrets or token material."""
    if not isinstance(value, dict) or value.get("type") != "credentials":
        raise HTTPException(502, "Invalid GreenLake credential evidence")
    name = value.get("credentialName")
    if not isinstance(name, str) or not name.strip() or len(name) > 320:
        raise HTTPException(502, "Invalid GreenLake credential name")
    scope = value.get("associatedTenant")
    workspace = None
    if scope is not None:
        if not isinstance(scope, dict) or not isinstance(scope.get("resourceUri"), str):
            raise HTTPException(502, "Invalid GreenLake credential scope")
        prefix = "/workspaces/v1/workspaces/"
        if not scope["resourceUri"].startswith(prefix):
            raise HTTPException(502, "Invalid GreenLake credential scope")
        workspace = identifier(scope["resourceUri"][len(prefix):])
    # Vendor timestamps are display metadata, never evidence of last use.
    return {"id": identifier(value.get("id")), "client_id": identifier(value.get("clientId")),
            "name": name.strip(), "scope_workspace": workspace,
            "created_at": value.get("createdAt") if isinstance(value.get("createdAt"), str)
            and len(value["createdAt"]) <= 100 else None,
            "updated_at": value.get("updatedAt") if isinstance(value.get("updatedAt"), str)
            and len(value["updatedAt"]) <= 100 else None,
            "generation": value.get("generation") if type(value.get("generation")) is int else None}


class GreenLakeCredentials(GreenLakeUsers):
    """Reuse private authentication, TLS, throttling and no-DELETE-retry transport."""

    def __init__(self, credential, client, throttle):
        """Select only the fixed credential endpoint, never a configurable vendor URL."""
        super().__init__(credential, client, throttle)
        self.resource_url = CREDENTIALS_URL

    async def credentials(self):
        """Read the documented unpaginated items/count envelope and reject partial evidence."""
        body = (await self.request("GET")).json()
        if (not isinstance(body, dict) or not isinstance(body.get("items"), list)
                or type(body.get("count")) is not int or body["count"] != len(body["items"])
                or len(body["items"]) > MAX_CREDENTIALS):
            raise HTTPException(502, "Incomplete GreenLake credential inventory")
        # This API documents no paging parameters. Never silently use a truncated future response.
        if (("total" in body and (type(body["total"]) is not int or body["total"] != body["count"]))
                or body.get("next") or body.get("nextPageToken") or body.get("nextToken")):
            raise HTTPException(502, "Partial GreenLake credential inventory")
        for key in ("links", "_links"):
            links = body.get(key)
            if (isinstance(links, dict) and links.get("next")
                    or isinstance(links, list) and any(
                        isinstance(link, dict) and link.get("rel") == "next" for link in links)):
                raise HTTPException(502, "Partial GreenLake credential inventory")
        rows = [project_credential(value) for value in body["items"]]
        if (len({r["id"] for r in rows}) != len(rows)
                or len({r["client_id"] for r in rows}) != len(rows)):
            raise HTTPException(502, "Duplicate GreenLake credential evidence")
        return sorted(rows, key=lambda row: (row["name"].casefold(), row["id"]))

    async def delete_credential(self, credential_id):
        """Submit exactly once; only documented HTTP 204 is an accepted deletion."""
        response = await self.request("DELETE", credential_id)
        if response.status_code != 204 or response.content:
            raise HTTPException(502, "GreenLake credential deletion was not confirmed")


class CredentialCompliance:
    """Share tenant connections and security locks; keep credential evidence separate."""

    def __init__(self, accounts):
        """Warm tenant-sharded metadata only, without resolving secrets or contacting HPE."""
        self.accounts, self.hub = accounts, accounts.hub
        self.cache, self.files = {}, {}
        for tenant in self.hub.state.tenant_state.get("tenants", {}):
            self.cache[tenant] = self.cache_file(tenant).load() or {}

    def cache_file(self, tenant):
        """Use the standard atomic JSON writer for this tenant's public credential evidence."""
        if tenant not in self.files:
            directory = hashlib.sha256(tenant.encode()).hexdigest()
            path = os.path.join(self.hub.state.data_dir, "tenants", directory,
                                "compliance", "api-credentials.json")
            self.files[tenant] = JsonCacheFile(
                "Compliance API credentials", lambda: path, lambda: self.cache.get(tenant, {}))
        return self.files[tenant]

    def metadata(self, tenant):
        """Inspect reference revisions only; a report must never resolve vault values."""
        bindings = {}
        for record in self.accounts.instances(tenant):
            try:
                revision = self.accounts.revision(record)
            except HTTPException:
                revision = None
            bindings[record["id"]] = {"reference": copy.deepcopy(record["vault_credential"]),
                                      "revision": revision}
        return bindings

    async def context(self, tenant, instance_id):
        """Protect every known tenant-linked client; unknown linked clients block deletion."""
        bindings, fingerprints, used, credential = self.metadata(tenant), {}, set(), None
        unknown, workspace = False, None
        # Values stay local to this operation. Only private fingerprints enter the disk cache.
        for record in copy.deepcopy(self.accounts.instances(tenant)):
            try:
                value, fingerprint = await self.accounts.credential(tenant, record)
            except HTTPException:
                if record["id"] == instance_id:
                    raise
                unknown = True
                continue
            if record["id"] not in bindings:
                raise HTTPException(409, "Credential connections changed; repeat the inventory")
            fingerprints[record["id"]] = fingerprint
            identity = oauth_identity(value)
            if identity is None or bindings[record["id"]]["revision"] is None:
                unknown = True
            else:
                used.add(identity[0])
            if record["id"] == instance_id:
                credential = value
                workspace = identity[1] if identity else None
        if credential is None or bindings != self.metadata(tenant):
            raise HTTPException(409, "Credential connections changed; repeat the inventory")
        return credential, {"bindings": bindings, "fingerprints": fingerprints,
                            "used_ids": sorted(used), "unknown": unknown, "workspace": workspace}

    def protections(self, tenant):
        """A saved credential protection applies across every instance in this tenant."""
        return [row for record in self.accounts.instances(tenant)
                for row in record.get("protected_credentials", [])]

    def rows(self, tenant, record, audit, usable, inventory_reason=""):
        """Keep protection, active-client evidence and uncertain outcomes distinct."""
        protected = self.protections(tenant)
        pending = {row["id"] for instance in self.accounts.instances(tenant)
                   for row in instance.get("credential_history", []) if row["outcome"] == "pending"}
        rows = []
        for key in audit.get("credentials", []):
            saved = any(p["id"] == key["id"] or p["client_id"] == key["client_id"] for p in protected)
            used = usable and key["client_id"] in audit.get("used_ids", [])
            scoped = key["scope_workspace"] in (None, audit.get("workspace"))
            status = ("protected" if saved else "linked" if used else "pending"
                      if key["id"] in pending else "available" if usable and scoped
                      and not audit.get("unknown", True) else "unknown")
            reason = ("Saved tenant protection" if saved else "Linked to an LM connection"
                      if used else "Deletion outcome awaits reconciliation" if key["id"] in pending
                      else inventory_reason if not usable else "Credential belongs to another workspace"
                      if not scoped else "One or more linked connection clients could not be identified"
                      if audit.get("unknown", True) else "Fresh inventory; not protected or linked")
            rows.append({**key, "status": status, "reason": reason,
                         "can_delete": status == "available"})
        return rows

    def attempted_at(self, audit, now, *, diagnose=True):
        """Bound persisted attempt timestamps, including corrupt or distant future values."""
        value = audit.get("attempted_at", 0)
        if type(value) in (int, float) and 0 <= value <= now + 300:
            return value
        if diagnose:
            logger.warning("Invalid credential inventory attempt timestamp; ignoring it")
        return 0

    def retry_at(self, audit, now, *, diagnose=True):
        """Accept only a retry anchored to a bounded attempt, never an indefinite future block."""
        value = audit.get("retry_at", 0)
        if value == 0 and type(value) in (int, float):
            return 0
        attempted = self.attempted_at(audit, now, diagnose=diagnose)
        if (attempted and type(value) in (int, float)
                and attempted <= value <= attempted + DAY):
            return value
        if diagnose:
            logger.warning("Invalid credential inventory retry timestamp; ignoring it")
        return 0

    def report(self, tenant):
        """Return cached metadata only, with no secret values, last-use guesses or vendor call."""
        bindings, rows = self.metadata(tenant), []
        for record in self.accounts.instances(tenant):
            audit = self.cache.get(tenant, {}).get(record["id"], {})
            age = self.accounts.staleness.age(audit.get("fetched_at"))
            # Any connection revision change invalidates deletion eligibility across this tenant.
            usable = (age is not None and age <= 300 and not audit.get("error")
                      and audit.get("bindings") == bindings
                      and all(value["revision"] is not None for value in bindings.values()))
            inventory_state = ("failed" if audit.get("error") else "not_run" if age is None
                               else "stale" if age > 300 else "connections_changed" if not usable
                               else "incomplete" if audit.get("unknown", True) else "current")
            reason = {"failed": "Credential inventory failed; retained rows cannot authorize deletion",
                      "not_run": "No credential inventory collected yet",
                      "stale": "Inventory is stale; collect a fresh inventory",
                      "connections_changed": "Connection credentials changed or are unavailable; collect a fresh inventory",
                      "incomplete": "One or more linked connection clients could not be identified",
                      "current": ""}[inventory_state]
            error_source = audit.get("error_source")
            if inventory_state == "failed" and error_source != "inventory":
                reason = ("Credential deletion failed or is uncertain; collect a fresh inventory"
                          if error_source == "deletion" else
                          "Credential operation failed; collect a fresh inventory")
            history = record.get("credential_history", [])
            rows.append({"id": record["id"], "name": record["name"],
                         "vault_name": record["vault_credential"]["name"],
                         "protected": record.get("protected_credentials", []),
                         "credentials": self.rows(tenant, record, audit, usable, reason),
                         "history": [{key: row[key] for key in ("id", "name", "at", "outcome", "actor")}
                                     for row in history],
                         "fetched_at": audit.get("fetched_at"), "cached": age is not None and age > 300,
                         "error": audit.get("error") or reason,
                         "inventory_state": inventory_state, "deletion_reason": reason,
                         "retry_at": self.retry_at(audit, time.time(), diagnose=False) or None,
                         "pending_count": sum(row["outcome"] == "pending" for row in history),
                         "deletion_blocked": not usable or audit.get("unknown", True)})
        return {"instances": rows}

    async def set_protections(self, tenant, instance_id, selected):
        """Save only audited or previously protected IDs; retain missing selected credentials."""
        self.accounts.instance(tenant, instance_id)
        if (not isinstance(selected, list) or len(selected) > MAX_CREDENTIALS
                or any(not isinstance(i, str) for i in selected)
                or len(set(selected)) != len(selected)):
            raise HTTPException(400, "Invalid protected credential selection")
        async with self.accounts.policy_lock:
            record = self.accounts.instance(tenant, instance_id)
            known = {row["id"]: row for row in self.cache.get(tenant, {}).get(
                instance_id, {}).get("credentials", [])}
            # Missing protected keys remain selectable after vendor disappearance.
            known.update({row["id"]: row for row in record.get("protected_credentials", [])
                          if row["id"] not in known})
            if any(i not in known for i in selected):
                raise HTTPException(400, "Select protected credentials from this instance's inventory")
            old = copy.deepcopy(record)
            record["protected_credentials"] = [
                {key: known[i][key] for key in ("id", "client_id", "name")} for i in selected]
            # Keep the existing record intact if its durable policy write fails.
            try:
                await self.accounts.save()
            except HTTPException:
                record.clear()
                record.update(old)
                raise

    async def audit(self, tenant, instance_id):
        """Collect visible credentials only; auditing never deletes or resets a credential."""
        self.accounts.instance(tenant, instance_id)
        async with self.accounts.operations.setdefault(instance_id, asyncio.Lock()):
            previous = self.cache.setdefault(tenant, {}).get(instance_id, {})
            now = time.time()
            attempted = self.attempted_at(previous, now)
            if attempted and now - attempted < 300:
                raise HTTPException(429, "Wait five minutes between credential inventories")
            audit = {**previous, "attempted_at": now}
            self.cache[tenant][instance_id] = audit
            success = False
            try:
                credential, context = await self.context(tenant, instance_id)
                async with self.accounts.client_factory(timeout=15, follow_redirects=False) as client:
                    keys = await GreenLakeCredentials(credential, client, self.accounts.throttle).credentials()
                _, current = await self.context(tenant, instance_id)
                if context != current:
                    raise HTTPException(409, "Credential connections changed; repeat the inventory")
                identity = oauth_identity(credential)
                source = {"client_id": identity[0] if identity else None, "workspace": context["workspace"]}
                audit.update(context, credentials=keys, fetched_at=time.time(), error="", error_source="")
                # Later complete evidence can resolve disappearance, never authorize another DELETE.
                async with self.accounts.policy_lock:
                    record = self.accounts.instance(tenant, instance_id)
                    changed = []
                    for action in record.get("credential_history", []):
                        if (action["outcome"] == "pending" and action.get("source") == source
                                and not any(k["id"] == action["id"] for k in keys)):
                            action["outcome"] = "already_absent"
                            changed.append(action)
                    if changed:
                        try:
                            await self.accounts.save()
                        except HTTPException:
                            for action in changed:
                                action["outcome"] = "pending"
                            raise
                success = True
            except asyncio.CancelledError:
                audit["error"] = "Credential inventory cancelled; previous inventory retained"
                raise
            except GreenLakeRequestError as exc:
                if exc.vendor_status != 403:
                    audit["error"] = str(exc.detail)
                    raise
                audit["error"] = ("GreenLake denied credential inventory (HTTP 403). Check the API client's "
                                  "GreenLake Cloud Platform Workspace / View permission and workspace scope.")
                raise HTTPException(403, audit["error"]) from None
            except HTTPException as exc:
                audit["error"] = str(exc.detail)
                raise
            except Exception:  # noqa: BLE001 -- vendor/vault exceptions may contain secrets
                audit["error"] = "Credential inventory failed; no credentials were deleted"
                logger.error("Compliance credential inventory failed")
                raise HTTPException(502, audit["error"]) from None
            finally:
                if success:
                    audit.update(failure_count=0, retry_at=0)
                else:
                    audit["error_source"] = "inventory"
                    count = previous.get("failure_count", 0)
                    if type(count) is not int or not 0 <= count <= 10:
                        logger.warning("Invalid credential inventory failure count; resetting it")
                        count = 0
                    count = min(10, count + 1)
                    audit.update(failure_count=count,
                                 retry_at=now + min(DAY, 300 * 2 ** (count - 1)))
                self.cache_file(tenant).schedule_save()

    async def delete(self, tenant, instance_id, credential_id, name, confirmation, *, actor="Tenant administrator"):
        """Confirm one named credential, recheck all guards and durably journal before DELETE."""
        self.accounts.instance(tenant, instance_id)
        if (not isinstance(credential_id, str) or not isinstance(name, str)
                or confirmation is not True):
            raise HTTPException(400, "Confirm the named credential and integration impact")
        async with self.accounts.operations.setdefault(instance_id, asyncio.Lock()):
            record = self.accounts.instance(tenant, instance_id)
            report = next(r for r in self.report(tenant)["instances"] if r["id"] == instance_id)
            target = next((r for r in report["credentials"] if r["id"] == credential_id), None)
            if not target or not target["can_delete"] or target["name"] != name or report["error"]:
                raise HTTPException(409, "Select an unprotected credential from a fresh complete inventory")
            credential, context = await self.context(tenant, instance_id)
            audit = self.cache[tenant][instance_id]
            if any(context[key] != audit.get(key) for key in context):
                raise HTTPException(409, "Credential connections changed; repeat the inventory")
            async with self.accounts.client_factory(timeout=15, follow_redirects=False) as client:
                provider = GreenLakeCredentials(credential, client, self.accounts.throttle)
                keys = await provider.credentials()
                fresh = next((k for k in keys if k["id"] == credential_id), None)
                if fresh and any(fresh[k] != target[k] for k in fresh):
                    raise HTTPException(409, "Credential metadata changed; repeat the inventory and confirmation")
                # Serialize all saved protections against the final decision and external request.
                async with self.accounts.policy_lock:
                    _, current = await self.context(tenant, instance_id)
                    if context != current or current["unknown"]:
                        raise HTTPException(409, "Credential connections changed or cannot be identified")
                    if fresh and not self.rows(tenant, record, {**context, "credentials": [fresh]}, True)[0]["can_delete"]:
                        raise HTTPException(409, "This credential is protected or linked to LM")
                    action = {"id": credential_id, "name": name, "at": int(time.time()),
                              "outcome": "pending" if fresh else "already_absent",
                              "actor": actor,
                              "source": {"client_id": oauth_identity(credential)[0],
                                         "workspace": context["workspace"]}}
                    old_history = record.get("credential_history", [])
                    history = ([row for row in old_history if row["outcome"] == "pending"]
                               + [row for row in old_history if row["outcome"] != "pending"][-2000:])
                    record["credential_history"] = history
                    history.append(action)
                    try:
                        await self.accounts.save()
                    except HTTPException:
                        record["credential_history"] = old_history
                        raise
                    accepted, attempted = False, False
                    operation_error = None
                    try:
                        if fresh:
                            _, latest = await self.context(tenant, instance_id)
                            if context != latest:
                                action["outcome"] = "not_attempted"
                                raise HTTPException(409, "Credential connections changed; deletion was not attempted")
                            attempted = True
                            await provider.delete_credential(credential_id)
                            accepted = True
                            keys = await provider.credentials()
                            if not any(k["id"] == credential_id for k in keys):
                                action["outcome"] = "removed"
                        audit.update(credentials=keys, fetched_at=time.time(), error="", error_source="",
                                     failure_count=0, retry_at=0)
                    except GreenLakeRequestError as exc:
                        audit["error_source"] = "deletion"
                        if attempted and not accepted and exc.vendor_status == 404:
                            audit["error"] = ("GreenLake returned HTTP 404; credential absence or visibility is unverified; "
                                              "collect a fresh inventory")
                        elif not attempted:
                            action["outcome"] = "not_attempted"
                            audit["error"] = "Credential deletion was not attempted; check vault and connection configuration"
                        elif not accepted and exc.vendor_status in (400, 401, 403):
                            action["outcome"] = "rejected"
                            audit["error"] = f"GreenLake rejected credential deletion (HTTP {exc.vendor_status}); run a fresh inventory"
                        else:
                            audit["error"] = "Credential deletion outcome is uncertain; inspect history"
                        logger.warning("Compliance credential deletion failed (HTTP %s)", exc.vendor_status)
                        operation_error = HTTPException(502, audit["error"])
                        raise operation_error from None
                    except asyncio.CancelledError as exc:
                        operation_error = exc
                        audit["error_source"] = "deletion"
                        if not attempted:
                            action["outcome"] = "not_attempted"
                        audit["error"] = ("Credential deletion was cancelled before the request"
                                          if not attempted else
                                          "Credential deletion outcome is uncertain; inspect history")
                        raise
                    except HTTPException as exc:
                        audit["error_source"] = "deletion"
                        if not attempted:
                            action["outcome"] = "not_attempted"
                        audit["error"] = ("Credential deletion was not attempted; check vault and connection configuration"
                                          if not attempted else
                                          "Credential deletion outcome is uncertain; inspect history")
                        if not attempted and exc.status_code == 409 and exc.detail == (
                                "Credential connections changed; deletion was not attempted"):
                            audit["error"] = exc.detail
                        operation_error = HTTPException(exc.status_code, audit["error"], headers=exc.headers)
                        raise operation_error from None
                    except Exception:  # noqa: BLE001 -- retain durable uncertain intent, not private errors
                        audit["error_source"] = "deletion"
                        if not attempted:
                            action["outcome"] = "not_attempted"
                        audit["error"] = ("Credential deletion was not attempted; check vault and connection configuration"
                                          if not attempted else
                                          "Credential deletion outcome is uncertain; inspect history")
                        logger.error("Compliance credential deletion failed")
                        operation_error = HTTPException(502, audit["error"])
                        raise operation_error from None
                    except BaseException as exc:
                        operation_error = exc
                        raise
                    finally:
                        self.cache_file(tenant).schedule_save()
                        await self.accounts.save_outcome(operation_error)
        return action

    async def cycle(self):
        """Refresh serially with bounded failed-inventory backoff, never automated deletion."""
        for tenant in self.hub.state.tenant_state.get("tenants", {}):
            bindings = self.metadata(tenant)
            for record in self.accounts.instances(tenant):
                audit = self.cache.get(tenant, {}).get(record["id"], {})
                if time.time() < self.retry_at(audit, time.time()):
                    continue
                if (time.time() - audit.get("fetched_at", 0) >= DAY
                        or audit.get("error") or audit.get("bindings") != bindings):
                    try:
                        await self.audit(tenant, record["id"])
                    except HTTPException as exc:
                        if exc.status_code != 429:
                            logger.warning("Compliance credential inventory stopped: %s", exc.detail)

    async def run_loop(self):
        """Use the standard serial self-recovering loop on a five-minute floor."""
        await run_sync_loop(stagger=60, body=self.cycle, delay=lambda: 300,
                            error_label="Compliance credential sweep failed")

    async def close(self):
        """Flush this service's metadata cache and stop only its own flushers."""
        for cache in self.files.values():
            tasks = list(cache._tasks)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await cache.flush_now()
