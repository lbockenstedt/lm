"""Tenant-owned GreenLake workspace inactivity audits and guarded removals."""
import asyncio
import copy
import hashlib
import json
import logging
import os
import time
import uuid
import weakref
from datetime import UTC, datetime

import access
import cred_vault
import httpx
from cache_core import EXPIRED, MISSING, STALE, JsonCacheFile, StalenessPolicy
from fastapi import HTTPException
from simulations.aruba import ArubaClient
from sync_loop import run_sync_loop

logger = logging.getLogger(__name__)
DAY = 86400
STORE = "compliance_account_instances"
# Owner-approved integration: the documented GreenLake workspace identity API.
USERS_URL = "https://global.api.greenlake.hpe.com/identity/v1/users"
MAX_USERS = 10000
BATCH_SIZE = 100


class GreenLakeRequestError(HTTPException):
    """Expose only a numeric HTTP failure, never a vendor body or credential."""

    def __init__(self, method, status, detail=None):
        """Keep the existing sanitized API error while allowing definite-rejection handling."""
        super().__init__(502, detail or f"GreenLake {method} failed (HTTP {status})")
        self.vendor_status = status


def login_time(value):
    """Accept only an explicit timezone-aware vendor login timestamp."""
    if not isinstance(value, str) or not value:
        return None
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            return None
        result = stamp.astimezone(UTC).timestamp()
        return result if 0 < result <= time.time() + 300 else None
    except (ValueError, OverflowError):
        return None


def protected(user, exemptions):
    """Keep a selected identity protected across renames and account recreation."""
    return any(user["id"] == e["id"] or user["username"].casefold() == e["username"].casefold()
               for e in exemptions)


def user_status(user, instance, now):
    """Never mistake an unknown login date or a protected account for a candidate."""
    if protected(user, instance["protected"]):
        return "protected"
    stamp = login_time(user.get("lastLogin"))
    if stamp is None:
        return "unknown"
    return "inactive" if now - stamp >= instance["period_days"] * DAY else "active"


def project_user(value):
    """Allowlist vendor identity metadata; reject unsafe identifiers and payloads."""
    if not isinstance(value, dict):
        raise HTTPException(502, "Invalid GreenLake user evidence")
    try:
        identifier = str(uuid.UUID(value["id"]))
    except (KeyError, ValueError, TypeError, AttributeError):
        raise HTTPException(502, "Invalid GreenLake user identifier") from None
    username = value.get("username")
    if not isinstance(username, str) or not username.strip() or len(username) > 320:
        raise HTTPException(502, "Invalid GreenLake username")
    stamp = value.get("lastLogin")
    return {"id": identifier, "username": username,
            "lastLogin": stamp if isinstance(stamp, str) and len(stamp) <= 100 else None}


class GreenLakeUsers:
    """Use vaulted credentials, verified TLS, fixed URLs and explicit API outcomes."""

    def __init__(self, credential, client, throttle):
        """Build a renewable workspace OAuth client or use a vaulted bearer token."""
        self.client = client
        self.throttle = throttle
        self.resource_url = USERS_URL
        self.oauth = None
        # Resolve only supported vaulted authentication shapes, never a caller-supplied URL.
        self.token = next((credential[k] for k in ("access_token", "api_key", "apikey", "token", "key")
                           if isinstance(credential.get(k), str) and credential[k]), None)
        secret = credential.get("client_secret") or credential.get("api_secret")
        client_id = credential.get("client_id") or (credential.get("api_key") if secret else None)
        if isinstance(client_id, str) and isinstance(secret, str) and client_id and secret:
            try:
                workspace = str(uuid.UUID(credential["workspace_id"]))
            except (KeyError, ValueError, TypeError, AttributeError):
                raise HTTPException(400, "Workspace OAuth credentials need a valid workspace_id in the vault") from None
            self.oauth = ArubaClient({"api_version": "new_central", "workspace_id": workspace,
                                      "client_id": client_id, "client_secret": secret})
        if not self.oauth and not self.token:
            raise HTTPException(400, "Select a GreenLake bearer token or workspace OAuth credential")

    async def request(self, method, identifier="", **kwargs):
        """Refresh expired OAuth once; never expose vendor responses or credentials."""
        # Only a read may refresh and retry; DELETE must remain single-attempt.
        for attempt in range(2):
            try:
                token = await self.oauth._ensure_token(self.client) if self.oauth else self.token
                await self.throttle()
                response = await self.client.request(
                    method, self.resource_url + ("/" + identifier if identifier else ""),
                    headers={"Authorization": "Bearer " + token}, **kwargs)
            except httpx.HTTPStatusError as exc:
                raise HTTPException(
                    502, f"GreenLake OAuth token exchange failed (HTTP {exc.response.status_code}). "
                    "Check the workspace ID, client ID and client secret in the vault.") from None
            except (httpx.HTTPError, ValueError, TypeError):
                raise HTTPException(502, "GreenLake connection or authentication failed") from None
            if response.status_code == 401 and self.oauth and not attempt and method == "GET":
                self.oauth._token_state().clear()
                continue
            if response.status_code == 404 and identifier and method == "GET":
                return response
            if not 200 <= response.status_code < 300:
                detail = f"GreenLake {method} failed (HTTP {response.status_code})"
                if response.status_code == 401:
                    detail += (". Check this client's access to the selected GreenLake workspace."
                               if self.oauth else ". Use a current GreenLake access token or a vaulted "
                               "client ID, client secret and workspace ID; a client ID alone is not a bearer token.")
                raise GreenLakeRequestError(method, response.status_code, detail)
            if len(response.content) > 2 * 1024 * 1024:
                raise HTTPException(502, "Oversized GreenLake response")
            if response.content:
                try:
                    body = response.json()
                except ValueError:
                    raise HTTPException(502, "Invalid GreenLake JSON response") from None
                if isinstance(body, dict) and (
                        body.get("result") == "failed" or body.get("status") in ("failed", "error")
                        or body.get("error")):
                    raise HTTPException(502, "GreenLake returned a failed operation")
            return response

    async def users(self):
        """Read all bounded pages; a partial or inconsistent list cannot authorize purging."""
        rows, seen, total, offset = [], set(), None, 0
        while len(rows) < MAX_USERS:
            # Identity v1 defines offset as pages to skip, not a row index.
            response = await self.request("GET", params={"offset": offset, "limit": 600})
            page = response.json()
            if (not isinstance(page, dict) or not isinstance(page.get("items"), list)
                    or type(page.get("total")) is not int or page["total"] < 0
                    or type(page.get("count")) is not int or page["count"] != len(page["items"])
                    or type(page.get("offset")) is not int or page["offset"] != offset):
                raise HTTPException(502, "Incomplete GreenLake user list")
            if total is not None and page["total"] != total:
                raise HTTPException(502, "GreenLake users changed during pagination; retry the audit")
            total = page["total"]
            if total > MAX_USERS or len(rows) + page["count"] > total:
                raise HTTPException(502, "GreenLake user list exceeds audit limits")
            for value in page["items"]:
                user = project_user(value)
                if user["id"] in seen:
                    raise HTTPException(502, "Duplicate GreenLake user evidence")
                seen.add(user["id"])
                rows.append(user)
            if len(rows) == total:
                return rows
            if not page["items"]:
                raise HTTPException(502, "Incomplete GreenLake user pagination")
            offset += 1
        raise HTTPException(502, "GreenLake user list exceeds audit limits")

    async def get(self, identifier):
        """Read one freshly verified workspace membership, not a cached login."""
        response = await self.request("GET", identifier)
        return None if response.status_code == 404 else project_user(response.json())

    async def remove(self, identifier):
        """Remove only workspace membership and verify disappearance without retrying DELETE."""
        await self.request("DELETE", identifier)
        for attempt in range(3):
            if await self.get(identifier) is None:
                return "removed"
            if attempt < 2:
                await asyncio.sleep(1)
        return "pending"


class AccountCompliance:
    """Persist policy separately from cached evidence and serialize each instance's work."""

    def __init__(self, hub, *, client_factory=httpx.AsyncClient):
        """Warm the tenant-sharded, owner-only JSON cache before the hub event loop starts."""
        self.hub = hub
        self.client_factory = client_factory
        self.cache, self.files = {}, {}
        self.operations = weakref.WeakValueDictionary()
        self.policy_lock = asyncio.Lock()
        self.http_lock, self.next_request = asyncio.Lock(), 0.0
        self.staleness = StalenessPolicy()
        for tenant in hub.state.tenant_state.get("tenants", {}):
            self.cache[tenant] = self.cache_file(tenant).load() or {}

    def cache_file(self, tenant):
        """Create only the named tenant's writer, including tenants added after startup."""
        if tenant not in self.files:
            directory = hashlib.sha256(tenant.encode()).hexdigest()
            path = os.path.join(self.hub.state.data_dir, "tenants", directory, "compliance", "accounts.json")
            self.files[tenant] = JsonCacheFile(
                "Compliance accounts", lambda: path, lambda: self.cache.get(tenant, {}))
        return self.files[tenant]

    async def throttle(self):
        """Keep all instances together below GreenLake's 300-request/minute workspace limit."""
        async with self.http_lock:
            await asyncio.sleep(max(0, self.next_request - time.monotonic()))
            self.next_request = time.monotonic() + 0.3

    def effective(self, instance):
        """A protected account cannot be removed through a sibling tenant instance."""
        return {**instance, "protected": [
            e for r in self.instances(instance["tenant_id"]) for e in r["protected"]]}

    def instances(self, tenant):
        """Return only this tenant's explicitly assigned connections."""
        return [r for r in self.hub.state.system_state.get("global_config", {}).get(STORE, [])
                if access.same_tenant(r.get("tenant_id"), tenant)]

    def instance(self, tenant, identifier):
        """Hide nonexistent and cross-tenant instance identifiers."""
        record = next((r for r in self.instances(tenant) if r["id"] == identifier), None)
        if record is None:
            raise HTTPException(404, "Account-audit instance not found")
        return record

    def revision(self, instance):
        """Bind approval and evidence to the vault reference's current metadata revision."""
        ref = instance["vault_credential"]
        metadata = next((s for s in cred_vault.list_secrets(self.hub, ref["bucket"])
                         if s["name"] == ref["name"] and s["automation"]), None)
        if metadata is None:
            raise HTTPException(409, "Vault credential is unavailable or not automation-readable")
        return hashlib.sha256(json.dumps(
            [ref, metadata.get("updated_at"), metadata.get("store")], sort_keys=True).encode()).hexdigest()

    async def save(self):
        """Commit security policy and pending removal intent, surfacing storage failures."""
        try:
            await self.hub.state.save_state_now()
        except Exception:  # noqa: BLE001 -- persistence errors may embed private state
            logger.error("Account-compliance security state could not be persisted")
            raise HTTPException(503, "Account-compliance state could not be saved") from None

    async def save_outcome(self, operation_error=None):
        """Persist final history, preserving only the explicitly supplied operation failure."""
        try:
            await self.save()
        except HTTPException:
            if operation_error is None:
                raise
            logger.error("Compliance outcome could not be saved; retaining the operation failure")
            if isinstance(operation_error, HTTPException):
                raise HTTPException(
                    operation_error.status_code,
                    f"{operation_error.detail}; additionally, the final outcome could not be saved",
                    headers=operation_error.headers) from None
            raise operation_error

    async def credential(self, tenant, instance):
        """Resolve privately and bind approval to the actual value, not just its timestamp."""
        try:
            value = await cred_vault.automation_get(self.hub, tenant, instance["vault_credential"]["name"])
            if not isinstance(value, dict):
                raise TypeError("Invalid credential shape")
            fingerprint = hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()
            return value, fingerprint
        except Exception:  # noqa: BLE001 -- vault errors may contain credentials
            logger.error("Account-compliance vault credential could not be resolved")
            raise HTTPException(409, "Vault credentials unavailable; audit and removal blocked") from None

    async def add(self, tenant, name, ref):
        """Create a distinct vault-linked instance; no accounts are touched."""
        # New connections never inherit a destructive policy.
        if not isinstance(name, str) or not name.strip() or len(name) > 120:
            raise HTTPException(400, "Enter an instance name of at most 120 characters")
        record = {"id": str(uuid.uuid4()), "tenant_id": tenant, "name": name.strip(),
                  "vault_credential": ref, "period_days": 90, "protected": [],
                  "auto_purge": False, "generation": 1, "history": []}
        async with self.policy_lock:
            records = self.hub.state.system_state.setdefault("global_config", {}).setdefault(STORE, [])
            if any(r["name"].casefold() == name.strip().casefold() for r in self.instances(tenant)):
                raise HTTPException(409, "This tenant already has an instance with that name")
            if any(r["vault_credential"] == ref for r in self.instances(tenant)):
                raise HTTPException(409, "This vault credential already has an account-audit instance")
            records.append(record)
            try:
                await self.save()
            except HTTPException:
                records.remove(record)
                raise
        return record["id"]

    async def remove_instance(self, tenant, identifier, name, confirmed):
        """Remove only a confirmed local connection, never its vault secret or vendor records."""
        self.instance(tenant, identifier)
        if confirmed is not True or not isinstance(name, str):
            raise HTTPException(400, "Confirm the named instance removal")
        # Wait for collection/removal work, then serialize against policy changes.
        async with self.operations.setdefault(identifier, asyncio.Lock()):
            async with self.policy_lock:
                record = self.instance(tenant, identifier)
                if name != record["name"]:
                    raise HTTPException(409, "Instance name changed; reload and confirm again")
                if any(h["outcome"] == "pending" for field in ("history", "credential_history")
                       for h in record.get(field, [])):
                    raise HTTPException(409, "Resolve pending vendor removals before removing this instance")
                # Removing a connection must not silently unprotect a sibling's targets.
                siblings = [r for r in self.instances(tenant) if r["id"] != identifier]
                transfers = []
                for field, key in (("protected", "username"), ("protected_credentials", "client_id")):
                    remaining = {(p["id"], p[key].casefold() if key == "username" else p[key])
                                 for r in siblings for p in r.get(field, [])}
                    for protection in record.get(field, []):
                        pair = (protection["id"], protection[key].casefold()
                                if key == "username" else protection[key])
                        if not siblings or pair in remaining:
                            continue
                        target = next((r for r in sorted(siblings, key=lambda r: r["id"])
                                       if field == "protected" and any(
                                           p["id"] == protection["id"] for p in r.get(field, []))), None)
                        if target is None:
                            raise HTTPException(
                                409, "Save this instance's protections on a remaining instance before removing it")
                        transfers.append((target, copy.deepcopy(protection)))
                records = self.hub.state.system_state["global_config"][STORE]
                position = records.index(record)
                backups = {r["id"]: copy.deepcopy(r["protected"]) for r, _ in transfers}
                for target, protection in transfers:
                    if protection not in target["protected"]:
                        target["protected"].append(protection)
                records.pop(position)
                try:
                    await self.save()
                except HTTPException:
                    records.insert(position, record)
                    for target, _ in transfers:
                        target["protected"] = backups[target["id"]]
                    raise
            self.cache.get(tenant, {}).pop(identifier, None)
            self.cache_file(tenant).schedule_save()
            credentials = getattr(self.hub, "credential_compliance", None)
            if credentials is not None:
                credentials.cache.get(tenant, {}).pop(identifier, None)
                credentials.cache_file(tenant).schedule_save()

    async def set_policy(self, tenant, identifier, body):
        """Save explicit exemptions and bind removal approval to a complete fresh audit."""
        # Reject coerced booleans, arbitrary account IDs and unbounded selections.
        if (type(body.get("period_days")) is not int or not 1 <= body["period_days"] <= 3650
                or type(body.get("auto_purge")) is not bool
                or not isinstance(body.get("protected_ids"), list)
                or len(body["protected_ids"]) > MAX_USERS
                or any(not isinstance(i, str) for i in body["protected_ids"])):
            raise HTTPException(400, "Invalid account-compliance policy")
        async with self.policy_lock:
            instance = self.instance(tenant, identifier)
            old = copy.deepcopy(instance)
            # Previously protected missing users stay selectable; new IDs must come from evidence.
            audit = self.cache.get(tenant, {}).get(identifier, {})
            known = {u["id"]: u for u in audit.get("users", [])}
            known.update({u["id"]: u for u in instance["protected"] if u["id"] not in known})
            if any(i not in known for i in body["protected_ids"]):
                raise HTTPException(400, "Select protected accounts from this instance's audited user list")
            exemptions = [{"id": i, "username": known[i]["username"]}
                          for i in sorted(set(body["protected_ids"]))]
            # Keep historical names while the stable identity remains explicitly protected.
            exemptions.extend(copy.deepcopy(p) for p in instance["protected"]
                              if p["id"] in body["protected_ids"] and p not in exemptions)
            revision = self.revision(instance) if body["auto_purge"] else None
            safer_change = (instance["auto_purge"] and body["auto_purge"]
                            and instance.get("approved_revision") == revision
                            and instance.get("approved_fingerprint") == audit.get("fingerprint")
                            and body["period_days"] == instance["period_days"]
                            and all(e in exemptions for e in instance["protected"]))
            if body["auto_purge"] and not safer_change and (
                    not exemptions or body.get("confirm_workspace_removal") is not True
                    or audit.get("error") or audit.get("revision") != revision or not audit.get("fingerprint")
                    or self.staleness.age(audit.get("fetched_at")) is None
                    or self.staleness.age(audit["fetched_at"]) > 300):
                raise HTTPException(409, "Run a fresh complete audit, protect essential accounts, and confirm workspace removal")
            instance.update(period_days=body["period_days"], protected=exemptions,
                            auto_purge=body["auto_purge"], approved_revision=revision,
                            approved_fingerprint=(instance.get("approved_fingerprint") if safer_change
                                                  else audit.get("fingerprint") if body["auto_purge"] else None),
                            generation=instance["generation"] + 1)
            try:
                await self.save()
            except HTTPException:
                instance.clear()
                instance.update(old)
                raise

    def report(self, tenant):
        """Serve secret-free cached rows; invalid, stale or changed sources stay Unknown."""
        # Reports inspect vault metadata only; rendering never resolves secret values or calls the vendor.
        rows, now = [], time.time()
        for instance in self.instances(tenant):
            audit = self.cache.get(tenant, {}).get(instance["id"], {})
            try:
                revision = self.revision(instance)
            except HTTPException:
                revision = None
            stale = self.staleness.classify(audit.get("fetched_at"), now)
            usable = (revision is not None and revision == audit.get("revision")
                      and not audit.get("error") and stale not in (EXPIRED, MISSING))
            effective = self.effective(instance)
            users = [{**u, "status": user_status(u, effective, now) if usable else
                      ("protected" if protected(u, effective["protected"]) else "unknown")}
                     for u in audit.get("users", [])]
            # A later re-addition is visible, while uncertain deletion attempts remain blocked.
            removed = {h["id"] for h in instance["history"] if h["outcome"] in ("removed", "already_absent")
                       and h["at"] >= int(audit.get("fetched_at", 0))}
            users = [u for u in users if u["id"] not in removed]
            pending = {h["id"] for h in instance["history"] if h["outcome"] == "pending"}
            for user in users:
                if user["id"] in pending and user["status"] != "protected":
                    user["status"] = "unknown"
            rows.append({"id": instance["id"], "name": instance["name"],
                         "vault_name": instance["vault_credential"]["name"],
                         "period_days": instance["period_days"], "auto_purge": instance["auto_purge"],
                         "approval_current": (revision is not None and revision == instance.get("approved_revision")
                                              and audit.get("fingerprint") == instance.get("approved_fingerprint")),
                         "protected": instance["protected"], "users": users, "history": instance["history"],
                         "fetched_at": audit.get("fetched_at"), "cached": stale in (STALE, EXPIRED),
                         "error": audit.get("error") or ("" if usable else "No current complete audit"),
                         "counts": {s: sum(u["status"] == s for u in users)
                                    for s in ("active", "inactive", "protected", "unknown")}})
        return {"instances": rows, "vault_names": [
            s["name"] for s in cred_vault.list_secrets(self.hub, tenant) if s["automation"]]}

    async def audit(self, tenant, identifier):
        """Explicitly collect users without making any external writes."""
        # Reject caller-controlled identifiers before retaining an operation lock.
        self.instance(tenant, identifier)
        lock = self.operations.setdefault(identifier, asyncio.Lock())
        async with lock:
            instance = copy.deepcopy(self.instance(tenant, identifier))
            previous = self.cache.setdefault(tenant, {}).get(identifier, {})
            if time.time() - previous.get("attempted_at", 0) < 300:
                raise HTTPException(429, "Wait five minutes between account audits")
            audit = {**previous, "attempted_at": time.time()}
            self.cache[tenant][identifier] = audit
            try:
                revision = self.revision(instance)
                credential, fingerprint = await self.credential(tenant, instance)
                async with self.client_factory(timeout=15, follow_redirects=False) as client:
                    users = await GreenLakeUsers(credential, client, self.throttle).users()
                current = self.instance(tenant, identifier)
                _, current_fingerprint = await self.credential(tenant, current)
                if (current["vault_credential"] != instance["vault_credential"]
                        or self.revision(current) != revision or current_fingerprint != fingerprint):
                    raise HTTPException(409, "Account-audit credentials changed; repeat the audit")
                audit.update(users=users, revision=revision, fingerprint=fingerprint,
                             fetched_at=time.time(), error="")
                # A complete later list can resolve disappearance, never authorize a second DELETE.
                present = {u["id"] for u in users}
                for action in current["history"]:
                    if action["outcome"] == "pending" and action["id"] not in present:
                        action.update(outcome="already_absent", at=int(time.time()))
                await self.save()
            except HTTPException as exc:
                audit["error"] = str(exc.detail)
                raise
            except Exception:  # noqa: BLE001 -- sanitize vault/transport failures
                audit["error"] = "Account audit failed; no users were removed"
                logger.error("Account-compliance collection failed")
                raise HTTPException(502, audit["error"]) from None
            finally:
                self.cache_file(tenant).schedule_save()

    async def purge(self, tenant, identifier, identifiers, *, actor="Tenant administrator"):
        """Durably record a bounded intent batch, recheck each account, and never retry DELETE."""
        # Unknown or foreign instances must not grow the hub's permanent lock map.
        self.instance(tenant, identifier)
        lock = self.operations.setdefault(identifier, asyncio.Lock())
        async with lock:
            credential, fingerprint = await self.credential(tenant, self.instance(tenant, identifier))
            async with self.policy_lock:
                instance = self.instance(tenant, identifier)
                revision = self.revision(instance)
                report = next(r for r in self.report(tenant)["instances"] if r["id"] == identifier)
                eligible = {u["id"]: u for u in report["users"] if u["status"] == "inactive"}
                if (not instance["auto_purge"] or not instance["protected"]
                        or instance.get("approved_revision") != revision or report["error"]
                        or instance.get("approved_fingerprint") != fingerprint):
                    raise HTTPException(409, "A current, explicitly approved removal policy is required")
                if (not isinstance(identifiers, list) or not identifiers or len(identifiers) > BATCH_SIZE
                        or any(not isinstance(i, str) or i not in eligible for i in identifiers)
                        or len(set(identifiers)) != len(identifiers)):
                    raise HTTPException(409, "Confirm at most 100 currently eligible accounts")
                generation = instance["generation"]
                actions = [{"id": i, "username": eligible[i]["username"], "at": int(time.time()),
                            "outcome": "not_attempted", "actor": actor} for i in identifiers]
                old_history = instance["history"]
                resolved = [h for h in old_history if h["outcome"] != "pending"][-2000:]
                instance["history"] = [h for h in old_history if h["outcome"] == "pending"] + resolved + actions
                try:
                    await self.save()
                except HTTPException:
                    instance["history"] = old_history
                    raise
            operation_error = None
            try:
                async with self.client_factory(timeout=15, follow_redirects=False) as client:
                    provider = GreenLakeUsers(credential, client, self.throttle)
                    for action in actions:
                        user = await provider.get(action["id"])
                        if user is None:
                            action["outcome"] = "already_absent"
                            continue
                        # Serialize protection/policy saves against the final DELETE decision.
                        async with self.policy_lock:
                            current = self.instance(tenant, identifier)
                            if (current["generation"] != generation or self.revision(current) != revision
                                    or not current["auto_purge"]):
                                action["outcome"] = "policy_changed"
                                break
                            if (user["id"] != action["id"] or user["username"] != action["username"]):
                                action["outcome"] = "identity_changed"
                            elif protected(user, self.effective(current)["protected"]):
                                action["outcome"] = "protected"
                            elif user_status(user, current, time.time()) != "inactive":
                                action["outcome"] = "no_longer_inactive"
                            else:
                                action["outcome"] = "pending"
                                try:
                                    await self.save()
                                except HTTPException:
                                    action["outcome"] = "not_attempted"
                                    raise
                                action["outcome"] = await provider.remove(user["id"])
                        # A batch uses at most about 200 requests/minute per instance.
                        await asyncio.sleep(1)
            except HTTPException as exc:
                operation_error = exc
                logger.warning("Account-compliance removal stopped: %s", exc.detail)
                raise
            except Exception:  # noqa: BLE001 -- never log credential-bearing failures
                logger.error("Account-compliance removal outcome is uncertain")
                operation_error = HTTPException(502, "Removal outcome unknown; review the action history")
                raise operation_error from None
            except BaseException as exc:
                operation_error = exc
                raise
            finally:
                # Only requests that may have reached DELETE remain pending; unstarted rows are distinct.
                await self.save_outcome(operation_error)
        return actions

    async def cycle(self):
        """Audit daily and drain bounded approved batches on a five-minute floor."""
        # Serialize every connection so multiple instances cannot multiply vendor request rates.
        semaphore = asyncio.Semaphore(1)
        tenants = self.hub.state.tenant_state.get("tenants", {})
        async def process(tenant, identifier):
            """Keep failures isolated without silently losing the instance's diagnostics."""
            async with semaphore:
                # A failed/expired source must be recollected before any eligible batch is considered.
                try:
                    audit = self.cache.get(tenant, {}).get(identifier, {})
                    if (not audit.get("fetched_at") or time.time() - audit["fetched_at"] >= DAY
                            or audit.get("error")):
                        await self.audit(tenant, identifier)
                    instance = self.instance(tenant, identifier)
                    if instance["auto_purge"]:
                        report = next(r for r in self.report(tenant)["instances"] if r["id"] == identifier)
                        uncertain = {h["id"] for h in instance["history"] if h["outcome"] == "pending"}
                        candidates = [u["id"] for u in report["users"]
                                      if u["status"] == "inactive" and u["id"] not in uncertain][:BATCH_SIZE]
                        if candidates:
                            await self.purge(tenant, identifier, candidates, actor="Scheduled tenant policy")
                except HTTPException as exc:
                    if exc.status_code != 429:
                        logger.warning("Account-compliance cycle stopped: %s", exc.detail)
        await asyncio.gather(*(process(t, r["id"]) for t in tenants for r in self.instances(t)))

    async def run_loop(self):
        """Use the standard serial, self-recovering loop; no overlapping sweeps."""
        await run_sync_loop(stagger=60, body=self.cycle, delay=lambda: 300,
                            error_label="Account-compliance sweep failed")

    async def close(self):
        """Flush warm-start evidence and stop only this service's cache flushers."""
        for cache in self.files.values():
            for task in list(cache._tasks):
                task.cancel()
            await asyncio.gather(*list(cache._tasks), return_exceptions=True)
            await cache.flush_now()
