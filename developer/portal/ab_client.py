"""Unmounted, trusted portal-side AppBuilder client; not a manager IPC service.

The caller must authenticate its browser session and durably journal an
actor-bound intent before a write. Ambiguous writes are never retried here.
"""

from __future__ import annotations

import asyncio
import json
import re
import ssl
import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import httpx

from .authorization import VerifiedEntraIdentity

_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}\Z", re.ASCII)
_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}\Z", re.ASCII)
_SHA = re.compile(r"[a-f0-9]{40}\Z", re.ASCII)
_STATUSES = frozenset({"pending", "writing", "created", "conflict", "unknown", "failed"})
_LIMIT = 65536


class ABUnavailable(Exception):
    """The operation could not be verified; writes may have taken effect."""


def _uuid(value):
    """Require the canonical request identifier accepted by AB."""
    try:
        parsed = uuid.UUID(value)
    except (ValueError, TypeError, AttributeError):
        raise ValueError("Invalid operation ID") from None
    if str(parsed) != value:
        raise ValueError("Invalid operation ID")
    return value


def _repository(value):
    """Require one canonical repository name without URL syntax."""
    if not isinstance(value, str) or not _REPO.fullmatch(value) or len(value) > 201:
        raise ValueError("Invalid repository")
    return value.lower()


def _sha(value):
    """Require a full immutable commit identifier."""
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise ValueError("Invalid commit")
    return value


def _unique_pairs(pairs):
    """Reject ambiguous JSON field names."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


@dataclass(frozen=True)
class ABRecord:
    """Verified journal status; the caller must still fence its durable intent."""

    actor: VerifiedEntraIdentity
    operation_id: str
    status: str
    intent: dict
    pr_url: str | None = None
    pr_number: int | None = None
    review_status: str | None = None


class ABClient:
    """Use a private mTLS endpoint and server-held delegated user token."""

    def __init__(self, base_url, tls_context, broker):
        """Accept only a fixed HTTPS origin and verified TLS configuration."""
        if not isinstance(base_url, str):
            raise TypeError("Invalid AB origin")
        try:
            parsed = urlsplit(base_url)
            port = parsed.port
        except (ValueError, TypeError):
            raise ValueError("Invalid AB origin") from None
        if (
            parsed.scheme != "https" or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment
            or "\\" in base_url or any(ord(char) <= 32 for char in base_url)
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ValueError("Invalid AB origin")
        if (
            not isinstance(tls_context, ssl.SSLContext)
            or tls_context.verify_mode != ssl.CERT_REQUIRED
            or not tls_context.check_hostname
        ):
            raise ValueError("Verified TLS is required")
        self._origin = urlunsplit(("https", parsed.netloc, "", "", ""))
        self._tls = tls_context
        self._broker = broker

    async def dev_head(self, lm_token, repository):
        """Resolve the current dev SHA after independent AB authorization."""
        repository = _repository(repository)
        actor, status, data = await self._request(
            lm_token, "GET", "/v1/developer-environments/dev-head",
            params={"repository": repository},
        )
        if (status != 200 or not isinstance(data, dict)
                or set(data) != {"repository", "base", "base_sha"}
                or not isinstance(data["repository"], str)
                or data["repository"].lower() != repository or data["base"] != "dev"):
            raise ABUnavailable("AB response could not be verified")
        try:
            return actor, _sha(data["base_sha"])
        except (TypeError, ValueError):
            raise ABUnavailable("AB response could not be verified") from None

    async def create_branch(self, lm_token, operation_id, repository, branch, base_sha):
        """Attempt one journaled create-only branch operation; never retry."""
        operation_id, repository, base_sha = _uuid(operation_id), _repository(repository), _sha(base_sha)
        if not isinstance(branch, str) or not _BRANCH.fullmatch(branch):
            raise ValueError("Invalid branch")
        body = {"request_id": operation_id, "repository": repository, "branch": branch,
                "base": "dev", "base_sha": base_sha}
        actor, status, data = await self._request(
            lm_token, "POST", "/v1/developer-environments/branches", json=body,
        )
        intent = {"action": "create_branch", "repository": repository, "branch": branch,
                  "base": "dev", "base_sha": base_sha}
        return self._record(actor, operation_id, intent, status, data, is_post=True)

    async def create_pr(self, lm_token, operation_id, repository, branch_operation_id,
                        expected_head_sha, title, intent_text):
        """Attempt one journaled PR operation; never retry or infer review success."""
        operation_id, repository = _uuid(operation_id), _repository(repository)
        branch_operation_id, expected_head_sha = _uuid(branch_operation_id), _sha(expected_head_sha)
        if (not isinstance(title, str) or not title.strip() or len(title) > 200
                or not isinstance(intent_text, str) or not intent_text.strip() or len(intent_text) > 4000):
            raise ValueError("Invalid PR intent")
        title, intent_text = title.strip(), intent_text.strip()
        body = {"request_id": operation_id, "repository": repository,
                "branch_operation_id": branch_operation_id, "expected_head_sha": expected_head_sha,
                "title": title, "intent": intent_text}
        actor, status, data = await self._request(
            lm_token, "POST", "/v1/developer-environments/pull-requests", json=body,
        )
        intent = {"action": "create_pr", "repository": repository,
                  "branch_operation_id": branch_operation_id, "expected_head_sha": expected_head_sha,
                  "title": title, "intent_text": intent_text}
        return self._record(actor, operation_id, intent, status, data, is_post=True)

    async def status(self, lm_token, operation_id, expected_intent):
        """Read an operation only against a caller's persisted immutable intent."""
        operation_id = _uuid(operation_id)
        if not isinstance(expected_intent, dict) or expected_intent.get("action") not in ("create_branch", "create_pr"):
            raise ValueError("Invalid operation intent")
        expected_intent = dict(expected_intent)
        repository = _repository(expected_intent.get("repository"))
        if repository != expected_intent["repository"]:
            raise ValueError("Invalid operation intent")
        if expected_intent["action"] == "create_branch":
            if (set(expected_intent) != {"action", "repository", "branch", "base", "base_sha"}
                    or not isinstance(expected_intent["branch"], str)
                    or not _BRANCH.fullmatch(expected_intent["branch"])
                    or expected_intent["base"] != "dev"):
                raise ValueError("Invalid operation intent")
            _sha(expected_intent["base_sha"])
        else:
            if set(expected_intent) != {
                "action", "repository", "branch_operation_id", "expected_head_sha", "title", "intent_text",
            }:
                raise ValueError("Invalid operation intent")
            _uuid(expected_intent["branch_operation_id"])
            _sha(expected_intent["expected_head_sha"])
            title, text = expected_intent["title"], expected_intent["intent_text"]
            if (not isinstance(title, str) or not title or title != title.strip() or len(title) > 200
                    or not isinstance(text, str) or not text or text != text.strip() or len(text) > 4000):
                raise ValueError("Invalid operation intent")
        actor, status, data = await self._request(
            lm_token, "GET", f"/v1/developer-environments/operations/{operation_id}",
            params={"repository": repository, "action": expected_intent["action"]},
        )
        return self._record(actor, operation_id, expected_intent, status, data, is_post=False)

    async def _request(self, lm_token, method, path, **kwargs):
        """Exchange in server memory and perform one bounded, nonredirecting call."""
        delegated = await self._broker.exchange(lm_token)
        if type(delegated.identity) is not VerifiedEntraIdentity or not isinstance(delegated.access_token, str):
            raise ABUnavailable("AB authorization unavailable")
        try:
            async with asyncio.timeout(15), httpx.AsyncClient(
                verify=self._tls, trust_env=False, follow_redirects=False, timeout=10,
            ) as client, client.stream(
                method, self._origin + path,
                headers={"Authorization": f"Bearer {delegated.access_token}",
                         "Accept-Encoding": "identity"},
                **kwargs,
            ) as response:
                if response.headers.get("content-encoding", "identity").lower() != "identity":
                    raise ABUnavailable("AB response could not be verified")
                content = bytearray()
                async for chunk in response.aiter_raw():
                    if len(chunk) > _LIMIT - len(content):
                        raise ABUnavailable("AB response could not be verified")
                    content.extend(chunk)
                data = json.loads(content, object_pairs_hook=_unique_pairs)
                return delegated.identity, response.status_code, data
        except (httpx.HTTPError, TimeoutError, ValueError, UnicodeError, RecursionError):
            raise ABUnavailable("AB response could not be verified") from None

    @staticmethod
    def _record(actor, operation_id, expected, status_code, data, *, is_post):
        """Match journal result to the original intent and verified actor."""
        if not isinstance(data, dict) or not isinstance(data.get("intent"), dict):
            raise ABUnavailable("AB operation outcome is unknown")
        intent = {**expected, "tenant": actor.tenant_id, "actor": actor.object_id}
        state = data.get("status")
        codes = {"created": 200, "pending": 202, "writing": 202,
                 "conflict": 409, "unknown": 409, "failed": 503}
        if (data.get("id") != operation_id or data["intent"] != intent
                or not isinstance(state, str) or state not in _STATUSES
                or type(data.get("created_at")) is not int
                or status_code != (codes[state] if is_post else 200)):
            raise ABUnavailable("AB operation outcome is unknown")
        url, number, review = None, None, None
        if state == "created" and expected["action"] == "create_pr":
            url, number, review = data.get("pr_url"), data.get("pr_number"), data.get("review_status")
            if (type(number) is not int or number < 1
                    or not isinstance(url, str)
                    or url.lower() != f"https://github.com/{expected['repository']}/pull/{number}".lower()
                    or not isinstance(review, str)
                    or review not in {"pending", "running", "dispatched", "unknown"}):
                raise ABUnavailable("AB operation outcome is unknown")
        return ABRecord(actor, operation_id, state, dict(intent), url, number, review)
