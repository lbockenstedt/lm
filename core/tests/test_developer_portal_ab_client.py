"""Offline tests for the unmounted portal-to-AB transport."""

import asyncio
import gzip
import ipaddress
import json
import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from developer.portal import ab_client as module
from developer.portal.authorization import VerifiedEntraIdentity

OPERATION = "00000000-0000-4000-8000-000000000001"
BRANCH_OPERATION = "00000000-0000-4000-8000-000000000002"
TENANT = "00000000-0000-4000-8000-000000000003"
USER = "00000000-0000-4000-8000-000000000004"
SHA = "a" * 40
IDENTITY = VerifiedEntraIdentity(TENANT, USER, frozenset())


class Broker:
    async def exchange(self, token):
        assert token == "server-held"
        return SimpleNamespace(identity=IDENTITY, access_token="delegated")


def _client(monkeypatch, handler):
    """Route HTTP through a mock while retaining the real async HTTP interface."""
    factory = httpx.AsyncClient
    captured = []

    class ResponseStream(httpx.AsyncByteStream):
        def __init__(self, content):
            self.content = content

        async def __aiter__(self):
            yield self.content

    def streaming_handler(request):
        response = handler(request)
        return httpx.Response(response.status_code, headers=response.headers,
                              stream=ResponseStream(response.content))

    def create(**kwargs):
        captured.append(kwargs)
        kwargs["transport"] = httpx.MockTransport(streaming_handler)
        return factory(**kwargs)

    monkeypatch.setattr(module.httpx, "AsyncClient", create)
    client = module.ABClient("https://ab.internal:8443", ssl.create_default_context(), Broker())
    return client, captured


def _branch_record(**changes):
    intent = {"action": "create_branch", "repository": "owner/repo", "branch": "lrb",
              "base": "dev", "base_sha": SHA, "tenant": TENANT, "actor": USER}
    record = {"id": OPERATION, "status": "created", "created_at": 1, "intent": intent}
    record.update(changes)
    return record


def test_branch_matches_actor_and_intent_and_never_retries(monkeypatch):
    calls = []

    def handler(request):
        calls.append(request)
        assert request.headers["authorization"] == "Bearer delegated"
        assert json.loads(request.content) == {
            "request_id": OPERATION, "repository": "owner/repo", "branch": "lrb",
            "base": "dev", "base_sha": SHA,
        }
        return httpx.Response(200, json=_branch_record())

    client, options = _client(monkeypatch, handler)
    record = asyncio.run(client.create_branch("server-held", OPERATION, "Owner/Repo", "lrb", SHA))
    assert record.actor == IDENTITY
    assert record.status == "created"
    assert len(calls) == 1
    assert options[0]["trust_env"] is False
    assert options[0]["follow_redirects"] is False


@pytest.mark.parametrize("change", [
    {"id": BRANCH_OPERATION}, {"status": "failed"}, {"status": []}, {"created_at": True},
    {"intent": {"action": "create_branch"}}, {"intent": []},
])
def test_wrong_or_ambiguous_record_never_counts_as_success(monkeypatch, change):
    client, _ = _client(monkeypatch, lambda _: httpx.Response(200, json=_branch_record(**change)))
    with pytest.raises(module.ABUnavailable):
        asyncio.run(client.create_branch("server-held", OPERATION, "owner/repo", "lrb", SHA))


def test_unknown_write_is_returned_as_unknown_not_retried(monkeypatch):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(409, json=_branch_record(status="unknown"))

    client, _ = _client(monkeypatch, handler)
    record = asyncio.run(client.create_branch("server-held", OPERATION, "owner/repo", "lrb", SHA))
    assert record.status == "unknown"
    assert len(calls) == 1


@pytest.mark.parametrize("field", ["actor", "tenant", "branch", "base_sha"])
def test_wrong_actor_or_intent_is_never_accepted(monkeypatch, field):
    record = _branch_record()
    record["intent"][field] = "unexpected"
    client, _ = _client(monkeypatch, lambda _: httpx.Response(200, json=record))
    with pytest.raises(module.ABUnavailable):
        asyncio.run(client.create_branch("server-held", OPERATION, "owner/repo", "lrb", SHA))


def test_lost_response_never_retries(monkeypatch):
    calls = []

    def handler(request):
        calls.append(request)
        raise httpx.ReadTimeout("private details", request=request)

    client, _ = _client(monkeypatch, handler)
    with pytest.raises(module.ABUnavailable, match="could not be verified"):
        asyncio.run(client.create_branch("server-held", OPERATION, "owner/repo", "lrb", SHA))
    assert len(calls) == 1


def test_status_uses_persisted_intent_and_http_200_for_unknown(monkeypatch):
    record = _branch_record(status="unknown")
    client, _ = _client(monkeypatch, lambda _: httpx.Response(200, json=record))
    expected = {key: value for key, value in record["intent"].items() if key not in ("tenant", "actor")}
    result = asyncio.run(client.status("server-held", OPERATION, expected))
    assert result.status == "unknown"
    expected["base_sha"] = "b" * 40
    with pytest.raises(module.ABUnavailable):
        asyncio.run(client.status("server-held", OPERATION, expected))


def test_pr_binds_confirmed_result_and_does_not_claim_approval(monkeypatch):
    intent = {"action": "create_pr", "repository": "owner/repo",
              "branch_operation_id": BRANCH_OPERATION, "expected_head_sha": SHA,
              "title": "Title", "intent_text": "Intent", "tenant": TENANT, "actor": USER}
    body = {"id": OPERATION, "status": "created", "created_at": 1, "intent": intent,
            "pr_number": 12, "pr_url": "https://github.com/Owner/Repo/pull/12",
            "review_status": "dispatched"}
    client, _ = _client(monkeypatch, lambda _: httpx.Response(200, json=body))
    result = asyncio.run(client.create_pr(
        "server-held", OPERATION, "owner/repo", BRANCH_OPERATION, SHA, "Title", "Intent"))
    assert result.pr_number == 12
    assert result.review_status == "dispatched"
    body["pr_url"] = "https://attacker.invalid/owner/repo/pull/12"
    with pytest.raises(module.ABUnavailable):
        asyncio.run(client.create_pr(
            "server-held", OPERATION, "owner/repo", BRANCH_OPERATION, SHA, "Title", "Intent"))


def test_duplicate_json_and_oversized_response_fail_closed(monkeypatch):
    payloads = [b'{"status":"created","status":"failed"}', b"x" * (module._LIMIT + 1)]
    client, _ = _client(monkeypatch, lambda _: httpx.Response(200, content=payloads.pop(0)))
    for _ in range(2):
        with pytest.raises(module.ABUnavailable):
            asyncio.run(client.create_branch("server-held", OPERATION, "owner/repo", "lrb", SHA))


def test_compressed_response_is_rejected(monkeypatch):
    client, _ = _client(monkeypatch, lambda _: httpx.Response(
        200, headers={"content-encoding": "gzip"}, content=gzip.compress(b"{}")))
    with pytest.raises(module.ABUnavailable):
        asyncio.run(client.create_branch("server-held", OPERATION, "owner/repo", "lrb", SHA))


def test_invalid_head_response_is_not_interpreted_as_sha(monkeypatch):
    client, _ = _client(monkeypatch, lambda _: httpx.Response(
        200, json={"repository": [], "base": "dev", "base_sha": SHA}))
    with pytest.raises(module.ABUnavailable):
        asyncio.run(client.dev_head("server-held", "owner/repo"))


def test_origin_and_tls_require_verification():
    context = ssl.create_default_context()
    for url in ("http://ab.internal", "https://user@ab.internal", "https://ab.internal/path",
                "https://ab.internal?x=1", "https://ab.internal\\evil"):
        with pytest.raises(ValueError):
            module.ABClient(url, context, Broker())
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError):
        module.ABClient("https://ab.internal", context, Broker())


def test_real_local_mtls_transport(tmp_path):
    """Verify hostname and client certificate over a real local TLS socket."""
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(minutes=5))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(ca_key, hashes.SHA256()))

    def certificate(name, server=False):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(minutes=5)))
        if server:
            builder = builder.add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        cert = builder.sign(ca_key, hashes.SHA256())
        cert_path, key_path = tmp_path / (name + ".crt"), tmp_path / (name + ".key")
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
        return str(cert_path), str(key_path)

    ca_path = tmp_path / "ca.crt"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    server_cert, server_key = certificate("server", server=True)
    client_cert, client_key = certificate("client")
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(server_cert, server_key)
    server_context.load_verify_locations(str(ca_path))
    server_context.verify_mode = ssl.CERT_REQUIRED
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(5)
    errors = []

    def serve():
        try:
            with listener.accept()[0] as raw, server_context.wrap_socket(raw, server_side=True) as peer:
                assert peer.getpeercert()
                request = peer.recv(8192)
                assert b"Authorization: Bearer delegated" in request
                body = json.dumps({"repository": "owner/repo", "base": "dev", "base_sha": SHA}).encode()
                peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode()
                             + b"\r\nConnection: close\r\n\r\n" + body)
        except Exception as exc:  # noqa: BLE001 - report thread failures to the test
            errors.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=serve)
    thread.start()
    context = ssl.create_default_context(cafile=str(ca_path))
    context.load_cert_chain(client_cert, client_key)
    client = module.ABClient(f"https://127.0.0.1:{listener.getsockname()[1]}", context, Broker())
    try:
        actor, sha = asyncio.run(client.dev_head("server-held", "owner/repo"))
        assert (actor, sha) == (IDENTITY, SHA)
    finally:
        thread.join(6)
    assert not thread.is_alive()
    assert not errors
