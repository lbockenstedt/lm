"""End-to-end tests for Ollama model routing in the proxy.

Each test starts the real proxy Handler on a loopback port, in front of fake
Ollama hosts that also listen on loopback. The fakes serve /api/tags and chat
completions, so the tests check what the proxy actually forwards.

Verifies:
- Pinned conversations stay on their host; new ones go to the least busy eligible host
- A removed model repins the conversation; the new pin holds while its host is eligible
- No eligible host gives an explicit 503 JSON with exact Content-Length framing
- Exact-model matching: :latest is equivalent to untagged in both directions; other tags never match
- Hung or unreachable hosts are not eligible; a refused connect before sending moves the chat to another eligible host; a failure after sending is a framed 502 and is never retried
- Discovery runs outside _lock and each chat makes one routing decision
- Thinking stays disabled and stats are still written
- Non-pooled, non-chat and llama.cpp requests keep their routing and skip discovery
"""
import http.client
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

# Ensure proxy module is importable
PROXY_DIR = os.path.join(
    os.path.dirname(__file__),
    "..", "..", "scripts", "copilot-setup", "ollama-proxy",
)
if PROXY_DIR not in sys.path:
    sys.path.insert(0, PROXY_DIR)

import proxy


# ---------------------------------------------------------------------------
# Fake Ollama hosts and HTTP helpers
# ---------------------------------------------------------------------------

class FakeOllama:
    """A loopback stand-in for one Ollama host: /api/tags, chat completions and a generic GET."""

    def __init__(self, models=()):
        self.models = list(models)   # names advertised on /api/tags; tests change this mid-run
        self.tags_delay = 0.0        # seconds to stall /api/tags (a hung host)
        self.drop_chat = False       # close the socket on a chat without answering
        self.raw_chat = None         # if set, a chat is answered with these raw bytes (malformed replies)
        self.paths = []              # every request path seen, in order
        self.chats = []              # parsed chat bodies received
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_GET(self):
                owner.paths.append(self.path)
                if self.path == "/api/tags" and owner.tags_delay:
                    time.sleep(owner.tags_delay)
                self._reply({"models": [{"name": m} for m in owner.models]})

            def do_POST(self):
                owner.paths.append(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                owner.chats.append(json.loads(self.rfile.read(length)))
                if owner.raw_chat is not None:
                    self.wfile.write(owner.raw_chat)
                    self.close_connection = True
                    return
                if owner.drop_chat:
                    self.close_connection = True
                    return
                self._reply({"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]})

            def _reply(self, payload):
                data = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    self.wfile.write(data)
                except BrokenPipeError:
                    pass  # a stalled reply arrives after the proxy has already timed out

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        """Stop the fake host's listener."""
        self.server.shutdown()
        self.server.server_close()


def _dead_port():
    """A loopback port with nothing listening, so connecting to it is refused."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def fakes():
    """Create fake Ollama hosts for one test and close them afterwards."""
    made = []

    def make(models=()):
        made.append(FakeOllama(models))
        return made[-1]

    yield make
    for f in made:
        f.close()


@pytest.fixture
def stack(monkeypatch, tmp_path, fakes):
    """A running proxy with pool "m" = [remote, local]; the local fake is also UPSTREAM."""
    monkeypatch.setattr(proxy, "STATS_DIR", str(tmp_path / "stats"))
    proxy._pins.clear()
    local = fakes()
    remote = fakes()
    monkeypatch.setattr(proxy, "UPSTREAM", ("127.0.0.1", local.port))
    monkeypatch.setattr(proxy, "POOLS", {"m": [("127.0.0.1", remote.port), ("127.0.0.1", local.port)]})
    server = ThreadingHTTPServer(("127.0.0.1", 0), proxy.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield SimpleNamespace(port=server.server_address[1], local=local, remote=remote,
                          stats=tmp_path / "stats")
    server.shutdown()
    server.server_close()
    proxy._pins.clear()


def _request(port, method, path, payload=None):
    """Send one request to the proxy; return (status, lower-cased headers, body bytes)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        body = json.dumps(payload).encode() if payload is not None else None
        conn.request(method, path, body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def _chat(port, model, text="hello"):
    """POST one chat completion for *model*; *text* keys the conversation."""
    return _request(port, "POST", "/v1/chat/completions",
                    {"model": model, "messages": [{"role": "user", "content": text}]})


def _stats_records(stats_dir):
    """Every call record the proxy has written to the stats directory.

    The proxy logs after it has sent the response, so wait briefly for the
    last record to land before reading.
    """
    deadline = time.time() + 5
    while True:
        records = [json.loads(line) for f in stats_dir.glob("*.jsonl") for line in f.read_text().splitlines()]
        if records or time.time() > deadline:
            return records
        time.sleep(0.05)


# ---------------------------------------------------------------------------
# _normalize_model_name
# ---------------------------------------------------------------------------

class TestNormalizeModelName:
    def test_untagged_gets_latest(self):
        assert proxy._normalize_model_name("qwen3.8-27b-64k") == "qwen3.8-27b-64k:latest"

    def test_already_tagged_unchanged(self):
        assert proxy._normalize_model_name("qwen3.8-27b-64k:latest") == "qwen3.8-27b-64k:latest"

    def test_different_tag_preserved(self):
        assert proxy._normalize_model_name("qwen3.8-27b-64k:Q4_K_M") == "qwen3.8-27b-64k:Q4_K_M"


# ---------------------------------------------------------------------------
# Inventory: fresh /api/tags, bounded timeout, exact matching
# ---------------------------------------------------------------------------

class TestInventory:
    def test_fetch_tags_reads_advertised_names(self, fakes):
        """_fetch_tags returns exactly the names a live host advertises."""
        host = fakes(["qwen3.8-27b-64k", "llama3.1:8b"])
        assert proxy._fetch_tags("127.0.0.1", host.port) == {"qwen3.8-27b-64k", "llama3.1:8b"}

    def test_fetch_tags_is_never_cached(self, fakes):
        """A model removed from a host disappears on the next query: no stale inventory."""
        host = fakes(["m"])
        assert proxy._fetch_tags("127.0.0.1", host.port) == {"m"}
        host.models = []
        assert proxy._fetch_tags("127.0.0.1", host.port) == set()

    def test_unreachable_host_advertises_nothing(self):
        """A refused connection means the host is not eligible, and it never raises."""
        assert proxy._fetch_tags("127.0.0.1", _dead_port()) == set()

    def test_stalled_host_advertises_nothing(self, fakes, monkeypatch):
        """A host that stalls /api/tags past TAGS_TIMEOUT is not eligible."""
        host = fakes(["m"])
        host.tags_delay = 1.0
        monkeypatch.setattr(proxy, "TAGS_TIMEOUT", 0.2)
        assert proxy._fetch_tags("127.0.0.1", host.port) == set()

    @pytest.mark.parametrize("advertised, requested, match", [
        ("m", "m", True),
        ("m:latest", "m", True),
        ("m", "m:latest", True),
        ("m:latest", "m:latest", True),
        ("m:Q4_K_M", "m", False),
        ("m:8k", "m:latest", False),
        ("m2:latest", "m", False),
    ])
    def test_advertises_matches_exact_model_only(self, advertised, requested, match):
        """Only the untagged name and :latest are the same model; other tags never match."""
        assert proxy._advertises({advertised}, requested) is match

    def test_pool_key_matches_latest_in_both_directions(self, monkeypatch):
        """A pools.json key and a request match by :latest equivalence, and nothing else."""
        monkeypatch.setattr(proxy, "POOLS", {"m": [("h", 1)], "x:latest": [("h", 2)]})
        assert proxy._pool_hosts("m:latest") == [("h", 1)]
        assert proxy._pool_hosts("x") == [("h", 2)]
        assert proxy._pool_hosts("m:Q4_K_M") is None


# ---------------------------------------------------------------------------
# Routing: end to end through the HTTP handler
# ---------------------------------------------------------------------------

class TestRouting:
    def test_conversation_stays_pinned_to_its_host(self, stack):
        """Both hosts have the model, and the second turn of a conversation stays on the first host."""
        stack.remote.models = ["m"]
        stack.local.models = ["m"]
        assert _chat(stack.port, "m")[0] == 200
        assert _chat(stack.port, "m")[0] == 200
        assert len(stack.remote.chats) == 2
        assert stack.local.chats == []

    def test_new_conversation_goes_to_least_busy_host(self, stack):
        """A new conversation goes to the host with fewer active conversations."""
        stack.remote.models = ["m"]
        stack.local.models = ["m"]
        _chat(stack.port, "m", "first conversation")    # tie -> POOLS order -> remote
        _chat(stack.port, "m", "second conversation")   # remote busy 1, local busy 0 -> local
        assert len(stack.remote.chats) == 1
        assert len(stack.local.chats) == 1
        assert stack.local.chats[0]["messages"][0]["content"] == "second conversation"

    def test_removed_model_repins_and_the_new_pin_holds(self, stack):
        """Model removed from the pinned host: repin to the other host, and keep that pin after the model returns."""
        stack.remote.models = ["m"]
        stack.local.models = ["m"]
        _chat(stack.port, "m")                           # pinned to remote
        stack.remote.models = []                         # model removed from remote
        assert _chat(stack.port, "m")[0] == 200          # repinned to local
        stack.remote.models = ["m"]                      # back on remote, but the pin holds
        assert _chat(stack.port, "m")[0] == 200
        assert len(stack.remote.chats) == 1
        assert len(stack.local.chats) == 2

    def test_no_eligible_host_returns_framed_503(self, stack):
        """No host advertises the model: explicit 503 JSON, exact Content-Length, nothing forwarded."""
        stack.local.models = ["other"]
        status, headers, body = _chat(stack.port, "m")
        assert status == 503
        assert headers["content-length"] == str(len(body))
        assert json.loads(body)["error"]["type"] == "model_unavailable"
        assert stack.remote.chats == [] and stack.local.chats == []
        assert _stats_records(stack.stats)[-1]["status"] == 503

    @pytest.mark.parametrize("advertised, requested", [
        ("m:latest", "m"),
        ("m", "m:latest"),
        ("m:latest", "m:latest"),
        ("m", "m"),
    ])
    def test_latest_is_eligible_in_both_directions(self, stack, advertised, requested):
        """Untagged and :latest name the same model, whichever side carries the tag."""
        stack.remote.models = [advertised]
        assert _chat(stack.port, requested)[0] == 200
        assert len(stack.remote.chats) == 1
        assert stack.local.chats == []

    def test_other_tags_are_never_substituted(self, stack):
        """A different quantization or context on every host is not a match for the requested model."""
        stack.remote.models = ["m:Q4_K_M"]
        stack.local.models = ["m:8k"]
        assert _chat(stack.port, "m")[0] == 503
        assert stack.remote.chats == [] and stack.local.chats == []

    def test_stalled_host_is_skipped(self, stack, monkeypatch):
        """A host that stalls its inventory is skipped in favour of the host that answers."""
        monkeypatch.setattr(proxy, "TAGS_TIMEOUT", 0.2)
        stack.remote.tags_delay = 1.0
        stack.remote.models = ["m"]
        stack.local.models = ["m"]
        assert _chat(stack.port, "m")[0] == 200
        assert stack.remote.chats == []
        assert len(stack.local.chats) == 1

    def test_refused_connect_falls_back_to_eligible_local(self, stack, monkeypatch):
        """Discovery reports both hosts, the remote refuses before anything is sent: the chat is served by local, and its pin moves there."""
        dead = _dead_port()
        real = proxy._fetch_tags
        monkeypatch.setattr(proxy, "_fetch_tags", lambda h, p: {"m"} if p == dead else real(h, p))
        monkeypatch.setattr(proxy, "POOLS", {"m": [("127.0.0.1", dead), ("127.0.0.1", stack.local.port)]})
        stack.local.models = ["m"]
        assert _chat(stack.port, "m")[0] == 200
        assert len(stack.local.chats) == 1
        # Repinned: the next turn stays on local and does not go back to the dead host.
        assert _chat(stack.port, "m")[0] == 200
        assert len(stack.local.chats) == 2

    def test_refused_connect_with_ineligible_local_returns_framed_503(self, stack, monkeypatch):
        """The refused remote is the only candidate and local no longer advertises the model: explicit framed 503, nothing sent."""
        dead = _dead_port()
        real = proxy._fetch_tags
        monkeypatch.setattr(proxy, "_fetch_tags", lambda h, p: {"m"} if p == dead else real(h, p))
        monkeypatch.setattr(proxy, "POOLS", {"m": [("127.0.0.1", dead), ("127.0.0.1", stack.local.port)]})
        stack.local.models = ["other"]
        status, headers, body = _chat(stack.port, "m")
        assert status == 503
        assert headers["content-length"] == str(len(body))
        assert json.loads(body)["error"]["type"] == "model_unavailable"
        assert stack.local.chats == []

    def test_reroute_picks_least_busy_eligible_host(self, stack, monkeypatch):
        """After a refused connect, the reroute takes the least busy host that still advertises the model."""
        a, b = stack.local, stack.remote
        dead = _dead_port()
        real = proxy._fetch_tags
        monkeypatch.setattr(proxy, "_fetch_tags", lambda h, p: {"m"} if p == dead else real(h, p))
        a.models = ["m"]
        b.models = ["m"]
        monkeypatch.setattr(proxy, "POOLS", {"m": [("127.0.0.1", a.port), ("127.0.0.1", b.port)]})
        _chat(stack.port, "m", "busy")                    # ties go to a, so a now has one conversation
        monkeypatch.setattr(proxy, "POOLS", {"m": [("127.0.0.1", dead), ("127.0.0.1", a.port), ("127.0.0.1", b.port)]})
        assert _chat(stack.port, "m", "new")[0] == 200    # dead (busy 0) refuses -> b (busy 0) beats a (busy 1)
        assert len(a.chats) == 1
        assert len(b.chats) == 1 and b.chats[0]["messages"][0]["content"] == "new"

    def test_dropped_response_is_not_retried_on_local(self, stack):
        """The host accepts the chat, then drops it without a response: 502 framed, no local retry."""
        stack.remote.models = ["m"]
        stack.local.models = ["m"]
        stack.remote.drop_chat = True
        status, headers, body = _chat(stack.port, "m")
        assert status == 502
        assert headers["content-length"] == str(len(body))
        assert len(stack.remote.chats) == 1
        assert stack.local.chats == []

    def test_discovery_runs_outside_the_lock(self, stack, monkeypatch):
        """Each inventory query runs while _lock is free, so it cannot block other routing."""
        seen = []
        real = proxy._fetch_tags

        def spy(host, port):
            seen.append(proxy._lock.locked())
            return real(host, port)

        monkeypatch.setattr(proxy, "_fetch_tags", spy)
        stack.remote.models = ["m"]
        _chat(stack.port, "m")
        assert seen and not any(seen)

    def test_each_chat_makes_one_routing_decision(self, stack, monkeypatch):
        """The Handler routes through pick_upstream exactly once, with no second decision of its own."""
        calls = []
        real = proxy.pick_upstream

        def spy(req):
            calls.append(req)
            return real(req)

        monkeypatch.setattr(proxy, "pick_upstream", spy)
        stack.remote.models = ["m"]
        _chat(stack.port, "m")
        assert len(calls) == 1

    def test_thinking_stays_off_and_stats_are_written(self, stack):
        """Pooled chats still get reasoning_effort none, and their call is recorded."""
        stack.remote.models = ["m"]
        assert _chat(stack.port, "m")[0] == 200
        assert stack.remote.chats[0]["reasoning_effort"] == "none"
        record = _stats_records(stack.stats)[-1]
        assert record["status"] == 200 and record["model"] == "m"


# ---------------------------------------------------------------------------
# Non-interference: other traffic keeps its routing
# ---------------------------------------------------------------------------

class TestMalformedUpstream:
    def test_malformed_status_line_after_send_is_framed_502_not_retried(self, stack, fakes, monkeypatch):
        """The chosen host answers with a malformed status line after the request was sent: ambiguous, so one framed 502 and no retry."""
        bad = fakes(["m"])
        bad.raw_chat = b"garbage\r\n\r\n"
        monkeypatch.setattr(proxy, "POOLS", {"m": [("127.0.0.1", bad.port), ("127.0.0.1", stack.local.port)]})
        stack.local.models = ["m"]
        status, headers, body = _chat(stack.port, "m")
        assert status == 502
        assert headers["content-length"] == str(len(body))
        assert json.loads(body)["error"]["type"] == "upstream_unavailable"
        assert len(bad.chats) == 1
        assert stack.local.chats == []

    def test_failure_after_headers_is_not_answered_with_a_second_response(self, stack, fakes, monkeypatch):
        """The status and headers already went out when the body breaks: the client gets that one status, never a second 502."""
        bad = fakes(["m"])
        bad.raw_chat = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nbroken\r\n"
        monkeypatch.setattr(proxy, "POOLS", {"m": [("127.0.0.1", bad.port)]})
        conn = http.client.HTTPConnection("127.0.0.1", stack.port, timeout=10)
        try:
            conn.request("POST", "/v1/chat/completions", body=json.dumps(
                {"model": "m", "messages": [{"role": "user", "content": "hello"}]}).encode(),
                headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            assert resp.status == 200
            try:
                body = resp.read()
            except http.client.HTTPException:
                body = b""
            assert b"upstream_unavailable" not in body
        finally:
            conn.close()


class TestEmptyPool:
    @pytest.mark.parametrize("requested", ["m", "m:latest"])
    def test_configured_empty_pool_returns_framed_503_without_forwarding(self, stack, monkeypatch, requested):
        """A pool configured with no hosts is not the same as no pool: explicit framed 503, nothing forwarded, :latest included."""
        monkeypatch.setattr(proxy, "POOLS", {"m": []})
        stack.local.models = ["m"]
        status, headers, body = _chat(stack.port, requested)
        assert status == 503
        assert headers["content-length"] == str(len(body))
        assert json.loads(body)["error"]["type"] == "model_unavailable"
        assert stack.local.chats == [] and stack.remote.chats == []

    def test_absent_pool_still_routes_to_upstream(self, stack, monkeypatch):
        """With no pool entry at all, the model goes to the local Ollama as before."""
        monkeypatch.setattr(proxy, "POOLS", {})
        stack.local.models = ["m"]
        assert _chat(stack.port, "m")[0] == 200
        assert len(stack.local.chats) == 1

    def test_pool_hosts_distinguishes_absent_from_configured_empty(self, monkeypatch):
        """_pool_hosts returns None for an absent pool and [] for a configured empty one."""
        monkeypatch.setattr(proxy, "POOLS", {"e": []})
        assert proxy._pool_hosts("e") == []
        assert proxy._pool_hosts("e:latest") == []
        assert proxy._pool_hosts("absent") is None


class TestNoninterference:
    def test_unpooled_chat_goes_to_local_without_discovery(self, stack):
        """A model with no pool goes to the local Ollama and never queries pool hosts."""
        assert _chat(stack.port, "solo")[0] == 200
        assert len(stack.local.chats) == 1
        assert stack.remote.paths == []
        assert "/api/tags" not in stack.local.paths

    def test_non_chat_request_skips_discovery(self, stack):
        """A non-chat request for a pooled model goes to the local Ollama and never queries pool hosts."""
        stack.local.models = ["m"]
        status, _, _ = _request(stack.port, "GET", "/api/tags")
        assert status == 200
        assert stack.local.paths == ["/api/tags"]
        assert stack.remote.paths == []

    def test_llamacpp_bypasses_discovery(self, stack, monkeypatch, fakes):
        """llama.cpp requests keep their prefix stripping and thinking flags, and never query pool hosts."""
        llama = fakes()
        monkeypatch.setattr(proxy, "LLAMACPP", ("127.0.0.1", llama.port))
        stack.remote.models = ["m"]
        stack.local.models = ["m"]
        status, _, _ = _request(stack.port, "POST", "/llamacpp/v1/chat/completions",
                                {"model": "m", "messages": [{"role": "user", "content": "hi"}]})
        assert status == 200
        assert llama.paths == ["/v1/chat/completions"]
        assert llama.chats[0]["chat_template_kwargs"] == {"enable_thinking": False, "thinking": False}
        assert stack.remote.paths == [] and stack.local.paths == []


