#!/usr/bin/env python3
"""Tiny pass-through proxy in front of Ollama's OpenAI-compatible API.

Copilot CLI sends reasoning_effort="medium" to local models (or omits it,
which Ollama treats as thinking on). Thinking costs hundreds of hidden tokens
per step: a local-coder edit took 6 min instead of 70 s, and longer jobs
stalled for 45+ min. This proxy forces reasoning_effort="none" on every chat
call so our local models always run with thinking off.
Stdlib only. Listens on 127.0.0.1:11435, forwards to 127.0.0.1:11434.

Spreading load: models listed in POOLS can also run on other Ollama hosts
(the same model alias must exist there). Each agent conversation is pinned to
one host, keyed on its first two messages, so Ollama's prompt cache keeps
working across turns. A new conversation goes to the host with the fewest
conversations active in the last 10 minutes (ties go to the first host
listed, the fastest). If the chosen host refuses the connection before any
request bytes are sent, the chat moves to another configured host that still
advertises the model, and its pin moves with it. A failure after the request
was sent is ambiguous, so the chat gets an explicit 502 and is not retried.

Model discovery: for Ollama chat requests, the proxy queries GET /api/tags on
each configured candidate host and selects only hosts advertising the exact
requested model. Ollama's untagged name matches its :latest tag, but we never
silently pick a different model, quantization or context. When a model has no
pool we use only UPSTREAM; we do not silently add an unconfigured remote host.
If the pinned host still advertises the model we keep the pin; if not we
reselect from available hosts and update the pin.

llama.cpp: requests under /llamacpp/ (the "llamacpp" provider in
providers.json) go to the llama-server router on 127.0.0.1:18080 that
setup-llm.sh installs in ~/llm, with the prefix removed. Thinking is turned
off there too, also through chat_template_kwargs, which is what llama-server's
chat templates read (Qwen's enable_thinking, DeepSeek's thinking).
"""
import ast
import hashlib
import http.client
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM = ("127.0.0.1", 11434)
LISTEN = ("127.0.0.1", int(os.environ.get("PROXY_PORT", "11435")))
LOG = os.environ.get("PROXY_LOG")  # optional: log request keys for debugging

# Model -> hosts that serve it, fastest first, read from pools.json beside this
# file so lab hosts stay out of the code, e.g.
#   {"qwen3.8-27b-64k": [["192.0.2.10", 11434], ["127.0.0.1", 11434]]}
# A pooled model goes to the least busy host. With no file nothing is pooled and
# every call goes to the local Ollama. Measured Nov 2026: a second GPU Mac read
# prompts at 274 tok/s vs ~110 on this Mac; a CPU-only host (18 tok/s) is far
# too slow for a ~20k-token agent prompt, so don't pool one.
def _load_pools():
    """Model -> [(host, port)] from pools.json next to this script, or {}."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pools.json")
    try:
        with open(path) as f:
            return {m: [tuple(h) for h in hosts] for m, hosts in json.load(f).items()}
    except FileNotFoundError:
        return {}


POOLS = _load_pools()
LLAMACPP = ("127.0.0.1", 18080)  # llama-server router for the big streamed models (~/llm)
ACTIVE_S = 600
_pins = {}  # conversation key -> (host, last seen)
_lock = threading.Lock()

# Inventory is never cached: /api/tags is queried fresh for each pooled chat (see
# _fetch_tags), so a model removed from a host is seen on the very next request.
TAGS_TIMEOUT = 2.0  # seconds; a host that doesn't answer in time is not eligible
CONNECT_TIMEOUT = 2.0  # seconds to open a pooled chat's connection; the chat itself gets 1800


def _normalize_model_name(name):
    """Ollama's untagged name matches its :latest tag. Normalise for comparison."""
    if ":" not in name:
        return name + ":latest"
    return name


def _fetch_tags(host, port):
    """Query GET /api/tags on an Ollama host now and return the model names it advertises.

    Returns an empty set on any error or timeout, so that host is not eligible.
    Holds no lock; the bounded TAGS_TIMEOUT keeps a hung host from stalling a chat.
    """
    try:
        conn = http.client.HTTPConnection(host, port, timeout=TAGS_TIMEOUT)
        try:
            conn.request("GET", "/api/tags")
            resp = conn.getresponse()
            if resp.status != 200:
                print(f"model discovery {host}:{port}: HTTP {resp.status}", file=sys.stderr, flush=True)
                return set()
            return {m.get("name", "") for m in json.loads(resp.read()).get("models", [])}
        finally:
            conn.close()
    except (OSError, http.client.HTTPException, ValueError, TypeError, AttributeError) as exc:
        print(f"model discovery {host}:{port} failed: {exc}", file=sys.stderr, flush=True)
        return set()


def _advertises(tags, model):
    """True if *tags* (names one host advertises) include *model* exactly.

    Only the untagged name and its :latest tag are treated as the same model.
    Any other tag or quantization is a different model and never matches.
    """
    want = _normalize_model_name(model)
    return any(t and _normalize_model_name(t) == want for t in tags)


def _pool_hosts(model):
    """Configured pool hosts for *model*: a list (possibly empty), or None when no pool is configured.

    A configured pool with no hosts is not an absent pool: it routes nowhere and
    answers 503, while an absent pool routes to the local Ollama as before.
    The pools.json key matches exactly or by :latest equivalence, in either direction.
    """
    if model in POOLS:
        return POOLS[model]
    want = _normalize_model_name(model)
    for key, hosts in POOLS.items():
        if _normalize_model_name(key) == want:
            return hosts
    return None


# Statistics: one JSON line per chat call, in a monthly file, so failure rates and
# their causes can be analysed later (see the model-ledger skill, lm/.claude/skills/model-ledger/localstat.py).
STATS_DIR = os.path.expanduser(os.environ.get("LOCAL_STATS_DIR", "~/.copilot/local-stats"))
CAPTURE_MAX = 4 * 1024 * 1024  # response bytes kept for analysis; the client still gets everything
EDIT_TOOLS = ("edit", "create", "apply_patch", "write")
TOOL_ERROR_HINTS = ("error", "failed", "no match", "not found", "multiple matches", "invalid", "denied")
_stats_lock = threading.Lock()


def conv_key(req):
    """Identify an agent conversation by its first two messages (stable across its turns)."""
    msgs = req.get("messages") or []
    return hashlib.sha1(json.dumps(msgs[:2], sort_keys=True).encode()).hexdigest()


def pick_upstream(req, exclude=()):
    """Return the host for this chat request: the pinned host, or the least busy eligible one.

    Non-pooled models go to UPSTREAM. For a pooled model, each configured host is
    asked for its current inventory first (outside _lock, bounded timeout), and only
    hosts advertising the exact model (:latest equivalence only) are eligible. A pin
    is kept while its host stays eligible. Hosts in *exclude* (ones that just refused
    a connection) are skipped. Returns None when no host is eligible, so the caller
    can answer 503 instead of forwarding.
    """
    model = str(req.get("model", ""))
    hosts = _pool_hosts(model)
    if hosts is None:
        return UPSTREAM
    # Discovery does network I/O, so it runs before taking _lock.
    eligible = [h for h in hosts if h not in exclude and _advertises(_fetch_tags(*h), model)]
    key = conv_key(req)
    now = time.time()
    with _lock:
        # Forget conversations idle for longer than ACTIVE_S.
        for k in [k for k, (_, seen) in _pins.items() if now - seen > ACTIVE_S]:
            del _pins[k]
        pinned = _pins.get(key, (None, 0))[0]
        if not eligible:
            # Drop the pin so the next request reselects once a host advertises the model again.
            _pins.pop(key, None)
            print(f"conversation {key[:8]}: no pool host advertises {model}", file=sys.stderr, flush=True)
            return None
        if pinned in eligible:
            host = pinned
        else:
            # Least busy among eligible hosts; min() keeps POOLS order for ties.
            busy = {h: 0 for h in eligible}
            for other, (h, _) in _pins.items():
                if other != key and h in busy:
                    busy[h] += 1
            host = min(eligible, key=lambda h: busy[h])
            why = f"repinned from {pinned[0]}" if pinned else "new"
            print(f"conversation {key[:8]} -> {host[0]} ({why}, busy {busy})", file=sys.stderr, flush=True)
        _pins[key] = (host, now)
    return host


def _text(content):
    """Flatten an OpenAI message content (string or list of parts) to text."""
    if isinstance(content, list):
        return " ".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
    return str(content or "")


def describe_request(req):
    """Summarise a chat request for the stats log: agent, turn, prompt size, prior tool errors."""
    msgs = req.get("messages") or []
    tools = [str((t.get("function") or {}).get("name", "")) for t in req.get("tools") or []]
    model = str(req.get("model", ""))
    # Agent: each local agent's prompt carries an "[agent:<name>]" marker; the
    # tool/model guess below only covers agent files written before the marker.
    marker = re.search(r"\[agent:([a-z0-9-]+)\]", " ".join(_text(m.get("content")) for m in msgs if m.get("role") == "system"))
    if marker:
        agent = marker.group(1)
    elif not tools:
        agent = "direct"
    elif any(t.startswith(EDIT_TOOLS) for t in tools):
        agent = "local-coder"
    elif model.startswith("gemma"):
        agent = "local-summarizer"
    else:
        agent = "local-scout"
    meta = {"model": model, "agent": agent, "conv": conv_key(req)[:10],
            "turn": sum(1 for m in msgs if m.get("role") == "assistant"),
            "msgs": len(msgs), "prompt_chars": sum(len(_text(m.get("content"))) for m in msgs),
            "n_tools": len(tools), "temperature": req.get("temperature"), "stream": bool(req.get("stream"))}
    if meta["turn"] == 0:
        user = [m for m in msgs if m.get("role") == "user"]
        meta["task"] = _text(user[-1].get("content"))[:400] if user else ""
    # Results of the tool calls made last turn: count the ones that failed (e.g. edit with no match).
    errs = []
    for m in reversed(msgs):
        if m.get("role") != "tool":
            break
        t = _text(m.get("content"))
        if any(h in t[:200].lower() for h in TOOL_ERROR_HINTS):
            errs.append(t[:160])
    meta["prev_tool_errors"] = len(errs)
    if errs:
        meta["prev_tool_error_text"] = errs
    return meta


def parse_response(raw):
    """Extract text, tool calls, finish reason and usage from an SSE stream or a JSON reply."""
    text, calls, finish, usage = "", {}, None, None
    # A plain JSON reply is one chunk; an SSE stream is one chunk per data line.
    chunks = []
    if raw.lstrip().startswith(b"{"):
        chunks = [json.loads(raw)]
    else:
        for line in raw.decode("utf-8", "replace").splitlines():
            if line.startswith("data: ") and line != "data: [DONE]":
                try:
                    chunks.append(json.loads(line[6:]))
                except ValueError:
                    pass
    # Join the chunks: text and tool-call fragments are appended in order.
    for c in chunks:
        usage = c.get("usage") or usage
        for ch in c.get("choices") or []:
            d = ch.get("delta") or ch.get("message") or {}
            text += d.get("content") or ""
            finish = ch.get("finish_reason") or finish
            for i, tc in enumerate(d.get("tool_calls") or []):
                slot = calls.setdefault(tc.get("index", i), {"name": "", "args": ""})
                f = tc.get("function") or {}
                slot["name"] += f.get("name") or ""
                slot["args"] += f.get("arguments") or ""
    return text, [calls[k] for k in sorted(calls)], finish, usage


def indent_drift(old, new):
    """Count new lines that match an old line except for a one-space indent shift.

    That is the signature of the MLX runner bug (a stray space before some
    indented lines); odd indents alone are normal in Python continuation lines."""
    old_ind = {}
    for ln in old.splitlines():
        if ln.strip():
            old_ind.setdefault(ln.strip(), set()).add(len(ln) - len(ln.lstrip(" ")))
    n = 0
    for ln in new.splitlines():
        ind = len(ln) - len(ln.lstrip(" "))
        seen = old_ind.get(ln.strip())
        if seen and ind not in seen and any(abs(ind - i) == 1 for i in seen):
            n += 1
    return n


def code_checks(name, args):
    """Return (indent_drift, py_syntax_error) for one edit-type tool call on a .py file."""
    if not (name.startswith(EDIT_TOOLS) and isinstance(args, dict) and str(args.get("path", "")).endswith(".py")):
        return 0, False
    drift = indent_drift(args.get("old_str") or "", args.get("new_str") or "")
    full = next((args[k] for k in ("file_text", "content") if isinstance(args.get(k), str)), None)
    if full is None:
        return drift, False
    try:
        ast.parse(full)
        return drift, False
    except SyntaxError:
        return drift, True


def log_call(meta, status, raw, t0, ttft, error):
    """Append one call record to the monthly stats file; never raises."""
    try:
        rec = dict(meta, ts=time.strftime("%Y-%m-%dT%H:%M:%S"), status=status, error=error,
                   duration_s=round(time.time() - t0, 2), ttft_s=round(ttft - t0, 2) if ttft else None)
        if raw:
            text, calls, finish, usage = parse_response(bytes(raw))
            bad_args, drift, syntax = 0, 0, 0
            for c in calls:
                try:
                    args = json.loads(c["args"] or "{}")
                except ValueError:
                    bad_args += 1
                    continue
                d, s = code_checks(c["name"], args)
                drift, syntax = drift + d, syntax + int(s)
            rec.update(finish=finish, out_chars=len(text), tool_calls=[c["name"] for c in calls],
                       bad_tool_args=bad_args, indent_drift=drift, py_syntax_error=syntax,
                       think_leak="<think>" in text, empty=status == 200 and not text.strip() and not calls,
                       truncated=len(raw) >= CAPTURE_MAX)
            if usage:
                rec.update(prompt_tokens=usage.get("prompt_tokens"), completion_tokens=usage.get("completion_tokens"))
            if not calls and text:
                rec["reply_head"] = text[:300]
        os.makedirs(STATS_DIR, exist_ok=True)
        path = os.path.join(STATS_DIR, time.strftime("calls-%Y-%m.jsonl"))
        with _stats_lock, open(path, "a") as f:
            f.write(json.dumps(rec) + "\n")
    except Exception as e:  # stats must never break a request
        print(f"stats log failed: {e}", file=sys.stderr, flush=True)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _forward(self):
        """Relay one request upstream (Ollama, a pool member or llama.cpp) and log it."""
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        upstream, path = UPSTREAM, self.path
        llamacpp = path.startswith("/llamacpp/")
        if llamacpp:
            upstream, path = LLAMACPP, path[len("/llamacpp"):]
        meta, t0, pooled, req = None, time.time(), False, None
        if self.path.endswith("/chat/completions") and body:
            req = json.loads(body)
            try:
                meta = describe_request(req)
            except Exception as e:
                print(f"stats describe failed: {e}", file=sys.stderr, flush=True)
            if LOG:
                with open(LOG, "a") as f:
                    f.write(json.dumps({k: v for k, v in req.items() if k not in ("messages", "tools")}) + "\n")
            req["reasoning_effort"] = "none"
            # Copilot sends temperature 1; gemma was less reliable there (bench: 6.17 vs 6.5/7 at 0.7).
            if str(req.get("model", "")).startswith("gemma"):
                req["temperature"] = min(req.get("temperature", 0.7), 0.7)
                req["top_p"] = 0.8
            if llamacpp:
                req["chat_template_kwargs"] = {"enable_thinking": False, "thinking": False}
            body = json.dumps(req).encode()
            if not llamacpp:
                # One routing decision per chat: pick_upstream owns discovery, pins and busy counts.
                model = str(req.get("model", ""))
                pooled = _pool_hosts(model) is not None
                upstream = pick_upstream(req)
                if upstream is None:
                    # Pooled model with no eligible host: say so explicitly, never forward.
                    message = f"model '{model}' not available on any pool host"
                    self._send_error(503, "model_unavailable", message)
                    if meta is not None:
                        log_call(meta, 503, None, t0, None, message)
                    return
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "connection")}
        headers["Content-Length"] = str(len(body))
        if meta:
            meta["host"] = upstream[0]
        raw, ttft, status, error = bytearray(), None, None, None
        try:
            try:
                if pooled:
                    # Connect before sending anything: a refusal here is safe to move to another host.
                    up, upstream, reason = self._connect_pooled(req, upstream)
                    if up is None:
                        self._send_error(503, "model_unavailable", reason)
                        status, error = 503, reason
                        return
                    if meta:
                        meta["host"] = upstream[0]
                else:
                    up = http.client.HTTPConnection(*upstream, timeout=1800)
                up.request(self.command, path, body=body if body else None, headers=headers)
            except OSError as e:
                if pooled:
                    # Bytes may already be sent: the outcome is ambiguous, so never retried.
                    status, error = self._upstream_failed(upstream, e)
                    return
                # Remote host down: serve this request locally instead. Ollama
                # doesn't have the llama.cpp models, so those fail here.
                if llamacpp:
                    raise
                print(f"upstream {upstream[0]} failed ({e}); using local", file=sys.stderr, flush=True)
                if meta:
                    meta.update(host=UPSTREAM[0], fallback_from=upstream[0])
                up = http.client.HTTPConnection(*UPSTREAM, timeout=1800)
                up.request(self.command, self.path, body=body if body else None, headers=headers)
            except http.client.HTTPException as e:
                # A malformed reply to a request that was sent: ambiguous, so never retried.
                if not pooled:
                    raise
                status, error = self._upstream_failed(upstream, e)
                return
            try:
                resp = up.getresponse()
            except (OSError, http.client.HTTPException) as e:
                # Sent, then a dropped or malformed status line: ambiguous, so never retried.
                if not pooled:
                    raise
                status, error = self._upstream_failed(upstream, e)
                return
            status = resp.status
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in ("content-length", "transfer-encoding", "connection"):
                    self.send_header(k, v)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            while True:
                chunk = resp.read1(65536)
                if not chunk:
                    break
                if meta is not None:
                    ttft = ttft or time.time()
                    if len(raw) < CAPTURE_MAX:
                        raw.extend(chunk[:CAPTURE_MAX - len(raw)])
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            up.close()
        except Exception as e:
            error = f"{type(e).__name__}: {e}"[:300]
            raise
        finally:
            if meta is not None:
                log_call(meta, status, raw, t0, ttft, error)

    def _connect_pooled(self, req, host):
        """Open a pooled chat's connection before any request bytes are sent.

        A refused or timed-out connect is safe to retry because nothing was sent yet,
        so the chat moves to another configured host that still advertises the model.
        pick_upstream makes that choice (least busy, and the pin moves to it). Discovery
        and the retry never run under _lock. Returns (connection, host, None), or
        (None, None, reason) once no candidate remains.
        """
        tried = []
        while True:
            conn = http.client.HTTPConnection(*host, timeout=CONNECT_TIMEOUT)
            try:
                conn.connect()
                conn.sock.settimeout(1800)  # the connect is bounded; the chat itself is not
                return conn, host, None
            except OSError as e:
                conn.close()
                tried.append(host)
                print(f"connect to {host[0]}:{host[1]} refused ({e}); trying another pool host",
                      file=sys.stderr, flush=True)
                host = pick_upstream(req, exclude=tried)
                if host is None:
                    return None, None, f"model '{req.get('model')}' not reachable on any pool host"

    def _send_error(self, code, kind, message):
        """Send a JSON error with an exact Content-Length, so an HTTP/1.1 client can frame it."""
        payload = json.dumps({"error": {"message": message, "type": kind, "code": code}}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _upstream_failed(self, upstream, exc):
        """Answer a pooled chat whose chosen host failed with a framed 502; returns (status, error)."""
        error = f"upstream {upstream[0]} failed: {exc}"[:300]
        self._send_error(502, "upstream_unavailable", error)
        return 502, error

    do_GET = do_POST = do_DELETE = _forward

    def log_message(self, *args):
        """Silence the per-request access log; calls are logged to JSON Lines instead."""
        pass


if __name__ == "__main__":
    print(f"ollama-proxy on {LISTEN[0]}:{LISTEN[1]} -> {UPSTREAM[0]}:{UPSTREAM[1]}", file=sys.stderr, flush=True)
    ThreadingHTTPServer(LISTEN, Handler).serve_forever()
