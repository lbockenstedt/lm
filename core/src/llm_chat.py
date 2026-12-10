"""Bounded OpenAI chat to local Ollama chat conversion."""

import json
import re
import uuid

MAX_CHAT_BYTES = 192 * 1024
MAX_REPLY_BYTES = 256 * 1024
MAX_THINKING_BYTES = 2 * 1024 * 1024
NAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_THINK = re.compile(r"\A\s*<think>.*?</think>\s*", re.DOTALL)
SCHEMA_TYPES = {"null", "boolean", "object", "array", "number", "integer", "string"}
SCHEMA_KEYS = {"type", "properties", "required", "items", "description", "enum",
               "anyOf", "additionalProperties"}
MAX_SCHEMA_NODES = 128
MAX_SCHEMA_DEPTH = 8
MAX_SCHEMA_BRANCHES = 8
MAX_ARGUMENT_NODES = 2048
MAX_ARGUMENT_DEPTH = 16


def strip_leading_think(text):
    """Drop a single leading <think>...</think> reasoning block; leave other text intact."""
    if not isinstance(text, str):
        return text
    return _THINK.sub("", text, count=1)


class SchemaValidatorUnavailable(RuntimeError):
    """The optional chat feature cannot safely validate tool calls."""


def _schema_validator():
    """Load the validator only for chat tools, without blocking hub startup."""
    try:
        from jsonschema import Draft202012Validator
        from jsonschema.exceptions import SchemaError
    except ImportError as exc:
        raise SchemaValidatorUnavailable("JSON Schema validator unavailable") from exc
    return Draft202012Validator, SchemaError


def _size(value):
    """Measure JSON as sent over the wire, rejecting non-JSON values."""
    encoded = json.dumps(value, ensure_ascii=True, allow_nan=False)
    # Go's JSON decoder replaces unpaired surrogates, silently altering content.
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str) and any(0xD800 <= ord(char) <= 0xDFFF for char in item):
            raise ValueError("invalid Unicode")
        if isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return len(encoded.encode("utf-8"))


def _schema_supported(schema, root=False):
    """Accept only a bounded, reference-free subset of Draft 2020-12."""
    if not isinstance(schema, dict) or (root and schema.get("type") != "object"):
        return False
    # Bound every node and branch before invoking the JSON Schema validator.
    pending = [(schema, 0, 1)]
    count = 0
    while pending:
        node, depth, branches = pending.pop()
        count += 1
        if (not isinstance(node, dict) or node.keys() - SCHEMA_KEYS
                or count > MAX_SCHEMA_NODES or depth > MAX_SCHEMA_DEPTH):
            return False
        kind = node.get("type")
        kinds = [kind] if isinstance(kind, str) else kind
        if kinds is not None and (not isinstance(kinds, list) or not kinds
                or any(not isinstance(item, str) or item not in SCHEMA_TYPES for item in kinds)
                or len(set(kinds)) != len(kinds)):
            return False
        alternatives = node.get("anyOf")
        if kinds is None and alternatives is None:
            return False
        if alternatives is not None:
            if not isinstance(alternatives, list) or not 1 <= len(alternatives) <= 4:
                return False
            branches *= len(alternatives)
            if branches > MAX_SCHEMA_BRANCHES:
                return False
            pending.extend((item, depth + 1, branches) for item in alternatives)
        properties = node.get("properties", {})
        if not isinstance(properties, dict) or any(not isinstance(key, str) for key in properties):
            return False
        pending.extend((item, depth + 1, branches) for item in properties.values())
        if "items" in node:
            pending.append((node["items"], depth + 1, branches))
        if "additionalProperties" in node and type(node["additionalProperties"]) is not bool:
            return False
        if "enum" in node:
            values = node["enum"]
            if (not isinstance(values, list) or not 1 <= len(values) <= 128
                    or any(value is not None and type(value) not in (str, int, float, bool)
                           for value in values)):
                return False
    validator, schema_error = _schema_validator()
    try:
        validator.check_schema(schema)
    except (schema_error, RecursionError, TypeError, ValueError):
        return False
    return True


def _project_schema(schema):
    """Give the renderer a usable shape while preserving full constraints in the tool description."""
    # Choose a representable branch; the hub still validates the original schema.
    if "anyOf" in schema and "type" not in schema:
        projected = _project_schema(schema["anyOf"][0])
    else:
        kind = schema.get("type")
        if isinstance(kind, list):
            kind = next((item for item in kind if item != "null"), "null")
        projected = {"type": kind}
        if kind == "object" and "properties" in schema:
            projected["properties"] = {key: _project_schema(value)
                                       for key, value in schema["properties"].items()}
        if kind == "object" and "required" in schema:
            projected["required"] = schema["required"]
        if kind == "array" and "items" in schema:
            projected["items"] = _project_schema(schema["items"])
        if (kind == "string" and "enum" in schema
                and all(isinstance(value, str) for value in schema["enum"])):
            projected["enum"] = schema["enum"]
    if "description" in schema:
        projected["description"] = schema["description"]
    return projected


def _arguments_bounded(value):
    """Bound validation work independently of the schema and JSON byte limit."""
    pending = [(value, 0)]
    count = 0
    while pending:
        item, depth = pending.pop()
        count += 1
        if count > MAX_ARGUMENT_NODES or depth > MAX_ARGUMENT_DEPTH:
            return False
        if isinstance(item, dict):
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
    return True


def native_request(chat):
    """Validate a chat request and convert complete tool histories to Ollama."""
    # Bound the entire request, including tool definitions, before parsing histories.
    if not isinstance(chat, dict) or chat.keys() - {"messages", "tools"}:
        raise ValueError("invalid chat")
    if _size(chat) > MAX_CHAT_BYTES:
        raise ValueError("chat too large")
    messages = chat.get("messages")
    tools = chat.get("tools", [])
    if not isinstance(messages, list) or not messages or not isinstance(tools, list) or len(tools) > 128:
        raise ValueError("invalid chat")
    # Keep the original schemas in the request; project only the worker tools.
    names = set()
    native_tools = []
    for tool in tools:
        if not isinstance(tool, dict) or tool.keys() != {"type", "function"} or tool["type"] != "function":
            raise ValueError("unsupported tool")
        fn = tool["function"]
        if (not isinstance(fn, dict) or fn.keys() - {"name", "description", "parameters"}
                or not isinstance(fn.get("name"), str) or not NAME.fullmatch(fn["name"])
                or fn["name"] in names or not isinstance(fn.get("parameters"), dict)
                or not _schema_supported(fn["parameters"], root=True)
                or ("description" in fn and not isinstance(fn["description"], str))):
            raise ValueError("invalid tool")
        names.add(fn["name"])
        description = fn.get("description", "")
        description += "\nFull input schema: " + json.dumps(fn["parameters"], ensure_ascii=True)
        native_tools.append({"type": "function", "function": {
            "name": fn["name"], "description": description,
            "parameters": _project_schema(fn["parameters"])}})
    # Preserve IDs and enforce result ordering so each result remains attached
    # to the call that produced it, even when multiple calls have the same name.
    output = []
    pending = {}
    seen = set()
    for msg in messages:
        if not isinstance(msg, dict) or not isinstance(msg.get("role"), str):
            raise TypeError("invalid message")
        role = msg["role"]
        if role == "tool":
            if msg.keys() != {"role", "content", "tool_call_id"} or not isinstance(msg.get("content"), str):
                raise ValueError("invalid tool result")
            ident = msg.get("tool_call_id")
            if not isinstance(ident, str) or not pending or ident != next(iter(pending)):
                raise ValueError("unknown or out-of-order tool call")
            output.append({"role": "tool", "content": msg["content"], "tool_name": pending.pop(ident),
                           "tool_call_id": ident})
            continue
        if pending or role not in ("system", "user", "assistant"):
            raise ValueError("invalid message order")
        allowed = {"role", "content", "tool_calls"} if role == "assistant" else {"role", "content"}
        if msg.keys() - allowed:
            raise ValueError("unsupported message")
        content = msg.get("content")
        calls = msg.get("tool_calls", [])
        if content is not None and not isinstance(content, str):
            raise ValueError("unsupported content")
        if not isinstance(calls, list) or len(calls) > 128 or (role != "assistant" and calls):
            raise ValueError("invalid tool calls")
        if content is None and not calls:
            raise ValueError("empty message")
        native = {"role": role, "content": content or ""}
        if calls:
            # History is caller-supplied context; available tools and schemas can change between turns.
            converted = []
            for call in calls:
                if (not isinstance(call, dict) or call.keys() != {"id", "type", "function"}
                        or call.get("type") != "function"):
                    raise ValueError("invalid tool call")
                ident, fn = call.get("id"), call.get("function")
                if (not isinstance(ident, str) or not 0 < len(ident) <= 128 or ident in seen
                        or not isinstance(fn, dict) or fn.keys() != {"name", "arguments"}
                        or not isinstance(fn.get("name"), str) or not NAME.fullmatch(fn["name"])
                        or not isinstance(fn.get("arguments"), str)):
                    raise ValueError("invalid tool call")
                arguments = json.loads(fn["arguments"])
                if not isinstance(arguments, dict):
                    raise TypeError("invalid tool arguments")
                _size(arguments)
                seen.add(ident)
                pending[ident] = fn["name"]
                converted.append({"id": ident, "function": {"name": fn["name"], "arguments": arguments}})
            native["tool_calls"] = converted
        output.append(native)
    if pending:
        raise ValueError("missing tool results")
    return output, native_tools


def openai_message(result, model, tools):
    """Validate the completed native reply and preserve tool calls and arguments."""
    # A partial, truncated or unexpected model response must not become a success.
    if (not isinstance(result, dict) or result.get("remote_host") or result.get("remote_model")
            or result.get("done") is not True
            or result.get("done_reason") != "stop" or result.get("model") != model):
        raise ValueError("invalid completion")
    message = result.get("message")
    if (not isinstance(message, dict) or message.keys() - {"role", "content", "tool_calls", "thinking"}
            or message.get("role") != "assistant"):
        raise ValueError("invalid completion")
    # Reasoning models (e.g. deepseek-r1) may still emit chain-of-thought in
    # message["thinking"] or a leading <think> block even when think=False is set.
    # Validate thinking as a bounded optional string and drop it before applying
    # MAX_REPLY_BYTES so a long reasoning trace does not reject a valid short answer.
    thinking = message.get("thinking")
    if thinking is not None:
        if not isinstance(thinking, str):
            raise ValueError("invalid completion")
        try:
            thinking_bytes = len(thinking.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise ValueError("invalid completion") from exc
        if thinking_bytes > MAX_THINKING_BYTES:
            raise ValueError("invalid completion")
    bounded_result = (
        {**result, "message": {k: v for k, v in message.items() if k != "thinking"}}
        if "thinking" in message else result
    )
    if _size(bounded_result) > MAX_REPLY_BYTES:
        raise ValueError("invalid completion")
    content = message.get("content", "")
    calls = message.get("tool_calls", [])
    if not isinstance(content, str) or not isinstance(calls, list) or len(calls) > 128:
        raise ValueError("invalid completion")
    if "\ufffd" in content or any(0xD800 <= ord(c) <= 0xDFFF for c in content):
        raise ValueError("invalid completion")
    content = strip_leading_think(content)
    # Reject malformed unclosed leading chain-of-thought rather than forwarding it to callers.
    if content.lstrip().startswith("<think>") and "</think>" not in content:
        raise ValueError("invalid completion")
    # Generate stable per-response IDs, and forward only advertised tool names.
    names = {tool["function"]["name"] for tool in tools}
    converted = []
    for call in calls:
        fn = call.get("function") if isinstance(call, dict) else None
        if (not isinstance(fn, dict) or not isinstance(fn.get("name"), str)
                or fn["name"] not in names or not isinstance(fn.get("arguments"), dict)):
            raise ValueError("invalid tool call")
        converted.append({"id": "call_" + uuid.uuid4().hex, "type": "function",
                          "function": {"name": fn["name"], "arguments": json.dumps(
                              fn["arguments"], ensure_ascii=True, allow_nan=False)}})
    if not content.strip() and not converted:
        raise ValueError("empty completion")
    answer = {"role": "assistant", "content": content or None}
    if converted:
        answer["tool_calls"] = converted
    return answer


def valid_reply(message, tools):
    """Reject malformed or unadvertised tool calls from an untrusted worker."""
    try:
        # Validate the envelope and bounded text before inspecting tool calls.
        if (not isinstance(message, dict) or message.keys() - {"role", "content", "tool_calls"}
                or message.get("role") != "assistant" or _size(message) > MAX_REPLY_BYTES):
            return False
        content, calls = message.get("content"), message.get("tool_calls", [])
        if ((content is not None and not isinstance(content, str)) or not isinstance(calls, list)
                or len(calls) > 128 or (not calls and (not content or not content.strip()))):
            return False
        if isinstance(content, str) and ("\ufffd" in content or any(0xD800 <= ord(c) <= 0xDFFF for c in content)):
            return False
        # Check each ID, advertised name and JSON argument object independently.
        schemas = {}
        validator = _schema_validator()[0] if tools else None
        for tool in tools:
            fn = tool["function"]
            schema = fn["parameters"]
            if not _schema_supported(schema, root=True):
                return False
            schemas[fn["name"]] = validator(schema)
        seen = set()
        for call in calls:
            if not isinstance(call, dict) or call.keys() != {"id", "type", "function"} or call.get("type") != "function":
                return False
            ident, fn = call.get("id"), call.get("function")
            if (not isinstance(ident, str) or not 0 < len(ident) <= 128 or ident in seen
                    or not isinstance(fn, dict) or fn.keys() != {"name", "arguments"}
                    or not isinstance(fn.get("name"), str) or fn["name"] not in schemas
                    or not isinstance(fn.get("arguments"), str)):
                return False
            arguments = json.loads(fn["arguments"])
            if (not isinstance(arguments, dict) or not _arguments_bounded(arguments)
                    or not schemas[fn["name"]].is_valid(arguments)):
                return False
            _size(arguments)
            seen.add(ident)
        return True
    except (TypeError, ValueError, RecursionError, KeyError):
        return False
