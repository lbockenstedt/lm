"""Certificate-bound local-inference receipts, persisted before dispatch and after completion.

An AB disconnect does not cancel inference. A hub restart cannot prove an old
worker stopped, so a recorded running request without its task is UNKNOWN,
never permission to replay. Receipts expire; expired IDs cannot dispatch again.
"""
import asyncio
import hashlib
import json
import logging
import os
import re
import tempfile
import time

from access import same_tenant


class RequestJournal:
    """Keep bounded private JSON receipts; no prompts or credentials are stored."""

    TTL = 172800

    def __init__(self, path):
        """Resolve the state path lazily and retain live tasks independently of sockets."""
        self.path = path
        self.running = {}
        self.lock = asyncio.Lock()
        self.pruned_at = 0
        self.receipts = 0

    def _file(self, key):
        """Map an internally hashed identity to an owner-only receipt path."""
        return os.path.join(self.path(), key + ".json")

    def _read(self, key):
        """Missing receipts prove nothing; corrupt receipts fail closed."""
        try:
            with open(self._file(key), encoding="utf-8") as handle:
                row = json.load(handle)
        except FileNotFoundError:
            return None
        if not isinstance(row, dict):
            raise ValueError("Invalid local request receipt")
        return row

    def _write(self, key, row):
        """Fsync an owner-only atomic receipt before permitting inference."""
        root = self.path()
        os.makedirs(root, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=root, prefix=".request-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(row, handle)
                handle.flush()
                os.fsync(handle.fileno())
            # Publish the fsynced private file, then make its directory entry durable too.
            os.replace(tmp, self._file(key))
            directory = os.open(root, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def _prune(self):
        """Expire only this journal's old receipts; expired IDs remain non-replayable."""
        root = self.path()
        os.makedirs(root, mode=0o700, exist_ok=True)
        count = 0
        for item in os.scandir(root):
            if re.fullmatch(r"[a-f0-9]{64}\.json", item.name) and item.is_file(follow_symlinks=False):
                if time.time() - item.stat().st_mtime > self.TTL:
                    os.unlink(item.path)
                else:
                    count += 1
        return count

    async def request(self, request, tenant, identities, run):
        """Check the current certificate/task/tenant before disclosing or starting a job."""
        request_id = request.get("request_id", "")
        match = re.fullmatch(r"([0-9]{10})-[a-f0-9]{32}", request_id) if isinstance(request_id, str) else None
        if not match:
            return {"status": "ERROR", "code": "invalid_request"}
        age = time.time() - int(match[1])
        if age < -300:
            return {"status": "ERROR", "code": "invalid_request"}
        if age > self.TTL:
            return {"status": "ERROR", "code": "request_expired", "request_state": "unknown"}
        key = hashlib.sha256(json.dumps([sorted(identities or []), request_id]).encode()).hexdigest()
        fingerprint = hashlib.sha256(json.dumps(
            [request.get("task"), request.get("prompt"), request.get("format", "text")],
            sort_keys=True).encode()).hexdigest()
        # Serialize admission only; never hold the lock while waiting for inference.
        async with self.lock:
            row = await asyncio.to_thread(self._read, key)
            if row is not None:
                if row.get("state") not in ("running", "done") or (
                        row.get("state") == "done" and not isinstance(row.get("result"), dict)):
                    raise ValueError("Invalid local request receipt state")
                if not same_tenant(row.get("tenant"), tenant) or row.get("task") != request.get("task"):
                    return {"status": "ERROR", "code": "request_mismatch", "request_state": "unknown"}
                if request.get("operation") != "status" and row.get("fingerprint") != fingerprint:
                    return {"status": "ERROR", "code": "request_mismatch", "request_state": "unknown"}
                if row.get("state") == "done":
                    return {**row["result"], "request_id": request_id, "request_state": "done"}
                state = "running" if key in self.running else "unknown"
                if request.get("operation") == "status" or state == "unknown":
                    return {"status": "ERROR", "code": "request_" + state,
                            "request_id": request_id, "request_state": state}
            elif request.get("operation") == "status":
                return {"status": "ERROR", "code": "request_unknown",
                        "request_id": request_id, "request_state": "unknown"}
            else:
                if time.time() - self.pruned_at > 3600:
                    self.receipts = await asyncio.to_thread(self._prune)
                    self.pruned_at = time.time()
                if self.receipts >= 5000:
                    return {"status": "ERROR", "code": "request_journal_full", "request_state": "unknown"}
                row = {"tenant": tenant, "task": request["task"], "fingerprint": fingerprint, "state": "running"}
                await asyncio.to_thread(self._write, key, row)
                self.receipts += 1
                task = asyncio.create_task(self._run(key, row, run))
                task.add_done_callback(self._observe)
                self.running[key] = task
            task = self.running[key]
        # Losing AB's response socket does not cancel the underlying task or its receipt.
        return {**await asyncio.shield(task), "request_id": request_id, "request_state": "done"}

    @staticmethod
    def _observe(task):
        """Retrieve detached failures even when AB's response socket has disappeared."""
        if not task.cancelled():
            exc = task.exception()
            if exc:
                logging.getLogger(__name__).warning("Local inference receipt task failed (%s)", type(exc).__name__)

    async def _run(self, key, row, run):
        """Persist the terminal envelope before it can be returned to AB."""
        try:
            result = await run()
            if not isinstance(result, dict):
                logging.getLogger(__name__).error("Local inference returned an invalid envelope")
                result = {"status": "ERROR", "code": "invalid_response"}
            async with self.lock:
                await asyncio.to_thread(self._write, key, {**row, "state": "done", "result": result})
                self.running.pop(key, None)
            return result
        finally:
            async with self.lock:
                self.running.pop(key, None)
