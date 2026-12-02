"""``/admin/ops/mtls-reprovision`` — loopback re-arm + reissue of one spoke's mTLS cert."""
import asyncio
import os
import tempfile

import pytest
from fastapi import HTTPException

from routes import admin_ops

from test_admin_ops_guard import _FakeApp, _FakeRequest, _State


class _Hub:
    def __init__(self, data_dir):
        self.state = _State(data_dir)
        self.active_connections = {}
        self.calls = []

    def _primary_key(self, spoke_id):
        return "pk-" + spoke_id

    def _mtls_allow_reenroll(self, pk):
        self.calls.append(("reenroll", pk))

    async def _provision_spoke_mtls_cert(self, sid, force=False):
        self.calls.append(("provision", sid, force))
        return {"status": "ok"}


def _run(body, host="127.0.0.1", token=None):
    with tempfile.TemporaryDirectory() as tmp:
        app = _FakeApp()
        hub = _Hub(tmp)
        admin_ops.register(app, hub, ctx=None)
        tok = token or open(os.path.join(tmp, "admin_ops_token")).read().strip()
        req = _FakeRequest(host, tok)
        req.url = type("U", (), {"path": "/admin/ops/mtls-reprovision"})()

        async def _json():
            return body
        req.json = _json
        route = app.routes[("POST", "/admin/ops/mtls-reprovision")]
        out = asyncio.new_event_loop().run_until_complete(route(req))
        return out, hub


def test_rearms_then_reissues_forced():
    out, hub = _run({"spoke_id": "agent-cs-spoke-01"})
    assert hub.calls == [("reenroll", "pk-agent-cs-spoke-01"), ("provision", "agent-cs-spoke-01", True)]
    assert out["status"] == "ok"


def test_spoke_id_required():
    with pytest.raises(HTTPException) as e:
        _run({})
    assert e.value.status_code == 400


def test_bad_token_and_remote_peer_refused():
    with pytest.raises(HTTPException) as e:
        _run({"spoke_id": "x"}, token="wrong")
    assert e.value.status_code == 403
    with pytest.raises(HTTPException) as e:
        _run({"spoke_id": "x"}, host="10.0.0.5")
    assert e.value.status_code == 403
