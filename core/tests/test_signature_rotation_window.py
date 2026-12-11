"""Signature rotation window + duplicate-connection eviction.

Two related fixes for the recurring ``Invalid signature from spoke cs-spoke-1``
where command responses verified but a separate stream of unsolicited frames
failed:

1. ``KeyManager.verify_signature`` now accepts the rotation *history* window,
   mirroring ``get_valid_key``'s auth-time acceptance — otherwise a frame
   signed with the just-rotated-out key (in flight when ``rotate_key`` pushed
   the new secret) wrongly fails, an auth/verify asymmetry.

2. ``LabManagerHub._install_active_connection`` evicts a pre-existing
   connection on reconnect (closes a zombie left from a prior outage) and
   rejects a stale (history-key) reconnect that would displace a live
   current-key connection (prevents zombie takeover + reconnect ping-pong).
"""

import asyncio
import os
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

import main  # noqa: E402  (core/src on sys.path via conftest)
from security.key_manager import KeyManager, ManagedKey  # noqa: E402
from security.signer import MessageSigner  # noqa: E402


# ── helpers ──────────────────────────────────────────────────────────────────

def _make_km():
    """Build a KeyManager whose persistence lives in tmp, not core/data.

    The constructor resolves its data dir from ``__file__`` and writes a hub
    secret file there on first init; redirect the paths afterward and remove
    the throwaway files so no test artifacts pollute core/data.
    """
    km = KeyManager("keys_unit_test.json", "hub_secret_unit_test.json")
    km.storage_path = os.path.join("/tmp", "lm_keys_unit_test.json")
    km.hub_secret_path = os.path.join("/tmp", "lm_hub_secret_unit_test.json")
    data_dir = os.path.join(os.path.dirname(__file__), "..", "data")
    for name in ("keys_unit_test.json", "hub_secret_unit_test.json"):
        try:
            os.remove(os.path.join(data_dir, name))
        except OSError:
            pass
    return km


def _key(kid: str, secret: str) -> ManagedKey:
    return ManagedKey(key_id=kid, secret=secret, created_at=time.time(),
                      expires_at=time.time() + 3600)


class _FakeWS:
    """Minimal stand-in for a websocket: identity + an async close() + ping().

    ``alive`` controls the liveness probe ``_install_active_connection`` pings
    the existing connection with before deciding whether to evict: an alive
    socket pongs (ping() returns a resolved pong_waiter), a dead/zombie socket
    doesn't (ping() raises). Defaults to dead (the zombie-reconnect case).
    ``ping_count`` lets a test assert whether the probe ran at all."""

    def __init__(self, alive=False, ip=None):
        self.closed = False
        self.close_code = None
        self.close_reason = None
        self._alive = alive
        self.ping_count = 0
        self.remote_address = (ip, 12345) if ip else None

    async def close(self, code, reason):
        self.closed = True
        self.close_code = code
        self.close_reason = reason

    async def ping(self):
        self.ping_count += 1
        if not self._alive:
            raise ConnectionError("dead socket — no pong")
        # alive: return a pong_waiter future that resolves immediately. The real
        # websockets API returns a future the caller must await to confirm the
        # pong actually came back (awaiting only ping() returns the instant the
        # frame is BUFFERED — false-alive on a half-open socket).
        fut = asyncio.get_running_loop().create_future()
        fut.set_result(None)
        return fut


class _ConnHub:
    """Just the attributes ``_install_active_connection`` touches."""

    def __init__(self, km):
        self.key_manager = km
        self.active_connections = {}
        self.active_connection_key_ids = {}
        self.events = []
        # last_seen freshness is the primary half-open signal: a live spoke
        # updates it every authenticated frame; a half-open (dead-peer) socket
        # stops receiving frames so it goes stale.
        self.heartbeat = type("HB", (), {"last_seen": {}})()
        # Phase 2: _install_active_connection resolves state keys via
        # _primary_key. Alias empty -> returns spoke_id (pre-2b2-trigger).
        self.spoke_id_alias = {}
        # _install_active_connection forgets the console credential-seed marker
        # on every (re)connect so a restarted console spoke gets its operator
        # creds re-pushed. Real cache + real method (below) so this fake keeps
        # exercising production code rather than stubbing the call away.
        self._console_creds_seeded = set()
        # Cross-IP current+backup key reuse (key-clone) detection state. The
        # real _arm_clone_watch/_clone_watch_confirms are borrowed below so the
        # strike-1 -> confirmed-compromise window stays honest; only the
        # response itself is recorded rather than executed (it drives real NSG
        # rules / threat response, out of scope for a unit fake).
        self._clone_watch = {}
        self.clone_compromises = []
        self.known_ip = None

    _CLONE_WATCH_WINDOW = main.LabManagerHub._CLONE_WATCH_WINDOW
    _CLONE_WATCH_IDLE = main.LabManagerHub._CLONE_WATCH_IDLE
    _forget_console_creds_seed = main.LabManagerHub._forget_console_creds_seed
    _peer_ip = main.LabManagerHub.__dict__["_peer_ip"]
    _arm_clone_watch = main.LabManagerHub._arm_clone_watch
    _clone_watch_confirms = main.LabManagerHub._clone_watch_confirms
    _close_key_reuse_socket = main.LabManagerHub._close_key_reuse_socket
    _clone_socket_is_live = main.LabManagerHub._clone_socket_is_live
    _install_active_connection = main.LabManagerHub._install_active_connection
    _owns_spoke_slot = main.LabManagerHub._owns_spoke_slot
    _release_spoke_slot = main.LabManagerHub._release_spoke_slot

    def _known_ip(self, pk):
        return self.known_ip

    def _mtls_enrollment_done(self, pk, websocket):
        pass

    async def _handle_key_clone_compromise(self, *a, **kw):
        self.clone_compromises.append((a, kw))

    def _primary_key(self, spoke_id):
        return self.spoke_id_alias.get(spoke_id, spoke_id)

    def record_spoke_event(self, spoke_id, event_type, detail=""):
        self.events.append((spoke_id, event_type, detail))

    def _arm_liveness_probe(self, spoke_id, websocket):
        # The real hub arms an app-layer HUB_PING sender on each installed
        # connection; the unit fake's _FakeWS defines its own ping() and needs
        # no probe wiring, so this is a no-op here.
        return None


def _install(hub, spoke_id, ws, key_id):
    return main.LabManagerHub._install_active_connection(hub, spoke_id, ws, key_id)


def _clone_hub():
    """Provide current and retained keys without creating persistent state."""
    km = SimpleNamespace(
        keys={"s1": _key("cur", "current-secret")},
        history={"s1": [_key("old", "previous-secret")]},
    )
    hub = _ConnHub(km)
    hub.known_ip = "192.0.2.1"
    return hub


@pytest.mark.parametrize("old_key,new_key", [("cur", "old"), ("old", "cur")])
async def test_clone_ip_move_does_not_count_the_closed_old_socket(old_key, new_key):
    """Even after hours offline and delayed cleanup, one new IP cannot revoke."""
    hub = _clone_hub()
    old = _FakeWS(ip="192.0.2.1")
    hub.active_connections["s1"] = old
    hub.active_connection_key_ids["s1"] = old_key
    hub.heartbeat.last_seen["s1"] = time.time() - 3 * 3600
    first = _FakeWS(ip="192.0.2.2")
    assert not await _install(hub, "s1", first, new_key)
    assert old.closed and first.closed
    hub._clone_watch["s1"]["since"] -= 121

    retry = _FakeWS(ip="192.0.2.2")
    assert await _install(hub, "s1", retry, new_key)
    assert not hub.clone_compromises
    assert "closing_socket" not in hub._clone_watch["s1"]
    hub._release_spoke_slot("s1", old)
    assert hub.active_connections["s1"] is retry


@pytest.mark.parametrize("old_key,new_key", [("cur", "old"), ("old", "cur")])
async def test_clone_recurring_fresh_sessions_confirm_only_after_grace(old_key, new_key):
    """Actual recurring overlaps stay under watch before the grace expires."""
    hub = _clone_hub()
    old = _FakeWS(ip="192.0.2.1")
    hub.active_connections["s1"] = old
    hub.active_connection_key_ids["s1"] = old_key
    assert not await _install(hub, "s1", _FakeWS(ip="192.0.2.2"), new_key)
    assert await _install(hub, "s1", _FakeWS(ip="192.0.2.2"), new_key)
    assert not await _install(hub, "s1", _FakeWS(ip="192.0.2.1"), old_key)
    assert not hub.clone_compromises
    assert await _install(hub, "s1", _FakeWS(alive=True, ip="192.0.2.2"), new_key)

    hub._clone_watch["s1"]["since"] -= 121
    assert not await _install(hub, "s1", _FakeWS(ip="192.0.2.1"), old_key)
    assert len(hub.clone_compromises) == 1
    assert hub.clone_compromises[0][1]["historical_ip"] == "192.0.2.1"


async def test_clone_closing_socket_is_not_counted_while_close_is_in_progress():
    """Concurrent reconnects cannot confirm or replace an unclosed old socket."""
    started, finish = asyncio.Event(), asyncio.Event()

    class SlowClose(_FakeWS):
        async def close(self, code, reason):
            started.set()
            await finish.wait()
            await super().close(code, reason)

    hub = _clone_hub()
    old = SlowClose(ip="192.0.2.1")
    hub.active_connections["s1"] = old
    hub.active_connection_key_ids["s1"] = "cur"
    first = asyncio.create_task(_install(hub, "s1", _FakeWS(ip="192.0.2.2"), "old"))
    await started.wait()
    hub._clone_watch["s1"]["since"] -= 121
    retry = _FakeWS(ip="192.0.2.2")
    assert not await _install(hub, "s1", retry, "old")
    assert retry.closed and not hub.clone_compromises
    assert hub.active_connections["s1"] is old
    finish.set()
    assert not await first
    replacement = _FakeWS(ip="192.0.2.2")
    assert await _install(hub, "s1", replacement, "old")
    assert hub.active_connections["s1"] is replacement


async def test_clone_failed_close_is_retried_before_replacement():
    """A swallowed adapter close error cannot make an open socket look closed."""
    class RetryClose(_FakeWS):
        state = "OPEN"

        async def close(self, code, reason):
            if self.state == "OPEN":
                self.state = "CLOSING"
                return
            self.state = "CLOSED"
            await super().close(code, reason)

    hub = _clone_hub()
    old = RetryClose(ip="192.0.2.1")
    hub.active_connections["s1"] = old
    hub.active_connection_key_ids["s1"] = "cur"
    assert not await _install(hub, "s1", _FakeWS(ip="192.0.2.2"), "old")
    assert not old.closed
    retry = _FakeWS(ip="192.0.2.2")
    assert await _install(hub, "s1", retry, "old")
    assert old.closed and hub.active_connections["s1"] is retry
    assert not hub.clone_compromises


async def test_clone_compromise_blocks_concurrent_reconnect_until_response_finishes():
    """Do not install an already-authenticated retry while revocation is running."""
    started, finish = asyncio.Event(), asyncio.Event()
    hub = _clone_hub()
    old = _FakeWS(ip="192.0.2.1")
    hub.active_connections["s1"] = old
    hub.active_connection_key_ids["s1"] = "cur"
    assert not await _install(hub, "s1", _FakeWS(ip="192.0.2.2"), "old")
    assert await _install(hub, "s1", _FakeWS(alive=True, ip="192.0.2.2"), "old")
    hub._clone_watch["s1"]["since"] -= 121

    async def hold_response(*args, **kwargs):
        started.set()
        await finish.wait()

    hub._handle_key_clone_compromise = hold_response
    task = asyncio.create_task(_install(hub, "s1", _FakeWS(ip="192.0.2.1"), "cur"))
    await started.wait()
    retry = _FakeWS(ip="192.0.2.2")
    assert not await _install(hub, "s1", retry, "old")
    assert retry.closed
    finish.set()
    assert not await task


async def test_clone_does_not_confirm_a_newly_stale_socket_after_grace():
    """A later WAN outage cannot turn the next IP move into a compromise."""
    hub = _clone_hub()
    old = _FakeWS(ip="192.0.2.1")
    hub.active_connections["s1"] = old
    hub.active_connection_key_ids["s1"] = "cur"
    assert not await _install(hub, "s1", _FakeWS(ip="192.0.2.2"), "old")
    later_stale = _FakeWS(ip="192.0.2.2")
    assert await _install(hub, "s1", later_stale, "old")
    hub._clone_watch["s1"]["since"] -= 121
    incoming = _FakeWS(ip="192.0.2.1")
    assert not await _install(hub, "s1", incoming, "cur")
    assert later_stale.closed and incoming.closed
    assert not hub.clone_compromises
    assert await _install(hub, "s1", _FakeWS(ip="192.0.2.1"), "cur")


async def test_clone_blocks_parallel_reconnect_during_liveness_confirmation():
    """A competing reconnect cannot replace the socket while it is probed."""
    started, finish = asyncio.Event(), asyncio.Event()

    class SlowPing(_FakeWS):
        async def ping(self):
            started.set()
            await finish.wait()
            return await super().ping()

    hub = _clone_hub()
    hub.active_connections["s1"] = _FakeWS(ip="192.0.2.1")
    hub.active_connection_key_ids["s1"] = "cur"
    assert not await _install(hub, "s1", _FakeWS(ip="192.0.2.2"), "old")
    existing = SlowPing(alive=True, ip="192.0.2.2")
    assert await _install(hub, "s1", existing, "old")
    hub._clone_watch["s1"]["since"] -= 121
    task = asyncio.create_task(_install(hub, "s1", _FakeWS(ip="192.0.2.1"), "cur"))
    await started.wait()
    retry = _FakeWS(ip="192.0.2.2")
    assert not await _install(hub, "s1", retry, "old")
    assert retry.closed and hub.active_connections["s1"] is existing
    finish.set()
    assert not await task
    assert len(hub.clone_compromises) == 1


def test_clone_watch_resets_for_different_pair_or_idle():
    """A different pair or a long gap must start a new grace period."""
    hub = _clone_hub()
    assert not hub._clone_watch_confirms("s1", "192.0.2.1", "192.0.2.2")
    hub._clone_watch["s1"]["since"] -= 121
    assert not hub._clone_watch_confirms("s1", "192.0.2.1", "192.0.2.3")
    hub._clone_watch["s1"]["since"] -= 121
    hub._clone_watch["s1"]["last_conflict"] -= 601
    assert not hub._clone_watch_confirms("s1", "192.0.2.1", "192.0.2.3")


async def test_clone_same_key_different_ip_is_reported_and_duplicate_rejected():
    """Same-key overlaps remain non-destructive and report both source IPs."""
    hub = _clone_hub()
    old = _FakeWS(alive=True, ip="192.0.2.1")
    hub.active_connections["s1"] = old
    hub.active_connection_key_ids["s1"] = "cur"
    new = _FakeWS(ip="192.0.2.2")
    assert not await _install(hub, "s1", new, "cur")
    assert new.closed and not old.closed and not hub.clone_compromises
    assert any(event == "duplicate_rejected" and "192.0.2.1" in detail
               and "192.0.2.2" in detail for _, event, detail in hub.events)


@pytest.mark.parametrize(
    "historical,current,backup,blocked",
    [("192.0.2.1", "192.0.2.1", "192.0.2.2", ["192.0.2.2"]),
     ("192.0.2.1", "192.0.2.2", "192.0.2.1", []),
     (None, "192.0.2.1", "192.0.2.2", [])],
)
async def test_clone_response_does_not_block_ambiguous_ip(historical, current, backup, blocked):
    """Do not block an entire site when the current-key location has moved."""
    hub = _clone_hub()
    hub.state = SimpleNamespace(system_state={})
    hub.revoke_spoke = AsyncMock()
    hub._revoke_spoke_mtls_cert = AsyncMock()
    blocks = []
    hub.threat_monitor = SimpleNamespace(
        block_manual=lambda ip, reason: blocks.append(ip),
        reconcile_nsg=AsyncMock(),
    )
    await main.LabManagerHub._handle_key_clone_compromise(
        hub, "s1", "s1", current, backup, _FakeWS(), _FakeWS(),
        historical_ip=historical)
    assert blocks == blocked
    hub.revoke_spoke.assert_awaited_once_with("s1")
    hub._revoke_spoke_mtls_cert.assert_awaited_once_with("s1")


# ── KeyManager.verify_signature: rotation history window ─────────────────────

async def test_verify_signature_accepts_current_key():
    import json
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    # The hub serializes with sort_keys + compact separators; mirror that.
    msg = {"hello": "world"}
    msg_bytes = json.dumps(msg, sort_keys=True, separators=(",", ":")).encode()
    sig = MessageSigner("current-secret").sign(msg)
    assert km.verify_signature("s1", msg_bytes, sig) is True


async def test_verify_signature_accepts_history_key_after_rotation():
    """A frame signed with the just-rotated-out key must still verify."""
    import json
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    km.history["s1"] = [_key("old", "previous-secret")]
    # Spoke signs with the OLD key (frame in flight right after rotation).
    msg = {"cmd": "POLL", "ts": 1}
    msg_bytes = json.dumps(msg, sort_keys=True, separators=(",", ":")).encode()
    sig = MessageSigner("previous-secret").sign(msg)
    assert km.verify_signature("s1", msg_bytes, sig) is True


async def test_verify_signature_rejects_unknown_key():
    import json
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    km.history["s1"] = [_key("old", "previous-secret")]
    msg_bytes = json.dumps({"x": 1}, sort_keys=True, separators=(",", ":")).encode()
    sig = MessageSigner("totally-different-secret").sign({"x": 1})
    assert km.verify_signature("s1", msg_bytes, sig) is False


async def test_verify_signature_no_key_returns_false():
    import json
    km = _make_km()
    msg_bytes = json.dumps({"x": 1}, sort_keys=True, separators=(",", ":")).encode()
    assert km.verify_signature("unknown-spoke", msg_bytes, "deadbeef") is False


# ── _install_active_connection: eviction + stale-key rejection ───────────────

async def test_install_evicts_zombie_on_current_key_reconnect():
    """Live process (current key) reconnecting over a zombie (history key)
    closes the zombie and takes over."""
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    km.history["s1"] = [_key("old", "previous-secret")]
    hub = _ConnHub(km)

    zombie = _FakeWS()
    hub.active_connections["s1"] = zombie
    hub.active_connection_key_ids["s1"] = "old"  # zombie auth'd with history key

    live = _FakeWS()
    ok = await _install(hub, "s1", live, "cur")
    assert ok is True
    assert zombie.closed is True            # zombie evicted
    assert zombie.close_code == 1008
    assert hub.active_connections["s1"] is live
    assert hub.active_connection_key_ids["s1"] == "cur"


async def test_install_rejects_stale_key_reconnect_over_live_current():
    """A zombie (history key) reconnecting while a live current-key connection
    is active is REJECTED — it must not displace the live process."""
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    km.history["s1"] = [_key("old", "previous-secret")]
    hub = _ConnHub(km)

    live = _FakeWS()
    hub.active_connections["s1"] = live
    hub.active_connection_key_ids["s1"] = "cur"  # live auth'd with current key

    zombie = _FakeWS()
    ok = await _install(hub, "s1", zombie, "old")  # stale history key
    assert ok is False
    assert zombie.closed is True                  # rejected, not registered
    assert hub.active_connections["s1"] is live   # live connection untouched
    assert hub.active_connection_key_ids["s1"] == "cur"


async def test_install_registers_when_no_existing():
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    hub = _ConnHub(km)
    ws = _FakeWS()
    ok = await _install(hub, "s1", ws, "cur")
    assert ok is True
    assert hub.active_connections["s1"] is ws
    assert hub.active_connection_key_ids["s1"] == "cur"


async def test_install_same_websocket_no_close():
    """Re-registering the same websocket (e.g. second auth step) must not
    close itself."""
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    hub = _ConnHub(km)
    ws = _FakeWS()
    hub.active_connections["s1"] = ws
    hub.active_connection_key_ids["s1"] = "cur"
    ok = await _install(hub, "s1", ws, "cur")
    assert ok is True
    assert ws.closed is False
    assert hub.active_connection_key_ids["s1"] == "cur"


async def test_install_rejects_duplicate_when_existing_alive():
    """A second process (same current key) connecting while the existing
    connection is LIVE (responds to ping) is REJECTED — this is the duplicate-
    spoke-process case that caused the cs-svr-02 mutual-eviction flap. The
    live connection is kept untouched; the duplicate is closed with 1008."""
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    hub = _ConnHub(km)

    live = _FakeWS(alive=True)  # pongs → existing is alive
    hub.active_connections["s1"] = live
    hub.active_connection_key_ids["s1"] = "cur"

    dup = _FakeWS()
    ok = await _install(hub, "s1", dup, "cur")  # same current key
    assert ok is False
    assert dup.closed is True                    # duplicate rejected
    assert dup.close_code == 1008
    assert live.closed is False                   # existing untouched
    assert hub.active_connections["s1"] is live
    assert hub.active_connection_key_ids["s1"] == "cur"
    # A duplicate_rejected event is recorded so the operator can see the flap.
    assert any(ev[1] == "duplicate_rejected" for ev in hub.events)


async def test_install_evicts_zombie_when_existing_unresponsive():
    """A reconnect over an existing connection that does NOT respond to ping
    (zombie — socket still in the table but the peer is gone, e.g. after a
    crash) evicts the zombie and installs the new connection BEFORE closing
    the old (closes the TOCTOU window where a stale socket could briefly be
    the registered one)."""
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    hub = _ConnHub(km)

    zombie = _FakeWS(alive=False)  # no pong → dead
    hub.active_connections["s1"] = zombie
    hub.active_connection_key_ids["s1"] = "cur"

    fresh = _FakeWS()
    ok = await _install(hub, "s1", fresh, "cur")
    assert ok is True
    assert hub.active_connections["s1"] is fresh  # installed BEFORE close
    assert hub.active_connection_key_ids["s1"] == "cur"
    assert zombie.closed is True                  # zombie closed after install
    assert zombie.close_code == 1008



def _nac_ledger(hub, entry):
    """Give ``hub`` a NAC ledger in which spoke s1 confirmed ``entry``."""
    hub.state = type("S", (), {"system_state": {"nac_config_pushed": {"s1": entry}},
                               "_mark_dirty": lambda self: None})()
    return hub.state.system_state["nac_config_pushed"]


async def test_install_marks_the_nac_config_unknown_for_a_new_process():
    """A new spoke process no longer holds the NAC config the hub sent the
    last one, so installing it, in a free slot or over a zombie, marks that
    config unknown ("") until the reconnect push is confirmed."""
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    hub = _ConnHub(km)
    ledger = _nac_ledger(hub, "rec@h")
    assert await _install(hub, "s1", _FakeWS(), "cur") is True
    assert ledger == {"s1": ""}

    hub = _ConnHub(km)
    ledger = _nac_ledger(hub, "rec@h")
    hub.active_connections["s1"] = _FakeWS(alive=False)
    hub.active_connection_key_ids["s1"] = "cur"
    assert await _install(hub, "s1", _FakeWS(), "cur") is True
    assert ledger == {"s1": ""}


async def test_rejected_duplicate_keeps_the_nac_config_known():
    """A duplicate rejected while the live connection keeps the slot changes
    nothing: the live process still holds the config it confirmed."""
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    hub = _ConnHub(km)
    ledger = _nac_ledger(hub, "rec@h")
    hub.active_connections["s1"] = _FakeWS(alive=True)
    hub.active_connection_key_ids["s1"] = "cur"
    assert await _install(hub, "s1", _FakeWS(), "cur") is False
    assert ledger == {"s1": "rec@h"}

async def test_install_keeps_existing_when_last_seen_fresh_no_probe():
    """A reconnect while the existing connection has a FRESH last_seen (it's
    actively sending frames — a live duplicate) is REJECTED without even
    probing ping. This is the half-open vs. live-duplicate discriminator: a
    fresh last_seen can only happen if a frame arrived recently, which requires
    a live peer, so the existing connection is alive and the new one is a
    duplicate that must not evict it (the mutual-eviction flap the earlier
    pong-only probe caused under hub freezes). No ping is sent — last_seen
    short-circuits the probe."""
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    hub = _ConnHub(km)

    live = _FakeWS(alive=False)  # would NOT pong — but the probe must not run
    hub.active_connections["s1"] = live
    hub.active_connection_key_ids["s1"] = "cur"
    hub.heartbeat.last_seen["s1"] = time.time()  # fresh → alive by frame recency

    dup = _FakeWS()
    ok = await _install(hub, "s1", dup, "cur")
    assert ok is False
    assert dup.closed is True
    assert dup.close_code == 1008
    assert live.closed is False
    assert hub.active_connections["s1"] is live
    assert live.ping_count == 0  # last_seen fresh → no probe needed


async def test_install_evicts_halfopen_when_last_seen_stale_and_pong_dead():
    """The half-open case: last_seen is STALE (no frames for a while → the peer
    is gone) AND the pong probe fails (no pong within 2s) → the existing is a
    half-open zombie; evict it and let the real reconnect take over. This is
    the root-cause fix for the Request-Timeout flood: a keepalive drop leaves
    a TCP-ESTABLISHED but dead socket that the OLD false-alive probe (awaiting
    only ping(), which returns when buffered) wrongly kept, so the spoke's
    reconnect was rejected and the hub kept routing into the black hole."""
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    hub = _ConnHub(km)

    zombie = _FakeWS(alive=False)  # no pong
    hub.active_connections["s1"] = zombie
    hub.active_connection_key_ids["s1"] = "cur"
    hub.heartbeat.last_seen["s1"] = time.time() - 120  # stale → probe

    fresh = _FakeWS()
    ok = await _install(hub, "s1", fresh, "cur")
    assert ok is True
    assert hub.active_connections["s1"] is fresh
    assert zombie.closed is True
    assert zombie.ping_count == 1  # stale → probed


async def test_install_keeps_existing_when_last_seen_stale_but_pongs():
    """Stale last_seen alone does NOT evict: a live spoke that paused telemetry
    >30s (e.g. a brief event-loop stall) but is still up still pongs, so the
    pong-confirm keeps it and rejects the new connection. Eviction requires
    BOTH stale last_seen AND a failed pong — the half-open signature. This
    stops a momentary telemetry gap from false-evicting a live spoke."""
    km = _make_km()
    km.keys["s1"] = _key("cur", "current-secret")
    hub = _ConnHub(km)

    live = _FakeWS(alive=True)  # pongs
    hub.active_connections["s1"] = live
    hub.active_connection_key_ids["s1"] = "cur"
    hub.heartbeat.last_seen["s1"] = time.time() - 120  # stale → probe runs

    dup = _FakeWS()
    ok = await _install(hub, "s1", dup, "cur")
    assert ok is False
    assert dup.closed is True
    assert live.closed is False  # stale but pongs → kept
    assert hub.active_connections["s1"] is live
    assert live.ping_count == 1  # stale → probed, and it answered

# ── key-delivery signing (sign SPOKE_UPDATE_SESSION_KEY with the PRE-rotation
#    secret so the spoke can verify it before installing the new key) ──────────

def test_key_delivery_signed_with_prev_secret_verifies_on_spoke():
    """The SPOKE_UPDATE_SESSION_KEY push must be signed with the PRE-rotation
    secret the spoke still holds. A spoke holding the OLD secret verifies it
    (and so dispatches + installs the new secret); a spoke holding the NEW
    secret does NOT — proving the delivery cannot be signed with the new key
    (the original desync: the spoke dropped the push before dispatch)."""
    km = _make_km()
    old = km.generate_first_secret("s1")                # the secret the spoke holds
    prev = km.current_session_secret("s1")
    assert prev == old

    new_key = km.rotate_key("s1")                       # hub flips current -> new
    new = new_key.secret
    assert new != old
    assert km.current_session_secret("s1") == new

    body = {"header": {"sender_id": "hub", "destination_id": "s1"},
            "payload": {"type": "SPOKE_UPDATE_SESSION_KEY", "data": {"secret": new}}}

    # Hub signs the delivery with the PRE-rotation secret (the fix).
    sig = MessageSigner(prev).sign(body)
    frame = {**body, "signature": sig}

    # Spoke still holding the OLD secret verifies -> dispatches -> installs new.
    assert MessageSigner(old).verify(frame) is True
    # A spoke that already had the NEW secret would NOT verify a prev-signed
    # frame (and vice-versa) — the signature is bound to the secret used.
    assert MessageSigner(new).verify(frame) is False

    # After the spoke installs the new secret, a normal command signed with the
    # new (current) key verifies on the spoke's new signer.
    cmd = {"header": {"sender_id": "hub", "destination_id": "s1"},
           "payload": {"type": "GET_VERSION", "data": {}}}
    cmd_sig = km.sign_message("s1", cmd)                # signs with current = new
    assert MessageSigner(new).verify({**cmd, "signature": cmd_sig}) is True


def test_current_session_secret_none_for_pending_spoke():
    """A spoke with no key (pending / zero-touch) has no current secret, so the
    delivery is signed with None -> send_to_spoke falls back to the current
    (new) key, which the pending spoke accepts unauthenticated."""
    km = _make_km()
    assert km.current_session_secret("never-seen") is None
