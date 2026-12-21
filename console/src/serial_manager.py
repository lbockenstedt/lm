"""Serial layer for the lm Console role.

Enumerates serial adapters (USB + on-board UART), derives a stable *software*
``port_id`` (no udev rules — decision #1), persists per-port settings + probe
results, auto-detects baud (decision #5), and runs read/write sessions under a
one-writer / many-read-only-observer model (decision #4).

Design notes:
- One OS serial handle per physical port lives in a :class:`PortChannel`; N
  browser sessions attach to it. The reader thread reads once and fans the bytes
  out to every attached session, so two admins can watch the same console while
  only the writer can type. This is the only way to honor "many observers" —
  Linux won't let two processes open the same ``/dev/tty*`` twice.
- Pure helpers (:func:`derive_port_id`, :func:`score_sample`) import cleanly
  WITHOUT pyserial so they stay unit-testable on a node that hasn't installed the
  role deps yet (the agent pip-installs pyserial on LOAD_ROLE).
"""
# Postponed evaluation of type hints.
from __future__ import annotations

# glob: find tty devices; json: state files; logging; os: paths and env.
import glob
import copy
import json
import logging
import os
# re: prompt and path patterns; threading: reader/writer threads; time: timing.
import re
import tempfile
import threading
import time
import uuid
# Path for state files; typing helpers.
from pathlib import Path
from typing import Any, Callable, Collection, Dict, List, Optional

# Optional pyserial; None until the role's requirements are installed.
try:  # pyserial is installed on the node by the agent's LOAD_ROLE (requirements.txt)
    import serial
    from serial.tools import list_ports as _list_ports
except Exception:  # pragma: no cover - absent until the role is installed
    serial = None
    _list_ports = None

# Module logger (shared with the console spoke).
logger = logging.getLogger("ConsoleSpoke")

# 8N1 baud candidates. 115200 then 9600 lead the sweep — between them they cover
# almost all console gear (modern kit defaults to 115200; older/embedded to
# 9600), so we always try those two FIRST and, per PRIORITY_BAUDS below, lock
# onto either the moment it answers cleanly rather than drifting onto an exotic
# rate that happened to score marginally higher. The rest follow in rough
# frequency order for the uncommon device that uses neither.
DEFAULT_BAUD_CANDIDATES = [115200, 9600, 38400, 19200, 57600, 4800, 2400, 230400]

# The rate we open at whenever nothing better is known — an unconfigured port, a
# sweep that never got a readable reply, or any internal fallback. Modern console
# gear is 115200, so that is what we ALWAYS try first; falling back to 9600 here
# is what used to silently strand sessions on the wrong rate.
DEFAULT_BAUD = 115200

# The two rates we prefer to "fall back to": if either answers with a confident
# (mostly-printable) reply, we stop the sweep and lock it instead of continuing
# into the exotic rates — so detection reliably settles on 115200, else 9600.
PRIORITY_BAUDS = (115200, 9600)

# Prompt/banner signatures that boost a baud-detect score (the device is talking
# sense at this rate, not emitting line noise).
_PROMPT_HINTS = re.compile(
    rb"(login:|[Uu]sername:|[Pp]assword:|[\w.\-]+[>#]\s*$|Press RETURN|"
    rb"Escape character|[Bb]ooting|U-Boot|ROMMON|Cisco|Aruba|ProCurve|HP|"
    rb"Juniper|localhost|Last login)",
    re.MULTILINE,
)

# A baud sweep is only trustworthy — and the rate worth LOCKING — when the reply
# is mostly printable text (the line is really talking at this rate, not emitting
# framing noise). Below this we treat the port as "still unknown" and keep
# sweeping on the next cycle rather than sticking on a dead guess.
_BAUD_CONFIDENT_SCORE = 0.8

# How many times to press Enter at each candidate rate before giving up on it.
#
# Plenty of switch consoles stay silent until they have seen a few carriage
# returns — the port is open and the rate is RIGHT, but one Enter draws nothing,
# so a single-shot probe reads the line as dead and sweeps past the correct
# rate. (It then usually settles on a wrong one, which is the "console does not
# recognise the characters I type" symptom.) Nudging a few times per rate is
# what makes 115200 and 9600 reliably answer on that gear.
_BAUD_NUDGE_ATTEMPTS = 3

# 115200 and 9600 cover nearly all console gear, so they get a patient probe:
# more Enters with about a second between them. Some devices only negotiate
# their rate after several carriage returns spaced out like a person pressing
# Enter; three Enters in 1.5s read those lines as dead. Other rates keep the
# quick probe so a fully silent port still sweeps in about 20s.
_PRIORITY_NUDGE_ATTEMPTS = 6
_PRIORITY_READ_SECS = 6.0
_OTHER_READ_SECS = 1.5

# Default line settings for a port with nothing saved: 115200 8N1, no flow control.
_DEFAULT_SETTINGS = {"baud": DEFAULT_BAUD, "bytesize": 8, "parity": "N", "stopbits": 1, "flow": "none"}


# ── Pure helpers (pyserial-free, unit-testable) ─────────────────────────────────

def derive_port_id(dev: str, serial_number: Optional[str] = None,
                   vid: Optional[int] = None, pid: Optional[int] = None,
                   location: Optional[str] = None) -> str:
    """Stable software id for a serial port (survives replug/reboot).

    USB adapters key on serial#/vid:pid+location; on-board UARTs key on the fixed
    device path (hardware position is stable). Deliberately avoids udev.
    """
    # Device file name, used by the fallback ids.
    base = os.path.basename(dev)
    # Prefer the adapter serial number, then vid:pid plus physical location,
    # then vid:pid plus device name, else the on-board UART path.
    if serial_number:
        return f"usb-{serial_number}"
    if vid is not None and pid is not None and location:
        return f"usb-{vid:04x}:{pid:04x}@{location}"
    if vid is not None and pid is not None:
        return f"usb-{vid:04x}:{pid:04x}-{base}"
    return f"uart-{base}"


def score_sample(sample: bytes) -> float:
    """Heuristic 'is this baud right?' score: printable-ASCII ratio + a prompt bonus."""
    # Empty sample scores 0.
    if not sample:
        return 0.0
    # Share of printable bytes (tabs and line breaks count).
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127)
    score = printable / len(sample)
    # Bonus when it looks like a prompt or banner.
    if _PROMPT_HINTS.search(sample):
        score += 0.5
    return score


def _uart_present(dev: str) -> bool:
    """True if an on-board tty is a real device (drops the dozens of phantom
    ``/dev/ttyS*`` stubs that have no backing hardware)."""
    # A real UART has a backing device in sysfs.
    base = os.path.basename(dev)
    return os.path.exists(f"/sys/class/tty/{base}/device")


def _by_id_map() -> Dict[str, str]:
    """Map each real /dev path → its /dev/serial/by-id stable symlink name."""
    # Resolve each by-id symlink to its device; skip broken links.
    out: Dict[str, str] = {}
    for link in glob.glob("/dev/serial/by-id/*"):
        try:
            out[os.path.realpath(link)] = os.path.basename(link)
        except OSError:
            continue
    return out


# Matches the "bus-port" part (e.g. "1-2.3") of a sysfs USB path segment.
_USB_BUSPORT_RE = re.compile(r"^\d+-[\d.]+(?=:)")


def usb_physical_path(dev: str) -> Optional[str]:
    """Stable USB bus/port path for a tty device — ConsolePi's "lame adapter"
    fallback (see adapters.md: cheap USB-serial chips burn no/duplicate serial#,
    so the only thing left to key on is the *physical port it's plugged into*).

    pyserial's ``ListPortInfo.location`` is normally this same udev ``ID_PATH``
    value, but it is backend/platform dependent and can come back ``None`` —
    which used to drop ``derive_port_id`` all the way to its LEAST stable
    fallback (``vid:pid-<ttyUSBn>``, which renumbers across a reboot whenever
    more than one identical adapter is attached). Walking sysfs directly gives
    the same by-path string pyserial would have, so the stable branch of
    ``derive_port_id`` actually gets used."""
    # Resolve the tty's sysfs device link.
    base = os.path.basename(dev)
    try:
        real = os.path.realpath(f"/sys/class/tty/{base}/device")
    except OSError:
        return None
    # The sysfs chain ends .../usb1/1-2/1-2.3/1-2.3:1.0/ttyUSB0 — "1-2.3" (the
    # bus-port path) is the directory name right before the ":<iface>" suffix.
    # Walk from the end and return the first bus-port segment found.
    for part in reversed(real.split(os.sep)):
        m = _USB_BUSPORT_RE.match(part)
        if m:
            return m.group(0)
    return None


def enumerate_ports() -> List[Dict[str, Any]]:
    """Discover serial ports (USB adapters + on-board UARTs) with a stable port_id."""
    # Results, devices already listed, and the by-id lookup.
    ports: List[Dict[str, Any]] = []
    seen: set = set()
    byid = _by_id_map()

    # USB and other ports that pyserial reports.
    if _list_ports is not None:
        for p in _list_ports.comports():
            # Record the device and its USB identifiers.
            dev = p.device
            seen.add(dev)
            sn = getattr(p, "serial_number", None)
            vid = getattr(p, "vid", None)
            pid = getattr(p, "pid", None)
            # pyserial doesn't always populate location (backend/platform
            # dependent) — fall back to reading the same USB bus-port path
            # straight out of sysfs so a serial-less ("lame") adapter still
            # keys on its stable physical port rather than ttyUSBn order.
            loc = getattr(p, "location", None) or usb_physical_path(dev)
            # Prefer the by-id name as the id, else derive one.
            stable = byid.get(os.path.realpath(dev))
            port_id = f"byid-{stable}" if stable else derive_port_id(dev, sn, vid, pid, loc)
            # USB if it has a vendor id or a USB tty name.
            is_usb = bool(vid) or "ttyUSB" in dev or "ttyACM" in dev
            # Add its entry.
            ports.append({
                "port_id": port_id,
                "device": dev,
                "kind": "usb" if is_usb else "uart",
                "vendor": (getattr(p, "manufacturer", None) or "").strip(),
                "product": (getattr(p, "product", None) or getattr(p, "description", "") or "").strip(),
                "serial": sn or "",
                "vid": f"{vid:04x}" if vid is not None else "",
                "pid": f"{pid:04x}" if pid is not None else "",
                "location": str(loc or ""),
            })

    # On-board UARTs frequently aren't reported by comports(); add real ttys.
    for dev in sorted(glob.glob("/dev/ttyAMA*") + glob.glob("/dev/ttyS*") + glob.glob("/dev/ttyO*")):
        # Skip ports already listed and phantom UARTs.
        if dev in seen or not _uart_present(dev):
            continue
        # Add the UART entry.
        ports.append({
            "port_id": derive_port_id(dev), "device": dev, "kind": "uart",
            "vendor": "", "product": "on-board UART", "serial": "", "vid": "", "pid": "",
        })
    # All ports found.
    return ports


def open_raw(dev: str, baud: int = DEFAULT_BAUD, timeout: float = 0.3):
    """Open a transient serial handle (for baud-detect / fingerprint), bypassing
    the session machinery. Caller must close it."""
    # Needs pyserial.
    if serial is None:
        raise RuntimeError("pyserial not installed")
    # Open at the given baud (default when unset).
    return serial.Serial(dev, int(baud or DEFAULT_BAUD), timeout=timeout)


def detect_baud(dev: str, candidates: Optional[List[int]] = None,
                read_secs: float = _PRIORITY_READ_SECS,
                nudges: int = _PRIORITY_NUDGE_ATTEMPTS) -> Dict[str, Any]:
    """Sweep candidate baud rates (8N1), press Enter a few times, score the reply;
    return the best. Blocking — callers run it via ``asyncio.to_thread``.

    At 115200 and 9600 Enter is pressed up to *nudges* times spread over
    ``read_secs``; other rates get at most ``_BAUD_NUDGE_ATTEMPTS`` Enters over
    at most ``_OTHER_READ_SECS``. Each rate's budget is SPLIT across its Enters,
    not multiplied by them, and the reply is accumulated across Enters so a
    device that answers slowly is not missed."""
    # Needs pyserial.
    if serial is None:
        raise RuntimeError("pyserial not installed")
    # Candidate list and best result so far.
    candidates = candidates or DEFAULT_BAUD_CANDIDATES
    best = {"baud": None, "score": -1.0, "sample": b""}
    # Try each rate.
    for baud in candidates:
        try:
            # Patient probe at the common rates, quick probe at the others.
            tries = max(1, int(nudges or 1))
            budget = float(read_secs)
            if baud not in PRIORITY_BAUDS:
                tries = min(tries, _BAUD_NUDGE_ATTEMPTS)
                budget = min(budget, _OTHER_READ_SECS)
            # Split, don't multiply, the budget across the Enters.
            per_try = max(0.1, budget / tries)
            # Open the port and clear old input.
            with serial.Serial(dev, baud, timeout=0.3) as ser:
                ser.reset_input_buffer()
                buf = b""
                # Press Enter and read for this try's share of the time (up to 4 KiB).
                for attempt in range(tries):
                    # CRLF first, then bare CRs like an operator pressing Enter.
                    ser.write(b"\r\n" if attempt == 0 else b"\r")
                    try:
                        ser.flush()  # push the CR out before we wait on a reply
                    except Exception:  # noqa: BLE001 - not every backend has it
                        pass
                    deadline = time.monotonic() + per_try
                    while time.monotonic() < deadline and len(buf) < 4096:
                        chunk = ser.read(256)
                        if chunk:
                            buf += chunk
                    # Already talking sense — stop nudging this rate.
                    # Stop early once the reply is big enough or clearly readable.
                    if len(buf) >= 4096 or score_sample(buf) >= _BAUD_CONFIDENT_SCORE:
                        break
            # Score what this rate produced.
            s = score_sample(buf)
            # Strictly better always wins; on an exact tie a priority rate
            # (115200, then 9600) takes the crown from an exotic one, so a
            # coin-flip score can never strand the port off 115200.
            if s > best["score"] or (s == best["score"]
                                     and baud in PRIORITY_BAUDS
                                     and best["baud"] not in PRIORITY_BAUDS):
                best = {"baud": baud, "score": s, "sample": buf}
            if s >= 1.3:  # confidently good — stop sweeping
                break
            # A priority rate (115200 then 9600) that answers with a confident,
            # mostly-printable reply is good enough to LOCK: stop here rather
            # than sweeping on to an exotic rate that might edge it out on score.
            # This is what makes detection reliably settle back on 115200/9600.
            if baud in PRIORITY_BAUDS and s >= _BAUD_CONFIDENT_SCORE:
                break
        # A rate that fails to open is skipped.
        except Exception as e:  # noqa: BLE001
            logger.debug("baud probe %s@%d failed: %s", dev, baud, e)
    # Best result, with the default rate when not confident.
    return {
        # An inconclusive sweep must NOT hand back a noise-scored guess: report
        # the preferred default so callers always come back to 115200 rather
        # than stranding the port on whatever rate happened to rattle loudest.
        "baud": best["baud"] if best["score"] >= _BAUD_CONFIDENT_SCORE else DEFAULT_BAUD,
        "score": round(best["score"], 3),
        # Only a mostly-printable reply means we truly locked onto the line's
        # rate; a silent/garbled best-guess is reported but NOT confident, so
        # callers keep sweeping instead of committing to a wrong baud.
        "confident": bool(best["sample"]) and best["score"] >= _BAUD_CONFIDENT_SCORE,
        "sample": best["sample"].decode("utf-8", "replace"),
    }


# ── Persistence ────────────────────────────────────────────────────────────────

def _state_dir() -> Path:
    """A writable dir for the port registry: ``LM_CONSOLE_STATE_DIR`` if set,
    else /var/lib/lm/console, falling back to a repo-local .lm-state/console when
    /var/lib/lm isn't writable (mirrors BaseControlPlane._spoke_state_dir)."""
    # Candidate directories, most preferred first.
    candidates = [
        Path("/var/lib/lm/console"),
        Path(__file__).resolve().parent.parent / ".lm-state" / "console",
        Path("/tmp/lm-console"),
    ]
    # An environment override goes first.
    override = os.environ.get("LM_CONSOLE_STATE_DIR", "").strip()
    if override:
        candidates.insert(0, Path(override))
    # Use the first one we can create and write to.
    for p in candidates:
        try:
            p.mkdir(parents=True, exist_ok=True)
            probe = p / ".w"
            probe.write_text("1")
            probe.unlink()
            return p
        except Exception:  # noqa: BLE001
            continue
    # Last resort.
    return Path("/tmp")


class PortStore:
    """Per-port settings + probe results, persisted atomically to JSON keyed by
    ``port_id`` (survives restart/replug)."""

    def __init__(self, path: Optional[Path] = None):
        """Load the registry.

        Args:
            path: JSON file to use (default: ports.json in the state dir).
        """
        # File path and the in-memory records.
        self.path = path or (_state_dir() / "ports.json")
        self._data: Dict[str, Dict[str, Any]] = {}
        self._write_lock = threading.RLock()
        self._load()

    def _load(self) -> None:
        """Load the JSON file, starting empty if it is missing or corrupt."""
        try:
            self._data = json.loads(self.path.read_text())
        except Exception:  # noqa: BLE001 - missing/corrupt → start empty
            self._data = {}

    def _save(self) -> None:
        """Write the records to disk atomically (temp file, then rename)."""
        # Write the temp file and swap it in; failures are only logged.
        tmp = self.path.with_suffix(".json.tmp")
        try:
            tmp.write_text(json.dumps(self._data, indent=2))
            os.replace(tmp, self.path)  # atomic
        except Exception as e:  # noqa: BLE001
            logger.warning("PortStore save failed: %s", e)

    def get(self, port_id: str) -> Dict[str, Any]:
        """Return the stored record for a port (empty dict if none)."""
        return self._data.get(port_id, {})

    def delete(self, port_id: str) -> None:
        """Drop a port's record entirely (device gone for good, or its record was
        just migrated to a new port_id by find_by_identity's caller)."""
        # Remove and save if present.
        with self._write_lock:
            if port_id in self._data:
                del self._data[port_id]
                self._save()

    def all_items(self) -> Dict[str, Dict[str, Any]]:
        """Shallow copy of every persisted port record (used to enumerate stable
        assignments such as DPA TCP ports across all known ports)."""
        return dict(self._data)

    def find_by_identity(self, identity: Dict[str, Any], exclude_port_id: str = "",
                         skip_ports: Collection[str] = ()) -> Optional[str]:
        """Find an existing port_id (other than ``exclude_port_id``) whose
        persisted ``probe.identity`` matches on a field that identifies the
        DEVICE ITSELF (serial number or MAC learned by logging into it) rather
        than the USB adapter/cable. Lets a device's alias/tenant carry forward
        automatically when it reappears under a new port_id — e.g. a reboot
        renumbers /dev/ttyUSBn, or the cable gets moved to a different adapter —
        without leaving the old port_id behind as an orphaned duplicate.

        ``skip_ports`` are port_ids the caller says still exist (enumerated): such
        a port is a sibling, not an orphan (the member consoles of one VSF/VC
        stack all report the stack's serial/MAC), so it never matches.

        Hostname is deliberately NOT a match key here (see
        test_find_by_identity_with_no_identifying_fields_returns_none):
        hostnames collide (generic defaults, operator naming conventions) in a
        way serial#/MAC don't, so trusting one would risk silently merging two
        different devices' alias/tenant assignments."""
        # Serial and MAC from the identity; nothing to match without one.
        serial = str((identity or {}).get("serial") or "").strip()
        mac = str((identity or {}).get("mac") or "").strip().lower()
        if not serial and not mac:
            return None
        # Return the first other absent port whose saved identity has the same serial or MAC.
        for pid, rec in self._data.items():
            if pid == exclude_port_id or pid in skip_ports:
                continue
            ident = (rec.get("probe") or {}).get("identity") or {}
            if serial and str(ident.get("serial") or "").strip() == serial:
                return pid
            if mac and str(ident.get("mac") or "").strip().lower() == mac:
                return pid
        return None

    def settings(self, port_id: str) -> Dict[str, Any]:
        """Return the port's line settings: defaults overlaid with saved values."""
        return {**_DEFAULT_SETTINGS, **self._data.get(port_id, {}).get("settings", {})}

    def update(self, port_id: str, **fields) -> Dict[str, Any]:
        """Merge fields into the port's record (dicts are merged one level), save, and return it."""
        # Get or create the record.
        with self._write_lock:
            entry = self._data.setdefault(port_id, {})
            for k, v in fields.items():
                if isinstance(v, dict) and isinstance(entry.get(k), dict):
                    entry[k].update(v)
                else:
                    entry[k] = v
            self._save()
            return entry

    def update_durable(self, port_id: str, **fields) -> Dict[str, Any]:
        """Atomically save and fsync a port change, propagating write failures."""
        with self._write_lock:
            data = copy.deepcopy(self._data)
            entry = data.setdefault(port_id, {})
            for key, value in fields.items():
                if isinstance(value, dict) and isinstance(entry.get(key), dict):
                    entry[key].update(value)
                else:
                    entry[key] = value
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".ports-", dir=self.path.parent)
            try:
                with os.fdopen(fd, "w") as stream:
                    json.dump(data, stream, indent=2)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(tmp, self.path)
                self._data = data
                directory = os.open(self.path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            return entry


class DeviceCache:
    """Device-IDENTITY-keyed warm cache, deliberately independent of ``port_id``.

    ``PortStore`` is keyed by ``port_id`` — derived from the USB adapter's own
    signature (serial#/vid:pid/by-id/by-path). That is stable across an
    ordinary restart or replug, but NOT across: (a) a *code* change to
    ``derive_port_id`` itself (a new port_id format orphans every existing
    ``ports.json`` entry on the next deploy — the "console code is updated"
    complaint), or (b) a "lame" cable with no serial# moved to a different
    physical port (ConsolePi's acknowledged limit — see adapters.md).

    ``DeviceCache`` instead keys on the DOWNSTREAM DEVICE's own learned
    identity (serial, then MAC — same safe-match rule as
    :meth:`PortStore.find_by_identity`; never hostname), in its own file, so a
    device's alias/tenant/last-known identity survives both cases and can warm
    NetBox reconciliation / the port list immediately after a restart, even if
    the port_id that used to hold that record is gone for good."""

    def __init__(self, path: Optional[Path] = None):
        """Load the cache.

        Args:
            path: JSON file to use (default: devices.json in the state dir).
        """
        # File path and the in-memory records.
        self.path = path or (_state_dir() / "devices.json")
        self._data: Dict[str, Dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        """Load the JSON file, starting empty if it is missing or corrupt."""
        try:
            self._data = json.loads(self.path.read_text())
        except Exception:  # noqa: BLE001 - missing/corrupt → start empty
            self._data = {}

    def _save(self) -> None:
        """Write the cache to disk atomically (temp file, then rename)."""
        # Write the temp file and swap it in; failures are only logged.
        tmp = self.path.with_suffix(".json.tmp")
        try:
            tmp.write_text(json.dumps(self._data, indent=2))
            os.replace(tmp, self.path)  # atomic
        except Exception as e:  # noqa: BLE001
            logger.warning("DeviceCache save failed: %s", e)

    @staticmethod
    def device_key(identity: Dict[str, Any]) -> Optional[str]:
        """Same priority/rules as :meth:`PortStore.find_by_identity`: serial,
        then MAC — never hostname (hostnames collide; see that method's
        docstring). ``None`` when a device yielded neither (nothing safe to
        key on; a hostname-only passive glean on a "lame" cable can't be
        reconciled across a port_id change — an accepted limitation shared
        with ConsolePi, see adapters.md)."""
        # Serial number first.
        serial = str((identity or {}).get("serial") or "").strip()
        if serial:
            return f"serial:{serial.lower()}"
        # Then MAC.
        mac = str((identity or {}).get("mac") or "").strip().lower()
        if mac:
            return f"mac:{mac}"
        return None

    def remember(self, identity: Dict[str, Any], *, port_id: str,
                 vendor: str = "", product: str = "",
                 alias: str = "", tenant_id: str = "") -> None:
        """Record/refresh the last-known state for whichever device ``identity``
        describes. A no-op when the identity is too thin to key on."""
        # Device key and the record to store.
        key = self.device_key(identity)
        rec = {
            "identity": dict(identity or {}), "port_id": port_id, "vendor": vendor,
            "product": product, "alias": alias, "tenant_id": tenant_id,
            "updated": time.time(),
        }
        # Store under the device key when there is one.
        changed = False
        if key:
            self._data[key] = rec
            changed = True
        # Per-PORT last-known profile too: unlike the device-keyed record this
        # accepts a hostname-only identity (no cross-port merge is ever keyed on
        # it — it only restores THIS port_id's own last name after a restart).
        # Also store under the port so hostname-only devices are remembered per port.
        if port_id and identity:
            self._data[self.port_key(port_id)] = rec
            changed = True
        # Save if anything changed.
        if changed:
            self._save()

    @staticmethod
    def port_key(port_id: str) -> str:
        """Return the cache key for a port record."""
        return f"port:{port_id}"

    def lookup(self, identity: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Last-known cache record for ``identity`` (by serial, then MAC), or
        ``None`` if this device was never recorded."""
        # Look up by device key, if any.
        key = self.device_key(identity)
        return self._data.get(key) if key else None

    def lookup_port(self, port_id: str) -> Optional[Dict[str, Any]]:
        """Last-known profile recorded for ``port_id`` itself (any identity,
        including hostname-only), or ``None``."""
        return self._data.get(self.port_key(port_id)) if port_id else None

    def all_items(self) -> Dict[str, Dict[str, Any]]:
        """Return a shallow copy of all records."""
        return dict(self._data)


# Shared DeviceCache, created on first use.
_DEVICE_CACHE: Optional[DeviceCache] = None


def device_cache() -> DeviceCache:
    """Process-wide device cache (lazy so tests can substitute ``_DEVICE_CACHE``)."""
    # Create it on first call.
    global _DEVICE_CACHE
    if _DEVICE_CACHE is None:
        _DEVICE_CACHE = DeviceCache()
    return _DEVICE_CACHE


class TelemetryStore:
    """Per-port liveness counters (``last_activity`` / cumulative ``capture_bytes``)
    persisted to JSON so they survive a spoke restart.

    These used to live only on the in-memory :class:`PortChannel`, so every
    service restart reset them to 0 and the port list reported every device as
    "never seen" until it happened to speak again. The serial READER THREAD
    updates them on every read burst, so writes are debounced (at most one file
    write per ``SAVE_INTERVAL``) and guarded by a lock."""

    # Seconds between debounced writes.
    SAVE_INTERVAL = 10.0

    def __init__(self, path: Optional[Path] = None):
        """Load the counters.

        Args:
            path: JSON file to use (default: telemetry.json in the state dir).
        """
        # File path and the lock that guards the data.
        self.path = path or (_state_dir() / "telemetry.json")
        self._lock = threading.Lock()
        # None = never saved this process; the FIRST record always persists so a
        # newly-seen port isn't lost to the debounce window (time.monotonic()
        # starts near 0 on some platforms, so 0.0 is not a usable sentinel).
        self._last_save: Optional[float] = None
        self._data: Dict[str, Dict[str, Any]] = self._load()

    def _load(self) -> Dict[str, Dict[str, Any]]:
        """Read the JSON file; return {} if missing, corrupt or not a dict."""
        try:
            data = json.loads(self.path.read_text())
            return data if isinstance(data, dict) else {}
        except Exception:  # noqa: BLE001 - missing/corrupt → start empty
            return {}

    def _save_locked(self) -> None:
        """Write to disk atomically and note the time (caller holds the lock)."""
        # Write the temp file and swap it in; failures are only logged.
        tmp = self.path.with_suffix(".json.tmp")
        try:
            tmp.write_text(json.dumps(self._data))
            os.replace(tmp, self.path)  # atomic
            self._last_save = time.monotonic()
        except Exception as e:  # noqa: BLE001
            logger.warning("TelemetryStore save failed: %s", e)

    def get(self, port_id: str) -> Dict[str, Any]:
        """Last-known ``{last_activity, capture_bytes}`` for a port (zeros if new)."""
        # Read under the lock; missing fields become zero.
        with self._lock:
            rec = self._data.get(port_id) or {}
            return {"last_activity": float(rec.get("last_activity") or 0.0),
                    "capture_bytes": int(rec.get("capture_bytes") or 0)}

    def record(self, port_id: str, *, last_activity: float, capture_bytes: int) -> None:
        """Update a port's counters; persists at most once per ``SAVE_INTERVAL``."""
        # Store the new values; save if the last save is old enough.
        with self._lock:
            self._data[port_id] = {"last_activity": last_activity,
                                   "capture_bytes": capture_bytes}
            if self._last_save is None or \
                    time.monotonic() - self._last_save >= self.SAVE_INTERVAL:
                self._save_locked()

    def flush(self) -> None:
        """Force an immediate save (channel close / shutdown)."""
        # Save under the lock.
        with self._lock:
            self._save_locked()


# Shared TelemetryStore, created on first use.
_TELEMETRY: Optional[TelemetryStore] = None


def telemetry_store() -> TelemetryStore:
    """Process-wide telemetry store (lazy so tests can substitute ``_TELEMETRY``)."""
    # Create it on first call.
    global _TELEMETRY
    if _TELEMETRY is None:
        _TELEMETRY = TelemetryStore()
    return _TELEMETRY


class HealthStore:
    """Per-port serial HEALTH / diagnostics records persisted to JSON.

    Open-failure counts, disconnects, recoveries, identify-attempt stats,
    hostname history and boot state used to live only in memory, so the whole
    diagnostics report started empty after every restart — exactly the history an
    operator needs to spot a flapping port. Records are mutated in place by the
    spoke, so :meth:`load` hands back the live dict and the spoke calls
    :meth:`save` (debounced) after each update."""

    # Seconds between debounced writes.
    SAVE_INTERVAL = 15.0

    def __init__(self, path: Optional[Path] = None):
        """Load health records.

        Args:
            path: JSON file to use (default: health.json in the state dir).
        """
        # File path; not saved yet.
        self.path = path or (_state_dir() / "health.json")
        self._last_save: Optional[float] = None  # None = never saved (see TelemetryStore)
        # Read the file, starting empty if it is missing, corrupt or not a dict.
        try:
            data = json.loads(self.path.read_text())
        except Exception:  # noqa: BLE001 - missing/corrupt → start empty
            data = {}
        self._data: Dict[str, Dict[str, Any]] = data if isinstance(data, dict) else {}

    def load(self) -> Dict[str, Dict[str, Any]]:
        """The LIVE record dict (not a copy) — callers mutate records in place."""
        return self._data

    def _write(self, data: Dict[str, Dict[str, Any]]) -> None:
        """Write records to disk atomically and note the time."""
        # Write the temp file and swap it in; failures are only logged.
        tmp = self.path.with_suffix(".json.tmp")
        try:
            tmp.write_text(json.dumps(data))
            os.replace(tmp, self.path)  # atomic
            self._last_save = time.monotonic()
        except Exception as e:  # noqa: BLE001
            logger.warning("HealthStore save failed: %s", e)

    def save(self, data: Dict[str, Dict[str, Any]]) -> None:
        """Persist, debounced — health records are touched on every probe cycle."""
        # Write only if enough time has passed since the last save.
        if self._last_save is None or \
                time.monotonic() - self._last_save >= self.SAVE_INTERVAL:
            self._write(data)

    def flush(self, data: Dict[str, Dict[str, Any]]) -> None:
        """Persist unconditionally (purge/shutdown)."""
        self._write(data)

    def clear(self) -> None:
        """Wipe the in-memory records and the on-disk file (diagnostics purge).

        Empties the dict IN PLACE so the spoke's ``_health`` reference (handed
        out by :meth:`load`) stays the same object."""
        # Clear the records in place and delete the file.
        self._data.clear()
        try:
            self.path.unlink(missing_ok=True)
        except Exception:  # noqa: BLE001
            pass
        # Reset the debounce, then delete again in case a save raced the first delete.
        self._last_save = None
        try:
            self.path.unlink(missing_ok=True)
        except Exception:  # noqa: BLE001
            pass


# ── Session recording (per-port circular capture) ──────────────────────────────

# Every console device records its serial output into a fixed-size circular log
# so the stream survives with no browser attached ("leave the server connected")
# and a late/second viewer warm-starts with the recent scrollback. Capped per
# device; oldest bytes are evicted first.
CAPTURE_MAX_BYTES = 5 * 1024 * 1024  # 5 MiB per console device


def _capture_max_bytes() -> int:
    """Per-device capture cap. Override with LM_CONSOLE_CAPTURE_BYTES (0 keeps the
    recording in memory only — disk persistence disabled)."""
    # Environment override (never negative), else the default.
    try:
        v = int(os.environ.get("LM_CONSOLE_CAPTURE_BYTES", "") or CAPTURE_MAX_BYTES)
        return max(0, v)
    except Exception:  # noqa: BLE001
        return CAPTURE_MAX_BYTES


def _capture_dir() -> Path:
    """Return the capture directory, creating it if needed."""
    # State dir plus "capture"; creation errors are ignored.
    d = _state_dir() / "capture"
    try:
        d.mkdir(parents=True, exist_ok=True)
    except Exception:  # noqa: BLE001
        pass
    return d


def _safe_port_name(port_id: str) -> str:
    """A filesystem-safe stem for a port_id (which may contain '/', ':' etc.)."""
    # Replace unsafe characters and cap the length.
    return re.sub(r"[^A-Za-z0-9._-]", "_", str(port_id))[:180] or "port"


class CaptureLog:
    """Append-only on-disk mirror of a port's circular capture buffer.

    Appends are cheap (O(bytes)); the file is compacted to the last
    ``max_bytes`` only when it grows past ``2 * max_bytes``, so a persistent
    recording never lets the file grow unbounded yet keeps writes fast. Reload
    on spoke restart via :meth:`load_tail`. Thread-safe (the reader thread
    appends)."""

    def __init__(self, port_id: str, max_bytes: int = CAPTURE_MAX_BYTES,
                 path: Optional[Path] = None):
        """Set up the log for one port.

        Args:
            port_id: port the log belongs to.
            max_bytes: how much recent output to keep.
            path: log file (default: capture dir / safe port name + .log).
        """
        # Port, size cap, file path and lock.
        self.port_id = port_id
        self.max_bytes = max_bytes
        self.path = path or (_capture_dir() / f"{_safe_port_name(port_id)}.log")
        self._lock = threading.Lock()
        # Current file size (0 if it does not exist).
        try:
            self._size = self.path.stat().st_size
        except Exception:  # noqa: BLE001
            self._size = 0

    def append(self, data: bytes) -> None:
        """Append bytes to the log, compacting when it reaches twice the cap."""
        # Nothing to write.
        if not data:
            return
        # Append under the lock; compact when it gets too big.
        with self._lock:
            try:
                with open(self.path, "ab") as fh:
                    fh.write(data)
                self._size += len(data)
                if self._size > 2 * self.max_bytes:
                    self._compact_locked()
            except Exception as e:  # noqa: BLE001
                logger.debug("capture append failed for %s: %s", self.port_id, e)

    def archive(self, fallback: bytes = b"") -> None:
        """Preserve the current recording separately before an ownership change."""
        with self._lock:
            if not self.path.exists() and not fallback:
                self._size = 0
                return
            history = self.path.parent / "history"
            history.mkdir(parents=True, exist_ok=True)
            target = history / f"{self.path.stem}-{uuid.uuid4().hex}.log"
            if self.path.exists():
                os.replace(self.path, target)
            else:
                fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(fallback)
                    stream.flush()
                    os.fsync(stream.fileno())
            self._size = 0
            for directory in (history, self.path.parent):
                fd = os.open(directory, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)

    def _compact_locked(self) -> None:
        """Rewrite the file down to the last ``max_bytes`` (atomic)."""
        # Read only the last max_bytes.
        try:
            with open(self.path, "rb") as fh:
                if self._size > self.max_bytes:
                    fh.seek(self._size - self.max_bytes)
                tail = fh.read()
            # Write them to a temp file and swap it in.
            tmp = self.path.with_suffix(".log.tmp")
            with open(tmp, "wb") as fh:
                fh.write(tail)
            os.replace(tmp, self.path)
            self._size = len(tail)
        except Exception as e:  # noqa: BLE001
            logger.debug("capture compact failed for %s: %s", self.port_id, e)

    def load_tail(self, cap: int) -> bytes:
        """Return the last ``cap`` bytes of the on-disk capture (warm start)."""
        # Read the last cap bytes; any error returns empty.
        with self._lock:
            try:
                size = self.path.stat().st_size
                with open(self.path, "rb") as fh:
                    if size > cap:
                        fh.seek(size - cap)
                    return fh.read()
            except Exception:  # noqa: BLE001
                return b""


# ── Live sessions (one-writer / many-observer) ─────────────────────────────────

class PortChannel:
    """One OS serial handle per physical port, shared by N attached sessions.

    The reader thread reads bytes once and fans them to every attached session
    via ``on_data(session_id, data)``. Exactly one session may hold the writer
    lock; others are read-only observers.
    """

    # Rolling passive-capture buffer size (bytes). The reader always records the
    # tail of everything the device emits — even with NO attached user — so the
    # port section can surface identity/banner and a user connecting later can be
    # replayed recent context (the "we never know when a device will talk" case).
    # This LIVE in-memory tail feeds auto-identify/gleaning; the larger persistent
    # scrollback lives in an on-disk circular log (see ``_capture_log``).
    CAPTURE_MAX = 65536
    # Outbound write-pacing defaults. A 1000-line paste must stream WITHOUT
    # overrunning a slow console-server/device UART (which silently drops chars).
    # We drain a per-channel outbound buffer in small chunks, pausing after each
    # newline (and optionally between chars). Single-key typing is unaffected —
    # the line-delay only fires on newlines. Overridable via port settings.
    PACE_CHUNK = 64          # bytes written per drain slice
    PACE_LINE_DELAY = 0.015  # seconds paused after a newline (device digests it)
    PACE_CHAR_DELAY = 0.0    # seconds paused per chunk (usually unneeded)
    OUTBUF_MAX = 1 << 20     # 1 MiB safety cap on the pending paste buffer

    def __init__(self, port_id: str, dev: str, settings: Dict[str, Any],
                 on_data: Callable[[str, bytes], None]):
        """Open the serial port with the given settings.

        Args:
            port_id: stable port id.
            dev: device path, e.g. /dev/ttyUSB0.
            settings: baud, bytesize, parity, stopbits, flow and paste pacing.
            on_data: callback(session_id, bytes) for each read.
        """
        # Needs pyserial.
        if serial is None:
            raise RuntimeError("pyserial not installed")
        # Identity, callback and baud.
        self.port_id = port_id
        self.dev = dev
        self.on_data = on_data
        self.baud = int(settings.get("baud", DEFAULT_BAUD) or DEFAULT_BAUD)
        # Attached sessions, the writer, and the passive-monitor flag.
        self.sessions: set = set()
        self.writer: Optional[str] = None
        self.monitored: bool = False  # kept open for passive capture w/o a user
        # Reader thread control.
        self._stop = threading.Event()
        self._reader: Optional[threading.Thread] = None
        self._reader_alive: bool = True  # cleared when the read loop exits (device pulled/error)
        # Passive-capture state (updated by the reader thread). ``capture`` is the
        # LIVE in-memory tail used for gleaning/telemetry; ``_capture_log`` is the
        # durable per-device circular recording on disk (default 5 MiB, override
        # LM_CONSOLE_CAPTURE_BYTES; 0 disables persistence) that survives a spoke
        # restart and backs warm-start scrollback for a (re)connecting viewer.
        # On-disk capture log (when enabled) and in-memory capture buffer.
        self._capture_log: Optional[CaptureLog] = (
            CaptureLog(port_id, _capture_max_bytes()) if _capture_max_bytes() else None)
        self.capture = bytearray()
        self._capture_lock = threading.RLock()
        self._capture_generation = 0
        # Seeded from the persisted telemetry so a restart doesn't report a
        # long-known device as "never seen" / 0 bytes until it next speaks.
        # Activity counters, seeded from the saved telemetry.
        _tel = telemetry_store().get(port_id)
        self.last_activity: float = float(_tel.get("last_activity") or 0.0)
        self.bytes_seen: int = int(_tel.get("capture_bytes") or 0)
        # Last time a SESSION (human/relay) wrote a keystroke into this port —
        # distinct from last_activity (device OUTPUT). The boot watcher needs
        # this to tell "a session is attached and actively typing" (genuine
        # liveness evidence) from "a session is merely attached, possibly idle
        # or abandoned" (no evidence either way) — see console_spoke.py's
        # _user_recently_active. Not persisted: irrelevant across a restart.
        self.last_user_write_at: float = 0.0
        # Outbound write-pacing state (drained by the writer thread).
        # Outgoing paste buffer, its lock, wake-up event and writer thread.
        self._outbuf = bytearray()
        self._outlock = threading.Lock()
        self._sendlock = threading.Lock()
        self._output_fenced = False
        self._outwake = threading.Event()
        self._writer_thread: Optional[threading.Thread] = None
        # Pacing settings from the port settings or class defaults.
        self._pace_chunk = max(1, int(settings.get("paste_chunk", self.PACE_CHUNK)))
        self._pace_line = max(0.0, float(settings.get("paste_line_delay_ms", self.PACE_LINE_DELAY * 1000)) / 1000.0)
        self._pace_char = max(0.0, float(settings.get("paste_char_delay_ms", self.PACE_CHAR_DELAY * 1000)) / 1000.0)
        # Parity letters to pyserial constants.
        parity = {"N": serial.PARITY_NONE, "E": serial.PARITY_EVEN, "O": serial.PARITY_ODD}
        # Open the port.
        self.ser = serial.Serial(
            port=dev,
            baudrate=int(settings.get("baud", DEFAULT_BAUD) or DEFAULT_BAUD),
            bytesize=int(settings.get("bytesize", 8)),
            parity=parity.get(str(settings.get("parity", "N")).upper(), serial.PARITY_NONE),
            stopbits=int(settings.get("stopbits", 1)),
            rtscts=(settings.get("flow") == "rtscts"),
            xonxoff=(settings.get("flow") == "xonxoff"),
            timeout=0.2,
            write_timeout=2.0,
        )

    def start(self) -> None:
        """Start the reader and paced-writer threads."""
        # Reader thread.
        self._reader = threading.Thread(target=self._read_loop, name=f"console-{self.port_id}", daemon=True)
        self._reader.start()
        # Writer thread.
        self._writer_thread = threading.Thread(target=self._write_loop, name=f"console-tx-{self.port_id}", daemon=True)
        self._writer_thread.start()

    def _record(self, data: bytes) -> None:
        """Append to the rolling in-memory capture tail + update liveness
        telemetry, and mirror to the on-disk circular log so the full recording
        survives a restart. The in-memory tail stays bounded at ``CAPTURE_MAX``
        (used for gleaning); the durable scrollback lives on disk."""
        # Add to the in-memory tail and trim it.
        with self._capture_lock:
            self.capture += data
            if len(self.capture) > self.CAPTURE_MAX:
                del self.capture[:-self.CAPTURE_MAX]
            if self._capture_log is not None:
                self._capture_log.append(data)
        # Update counters and save telemetry (debounced).
        self.bytes_seen += len(data)
        self.last_activity = time.time()
        telemetry_store().record(self.port_id, last_activity=self.last_activity,
                                 capture_bytes=self.bytes_seen)

    def _read_loop(self) -> None:
        """Read from the port and fan the bytes out to every attached session until stopped."""
        # Read until stopped.
        while not self._stop.is_set():
            try:
                with self._capture_lock:
                    generation = self._capture_generation
                data = self.ser.read(1024)
            # Read error: exit quietly if we are stopping; otherwise mark the reader dead
            # and send each session an empty chunk.
            except Exception as e:  # noqa: BLE001 - device pulled / error / closed under us
                if self._stop.is_set():
                    # Benign: close() closed the handle under the in-flight read
                    # (raises e.g. "'NoneType' object cannot be interpreted as an
                    # integer" from os.read on the now-None fd). Not a device
                    # fault — exit quietly WITHOUT flagging sessions as errored.
                    break
                logger.info("read loop ended for %s: %s", self.port_id, e)
                self._reader_alive = False
                for sid in list(self.sessions):
                    self.on_data(sid, b"")  # empty → caller may emit CONSOLE_ERROR
                return
            # Record the data and pass it to each session.
            if data:
                with self._capture_lock:
                    if generation != self._capture_generation:
                        continue
                    self._record(data)  # always capture, even with no attached user
                    recipients = tuple(self.sessions)
                for sid in recipients:
                    self.on_data(sid, data)
        # Loop ended.
        self._reader_alive = False

    def reader_alive(self) -> bool:
        """False once the read loop has exited (serial handle died)."""
        return self._reader_alive

    def _write_loop(self) -> None:
        """Drain the outbound buffer with pacing so large pastes don't overrun a
        slow device/console-server UART. Writes up to ``_pace_chunk`` bytes at a
        time, breaking each slice at the next newline, then pauses ``_pace_line``
        after a line (or ``_pace_char`` per chunk). Blocks on ``_outwake`` when
        idle so interactive typing incurs no extra latency."""
        # Wait for work (or check stop every 0.5s).
        while not self._stop.is_set():
            self._outwake.wait(timeout=0.5)
            if self._stop.is_set():
                return
            # Drain the buffer slice by slice.
            while True:
                with self._sendlock:
                    with self._outlock:
                        # The send lock keeps a dequeued chunk visible to a revocation barrier.
                        if not self._outbuf or self._output_fenced:
                            self._outwake.clear()
                            break
                        nl = self._outbuf.find(b"\n")
                        cut = nl + 1 if nl != -1 and nl + 1 <= self._pace_chunk else min(
                            self._pace_chunk, len(self._outbuf))
                        chunk = bytes(self._outbuf[:cut])
                        del self._outbuf[:cut]
                    try:
                        self.ser.write(chunk)
                        self.ser.flush()
                    except Exception as e:  # noqa: BLE001
                        logger.warning("paced write to %s failed: %s", self.port_id, e)
                        with self._outlock:
                            self._outbuf.clear()
                        break
                # Pause after a line, or per chunk if configured.
                if chunk.endswith(b"\n") and self._pace_line:
                    time.sleep(self._pace_line)
                elif self._pace_char:
                    time.sleep(self._pace_char)

    def attach(self, session_id: str, writable: bool) -> bool:
        """Attach a session. Returns True if it got the writer lock."""
        with self._outlock:
            if self._output_fenced:
                raise RuntimeError("serial output is temporarily suspended")
            self.sessions.add(session_id)
            if not writable:
                return False
            if self.writer is None:
                self.writer = session_id
                return True
        return False

    def force_attach(self, session_id: str) -> Optional[str]:
        """Forcibly reassign the writer lock to ``session_id`` (must already
        be an attached session), evicting whoever currently holds it. Returns
        the PREVIOUS writer's session_id, or None if the channel had no
        writer or ``session_id`` already held it."""
        # Swap the writer under the lock.
        with self._outlock:
            if self._output_fenced:
                raise RuntimeError("serial output is temporarily suspended")
            prev = self.writer
            if prev == session_id:
                return None
            self.writer = session_id
            # last_user_write_at is only ever advanced by the CURRENT writer
            # (see write()), so it's evidence about whoever just lost the
            # lock, not the incoming one. Clear it so a freshly-handed-off
            # session isn't credited with keystrokes it never typed. Done
            # under the same lock write() uses to check-then-stamp, so a
            # write already in flight from the OUTGOING writer can't land its
            # timestamp after this reset (see write()'s re-check comment).
            self.last_user_write_at = 0.0
        # Return the previous writer.
        return prev

    def detach(self, session_id: str) -> bool:
        """Detach a session. Returns True if the channel is now empty (closeable)."""
        # Remove the session; release the writer lock if it held it.
        self.sessions.discard(session_id)
        with self._outlock:
            if self.writer == session_id:
                self.writer = None
                # Same reasoning as force_attach(): the departing writer's
                # recent keystrokes are no longer evidence that whoever (if
                # anyone) is left/attaches next is actively typing — a stale
                # timestamp here would let a merely-attached idle session
                # masquerade as "recently active" the instant the real typist
                # leaves. Locked for the same reason as force_attach().
                self.last_user_write_at = 0.0
        # True when no sessions remain.
        return not self.sessions

    def write(self, session_id: str, data: bytes) -> bool:
        """Enqueue writer bytes for paced draining. Non-blocking: a big paste is
        buffered and streamed out by ``_write_loop`` at a device-safe rate."""
        # Empty data: just report whether this session is the writer.
        if not data:
            return self.writer == session_id
        # Under the lock: only the writer may write, and the buffer has a size cap.
        with self._outlock:
            # Re-check identity INSIDE the same lock detach()/force_attach()
            # use to clear the writer + timestamp, so a write already past the
            # (now stale) check above can't land a keystroke timestamp for a
            # session that stopped being the writer a moment ago — closing the
            # exact TOCTOU window a departed writer's in-flight write could
            # otherwise re-introduce a stale last_user_write_at through.
            if self._output_fenced or self.writer != session_id:
                return False
            if len(self._outbuf) + len(data) > self.OUTBUF_MAX:
                logger.warning("outbound buffer full on %s; dropping %d bytes",
                               self.port_id, len(data))
                return False
            # Queue the bytes and note the time.
            self._outbuf += data
            self.last_user_write_at = time.time()
        # Wake the writer thread.
        self._outwake.set()
        return True

    def fence_output(self) -> None:
        """Stop new output and discard bytes queued before a DPA revocation."""
        with self._outlock:
            self._output_fenced = True
            self._outbuf.clear()

    def wait_output_idle(self, timeout: float) -> bool:
        """Wait for any previously dequeued output or break to finish."""
        if not self._sendlock.acquire(timeout=timeout):
            return False
        self._sendlock.release()
        return True

    def resume_output(self) -> None:
        """Permit the current tenant's remaining sessions to write again."""
        with self._outlock:
            self._output_fenced = False

    def pending_out(self) -> int:
        """Bytes still queued to be paced out (how far behind a big paste is)."""
        # Size of the queue under the lock.
        with self._outlock:
            return len(self._outbuf)

    def capture_tail(self, n: Optional[int] = None) -> bytes:
        """Last ``n`` bytes of the LIVE in-memory capture (all if None)."""
        # Copy, then slice.
        with self._capture_lock:
            buf = bytes(self.capture)
        return buf[-n:] if n else buf

    def persisted_tail(self, n: Optional[int] = None) -> bytes:
        """Last ``n`` bytes of the durable on-disk circular recording (up to the
        full 5 MiB log), falling back to the live in-memory tail when disk
        persistence is disabled. Used for warm-start scrollback so a viewer that
        connects — even after a spoke restart — sees recent device output."""
        # Prefer the on-disk log.
        with self._capture_lock:
            if self._capture_log is not None:
                data = self._capture_log.load_tail(n or self._capture_log.max_bytes)
                if data:
                    return data
            return self.capture_tail(n)

    def archive_capture(self, change_owner, banner: str = "") -> None:
        """Preserve the old recording and change owner before accepting new bytes."""
        with self._capture_lock:
            if self._capture_log is not None:
                log = self._capture_log
                log.archive()
            else:
                log = CaptureLog(self.port_id, 0)
                log.archive()
                log.archive(bytes(self.capture))
            if banner:
                log.archive(banner.encode("utf-8"))
            self.capture.clear()
            change_owner()
            self._capture_generation += 1

    def snapshot(self) -> Dict[str, Any]:
        """Live telemetry for the port listing. ``last_activity``/``capture_bytes``
        are seeded from the persisted telemetry, so they carry across restarts."""
        # Current state for the listing.
        return {
            "monitoring": self.monitored,
            "last_activity": self.last_activity,
            "capture_bytes": self.bytes_seen,
            "pending_out": self.pending_out(),
            "has_user": bool(self.sessions),
            "last_user_write_at": self.last_user_write_at,
            "writer": self.writer,
            "baud": self.baud,
        }

    def send_break(self, session_id: str) -> bool:
        """Send a serial break if this session is the writer; return True on success."""
        # Only the writer may send a break.
        with self._sendlock:
            with self._outlock:
                if self._output_fenced or self.writer != session_id or serial is None:
                    return False
            try:
                self.ser.send_break(duration=0.25)
                return True
            except Exception as e:  # noqa: BLE001
                logger.warning("break on %s failed: %s", self.port_id, e)
                return False

    def close(self) -> None:
        """Stop the threads, save telemetry and close the serial port."""
        # Signal both threads to stop.
        self._stop.set()
        self._outwake.set()  # wake the writer thread so it can exit
        # Save telemetry now.
        try:
            telemetry_store().flush()  # don't lose the debounced tail on shutdown
        except Exception:  # noqa: BLE001
            pass
        # Close the port.
        try:
            self.ser.close()
        except Exception:  # noqa: BLE001
            pass


class SessionManager:
    """Owns the live :class:`PortChannel` objects keyed by port_id and maps
    session_id → the channel it's attached to."""

    def __init__(self, on_data: Callable[[str, bytes], None]):
        """Create the manager.

        Args:
            on_data: callback(session_id, bytes) passed to each channel.
        """
        # Callback, channels, session-to-port map and last monitor open errors.
        self._on_data = on_data
        self._channels: Dict[str, PortChannel] = {}
        self._session_port: Dict[str, str] = {}
        self._monitor_errors: Dict[str, str] = {}  # port_id → last open failure reason

    def open(self, session_id: str, port_id: str, dev: str,
             settings: Dict[str, Any], writable: bool) -> Dict[str, Any]:
        """Attach a session to the port, opening a channel if needed.

        Returns:
            dict with writer, busy, created, settings and had_capture.
        """
        # Existing channel, if any.
        chan = self._channels.get(port_id)
        created = False
        # A channel whose serial reader has already died (device errored/pulled,
        # or a close() raced the in-flight read) must NOT be reused: attaching a
        # user to a dead channel yields a console that connects then immediately
        # goes silent / disconnects. Tear it down and rebuild so every open gets
        # a LIVE handle (mirrors ensure_monitor's dead-channel recovery).
        # Replace a channel whose reader has died.
        if chan is not None and not chan.reader_alive():
            chan.close()
            self._channels.pop(port_id, None)
            chan = None
        # Open and start a new channel if needed.
        if chan is None:
            chan = PortChannel(port_id, dev, settings, self._on_data)
            chan.start()
            self._channels[port_id] = chan
            created = True
        # Attach the session and remember its port.
        got_writer = chan.attach(session_id, writable)
        self._session_port[session_id] = port_id
        # A user attaching to a channel a passive monitor already holds = the
        # "stream the existing session to the user" handoff (they share the one
        # OS handle and the monitor's live output); the caller replays the tail.
        # Report the result.
        return {"writer": got_writer, "busy": (writable and not got_writer),
                "created": created, "settings": settings,
                "had_capture": bool(chan.capture)}

    def write(self, session_id: str, data: bytes) -> bool:
        """Write bytes from a session to its port; True if accepted."""
        # Find the session's channel and write.
        port_id = self._session_port.get(session_id)
        chan = self._channels.get(port_id) if port_id else None
        return bool(chan and chan.write(session_id, data))

    def takeover(self, session_id: str) -> Optional[str]:
        """Forcibly make an already-attached ``session_id`` the writer for its
        port. Returns the dispossessed session_id, or None if there was no
        prior writer / the caller already held it / the session isn't
        attached to any port."""
        # Find the session's channel and take the writer lock.
        port_id = self._session_port.get(session_id)
        chan = self._channels.get(port_id) if port_id else None
        return chan.force_attach(session_id) if chan else None

    def send_break(self, session_id: str) -> bool:
        """Send a serial break from a session's port; True on success."""
        # Find the session's channel and send.
        port_id = self._session_port.get(session_id)
        chan = self._channels.get(port_id) if port_id else None
        return bool(chan and chan.send_break(session_id))

    def close(self, session_id: str) -> None:
        """Detach a session; close the channel when it is empty and not monitored."""
        # Retain the mapping until detach succeeds so a failed close can be retried.
        port_id = self._session_port.get(session_id)
        chan = self._channels.get(port_id) if port_id else None
        if chan and chan.detach(session_id):
            # Empty of users — but keep the handle open if a passive monitor
            # still wants it (so capture continues after the user leaves).
            # Monitored channels stay open.
            if chan.monitored:
                self._session_port.pop(session_id, None)
                return
            # Otherwise close and drop it.
            chan.close()
            self._channels.pop(port_id, None)
        self._session_port.pop(session_id, None)

    # ── passive monitor (keep-alive capture with no attached user) ────────────
    def ensure_monitor(self, port_id: str, dev: str,
                       settings: Dict[str, Any]) -> Optional[PortChannel]:
        """Keep a channel open purely to capture whatever the device emits, even
        with no user connected. Idempotent; returns the channel, or None if the
        port can't be opened right now (faulty/absent — see :meth:`monitor_error`).
        A channel whose reader has died (device pulled) is torn down and reopened
        so a port that starts working again recovers on its own."""
        # Replace a dead channel that has no users.
        chan = self._channels.get(port_id)
        if chan is not None and not chan.sessions and not chan.reader_alive():
            chan.close()
            self._channels.pop(port_id, None)
            chan = None
        # A newly auto-detected/locked baud must actually take effect: if no user
        # holds the handle and the requested baud differs from the open one, tear
        # down and reopen at the new rate (so a wrong-baud garbage capture becomes
        # readable — critical for catching a device that just powered on).
        # No users: reopen if the wanted baud changed.
        if chan is not None and not chan.sessions:
            want_baud = int(settings.get("baud", DEFAULT_BAUD) or DEFAULT_BAUD)
            if want_baud != getattr(chan, "baud", want_baud):
                logger.info("monitor %s: re-opening at baud %d (was %d)",
                            port_id, want_baud, getattr(chan, "baud", 0))
                chan.close()
                self._channels.pop(port_id, None)
                chan = None
        # Open a new channel; record the error and return None if it fails.
        if chan is None:
            try:
                chan = PortChannel(port_id, dev, settings, self._on_data)
                chan.start()
            except Exception as e:  # noqa: BLE001 - port busy/absent/faulty; retry later
                self._monitor_errors[port_id] = str(e)
                logger.debug("monitor open %s failed: %s", port_id, e)
                return None
            # Track it.
            self._channels[port_id] = chan
        # Clear any old error and mark it monitored.
        self._monitor_errors.pop(port_id, None)  # opened cleanly → healthy
        chan.monitored = True
        return chan

    def monitor_error(self, port_id: str) -> Optional[str]:
        """Last passive-open failure for a port (None once it opens cleanly)."""
        # Last recorded error, if any.
        return self._monitor_errors.get(port_id)

    def stop_monitor(self, port_id: str) -> None:
        """Release the passive hold. Closes the OS handle unless a user is on it
        (used to hand the exclusive handle to an active probe/detect/config op)."""
        # Nothing to release.
        chan = self._channels.get(port_id)
        if not chan:
            return
        # Unmark; close it unless users are attached.
        chan.monitored = False
        if not chan.sessions:
            chan.close()
            self._channels.pop(port_id, None)

    def channel(self, port_id: str) -> Optional[PortChannel]:
        """Return the open channel for a port, or None."""
        return self._channels.get(port_id)

    def persisted_capture(self, port_id: str, limit: Optional[int] = None) -> bytes:
        """Tail of a port's durable on-disk recording WITHOUT a live channel.

        Lets the capture view serve a port's recorded history straight after a
        service restart (or for a port that isn't currently open), instead of
        returning nothing because the in-memory tail is empty."""
        # Disk capture disabled.
        cap = _capture_max_bytes()
        if not cap:
            return b""
        # Read the tail from the port's log file.
        try:
            return CaptureLog(port_id, cap).load_tail(limit or cap)
        except Exception:  # noqa: BLE001
            return b""

    def has_user_sessions(self, port_id: str) -> bool:
        """A human/relay session is attached (as opposed to only the monitor)."""
        # True when the channel has sessions.
        chan = self._channels.get(port_id)
        return bool(chan and chan.sessions)

    def last_user_write_at(self, port_id: str) -> float:
        """Epoch time of the most recent keystroke a session wrote into this
        port, or ``0.0`` if none/no channel — distinct from a channel's
        ``last_activity`` (device OUTPUT). Lets a caller tell an attached
        session that's actively being typed into from one that's merely
        attached (idle tab, abandoned relay leg)."""
        # Writer's last keystroke time, or 0.
        chan = self._channels.get(port_id)
        return float(chan.last_user_write_at) if chan else 0.0

    def snapshot(self, port_id: str) -> Dict[str, Any]:
        """Return the port's live state, or saved counters when no channel is open."""
        # Open channel, if any.
        chan = self._channels.get(port_id)
        if not chan:
            # No live channel (never opened, or not yet re-opened after a restart)
            # → serve the persisted counters so the listing keeps the port's
            # last-known activity instead of reporting it as never seen.
            tel = telemetry_store().get(port_id)
            return {"monitoring": False, "last_activity": tel["last_activity"],
                    "capture_bytes": tel["capture_bytes"], "pending_out": 0,
                    "has_user": False, "writer": None, "baud": 0}
        # Live state from the channel.
        return chan.snapshot()

    def is_open(self, port_id: str) -> bool:
        """Return True when a channel is open for the port."""
        return port_id in self._channels
