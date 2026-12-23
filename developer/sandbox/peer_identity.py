"""Linux peer identity primitives for an unmounted developer-only v4 prototype."""

import array
import errno
import os
import select
import socket
import struct
import sys
import time

from .controller import SandboxError

# Linux asm-generic/socket.h UAPI; unsupported kernels fail, never PID-open fallback.
SO_PEERPIDFD = 77


class KernelPeer:
    """Own an atomic socket-peer pidfd and require kernel credentials on every frame chunk."""

    def __init__(self, control: socket.socket, expected_uid: int):
        """Capture the connecting process without a PID-lookup/reuse race."""
        self.control = control
        self.pidfd = -1
        try:
            if not sys.platform.startswith("linux") or not hasattr(socket, "SO_PASSCRED"):
                raise SandboxError("Linux peer pidfd/credential support required")
            if type(expected_uid) is not int or expected_uid < 0:
                raise SandboxError("invalid expected peer UID")
            control.set_inheritable(False)
            control.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            self.pidfd = control.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD)
            if self.pidfd < 0:
                raise SandboxError("socket peer pidfd unavailable")
            os.set_inheritable(self.pidfd, False)
            self.pid, self.uid, _gid = struct.unpack(
                "3i", control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if self.pid <= 0 or self.uid != expected_uid:
                raise SandboxError("unexpected kernel peer identity")
            from .server import verify_peer_clock

            verify_peer_clock(self.pid)
            if not self.process_alive():
                raise SandboxError("socket peer process already exited")
        except (SandboxError, OSError, ValueError, struct.error):
            self.close()
            raise

    def process_alive(self) -> bool:
        """Check the original kernel process object, not a reusable numeric PID."""
        if self.pidfd < 0:
            return False
        try:
            readable, _writable, errors = select.select([self.pidfd], [], [self.pidfd], 0)
            return not readable and not errors
        except (OSError, ValueError):
            return False

    def same_process(self, other: "KernelPeer") -> bool:
        """Equal live PIDs cannot have been reused while both pidfds remain live."""
        return (self.process_alive() and other.process_alive()
                and (self.pid, self.uid) == (other.pid, other.uid))

    def wait_failure(self, timeout: float) -> bool:
        """Detect original owner death or any EOF/junk on its lifetime control."""
        if self.pidfd < 0 or self.control.fileno() < 0:
            return True
        try:
            readable, _writable, errors = select.select(
                [self.pidfd, self.control], [], [self.pidfd, self.control], timeout)
            return bool(readable or errors)
        except (OSError, ValueError):
            return True

    def assert_live(self) -> None:
        """Reject dead owners and pending control events synchronously before an effect."""
        if not self.process_alive() or self.wait_failure(0):
            raise SandboxError("peer process/control lease lost")

    def read_frame(self) -> bytes:
        """Read one bounded request with actual writer credentials, closing unexpected rights."""
        data = bytearray()
        deadline = time.monotonic() + 5
        try:
            while len(data) <= 4096:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not self.process_alive():
                    raise SandboxError("peer request expired or process exited")
                self.control.settimeout(remaining)
                chunk, ancillary, flags, _address = self.control.recvmsg(
                    4097 - len(data), socket.CMSG_SPACE(12) + socket.CMSG_SPACE(16),
                    getattr(socket, "MSG_CMSG_CLOEXEC", 0))
                credentials = []
                unexpected = False
                for level, kind, value in ancillary:
                    if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                        descriptors = array.array("i")
                        descriptors.frombytes(value[:len(value) - len(value) % descriptors.itemsize])
                        for descriptor in descriptors:
                            os.close(descriptor)
                        unexpected = True
                    elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS) and len(value) == 12:
                        credentials.append(struct.unpack("3i", value))
                    else:
                        unexpected = True
                if (unexpected or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                        or len(credentials) != 1
                        or credentials[0][:2] != (self.pid, self.uid)):
                    raise SandboxError("request writer differs from authenticated process")
                if not chunk:
                    raise SandboxError("incomplete peer request")
                data.extend(chunk)
                if b"\n" in data:
                    if len(data) > 4096 or data.index(b"\n") != len(data) - 1:
                        raise SandboxError("invalid bounded peer frame")
                    return bytes(data)
            raise SandboxError("peer request exceeds limit")
        except (SandboxError, OSError, ValueError, struct.error):
            # A failed read must not erase a still-live epoch owner's kernel identity.
            self.close_control()
            raise

    def close_control(self) -> None:
        """Close the channel but keep pidfd identity to fence a still-live former owner."""
        if self.control.fileno() < 0:
            return
        try:
            self.control.shutdown(socket.SHUT_RDWR)
        except OSError as exc:
            if exc.errno != errno.ENOTCONN:
                raise SandboxError("peer control shutdown incomplete") from exc
        finally:
            self.control.close()

    def close(self) -> None:
        """Release both owned references without masking an incomplete channel shutdown."""
        try:
            self.close_control()
        finally:
            if self.pidfd >= 0:
                os.close(self.pidfd)
                self.pidfd = -1


def probe_local_capabilities() -> dict:
    """Probe this host only; this is not LM-DEV or sandbox/isolation attestation."""
    if not sys.platform.startswith("linux"):
        return {"available": False, "reason": "current host is not Linux"}
    server, client = socket.socketpair()
    peer = None
    try:
        peer = KernelPeer(server, os.geteuid())
        client.sendall(b"probe\n")
        if peer.read_frame() != b"probe\n":
            raise SandboxError("unexpected capability probe response")
        peer.assert_live()
        return {"available": True, "reason": "local peer pidfd/credential probe passed"}
    except (SandboxError, OSError, ValueError, struct.error):
        return {"available": False, "reason": "local peer pidfd/credential probe failed"}
    finally:
        if peer is not None:
            peer.close()
        server.close()
        client.close()
