"""Exercise override DNS answers against isolated Unbound resolvers."""

import os
import shutil
import socket
import subprocess
import time

import pytest

from dns_overrides import render_unbound, validate_overrides


pytestmark = pytest.mark.skipif(
    not shutil.which("unbound") or not shutil.which("dig"),
    reason="unbound and dig are required for DNS integration tests",
)


def _query(port, name, rtype="A", source="127.0.0.1"):
    """Query the isolated resolver and return its status and answer lines."""
    host = "::1" if source == "::1" else "127.0.0.1"
    result = subprocess.run(
        ["dig", f"@{host}", "-p", str(port), "-b", source, name, rtype,
         "+time=1", "+tries=1", "+noall", "+comments", "+answer"],
        capture_output=True, text=True, timeout=5, check=True,
    )
    lines = result.stdout.splitlines()
    status = next(line for line in lines if "status:" in line)
    answers = [line.split() for line in lines if line and not line.startswith(";")]
    return status, [(answer[0], answer[3], answer[4]) for answer in answers]


@pytest.fixture
def resolver(tmp_path):
    """Run isolated upstream and override resolvers on loopback ports."""
    ipv6 = False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.bind(("::1", 0))
            ipv6 = True
    except OSError:
        pass
    sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
    for sock in sockets:
        sock.bind(("127.0.0.1", 0))
    upstream_port, override_port = [sock.getsockname()[1] for sock in sockets]
    for sock in sockets:
        sock.close()

    def server(port):
        """Return a minimal loopback-only Unbound server configuration."""
        ipv6_config = '    interface: ::1\n    access-control: ::1/128 allow\n' if ipv6 else ""
        return (f'server:\n    username: ""\n    chroot: ""\n'
                f'    directory: "{tmp_path}"\n    interface: 127.0.0.1\n'
                f'{ipv6_config}'
                f'    port: {port}\n    do-daemonize: no\n    pidfile: ""\n'
                '    use-syslog: no\n'
                '    logfile: ""\n    access-control: 127.0.0.0/8 allow\n'
                '    do-not-query-localhost: no\n')

    # The upstream is authoritative for the synthetic names and cannot recurse.
    upstream = server(upstream_port) + (
        '    local-zone: "." static\n'
        '    local-data: "target.example.test. 60 IN A 192.0.2.11"\n'
        '    local-data: "target.example.test. 60 IN A 192.0.2.12"\n'
        '    local-data: "target.example.test. 60 IN AAAA 2001:db8::11"\n'
        '    local-data: "alias.example.test. 60 IN A 192.0.2.99"\n'
        '    local-data: "deep.child.alias.example.test. 60 IN A 192.0.2.77"\n'
    )
    profile = validate_overrides({
        "profiles": [{
            "name": "test",
            "records": [
                {"name": "alias.example.test", "type": "CNAME",
                 "value": "target.example.test"},
                {"name": "child.alias.example.test", "type": "A", "value": "192.0.2.20"},
                {"name": "ordinary.example.test", "type": "A", "value": "192.0.2.30"},
                {"name": "*.wild.example.test", "type": "CNAME",
                 "value": "target.example.test"},
                {"name": "missing.example.test", "type": "CNAME",
                 "value": "missing-target.example.test"},
            ],
        }],
        "assignments": [{"target": "127.0.0.1", "profile": "test"}],
    })
    override = (server(override_port) + '    local-zone: "example.test." transparent\n'
                + render_unbound(profile)
                + f'forward-zone:\n    name: "."\n'
                  f'    forward-addr: 127.0.0.1@{upstream_port}\n')
    paths = [tmp_path / "upstream.conf", tmp_path / "override.conf"]
    for path, config in zip(paths, (upstream, override)):
        path.write_text(config)

    processes = []
    try:
        for path, port in zip(paths, (upstream_port, override_port)):
            processes.append(subprocess.Popen(
                ["unbound", "-d", "-c", os.fspath(path)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ))
            deadline = time.monotonic() + 15
            while True:
                if processes[-1].poll() is not None:
                    pytest.fail(f"Unbound failed to start with {path.name}")
                try:
                    _query(port, "target.example.test")
                    break
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    if time.monotonic() >= deadline:
                        pytest.fail(f"Unbound did not answer on port {port}")
                    time.sleep(0.1)
        yield override_port, ipv6
    finally:
        for process in processes:
            process.terminate()
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def test_cname_override_returns_resolved_a_and_aaaa(resolver):
    """An assigned client receives the alias and the upstream target addresses."""
    port, _ = resolver
    status, answers = _query(port, "alias.example.test")
    assert "status: NOERROR" in status
    assert ("alias.example.test.", "CNAME", "target.example.test.") in answers
    assert {answer[2] for answer in answers if answer[1] == "A"} == {
        "192.0.2.11", "192.0.2.12"}
    status, answers = _query(port, "alias.example.test", "AAAA")
    assert "status: NOERROR" in status
    assert ("target.example.test.", "AAAA", "2001:db8::11") in answers


def test_other_records_are_preserved(resolver):
    """Child records and wildcard CNAMEs retain their behavior."""
    port, _ = resolver
    _, answers = _query(port, "child.alias.example.test")
    assert ("child.alias.example.test.", "A", "192.0.2.20") in answers
    _, answers = _query(port, "ordinary.example.test")
    assert ("ordinary.example.test.", "A", "192.0.2.30") in answers
    _, answers = _query(port, "host.wild.example.test")
    assert ("host.wild.example.test.", "CNAME", "target.example.test.") in answers
    assert ("target.example.test.", "A", "192.0.2.11") in answers


def test_unassigned_client_does_not_receive_override(resolver):
    """A client without an assigned view continues to receive upstream data."""
    port, ipv6 = resolver
    if not ipv6:
        pytest.skip("IPv6 loopback is unavailable")
    status, answers = _query(port, "alias.example.test", source="::1")
    assert "status: NOERROR" in status
    assert ("alias.example.test.", "A", "192.0.2.99") in answers
    assert all(answer[1] != "CNAME" for answer in answers)


def test_unresolvable_target_does_not_return_a_false_address(resolver):
    """An upstream NXDOMAIN is not presented as a successful address answer."""
    port, _ = resolver
    status, answers = _query(port, "missing.example.test")
    assert "status: NXDOMAIN" in status
    assert all(answer[1] != "A" for answer in answers)


def test_assigned_client_respects_overrides_and_upstream(resolver):
    """Nested A overrides fall through below their owner, unlike other descendants."""
    port, _ = resolver
    status, answers = _query(port, "child.alias.example.test")
    assert "status: NOERROR" in status
    assert ("child.alias.example.test.", "A", "192.0.2.20") in answers
    status, answers = _query(port, "deep.child.alias.example.test")
    assert "status: NOERROR" in status
    assert ("deep.child.alias.example.test.", "A", "192.0.2.77") in answers
    assert all(answer[1] != "CNAME" for answer in answers)
    status, answers = _query(port, "other.alias.example.test")
    assert "status: NOERROR" in status
    assert ("other.alias.example.test.", "CNAME", "target.example.test.") in answers
    assert {answer[2] for answer in answers if answer[1] == "A"} == {
        "192.0.2.11", "192.0.2.12"}
