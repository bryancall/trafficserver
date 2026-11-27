#  Licensed to the Apache Software Foundation (ASF) under one
#  or more contributor license agreements.  See the NOTICE file
#  distributed with this work for additional information regarding
#  copyright ownership.  The ASF licenses this file to you under
#  the Apache License, Version 2.0 (the "License"); you may not use
#  this file except in compliance with the License.  You may obtain
#  a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.

import re
import signal
import socket
import sys
from pathlib import Path

import pytest
from tools.uranium.services import ATS, ATSFactory, OriginServer, ServiceFactory, wait_for_file_lines

TEST_DIRECTORY = Path(__file__).parent

NET_THREADS = 4
# Each connection comes from its own UDP port, and the kernel picks a listener socket from a hash
# of the addresses and ports. The chance that all of these connections hash to the same one of
# NET_THREADS sockets is 4^-31, about one in 5 x 10^18, and the chance that the 2 * CONNECTIONS of
# two rounds miss one of the sockets is about 4 x 10^-8.
CONNECTIONS = 32
REQUESTS_PER_CONNECTION = 4
RESPONSE_SIZE = 16
# What h3_client.generated_body(RESPONSE_SIZE) returns, which the client checks every body against.
BODY = "0000000 0000001 "

ACCEPTED_RE = r"\[(ET_NET \d+)\] DIAG: .*\(http3\) \[[^]]*\] accepted connection from \S+"
ALL_NET_THREADS = {f"ET_NET {i}" for i in range(NET_THREADS)}
LISTENERS_STARTED = f"accepting OpenSSL QUIC connections on {NET_THREADS} of {NET_THREADS} net threads"
LISTENER_FAILED_RE = r"failed to .*OpenSSL QUIC"
# The closed-connection collector logs this when it frees a connection object.
DESTROYED_RE = r"\(quic_net\) \[[^]]*\] Destroy connection$"
# One LeakSanitizer report: its header line and the stack frames under it.
LEAK_REPORT_RE = r"^(?:Direct|Indirect) leak of [^\n]*\n(?:[ \t]+#\d+[^\n]*\n)*"
# One stack frame, with its function when the frame is symbolized, or else the module it is in.
FRAME_RE = r"^[ \t]+#\d+ 0x[0-9a-f]+(?: in (\S+))?(?:\s+\(([^)]*?)\+0x[0-9a-f]+\))?"
# Traffic Server's own modules: traffic_server, its libts libraries and its plugins. A frame without a function name in
# one of them may hide a connection frame; one in another library, such as libc or OpenSSL, does not.
TRAFFIC_SERVER_MODULE_RE = r"/(?:traffic_server|libts[^/]*\.so[^/]*|libexec/trafficserver/[^/]+\.so)$"
# A frame of the HTTP/3 application, which allocates for itself after the connection hands it the streams.
APPLICATION_FRAME_RE = r"(?:Http3\w*|Http09\w*|HQ\w*|QUICApplication)::"
# A frame of the QUIC connection. The SSL object it takes from SSL_accept_connection() is not covered: the listener
# keeps the connection's channel on a list until that object is freed, and the channel points back to it, so
# LeakSanitizer finds it reachable and does not report it. Frames of the accept loop are not counted either, because the
# loop also drives the listener with SSL_handle_events(), whose leaks would then be taken for the connection's.
CONNECTION_FRAME_RE = r"QUICNetVConnection::"
# What to check when a frame without a function stops the classification.
SYMBOLIZER_HINT = (
    "A frame without a function name in {module} hides whether the connection allocated this. Check that "
    "llvm-symbolizer is on PATH or that ASAN_SYMBOLIZER_PATH names it, or that the library in that frame has symbols."
)
# traffic_server exits 0 after SIGTERM, or 1 when AddressSanitizer reports a leak as it exits.
EXIT_STATUSES = [0, 1]
# The bytes one LeakSanitizer report leaked, from the same header line that LEAK_REPORT_RE starts with.
LEAK_BYTES_RE = r"^(?:Direct|Indirect) leak of (\d+) byte\(s\)"
# The line LeakSanitizer ends its reports with, which explains an exit status of 1, with the bytes of every report.
LEAK_SUMMARY_RE = r"^SUMMARY: AddressSanitizer: (\d+) byte\(s\) leaked in \d+ allocation\(s\)\.$"
# LeakSanitizer could not check for leaks, for example because it could not ptrace the process's threads.
LEAK_CHECK_FAILED = "LeakSanitizer has encountered a fatal error"
# How long traffic_server gets to exit after SIGTERM. One that is killed instead writes no LeakSanitizer report.
EXIT_TIMEOUT_SECONDS = 60


def configure_origin(services: ServiceFactory) -> OriginServer:
    """Serve one small object for every request.

    :param services: Factory owning support services and their cleanup.
    """

    origin = services.origin("origin")
    origin.add_response(
        {"headers": "GET /listener-threads HTTP/1.1\r\nHost: py.example.com\r\n\r\n", "body": ""},
        {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {len(BODY)}\r\n\r\n", "body": BODY},
    )
    return origin


def configure_ats(ats_factory: ATSFactory, name: str, records: dict[str, int], *, _origin: OriginServer) -> ATS:
    """Configure a fixed number of net threads and log which one accepts each connection.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param name: Name of this Traffic Server instance.
    :param records: QUIC records to set on top of the defaults.
    :param _origin: Test-local origin configured by the test.
    """

    ats = ats_factory.create(name, enable_tls=True, enable_quic=True, enable_cache=False, return_code=EXIT_STATUSES)
    ats.set_startup_timeout(60)
    ats.add_default_ssl_files()
    ats.ssl_multicert_config.add_lines(
        (
            "ssl_multicert:",
            '  - dest_ip: "*"',
            "    ssl_cert_name: server.pem",
            "    ssl_key_name: server.key",
        )
    )
    ats.records.update(
        {
            "proxy.config.exec_thread.autoconfig.enabled": 0,
            "proxy.config.exec_thread.limit": NET_THREADS,
            "proxy.config.diags.debug.enabled": 1,
            "proxy.config.diags.debug.tags": "http3|openssl_quic|quic_net",
            **records,
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{_origin.port}")
    return ats


def require_per_thread_listeners(ats_factory: ATSFactory) -> None:
    """Skip unless this build and platform give each net thread its own QUIC listener.

    :param ats_factory: Factory for isolated Traffic Server instances.
    """

    if not ats_factory.has_feature("TS_HAS_OPENSSL_QUIC"):
        pytest.skip("Only the OpenSSL QUIC implementation has per-thread listeners")
    if not (sys.platform == "linux" or sys.platform.startswith("freebsd")):
        pytest.skip("Only Linux and FreeBSD spread a shared UDP port over its sockets")


def start_ats(ats_factory: ATSFactory, services: ServiceFactory, name: str, records: dict[str, int]) -> ATS:
    """Start the origin and a Traffic Server instance in front of it.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param name: Name of this Traffic Server instance.
    :param records: QUIC records to set on top of the defaults.
    """

    require_per_thread_listeners(ats_factory)
    _origin = configure_origin(services)
    _ats = configure_ats(ats_factory, name, records, _origin=_origin)
    _origin.start()
    _ats.start()
    return _ats


def run_connections(services: ServiceFactory, name: str, retried: int, *, _ats: ATS) -> None:
    """Open every connection at once from an aioquic client and serve every request on each.

    :param services: Factory owning support services and their cleanup.
    :param name: Name of this client process.
    :param retried: Number of connections the server should make retry.
    :param _ats: Traffic Server instance
    """

    client = services.process(
        name,
        (
            sys.executable,
            TEST_DIRECTORY / "py_h3_client" / "h3_many_connections.py",
            "--addr",
            f"127.0.0.1:{_ats.https_port}",
            "--authority",
            f"py.example.com:{_ats.https_port}",
            "--server-name",
            "py.example.com",
            "--path",
            "/listener-threads",
            "--response-size",
            str(RESPONSE_SIZE),
            "--connections",
            str(CONNECTIONS),
            "--requests",
            str(REQUESTS_PER_CONNECTION),
        ),
    )
    result = client.run(timeout=120)
    assert result.returncode == 0, result.output
    assert f"completed {REQUESTS_PER_CONNECTION} requests on each of {CONNECTIONS} HTTP/3 connections" in result.stdout
    assert f"{retried} connections were retried" in result.stdout.splitlines(), result.stdout


def accepting_threads(connections: int, *, _ats: ATS) -> set[str]:
    """Return the net threads that accepted the connections.

    :param connections: Number of connections Traffic Server has accepted so far.
    :param _ats: Traffic Server instance
    """

    accepted = re.findall(ACCEPTED_RE, wait_for_file_lines(_ats.traffic_out, ACCEPTED_RE, connections))
    assert len(accepted) == connections, accepted
    threads = set(accepted)
    assert threads <= ALL_NET_THREADS, threads
    assert not re.search(LISTENER_FAILED_RE, _ats.diags_log.read_text(errors="replace"))
    return threads


def connection_leaks(traffic_out: str) -> list[str]:
    """Return the LeakSanitizer reports that may be for memory a QUIC connection allocated for itself.

    Walking from the allocation, such a report reaches a frame of the connection before any frame of the HTTP/3
    application, whose own allocations are a separate matter. A report whose walk meets a frame without a function
    in one of Traffic Server's own modules first cannot be told apart, so it is returned too, with a note on the
    symbolizer that names the module. Such a frame in another library is passed over. A report with no frames is
    returned as it is, without the note, since it has no frame to symbolize. A stack with neither a connection nor an
    application frame belongs to the listener or the rest of the process and is left out.

    :param traffic_out: The text of traffic.out after Traffic Server exited.
    """

    leaks = []
    for report in re.findall(LEAK_REPORT_RE, traffic_out, re.MULTILINE):
        frames = re.findall(FRAME_RE, report, re.MULTILINE)
        if not frames:
            leaks.append(report)
            continue
        for function, module in frames:
            if not function:
                if re.search(TRAFFIC_SERVER_MODULE_RE, module):
                    leaks.append(f"{report}{SYMBOLIZER_HINT.format(module=module)}\n")
                    break
                continue
            if re.match(APPLICATION_FRAME_RE, function):
                break
            if re.match(CONNECTION_FRAME_RE, function):
                leaks.append(report)
                break
    return leaks


def test_h3_connections_spread_over_net_threads(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """With the default configuration, HTTP/3 connections are accepted on more than one net thread.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    """

    _ats = start_ats(ats_factory, services, "ts-h3-listener-threads", {})
    run_connections(services, "client", 0, _ats=_ats)
    threads = accepting_threads(CONNECTIONS, _ats=_ats)
    assert len(threads) > 1, threads
    assert LISTENERS_STARTED in _ats.traffic_out.read_text(errors="replace")

    # Wait until each listener's closed-connection collector has freed the first round's
    # connections, so that the second round's connections are built in the objects they leave on
    # the thread freelists. A member that the free does not release then leaks.
    wait_for_file_lines(_ats.traffic_out, DESTROYED_RE, CONNECTIONS, timeout=30)
    run_connections(services, "client-again", 0, _ats=_ats)
    assert accepting_threads(2 * CONNECTIONS, _ats=_ats) == ALL_NET_THREADS
    assert _ats.is_running

    # LeakSanitizer reports reach traffic.out as traffic_server exits, so it has to exit on SIGTERM: a stop that
    # escalates to SIGKILL leaves no report to read. A build without LeakSanitizer, or one run with detect_leaks=0,
    # writes none, and the check below finds nothing.
    _ats.send_signal(signal.SIGTERM)
    _ats.wait(timeout=EXIT_TIMEOUT_SECONDS)
    traffic_out = _ats.traffic_out.read_text(errors="replace")
    assert LEAK_CHECK_FAILED not in traffic_out, "\n".join(line for line in traffic_out.splitlines() if "Sanitizer" in line)
    # Before the exit status, because an AddressSanitizer report exits with 1 too and has no leak summary.
    assert "ERROR: AddressSanitizer" not in traffic_out
    # Only a leak report explains an exit status of 1.
    if _ats.return_code == 1:
        summary = re.search(LEAK_SUMMARY_RE, traffic_out, re.MULTILINE)
        assert summary, "traffic_server exited with 1 without a leak summary"
        # The summary totals every report, so a smaller sum means the walk missed some.
        reported = sum(int(n) for n in re.findall(LEAK_BYTES_RE, traffic_out, re.MULTILINE))
        assert reported == int(summary.group(1)), f"the leak reports read total {reported} bytes, but {summary.group(0)}"
    leaks = connection_leaks(traffic_out)
    assert not leaks, "\n".join(leaks)


def test_h3_single_listener_uses_one_thread(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """With per-thread listeners turned off, one net thread accepts every connection.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    """

    _ats = start_ats(ats_factory, services, "ts-h3-single-listener", {"proxy.config.quic.server.listen_per_thread": 0})
    run_connections(services, "client", 0, _ats=_ats)
    threads = accepting_threads(CONNECTIONS, _ats=_ats)
    assert len(threads) == 1, threads
    assert "accepting OpenSSL QUIC connections on" not in _ats.traffic_out.read_text(errors="replace")


@pytest.mark.parametrize("stateless_retry", [0, 1])
def test_h3_stateless_retry_with_listener_threads(ats_factory: ATSFactory, services: ServiceFactory, stateless_retry: int) -> None:
    """Connections complete with and without a stateless retry when each net thread has its own listener.

    Each OpenSSL listener encrypts its retry tokens with its own key, so a token only validates on
    the listener that issued it. A client sends its second Initial from the same address and port,
    which reach the same socket.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param stateless_retry: Value for proxy.config.quic.server.stateless_retry_enabled.
    """

    _ats = start_ats(
        ats_factory,
        services,
        f"ts-h3-listener-threads-retry-{stateless_retry}",
        {"proxy.config.quic.server.stateless_retry_enabled": stateless_retry},
    )
    run_connections(services, "client", CONNECTIONS if stateless_retry else 0, _ats=_ats)
    threads = accepting_threads(CONNECTIONS, _ats=_ats)
    assert len(threads) > 1, threads
    assert LISTENERS_STARTED in _ats.traffic_out.read_text(errors="replace")


@pytest.mark.parametrize("listen_per_thread", [0, 1])
def test_h3_port_without_listener(ats_factory: ATSFactory, services: ServiceFactory, listen_per_thread: int) -> None:
    """When no listener can bind the port, an error names the port and its address.

    A plain UDP socket bound to the wildcard address on the port first, without SO_REUSEADDR or
    SO_REUSEPORT, makes the first listener's bind fail with EADDRINUSE on Linux and FreeBSD alike.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param listen_per_thread: Value for proxy.config.quic.server.listen_per_thread.
    """

    require_per_thread_listeners(ats_factory)
    _origin = configure_origin(services)
    _ats = configure_ats(
        ats_factory,
        f"ts-h3-no-listener-{listen_per_thread}",
        {"proxy.config.quic.server.listen_per_thread": listen_per_thread},
        _origin=_origin,
    )
    _ats.allow_errors(r"OpenSSL QUIC")
    port = _ats.https_port
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
        holder.bind(("0.0.0.0", port))
        _origin.start()
        _ats.start()
        wait_for_file_lines(_ats.diags_log, rf"HTTP/3 port {port}: no OpenSSL QUIC listener started on 0\.0\.0\.0:{port}$", 1)
    for_thread = " for net thread 0" if listen_per_thread else ""
    wait_for_file_lines(
        _ats.diags_log, rf"failed to bind OpenSSL QUIC socket on 0\.0\.0\.0:{port}{for_thread}: Address already in use$", 1
    )
    diags = _ats.diags_log.read_text(errors="replace")
    assert "one OpenSSL QUIC listener serves" not in diags
    assert not re.search(r"only \d+ of \d+ net threads accept HTTP/3 connections", diags)
