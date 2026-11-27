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

from pathlib import Path
import re
import sys
import time

import pytest

from tools.uranium.services import ATS, ATSFactory, ProcessService, ServiceFactory

TEST_DIRECTORY = Path(__file__).parent
STREAMS = 8
ORIGIN_DELAY_SECONDS = 3
# Long enough for the origin to finish with every held request before the client tries again.
WAIT_AFTER_CLOSE_SECONDS = ORIGIN_DELAY_SECONDS + 3
# How long ATS gets to free the closed connection once its transactions are done.
FREE_TIMEOUT_SECONDS = 30
# The shortest hold accepted, three of the 100 ms retries, so that a connection freed on its first or second check
# fails. It does not show that the hold lasted until the last transaction ended. The origin counts, every held request
# answered or every dropped one sent again, and the request after the free show that the HttpSMs went on working after
# the client left, and an ASAN build reports an HttpSM that uses a freed connection.
MIN_HOLD_MS = 300
# Origin retries after a dropped GET, so that the get-retried case makes one first attempt and this many more.
CONNECT_RETRIES = 3
# The QUIC idle timeout, past which ATS warns that it still keeps a closed connection. Only the get-retried hold, one
# ORIGIN_DELAY_SECONDS wait for each of its 1 + CONNECT_RETRIES origin attempts (about 12 s), lasts that long. The
# other holds took 0.5 to 2.5 s on a Debug build, far below it.
IDLE_TIMEOUT_MS = 8000
# Client connections in the get-retried case. Each passes the idle timeout, so each must warn on its own: a warning
# throttled per call site would show only the first of them.
DROP_CONNECTIONS = 2
# How long the warnings and the note get to reach diags.log once wait_for_kept_connections_freed() has seen the free.
# The note is logged in the statement after that debug line, the warnings earlier, at the idle timeout.
DIAGS_TIMEOUT_SECONDS = 10
WARNING_RE = (
    r"QUIC connection \[([^\]]*)\] closed \d+ ms ago and is still kept for (\d+) unfinished transactions, the first on "
    r"stream (\d+), past (\d+) ms \(the configured proxy\.config\.quic\.no_activity_timeout_in, or 30000 ms when that "
    r"is 0\)"
)
NOTE_RE = r"QUIC connection \[[^\]]*\] that was kept after it closed is freed after (\d+) ms"


def configure_origin(services: ServiceFactory, port: int, origin_mode: str) -> ProcessService:
    """Create the origin that holds its responses.

    :param services: Factory for bespoke support processes.
    :param port: TCP port on which the origin listens.
    :param origin_mode: "answer" to hold the response, "drop" to close without one, or "stream" to send the header and
        part of a cacheable body at once and hold the rest of the body.
    """

    command = [sys.executable, TEST_DIRECTORY / "held_response_origin.py", str(port), "--delay", str(ORIGIN_DELAY_SECONDS)]
    if origin_mode == "drop":
        command.append("--no-response")
    elif origin_mode == "stream":
        command.append("--partial-body")
    return services.process("origin", tuple(command), ready_port=port)


def configure_ats(ats_factory: ATSFactory, origin_port: int) -> ATS:
    """Configure an HTTP/3 listener with the cache on, as a default install has it.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param origin_port: Port of the origin that holds its responses.
    """

    ats = ats_factory.create("ts", enable_tls=True, enable_quic=True, enable_cache=True)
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
            "proxy.config.diags.debug.enabled": 1,
            "proxy.config.diags.debug.tags": "http3|http_ss|quic_net",
            "proxy.config.quic.server.stateless_retry_enabled": 0,
            "proxy.config.quic.no_activity_timeout_in": IDLE_TIMEOUT_MS,
            "proxy.config.http.connect_attempts_max_retries": CONNECT_RETRIES,
            # The get-cache-fill client leaves with a few percent of the body, so a threshold above the share it
            # received would abort the fill instead of finishing it.
            "proxy.config.http.background_fill_completed_threshold": 0.0,
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin_port}/")
    return ats


def wait_for_kept_connections_freed(ats: ATS, connections: int, min_hold_ms: int) -> set[str]:
    """Make sure ATS kept each closed connection for at least min_hold_ms, then freed it, and return their ids.

    :param ats: The Traffic Server whose debug log records the connections' lifetimes.
    :param connections: How many closed connections ATS must keep.
    :param min_hold_ms: The shortest hold to accept, which rules out a free on one of the first few checks.
    """

    deadline = time.monotonic() + FREE_TIMEOUT_SECONDS
    while True:
        log = ats.traffic_out.read_text(errors="replace")
        # A set, so that two lines from one connection cannot pass for two kept connections.
        kept = set(re.findall(r"\[([^\]]*)\] Keep the closed connection", log))
        freed = dict(re.findall(r"\[([^\]]*)\] Free the kept connection after (\d+) ms", log))
        if len(kept) >= connections and all(cid in freed for cid in kept):
            for cid in kept:
                assert int(freed[cid]) >= min_hold_ms, f"ATS freed the kept connection [{cid}] after {freed[cid]} ms"
            return kept
        assert time.monotonic() < deadline, (
            f"ATS never freed the closed connections it kept: {kept}, freed: {freed}"
            if len(kept) >= connections
            else f"ATS kept {len(kept)} of {connections} closed connections for their transactions"
        )
        time.sleep(0.5)


def wait_for_diags(ats: ATS, expression: str, count: int) -> list:
    """Wait until diags.log has at least count lines matching expression, and return every match.

    :param ats: The Traffic Server whose diags.log to read.
    :param expression: Regular expression for the line, with groups for the values to return.
    :param count: The fewest matches to wait for.
    """

    deadline = time.monotonic() + DIAGS_TIMEOUT_SECONDS
    while True:
        diags = ats.diags_log.read_text(errors="replace")
        matches = re.findall(expression, diags)
        if len(matches) >= count:
            return matches
        assert time.monotonic() < deadline, f"Expected {count} matches for {expression!r} in diags.log:\n{diags}"
        time.sleep(0.2)


def configure_client(
    services: ServiceFactory, index: int, ats: ATS, method: str, request_size: int, close_after: float
) -> ProcessService:
    """Create the aioquic client that closes its connection with requests pending.

    :param services: Factory for bespoke support processes.
    :param index: Which of the test's clients this is. Each holds STREAMS paths of its own.
    :param ats: Traffic Server the client connects to.
    :param method: Request method for the held requests.
    :param request_size: Request body size for the held requests.
    :param close_after: Seconds the client waits before closing the connection.
    """

    return services.process(
        f"client-{index}",
        (
            sys.executable,
            TEST_DIRECTORY / "py_h3_client" / "h3_client.py",
            "--addr",
            f"127.0.0.1:{ats.https_port}",
            "--authority",
            f"held.example.com:{ats.https_port}",
            "--server-name",
            "held.example.com",
            "--scenario",
            "close-with-requests-pending",
            "--streams",
            str(STREAMS),
            "--method",
            method,
            "--request-size",
            str(request_size),
            "--close-after",
            str(close_after),
            "--wait",
            str(WAIT_AFTER_CLOSE_SECONDS),
            "--first-index",
            str(index * STREAMS),
        ),
    )


def held_path_lines(origin: ProcessService, event: str, paths: int) -> dict[str, int]:
    """Count the origin's log lines for each held request path.

    :param origin: The origin that holds its responses.
    :param event: The event logged after the path, such as "request complete".
    :param paths: How many held paths the clients asked for, from /held/0 on.
    """

    counts = {f"/held/{i}": 0 for i in range(paths)}
    for path in re.findall(rf"^(/held/\d+): {re.escape(event)}$", origin.output, re.MULTILINE):
        counts[path] = counts.get(path, 0) + 1
    return counts


def held_lines(origin: ProcessService, event: str) -> int:
    """Count the origin's log lines for the held requests alone.

    The client's later requests reach the origin too, so a count over every line would pass with held requests
    missing.

    :param origin: The origin that holds its responses.
    :param event: The event logged after the path, such as "request complete" or "responded".
    """

    return len(re.findall(rf"^/held/\d+: {re.escape(event)}$", origin.output, re.MULTILINE))


def fetch(services: ServiceFactory, ats: ATS, name: str, path: str) -> str:
    """GET one path on a new connection and return what the client printed about the response.

    :param services: Factory for bespoke support processes.
    :param ats: Traffic Server the client connects to.
    :param name: Unique name for this client process.
    :param path: Request path.
    """

    client = services.process(
        name,
        (
            sys.executable,
            TEST_DIRECTORY / "py_h3_client" / "h3_client.py",
            "--addr",
            f"127.0.0.1:{ats.https_port}",
            "--authority",
            f"held.example.com:{ats.https_port}",
            "--server-name",
            "held.example.com",
            "--scenario",
            "fetch",
            "--path",
            path,
        ),
    )
    result = client.run(timeout=30)
    assert result.returncode == 0, result.output
    return result.stdout


@pytest.mark.parametrize(
    ("method", "request_size", "close_after", "origin_mode"),
    (
        pytest.param("GET", 0, 0.5, "answer", id="get"),
        pytest.param("POST", 262144, 2.0, "answer", id="post"),
        # A GET the origin drops is retried, so the HttpSM opens a new origin connection after the client left.
        pytest.param("GET", 0, 0.5, "drop", id="get-retried"),
        # The client leaves while the tunnel writes it a cacheable body, so the tunnel goes on to fill the cache.
        pytest.param("GET", 0, 1.0, "stream", id="get-cache-fill"),
    ),
)
def test_h3_client_close_with_requests_pending(
    ats_factory: ATSFactory,
    services: ServiceFactory,
    method: str,
    request_size: int,
    close_after: float,
    origin_mode: str,
) -> None:
    """ATS keeps serving after a client closes its QUIC connection while the origin still owes it responses.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory for the origin and client processes.
    :param method: Request method for the held requests.
    :param request_size: Request body size for the held requests.
    :param close_after: Seconds the client waits before closing the connection.
    :param origin_mode: How the origin treats the held requests, see configure_origin().
    """
    if not (ats_factory.has_feature("TS_USE_QUIC") and ats_factory.has_feature("TS_HAS_OPENSSL_QUIC")):
        pytest.skip("Only the OpenSSL QUIC connection keeps a closed connection for its transactions")
    origin_port = services.allocate_port()
    _origin = configure_origin(services, origin_port, origin_mode)
    _ats = configure_ats(ats_factory, origin_port)
    connections = DROP_CONNECTIONS if origin_mode == "drop" else 1
    _clients = [configure_client(services, i, _ats, method, request_size, close_after) for i in range(connections)]

    _origin.start()
    _ats.start()
    for client in _clients:
        client.start()
    for client in _clients:
        result = client.wait(timeout=WAIT_AFTER_CLOSE_SECONDS + 60)
        assert result.returncode == 0, result.output
        assert f"closed the connection with {STREAMS} requests pending" in result.stdout, result.output
        assert "ok after-close" in result.stdout, result.output
    assert _ats.is_running, _ats.process_output
    if origin_mode == "drop":
        # Each dropped GET must have been sent at least once more after its client left.
        attempts = held_path_lines(_origin, "request complete", connections * STREAMS)
        assert all(n >= 2 for n in attempts.values()), attempts
    else:
        # Every held request must have reached the origin once, or the client left with fewer requests pending, and
        # the origin must have answered each of them after the client left.
        assert held_lines(_origin, "request complete") == STREAMS, _origin.output
        assert held_lines(_origin, "responded") == STREAMS, _origin.output
    kept = wait_for_kept_connections_freed(_ats, connections, MIN_HOLD_MS)
    # A hold past the idle timeout must say so once for each connection, not on every retry, and a shorter one not at
    # all. The warning names what holds the connection, and a note says how long a hold that warned lasted.
    if origin_mode == "drop":
        # At the warning, IDLE_TIMEOUT_MS into the hold, every held request is still on one of its origin attempts.
        warnings = wait_for_diags(_ats, WARNING_RE, connections)
        assert len(warnings) == connections, warnings
        # One warning per kept connection: two lines from one connection must not pass for one from each.
        assert {cid for cid, *_ in warnings} == kept, (warnings, kept)
        for _cid, *values in warnings:
            held, first_stream, warn_after_ms = (int(v) for v in values)
            assert held == STREAMS, warnings
            # The session lists its transactions in the order ATS first read their streams. That is stream order
            # here, because the client sends each request on its own stream in the order it opens them, and every
            # one is held, so the first is on the client's first bidirectional stream.
            assert first_stream == 0, warnings
            assert warn_after_ms == IDLE_TIMEOUT_MS, warnings
        # The note is throttled per call site, so connections freed together may log fewer notes than warnings.
        notes = wait_for_diags(_ats, NOTE_RE, 1)
        assert len(notes) <= connections and all(int(ms) >= IDLE_TIMEOUT_MS for ms in notes), notes

    # The free must leave ATS able to serve a new connection.
    assert _ats.is_running, _ats.process_output
    if origin_mode == "stream":
        # The tunnel filled the cache after the client left, so the same GET is a cache hit that never reaches the
        # origin.
        assert "fetched /held/0: status 200, 1048576 bytes" in fetch(services, _ats, "cache-hit", "/held/0")
        assert len(re.findall(r"^/held/0: request complete$", _origin.output, re.MULTILINE)) == 1, _origin.output
    else:
        assert "fetched /after-free: status 200, 0 bytes" in fetch(services, _ats, "after-free", "/after-free")
    assert _ats.is_running, _ats.process_output
    if origin_mode != "drop":
        # Read last, well after the free, so that a line logged just after it would be here.
        diags = _ats.diags_log.read_text(errors="replace")
        assert re.findall(WARNING_RE, diags) == [] and re.findall(NOTE_RE, diags) == [], diags
