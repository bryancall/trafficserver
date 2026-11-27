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
"""Concurrent requests on one HTTP/3 connection keep flowing rather than move in lock step."""

from pathlib import Path
import re
import shutil
import subprocess

import pytest

from tools.uranium.services import ATS, ATSFactory, ServiceFactory, VerifierServer

TEST_DIRECTORY = Path(__file__).parent

REPLAY = "replays/h3_concurrent_streams.replay.yaml"
PATH = "/h3-concurrent-streams"
UUID = "h3-concurrent-streams"

STREAMS = 8
REQUESTS_PER_CONNECTION = 400
CONNECTIONS = 10
# A connection falls into lock step, or not, from how its first requests happen to fall, so
# now and then one does on any build: on a release build, about 1 in 50 when the server
# answers each datagram as it arrives, and most of them when it reads its datagrams in
# bunches.
SLOW_CONNECTIONS_ALLOWED = 2

# h2load keeps STREAMS requests open and starts another only once the server has both
# answered a request and acknowledged it. OpenSSL acknowledges at once every second
# datagram that needs it, but a lone one only when its 25 ms delayed-ACK timer fires. A
# server that reads its datagrams in bunches answers and acknowledges them in bunches, so
# one acknowledgement frees every request, the client sends the next ones together in one
# datagram, and that datagram waits for the timer: the connection moves in lock step, at
# most STREAMS / 25 ms = 320 requests a second however fast the host is. Out of lock step
# the rate is bound by the host, not a timer, and stays above the floor on a release build.
# Only a server that answers a bunch within about a millisecond falls into lock step, so a
# debug build, which answers more slowly, may pass even when ATS reads in bunches. It still
# clears the floor several times over, with or without ASAN.
REQUESTS_PER_SECOND_MIN = 500

FINISHED_RE = re.compile(r"^finished in [0-9.]+m?s, ([0-9.]+) req/s", re.MULTILINE)
REQUESTS_RE = re.compile(r"^requests: (\d+) total, \d+ started, \d+ done, (\d+) succeeded", re.MULTILINE)


def h2load_supports_http3() -> bool:
    """Return whether an h2load built with HTTP/3 support is on the path."""

    if shutil.which("h2load") is None:
        return False
    # h2load offers qlog output only when it is built with QUIC.
    return "--qlog-file-base" in subprocess.run(("h2load", "--help"), capture_output=True, text=True, timeout=30).stdout


def configure_server(services: ServiceFactory) -> VerifierServer:
    """Create the origin that answers the one cacheable GET.

    :param services: Factory owning support services and their cleanup.
    """

    return services.verifier_server("server-h3-concurrent-streams", REPLAY, verbose=False)


def configure_ats(ats_factory: ATSFactory, records: dict[str, int | str], *, _server: VerifierServer) -> ATS:
    """Configure HTTP/3 in front of the origin, with the cache on so the requests stay inside ATS.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param records: Records to set on top of the defaults.
    :param _server: Test-local server configured by the test.
    """

    ats = ats_factory.create("ts-h3-concurrent-streams", enable_tls=True, enable_quic=True, enable_cache=True)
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
    ats.records.update({"proxy.config.quic.server.stateless_retry_enabled": 0, **records})
    ats.remap_config.add_line(f"map / http://127.0.0.1:{_server.http_port}")
    return ats


def h2load(services: ServiceFactory, ats: ATS, name: str, requests: int, streams: int) -> float:
    """Run requests on one HTTP/3 connection and return how many completed per second.

    :param services: Factory owning support services and their cleanup.
    :param ats: The Traffic Server to send them to.
    :param name: Unique name for the h2load process.
    :param requests: How many requests to send.
    :param streams: How many requests to keep open at once.
    """

    client = services.process(
        name,
        (
            "h2load",
            "--alpn-list=h3",
            "--sni=example.com",
            "-H",
            f"uuid: {UUID}",
            "-t",
            "1",
            "-c",
            "1",
            "-m",
            str(streams),
            "-n",
            str(requests),
            f"https://127.0.0.1:{ats.https_port}{PATH}",
        ),
    )
    result = client.run(timeout=120)
    assert result.returncode == 0, result.output
    counts = REQUESTS_RE.search(result.stdout)
    assert counts is not None, f"h2load did not report its requests:\n{result.output}"
    assert int(counts.group(1)) == requests and int(counts.group(2)) == requests, f"not every request succeeded:\n{result.output}"
    finished = FINISHED_RE.search(result.stdout)
    assert finished is not None, f"h2load did not report its rate:\n{result.output}"
    return float(finished.group(1))


def run_concurrent_streams(ats_factory: ATSFactory, services: ServiceFactory, records: dict[str, int | str]) -> None:
    """Keep STREAMS requests open on each of CONNECTIONS connections in turn, and require nearly all to keep up.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param records: Records to set on top of the defaults.
    """
    # The bounds are measured against the OpenSSL QUIC backend's event loop.
    if not (ats_factory.has_feature("TS_USE_QUIC") and ats_factory.has_feature("TS_HAS_OPENSSL_QUIC")):
        pytest.skip("ATS was built without the OpenSSL QUIC backend")
    if not h2load_supports_http3():
        pytest.skip("h2load with HTTP/3 support is required")

    _server = configure_server(services)
    _ats = configure_ats(ats_factory, records, _server=_server)
    _server.start()
    _ats.start()

    # Fill the cache first, so that concurrent misses on the cache lock do not slow the measured requests.
    h2load(services, _ats, "fill-cache", 1, 1)

    rates = [h2load(services, _ats, f"h2load-{n}", REQUESTS_PER_CONNECTION, STREAMS) for n in range(CONNECTIONS)]
    print(f"requests a second on each connection: {', '.join(f'{rate:.0f}' for rate in rates)}")
    slow = [rate for rate in rates if rate < REQUESTS_PER_SECOND_MIN]
    assert len(slow) <= SLOW_CONNECTIONS_ALLOWED, (
        f"{len(slow)} of {CONNECTIONS} HTTP/3 connections with {STREAMS} requests open at once completed fewer than "
        f"{REQUESTS_PER_SECOND_MIN} requests a second, more than the {SLOW_CONNECTIONS_ALLOWED} allowed: "
        f"{', '.join(f'{rate:.0f}' for rate in rates)}"
    )


def test_h3_concurrent_streams_keep_flowing(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Requests kept open together on one HTTP/3 connection complete at the rate the host allows.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    """

    run_concurrent_streams(ats_factory, services, {})


def test_h3_concurrent_streams_keep_flowing_with_woken_connections(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """The same holds when proxy.config.quic.server.wake_idle_connections runs every connection on a timer.

    The timer keeps each connection running whether or not its datagrams are read in bunches, so this
    guards the setting rather than how promptly datagrams are read.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    """

    run_concurrent_streams(ats_factory, services, {"proxy.config.quic.server.wake_idle_connections": 1})
