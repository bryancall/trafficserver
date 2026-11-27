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
"""An OpenSSL QUIC connection answers a request as soon as the request's datagram arrives."""

from pathlib import Path
import re
import sys

import pytest

from tools.uranium.services import ATS, ATSFactory, ProcessService, ServiceFactory, VerifierServer

TEST_DIRECTORY = Path(__file__).parent

H3_PYTHON_CLIENT__replay = "replays/h3_server_for_python_client.replay.yaml"

# More requests than the 100 streams a client may open at first, so that the connection must
# give the client more stream credit as its requests finish.
REQUESTS = 150

# Each request waits for the one before it, so a datagram is all that tells the connection
# there is a new request. A listener that wakes a connection only on its 100 ms sweep leaves
# each request waiting for the next sweep, and since each request follows an answer a sweep
# sent, that wait is nearly the whole interval. One that wakes the connection for its datagram
# answers in the time the request takes, a few milliseconds even on a debug or ASAN build.
# The listener wakes the connection from a timed event, and an event thread that leaves what
# a timed event scheduled to wait out its 10 ms retry sleep adds about 20 ms to each request,
# so the bound sits between the two.
MEDIAN_REQUEST_MAX_MS = 12

# A POST whose body arrives in two halves this far apart: the first half arrives with the
# request's new stream, and the second on a stream the connection already reads, which has
# to wake the connection on its own. Each POST is timed from its second half.
SPLIT_BODY_PAUSE_SECONDS = 0.02

MEDIAN_RE = re.compile(r"^median request: ([0-9.]+) ms$", re.MULTILINE)
TIMES_RE = re.compile(r"^request times: (.*) ms$", re.MULTILINE)


def configure_server(services: ServiceFactory) -> VerifierServer:
    """Create the origin that answers the GETs.

    :param services: Factory owning support services and their cleanup.
    """

    return services.verifier_server(
        "server-h3-sequential-requests", H3_PYTHON_CLIENT__replay, verbose=False, other_args="--poll-timeout 30000"
    )


def configure_ats(ats_factory: ATSFactory, records: dict[str, int], *, _server: VerifierServer) -> ATS:
    """Configure HTTP/3 in front of the origin.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param records: Records to set on top of the defaults.
    :param _server: Test-local server configured by the test.
    """

    ats = ats_factory.create("ts-h3-sequential-requests", enable_tls=True, enable_quic=True, enable_cache=False)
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


def configure_client(services: ServiceFactory, request: str, *, _ats: ATS) -> ProcessService:
    """Create the aioquic client that sends the requests one after another and times them.

    :param services: Factory owning support services and their cleanup.
    :param request: "get" for small GETs, or "split-post" for small POSTs that pause in the middle of their bodies.
    :param _ats: Test-local ats configured by the test.
    """

    split = ("--split-body-pause", str(SPLIT_BODY_PAUSE_SECONDS)) if request == "split-post" else ()
    return services.process(
        "client",
        (
            sys.executable,
            TEST_DIRECTORY / "py_h3_client" / "h3_client.py",
            "--addr",
            f"127.0.0.1:{_ats.https_port}",
            "--authority",
            f"py.example.com:{_ats.https_port}",
            "--server-name",
            "py.example.com",
            "--sequential-requests",
            str(REQUESTS),
            *split,
        ),
    )


@pytest.mark.parametrize("request_kind", ["get", "split-post"])
@pytest.mark.parametrize("wake_idle_connections", [0, 1], ids=["datagram-wakes", "woken-connections"])
def test_h3_sequential_requests_are_answered_at_once(
    ats_factory: ATSFactory, services: ServiceFactory, wake_idle_connections: int, request_kind: str
) -> None:
    """Requests sent one after another on one HTTP/3 connection are each answered without waiting for a sweep.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param wake_idle_connections: proxy.config.quic.server.wake_idle_connections, which runs every connection every
        2 ms in place of the wake-ups for its datagrams.
    :param request_kind: "get" or "split-post", as configure_client() takes it.
    """
    if not (ats_factory.has_feature("TS_USE_QUIC") and ats_factory.has_feature("TS_HAS_OPENSSL_QUIC")):
        pytest.skip("ATS was built without the OpenSSL QUIC backend")

    _server = configure_server(services)
    _ats = configure_ats(ats_factory, {"proxy.config.quic.server.wake_idle_connections": wake_idle_connections}, _server=_server)
    _client = configure_client(services, request_kind, _ats=_ats)

    _server.start()
    _ats.start()
    result = _client.run(timeout=120)
    assert result.returncode == 0, result.output
    assert f"completed {REQUESTS} sequential HTTP/3 requests" in result.stdout

    median = MEDIAN_RE.search(result.stdout)
    times = TIMES_RE.search(result.stdout)
    assert median is not None and times is not None, f"the client did not report its request times:\n{result.stdout}"
    median_ms = float(median.group(1))
    assert median_ms <= MEDIAN_REQUEST_MAX_MS, (
        f"the median of {REQUESTS} sequential requests ({request_kind}) took {median_ms:.1f} ms, more than {MEDIAN_REQUEST_MAX_MS} ms; "
        f"each took {times.group(1)} ms"
    )
