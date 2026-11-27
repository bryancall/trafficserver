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
"""Idle HTTP/3 connections are not woken, stay open, and answer at once when the client speaks again."""

from datetime import datetime
from pathlib import Path
import re
import sys
import time
from typing import NamedTuple

import pytest

from tools.uranium.services import ATS, ATSFactory, ProcessService, ServiceFactory, VerifierServer

TEST_DIRECTORY = Path(__file__).parent

H3_PYTHON_CLIENT__replay = "replays/h3_server_for_python_client.replay.yaml"

CONNECTIONS = 4
IDLE_SECONDS = 3.0
# Lines logged within this long of either end of the idle period may belong to the traffic
# just before or after it, since a line can be written a little after its event.
IDLE_EDGE_SECONDS = 0.25
# The partial POSTs reach ATS after the client prints its idle start, and a loaded host can
# take longer than the edge to read them. The window opens after the last v_http3 line logged
# within this long of the idle start, so that their lines fall before it. A server that keeps
# waking the connections logs all through that second, and still has the rest of the idle
# period to be caught in.
IDLE_SETTLE_MAX_SECONDS = 1.0

# Http3App logs every event it handles under the v_http3 tag, and the HTTP/3 frame reader
# and QPACK header decoder log there too, so the test counts v_http3 lines. A connection
# nobody is talking to should log none; the allowance is slack for stray lines from the
# traffic at either edge of the idle period.
IDLE_EVENTS_ALLOWED_PER_CONNECTION = 5

# A connection that is never woken would not answer at all. One that misses only the
# wake-up for its own datagrams is still found by the listener's 100 ms sweep, so this
# bound catches the first and not the second.
ANSWER_AFTER_IDLE_MAX_MS = 1000

# With proxy.config.quic.server.wake_idle_connections set, each connection runs every 2 ms
# and hands each of its writable streams VC_EVENT_WRITE_READY, hundreds of events a second.
# The floor sits well below that so that a slow host still passes, and far above the idle
# allowance so that the two cases cannot overlap.
WOKEN_EVENTS_EXPECTED_PER_CONNECTION_SECOND = 20

# Each tick of an OpenSSL QUIC listener services every connection on it, so a listener that
# ticks on a timer costs CPU in proportion to its connections even when none of them has
# anything to do. Each listener reports its ticks about every 100 ms. One that ticked on every
# 2 ms pass would report dozens that read no datagram; one that ticks only for a datagram, a
# datagram waiting to be sent or a due QUIC timer reports almost none while its clients are
# silent.
EMPTY_TICKS_ALLOWED_PER_REPORT = 2

# A listener checks every connection on its 100 ms sweep, and on any pass whose list of the
# peers it read datagrams from filled up. Its reports come about every 100 ms on their own
# schedule, so a quiet report covers one sweep, or two when the two schedules drift apart.
# A listener that lost track of its peers would check every connection on every 2 ms pass.
FULL_CHECKS_ALLOWED_PER_REPORT = 2

# Once a client closes its connection, OpenSSL drains it for three probe timeouts, which
# include the client's 25 ms maximum ACK delay, so they last on the order of 100 ms even on
# loopback. The connection then closes, and freeing it takes it off its listener. Each
# listener keeps reporting about every 100 ms, so its count reaches 0 well within this, and a
# listener that still counts a connection after it has gone did not let go of it.
CLOSED_CONNECTIONS_RELEASED_WITHIN_SECONDS = 10

APP_EVENT_RE = re.compile(r"^\[(\w{3} +\d+ \d\d:\d\d:\d\d\.\d{3})\] .*\(v_http3\) ", re.MULTILINE)
LISTENER_TICKS_RE = re.compile(
    r"^\[(\w{3} +\d+ \d\d:\d\d:\d\d\.\d{3})\] .*\(openssl_quic\) listener on fd (\d+) ticked (\d+) times, "
    r"(\d+) of them reading no datagram, in (\d+) ms with (\d+) connections; checked every connection (\d+) times, "
    r"stopped (\d+) passes at the datagram cap, failed (\d+) event timeout reads, (\d+) socket polls and (\d+) connection polls",
    re.MULTILINE,
)


def configure_server(services: ServiceFactory) -> VerifierServer:
    """Create the origin that answers the GETs and the POST.

    :param services: Factory owning support services and their cleanup.
    """

    return services.verifier_server(
        "server-h3-idle-connections", H3_PYTHON_CLIENT__replay, verbose=False, other_args="--poll-timeout 30000"
    )


def configure_ats(ats_factory: ATSFactory, records: dict[str, int | str], *, _server: VerifierServer) -> ATS:
    """Configure HTTP/3 with every HTTP/3 application event logged to traffic.out.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param records: Records to set on top of the defaults.
    :param _server: Test-local server configured by the test.
    """

    ats = ats_factory.create("ts-h3-idle-connections", enable_tls=True, enable_quic=True, enable_cache=False)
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
            "proxy.config.diags.debug.tags": "v_http3",
            "proxy.config.quic.server.stateless_retry_enabled": 0,
            **records,
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{_server.http_port}")
    return ats


def configure_client(services: ServiceFactory, hold: str, *, _ats: ATS) -> ProcessService:
    """Create the aioquic client that holds the connections idle.

    :param services: Factory owning support services and their cleanup.
    :param hold: What each connection leaves open while idle, one of the client's --hold choices.
    :param _ats: Test-local ats configured by the test.
    """

    return services.process(
        "client",
        (
            sys.executable,
            TEST_DIRECTORY / "py_h3_client" / "h3_idle_connections.py",
            "--addr",
            f"127.0.0.1:{_ats.https_port}",
            "--authority",
            f"py.example.com:{_ats.https_port}",
            "--server-name",
            "py.example.com",
            "--connections",
            str(CONNECTIONS),
            "--idle-seconds",
            str(IDLE_SECONDS),
            "--hold",
            hold,
        ),
    )


def log_time(stamp: str, near: float) -> float:
    """Convert a traffic.out timestamp, which has no year, to seconds since the epoch.

    :param stamp: The timestamp, such as "Nov  9 14:18:35.729".
    :param near: A time in seconds since the epoch close to when the line was written.
    """

    year = datetime.fromtimestamp(near).year
    candidates = [datetime.strptime(f"{y} {stamp}", "%Y %b %d %H:%M:%S.%f").timestamp() for y in (year - 1, year, year + 1)]
    return min(candidates, key=lambda t: abs(t - near))


def reported_value(pattern: str, output: str) -> float:
    """Return the number the client printed on the line matching ``pattern``.

    :param pattern: Regular expression whose first group is the number.
    :param output: The client's standard output.
    """

    match = re.search(pattern, output)
    assert match is not None, f"the client did not report /{pattern}/:\n{output}"
    return float(match.group(1))


class IdleRun(NamedTuple):
    """What one run of the idle client saw."""

    idle_events: int
    idle_start: float
    idle_end: float
    traffic_out: str
    traffic_out_path: Path
    client_end: float


def run_idle_connections(
    ats_factory: ATSFactory, services: ServiceFactory, records: dict[str, int | str], hold: str = "partial-post"
) -> IdleRun:
    """Hold the connections idle and count the HTTP/3 application events ATS logged meanwhile.

    By default each connection has an open request stream partway through its body. After the
    idle period each request stream and each connection must still answer at once.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param records: Records to set on top of the defaults.
    :param hold: What each connection leaves open while idle, one of the client's --hold choices.
    """
    _server = configure_server(services)
    _ats = configure_ats(ats_factory, records, _server=_server)
    _client = configure_client(services, hold, _ats=_ats)

    _server.start()
    _ats.start()
    result = _client.run(timeout=120)
    client_end = time.time()
    assert result.returncode == 0, result.output
    assert f"completed the idle checks on {CONNECTIONS} HTTP/3 connections" in result.stdout

    answers = {"partial-post": ["POST finished after idle"], "finished-post": ["POST finished before idle"]}.get(hold, [])
    for what in [*answers, "GET after idle"]:
        answer_ms = reported_value(rf"slowest {what}: ([0-9]+) ms", result.stdout)
        assert answer_ms <= ANSWER_AFTER_IDLE_MAX_MS, f"the slowest {what} took {answer_ms:.0f} ms"

    client_idle_start = reported_value(r"idle start ([0-9.]+)", result.stdout)
    idle_end = reported_value(r"idle end ([0-9.]+)", result.stdout) - IDLE_EDGE_SECONDS

    traffic_out_path = Path(_ats.traffic_out)
    traffic_out = traffic_out_path.read_text(errors="replace")
    stamps = [log_time(stamp, client_idle_start) for stamp in APP_EVENT_RE.findall(traffic_out)]
    assert stamps, "no HTTP/3 application events were logged, so v_http3 debug output is not reaching traffic.out"
    # The requests before the idle period log plenty, so a window that misses them all is in the wrong place.
    assert min(stamps) < client_idle_start, "no v_http3 line falls before the idle period, so the clocks disagree"

    # traffic.out stamps to the millisecond, so the window opens a millisecond after the last settling line.
    settling = [t for t in stamps if client_idle_start <= t <= client_idle_start + IDLE_SETTLE_MAX_SECONDS]
    idle_start = max([client_idle_start + IDLE_EDGE_SECONDS] + [t + 0.001 for t in settling])
    assert idle_end - idle_start >= IDLE_SECONDS / 2, f"the idle period was cut short: {result.stdout}"
    return IdleRun(
        sum(1 for t in stamps if idle_start <= t <= idle_end), idle_start, idle_end, traffic_out, traffic_out_path, client_end
    )


# What each connection holds open while idle. A partial POST's stream has more to read, and
# ATS does ask OpenSSL about it, which reports nothing until more arrives: it is the baseline.
# The other two leave a stream OpenSSL would go on reporting at every poll if ATS asked about
# it: a stopped GET's stream has a response queued that it can never send, and a delayed GET's
# stream has its FIN read. A connection that asks anyway is woken by every sweep.
@pytest.mark.parametrize("hold", ["partial-post", "stopped-get", "delayed-get"])
def test_h3_idle_connections_are_not_woken(ats_factory: ATSFactory, services: ServiceFactory, hold: str) -> None:
    """While its clients are silent, ATS delivers almost no events to their HTTP/3 connections.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param hold: What each connection leaves open while idle, one of the client's --hold choices.
    """
    if not (ats_factory.has_feature("TS_USE_QUIC") and ats_factory.has_feature("TS_HAS_OPENSSL_QUIC")):
        pytest.skip("ATS was built without the OpenSSL QUIC backend")

    run = run_idle_connections(ats_factory, services, {}, hold)
    idle_events, seconds = run.idle_events, run.idle_end - run.idle_start
    allowed = IDLE_EVENTS_ALLOWED_PER_CONNECTION * CONNECTIONS
    assert idle_events <= allowed, (
        f"ATS delivered {idle_events} HTTP/3 application events to {CONNECTIONS} idle connections in "
        f"{seconds:.2f} seconds; expected at most {allowed}"
    )


def test_h3_wake_idle_connections_wakes_them(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """proxy.config.quic.server.wake_idle_connections makes every OpenSSL QUIC connection run on a timer.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    """
    if not (ats_factory.has_feature("TS_USE_QUIC") and ats_factory.has_feature("TS_HAS_OPENSSL_QUIC")):
        pytest.skip("ATS was built without the OpenSSL QUIC backend")

    run = run_idle_connections(ats_factory, services, {"proxy.config.quic.server.wake_idle_connections": 1})
    idle_events, seconds = run.idle_events, run.idle_end - run.idle_start
    expected = int(WOKEN_EVENTS_EXPECTED_PER_CONNECTION_SECOND * CONNECTIONS * seconds)
    assert idle_events >= expected, (
        f"with wake_idle_connections set, ATS delivered only {idle_events} HTTP/3 application events to "
        f"{CONNECTIONS} idle connections in {seconds:.2f} seconds; expected at least {expected}"
    )


def test_h3_idle_connections_outlast_the_transaction_inactivity_timeout(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """A quiet HTTP/3 connection stays open past ATS's transaction inactivity timeout.

    The QUIC idle timeout, which the client and ATS agree on in the handshake, decides when a
    quiet connection closes. The client's ACKs and PINGs keep it alive inside OpenSSL and never
    reach ATS, so ATS's own inactivity timer must not close the connection meanwhile.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    """
    if not ats_factory.has_feature("TS_USE_QUIC"):
        pytest.skip("ATS was built without QUIC")

    # The POSTs finish first, so that what stays open is a quiet connection and not a stalled request.
    run_idle_connections(ats_factory, services, {"proxy.config.http.transaction_no_activity_timeout_in": 1}, hold="finished-post")


def test_h3_idle_listener_does_not_tick(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """An OpenSSL QUIC listener almost never ticks while its clients are silent, and lets go of their connections once closed.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    """
    if not (ats_factory.has_feature("TS_USE_QUIC") and ats_factory.has_feature("TS_HAS_OPENSSL_QUIC")):
        pytest.skip("ATS was built without the OpenSSL QUIC backend")

    run = run_idle_connections(ats_factory, services, {"proxy.config.diags.debug.tags": "v_http3|openssl_quic"})

    reports = LISTENER_TICKS_RE.findall(run.traffic_out)
    assert reports, "no listener reported its ticks, so openssl_quic debug output is not reaching traffic.out"
    # A report covers the milliseconds before it was written, so count only those that lie wholly inside the idle period.
    idle = []
    for stamp, fd, ticks, empty, ms, connections, *rest in reports:
        written = log_time(stamp, run.idle_start)
        if run.idle_start <= written - int(ms) / 1000 and written <= run.idle_end:
            idle.append((int(fd), int(ticks), int(empty), int(connections), *map(int, rest)))
    # Listeners with no connections do not show what a connection costs, and would dilute the average.
    idle = [report for report in idle if report[3] > 0]
    assert idle, f"no listener holding a connection reported its ticks within the idle period; {len(reports)} reports in all"

    empty_ticks = sum(report[2] for report in idle)
    allowed = EMPTY_TICKS_ALLOWED_PER_REPORT * len(idle)
    worst = max(idle, key=lambda report: report[2])
    assert empty_ticks <= allowed, (
        f"OpenSSL QUIC listeners holding connections ticked {empty_ticks} times without reading a datagram in "
        f"{len(idle)} reports while their clients were silent; expected at most {allowed}. The busiest report, from fd {worst[0]} "
        f"with {worst[3]} connections: {worst[1]} ticks, {worst[2]} reading no datagram"
    )

    busiest = max(idle, key=lambda report: report[4])
    assert busiest[4] <= FULL_CHECKS_ALLOWED_PER_REPORT, (
        f"an OpenSSL QUIC listener on fd {busiest[0]} checked every one of its {busiest[3]} connections {busiest[4]} times "
        f"in one report while its clients were silent; expected at most {FULL_CHECKS_ALLOWED_PER_REPORT}"
    )
    # Nothing arrives while the clients are silent, so no pass reaches the datagram cap, and no OpenSSL call should fail.
    counted = {
        "passes stopped at the datagram cap": sum(report[5] for report in idle),
        "failed event timeout reads": sum(report[6] for report in idle),
        "failed socket polls": sum(report[7] for report in idle),
        "failed connection polls": sum(report[8] for report in idle),
    }
    assert not any(counted.values()), f"in {len(idle)} reports while the clients were silent, the listeners counted {counted}"

    # The clients have closed their connections. Wait until each listener that held one reports holding none.
    held = {report[0] for report in idle}
    deadline = time.monotonic() + CLOSED_CONNECTIONS_RELEASED_WITHIN_SECONDS
    while True:
        latest: dict[int, int] = {}
        for stamp, fd, _, _, _, connections, *_ in LISTENER_TICKS_RE.findall(run.traffic_out_path.read_text(errors="replace")):
            if int(fd) in held and log_time(stamp, run.client_end) > run.client_end:
                latest[int(fd)] = int(connections)
        holding = {fd: latest.get(fd, "no report") for fd in held if latest.get(fd) != 0}
        if not holding:
            break
        assert time.monotonic() < deadline, (
            f"{CLOSED_CONNECTIONS_RELEASED_WITHIN_SECONDS} seconds after the clients closed their connections, "
            f"OpenSSL QUIC listeners still count connections, by fd: {holding}"
        )
        time.sleep(0.2)
