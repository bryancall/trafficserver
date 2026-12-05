#  Licensed to the Apache Software Foundation (ASF) under one
#  or more contributor license agreements.  See the NOTICE file
#  distributed with this work for additional information
#  regarding copyright ownership.  The ASF licenses this file
#  to you under the Apache License, Version 2.0 (the
#  "License"); you may not use this file except in compliance
#  with the License.  You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
"""An HTTP/2 origin session must stop taking new streams once it answers far slower than its own normal."""

import http.client
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from tools.uranium.services import ATS, ATSFactory, ServiceFactory, ProcessService
from .origin_test_helpers import configure_h2_origin, finish_origin

METRIC = "proxy.process.http2.slow_sessions_retired_out"
# Http2OriginLatency::WARMUP_SAMPLES: responses the model needs before it judges a session.
WARMUP = 20


def get(port: int, path: str) -> int:
    """Send one HTTP/1.1 request through ATS and return the response status."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request("GET", path, headers={"Host": "origin.example.com"})
        response = connection.getresponse()
        response.read()
        return response.status
    finally:
        connection.close()


def retired(ats: ATS) -> int:
    """Read how many origin sessions ATS has retired as slow."""
    result = ats.traffic_ctl("metric", "get", METRIC)
    assert result.returncode == 0, result.output
    match = re.search(rf"^{re.escape(METRIC)} (\d+)$", result.stdout, re.MULTILINE)
    assert match, result.stdout
    return int(match.group(1))


def start_origin(
    ats_factory: ATSFactory,
    services: ServiceFactory,
    *origin_args: str,
    spreads: float = 3.0,
    remap_spreads: float | None = None,
    poll_spreads: float | None = None,
    floor_ms: int = 200,
) -> tuple[ATS, ProcessService, Path]:
    """Start ATS, judging origin sessions by their response times, in front of the test origin.

    :param spreads: The global proxy.config.http2.slow_session_spreads_out.
    :param remap_spreads: If set, the remap rule overrides it with this value through conf_remap.
    :param poll_spreads: If set, a second rule maps /poll/ to the origin's slow /late-poll/ paths,
        on the same sessions as the first, and sets this value through conf_remap.
    :param floor_ms: proxy.config.http2.slow_session_floor_out.
    """
    port = services.allocate_port()
    remap_options = ""
    if remap_spreads is not None:
        remap_options = f"@plugin=conf_remap.so @pparam=proxy.config.http2.slow_session_spreads_out={remap_spreads}"
    remap_lines: tuple[str, ...] = ()
    if poll_spreads is not None:
        remap_lines = (
            f"map /poll/ https://127.0.0.1:{port}/late-poll/ "
            f"@plugin=conf_remap.so @pparam=proxy.config.http2.slow_session_spreads_out={poll_spreads}",
        )
    ats = configure_h2_origin(
        ats_factory,
        port,
        disable_log_checks=True,
        remap_options=remap_options,
        remap_lines=remap_lines,
        **{
            "proxy.config.http2.slow_session_spreads_out": spreads,
            "proxy.config.http2.slow_session_floor_out": floor_ms,
            "proxy.config.http2.slow_session_samples_out": 3,
            # Long enough that a stream timing out (the older retirement) never decides a test.
            "proxy.config.http.transaction_no_activity_timeout_out": 8,
            "proxy.config.http.connect_attempts_max_retries": 0,
        },
    )
    stop = ats.run_directory / "stop-origin"
    ssl = Path(__file__).parents[2] / "tools/ssl"
    origin = services.process(
        "origin",
        [
            sys.executable,
            Path(__file__).with_name("stalled_stream_origin.py"),
            str(port),
            ssl / "server.pem",
            ssl / "server.key",
            stop,
            *origin_args,
        ],
        ready_port=port,
    )
    if (remap_spreads is not None or poll_spreads is not None) and not ats.plugin_exists("conf_remap.so"):
        pytest.skip("conf_remap.so is required")
    origin.start()
    ats.start()
    return ats, origin, stop


def warm_up(ats: ATS, origin: ProcessService, conn: int = 1) -> None:
    """Teach the first session its normal with fast responses, all on the first connection."""
    for i in range(WARMUP):
        assert get(ats.http_port, f"/ok-warm-{i}") == 200
    output = origin.wait_for_output(rf"^conn {conn} request stream=\d+ path=/ok-warm-{WARMUP - 1}$")
    assert not re.search(r"^conn 2 ", output, re.MULTILINE), output
    assert retired(ats) == 0


def debug_log(ats: ATS) -> str:
    """Return what ATS has logged so far, debug lines included, wherever they went."""
    return "".join(log.read_text(errors="replace") for log in (ats.traffic_out, ats.diags_log) if log.exists())


def finish(services: ServiceFactory, ats: ATS, origin: ProcessService, stop: Path) -> None:
    """Stop the origin and ATS, and check neither reported a failure."""
    finish_origin(services, origin, stop)
    ats.stop()
    assert "Traceback" not in origin.output, origin.output
    diags = ats.diags_log.read_text(errors="replace")
    assert not re.search("FATAL:|Unrecognized configuration value", diags), diags


def test_h2_origin_session_retired_after_slow_responses(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Retire an origin session whose responses turn far slower than the session's normal.

    After a fast warm-up, three responses that each take 1.5 s on the first connection retire it,
    and the next request opens a second connection.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--late-delay", "1.5")
    warm_up(ats, origin)

    with ThreadPoolExecutor(max_workers=3) as pool:
        late = [pool.submit(get, ats.http_port, f"/late-{i}") for i in range(3)]
        assert [future.result() for future in late] == [200, 200, 200]
    output = origin.wait_for_output(r"^conn 1 answered stream=\d+ path=/late-\d$", count=3)
    assert len(re.findall(r"^conn 1 request stream=\d+ path=/late-\d$", output, re.MULTILINE)) == 3, output
    assert retired(ats) == 1

    assert get(ats.http_port, "/ok-after") == 200
    output = origin.wait_for_output(r"^conn \d+ request stream=\d+ path=/ok-after$")
    assert re.search(r"^conn 2 request stream=\d+ path=/ok-after$", output, re.MULTILINE), output
    # The retired session had no streams left, so it closes without a GOAWAY.
    output = origin.wait_for_output(r"^conn 1 (goaway|eof)")
    assert re.search(r"^conn 1 eof", output, re.MULTILINE), output

    finish(services, ats, origin, stop)


def test_h2_origin_session_retired_with_streams_waiting(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Retire an origin session when several of its streams have waited far past the session's normal.

    Three streams the origin never answers are enough, before any of them times out: the next
    request still goes out on the session and is answered there, and the one after it opens a
    second connection.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services)
    warm_up(ats, origin)

    with ThreadPoolExecutor(max_workers=3) as pool:
        stalled = [pool.submit(get, ats.http_port, f"/stall-{i}") for i in range(3)]
        for i in range(3):
            origin.wait_for_output(rf"^conn 1 request stream=\d+ path=/stall-{i}$")
        # Past the 200 ms floor, and far past the warm-up's few milliseconds.
        time.sleep(0.5)
        assert retired(ats) == 0

        assert get(ats.http_port, "/ok-trigger") == 200
        output = origin.wait_for_output(r"^conn \d+ request stream=\d+ path=/ok-trigger$")
        assert re.search(r"^conn 1 request stream=\d+ path=/ok-trigger$", output, re.MULTILINE), output
        assert retired(ats) == 1

        assert get(ats.http_port, "/ok-after") == 200
        output = origin.wait_for_output(r"^conn \d+ request stream=\d+ path=/ok-after$")
        assert re.search(r"^conn 2 request stream=\d+ path=/ok-after$", output, re.MULTILINE), output

        # The stalled streams still time out the usual way.
        assert [future.result() for future in stalled] == [504, 504, 504]
    assert retired(ats) == 1

    finish(services, ats, origin, stop)


def test_h2_origin_session_kept_when_origin_is_slow_everywhere(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Keep using an origin session when the origin is slow on every connection.

    An origin that always takes 300 ms is slow by the floor's measure, but that is its normal, so
    the session is never retired and every request shares the first connection.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--all-late", "--late-delay", "0.3")

    # One request first, so the concurrent ones find a pooled session instead of each opening one.
    assert get(ats.http_port, "/ok-first") == 200
    with ThreadPoolExecutor(max_workers=4) as pool:
        statuses = list(pool.map(lambda i: get(ats.http_port, f"/ok-{i}"), range(WARMUP + 20)))
    assert statuses == [200] * (WARMUP + 20)
    assert retired(ats) == 0

    finish(services, ats, origin, stop)
    assert not re.search(r"^conn 2 ", origin.output, re.MULTILINE), origin.output


def test_h2_origin_session_kept_after_one_slow_response(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Keep an origin session when a fast response follows its one slow response.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--late-delay", "1.5")
    warm_up(ats, origin)

    assert get(ats.http_port, "/late-0") == 200
    assert get(ats.http_port, "/ok-0") == 200
    assert get(ats.http_port, "/ok-1") == 200
    assert retired(ats) == 0

    assert get(ats.http_port, "/ok-after") == 200
    output = origin.wait_for_output(r"^conn \d+ request stream=\d+ path=/ok-after$")
    assert re.search(r"^conn 1 request stream=\d+ path=/ok-after$", output, re.MULTILINE), output
    assert retired(ats) == 0

    finish(services, ats, origin, stop)


def test_h2_origin_session_kept_when_check_is_off(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Keep an origin session with slow responses when the check is off, as it is by default.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--late-delay", "1.5", spreads=0)
    warm_up(ats, origin)

    with ThreadPoolExecutor(max_workers=3) as pool:
        late = [pool.submit(get, ats.http_port, f"/late-{i}") for i in range(3)]
        assert [future.result() for future in late] == [200, 200, 200]
    assert get(ats.http_port, "/ok-after") == 200
    output = origin.wait_for_output(r"^conn \d+ request stream=\d+ path=/ok-after$")
    assert re.search(r"^conn 1 request stream=\d+ path=/ok-after$", output, re.MULTILINE), output
    assert retired(ats) == 0

    finish(services, ats, origin, stop)


def late_then_after(ats: ATS, origin: ProcessService) -> str:
    """Send three slow requests and then a fast one, and return the origin's output."""
    with ThreadPoolExecutor(max_workers=3) as pool:
        late = [pool.submit(get, ats.http_port, f"/late-{i}") for i in range(3)]
        assert [future.result() for future in late] == [200, 200, 200]
    origin.wait_for_output(r"^conn 1 answered stream=\d+ path=/late-\d$", count=3)
    assert get(ats.http_port, "/ok-after") == 200
    return origin.wait_for_output(r"^conn \d+ request stream=\d+ path=/ok-after$")


def test_h2_origin_session_kept_when_remap_turns_check_off(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Keep an origin session with slow responses when its remap rule turns the check off.

    The check is on globally, and conf_remap sets proxy.config.http2.slow_session_spreads_out to 0
    for the one rule, as for an origin that holds requests open on purpose.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--late-delay", "1.5", remap_spreads=0)
    warm_up(ats, origin)

    output = late_then_after(ats, origin)
    assert re.search(r"^conn 1 request stream=\d+ path=/ok-after$", output, re.MULTILINE), output
    assert retired(ats) == 0

    finish(services, ats, origin, stop)


def test_h2_origin_session_retired_when_remap_turns_check_on(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Retire an origin session when the check is off globally but its remap rule turns it on.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--late-delay", "1.5", spreads=0, remap_spreads=3)
    warm_up(ats, origin)

    output = late_then_after(ats, origin)
    assert re.search(r"^conn 2 request stream=\d+ path=/ok-after$", output, re.MULTILINE), output
    assert retired(ats) == 1

    finish(services, ats, origin, stop)


def test_h2_origin_session_kept_when_fast_responses_come_while_streams_wait(
    ats_factory: ATSFactory, services: ServiceFactory
) -> None:
    """Keep an origin session whose streams wait long while it keeps answering other requests fast.

    That is an origin holding some requests open on purpose, such as long polls, not a sick
    connection, which answers nothing quickly. Three streams the origin never answers have waited
    past the limit, but a fast response came after they were sent, so the session takes more
    streams. The 2 s floor leaves time to send the fast request before they pass the limit.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, floor_ms=2000)
    warm_up(ats, origin)

    with ThreadPoolExecutor(max_workers=3) as pool:
        stalled = [pool.submit(get, ats.http_port, f"/stall-{i}") for i in range(3)]
        for i in range(3):
            origin.wait_for_output(rf"^conn 1 request stream=\d+ path=/stall-{i}$")
        assert get(ats.http_port, "/ok-0") == 200
        time.sleep(2.5)

        assert get(ats.http_port, "/ok-trigger") == 200
        assert get(ats.http_port, "/ok-after") == 200
        output = origin.wait_for_output(r"^conn \d+ request stream=\d+ path=/ok-after$")
        assert re.search(r"^conn 1 request stream=\d+ path=/ok-trigger$", output, re.MULTILINE), output
        assert re.search(r"^conn 1 request stream=\d+ path=/ok-after$", output, re.MULTILINE), output
        assert retired(ats) == 0

        assert [future.result() for future in stalled] == [504, 504, 504]
    assert retired(ats) == 0

    finish(services, ats, origin, stop)


def test_h2_origin_session_kept_when_a_fast_response_comes_among_slow_ones(
    ats_factory: ATSFactory, services: ServiceFactory
) -> None:
    """Keep an origin session whose last responses were slow if a fast one came while they waited.

    Three 3 s responses are over the 2 s limit, but a request sent after them was answered fast
    before they were, so the session was not sick while they waited. The debug log shows the
    check saw them over the limit, so the test is not passing on a wide limit.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--late-delay", "3.0", floor_ms=2000)
    warm_up(ats, origin)

    with ThreadPoolExecutor(max_workers=3) as pool:
        late = [pool.submit(get, ats.http_port, f"/late-{i}") for i in range(3)]
        for i in range(3):
            origin.wait_for_output(rf"^conn 1 request stream=\d+ path=/late-{i}$")
        assert get(ats.http_port, "/ok-mid") == 200
        assert [future.result() for future in late] == [200, 200, 200]
    origin.wait_for_output(r"^conn 1 answered stream=\d+ path=/late-\d$", count=3)
    assert retired(ats) == 0

    assert get(ats.http_port, "/ok-after") == 200
    output = origin.wait_for_output(r"^conn \d+ request stream=\d+ path=/ok-after$")
    assert re.search(r"^conn 1 request stream=\d+ path=/ok-after$", output, re.MULTILINE), output
    assert retired(ats) == 0
    assert "but a faster one came meanwhile" in debug_log(ats)

    finish(services, ats, origin, stop)


def test_h2_origin_session_kept_when_long_polls_went_out_during_warm_up(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Keep an origin session whose long polls went out before it had learned its normal.

    Three streams the origin never answers go out first, and the session then answers 20 requests
    fast while they wait. Those 20 are its warm-up, and they show the session can answer, so the
    waiting streams do not count against it once it judges.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services)

    # One request first, so the stalled streams share the pooled session instead of each opening one.
    assert get(ats.http_port, "/ok-first") == 200
    with ThreadPoolExecutor(max_workers=3) as pool:
        stalled = [pool.submit(get, ats.http_port, f"/stall-{i}") for i in range(3)]
        for i in range(3):
            origin.wait_for_output(rf"^conn 1 request stream=\d+ path=/stall-{i}$")
        # With /ok-first, exactly the warm-up: the next request is the first the session judges.
        for i in range(WARMUP - 1):
            assert get(ats.http_port, f"/ok-warm-{i}") == 200
        # Past the 200 ms floor.
        time.sleep(0.5)

        assert get(ats.http_port, "/ok-trigger") == 200
        assert get(ats.http_port, "/ok-after") == 200
        output = origin.wait_for_output(r"^conn \d+ request stream=\d+ path=/ok-after$")
        assert not re.search(r"^conn 2 ", output, re.MULTILINE), output
        assert retired(ats) == 0

        assert [future.result() for future in stalled] == [504, 504, 504]
    assert retired(ats) == 0

    finish(services, ats, origin, stop)


def test_h2_origin_session_kept_when_another_rule_turns_check_off(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Keep an origin session whose slow requests come through a rule that turns the check off.

    The check is on globally. The catch-all rule opens the session and warms it up, then a /poll/
    rule that sets proxy.config.http2.slow_session_spreads_out to 0 sends three slow requests on
    the same session. Each request is judged by its own rule, whichever rule opened the session,
    so they are left out and the session is kept.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--late-delay", "1.5", poll_spreads=0)
    warm_up(ats, origin)

    with ThreadPoolExecutor(max_workers=3) as pool:
        late = [pool.submit(get, ats.http_port, f"/poll/{i}") for i in range(3)]
        assert [future.result() for future in late] == [200, 200, 200]
    output = origin.wait_for_output(r"^conn 1 answered stream=\d+ path=/late-poll/\d$", count=3)
    assert len(re.findall(r"^conn 1 request stream=\d+ path=/late-poll/\d$", output, re.MULTILINE)) == 3, output
    assert get(ats.http_port, "/ok-after") == 200
    output = origin.wait_for_output(r"^conn \d+ request stream=\d+ path=/ok-after$")
    assert re.search(r"^conn 1 request stream=\d+ path=/ok-after$", output, re.MULTILINE), output
    assert retired(ats) == 0

    finish(services, ats, origin, stop)


def test_h2_origin_session_kept_when_check_is_turned_off_on_reload(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Stop the check on a session already open when the global value is set to 0 and reloaded.

    The session is warmed up with the check on, then the value is set to 0. The three slow
    requests that follow go out after the change, so they are left out and the session is kept.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--late-delay", "1.5")
    warm_up(ats, origin)

    record = "proxy.config.http2.slow_session_spreads_out"
    for arguments in (("config", "set", record, "0"), ("config", "reload")):
        result = ats.traffic_ctl(*arguments)
        assert result.returncode == 0, result.output
    # HttpConfig applies a change one second after it, on a scheduled event, and logs nothing when
    # it does. A late one fails the test, with the session retired, rather than passing it.
    time.sleep(5)

    output = late_then_after(ats, origin)
    assert re.search(r"^conn 1 request stream=\d+ path=/ok-after$", output, re.MULTILINE), output
    assert retired(ats) == 0

    finish(services, ats, origin, stop)


def test_h2_origin_session_retired_when_held_responses_come_among_slow_ones(
    ats_factory: ATSFactory, services: ServiceFactory
) -> None:
    """Retire an origin session that turned slow, even while responses held from before keep coming.

    Three requests go out and are held, then the session answers one fast and turns slow: three
    requests sent one after another after it each take a second. Two of the held responses land
    between the slow ones, and the third after the session is retired. They were sent before the fast response, so they do not count, but they must not
    keep the slow ones from counting either. Only one slow request is out at a time, so the
    waiting-streams rule cannot retire the session instead, and the 700 ms floor leaves time to
    send the fast request before the held ones pass the limit.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, floor_ms=700)
    warm_up(ats, origin)

    with ThreadPoolExecutor(max_workers=3) as pool:
        held = [pool.submit(get, ats.http_port, f"/after-{ms}-held") for ms in (1500, 2500, 3500)]
        for ms in (1500, 2500, 3500):
            origin.wait_for_output(rf"^conn 1 request stream=\d+ path=/after-{ms}-held$")
        assert get(ats.http_port, "/ok-mid") == 200
        for i in range(2):
            assert get(ats.http_port, f"/after-1000-slow-{i}") == 200
        assert retired(ats) == 0
        assert get(ats.http_port, "/after-1000-slow-2") == 200
        assert retired(ats) == 1
        assert [future.result() for future in held] == [200] * 3
    output = origin.wait_for_output(r"^conn 1 answered stream=\d+ path=/after-\d+-held$", count=3)
    assert len(re.findall(r"^conn 1 request stream=\d+ path=/after-1000-slow-\d$", output, re.MULTILINE)) == 3, output
    log = debug_log(ats)
    assert "3 of 3 responses sent since the last fast one took over their limits" in log
    assert "but a faster one came meanwhile" in log

    assert get(ats.http_port, "/ok-after") == 200
    output = origin.wait_for_output(r"^conn \d+ request stream=\d+ path=/ok-after$")
    assert re.search(r"^conn 2 request stream=\d+ path=/ok-after$", output, re.MULTILINE), output

    finish(services, ats, origin, stop)


def test_h2_origin_session_kept_when_a_looser_rule_answers_within_its_limit(
    ats_factory: ATSFactory, services: ServiceFactory
) -> None:
    """Keep an origin session whose slow responses were within the limit of the rule they came through.

    A /poll/ rule allows 50 spreads, so its two 1.5 s responses are within its limit. One 1.5 s
    response through the catch-all rule, which allows 3, is over its own limit, but it is one, and
    the poll responses must not count toward it.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--late-delay", "1.5", poll_spreads=50)
    warm_up(ats, origin)

    with ThreadPoolExecutor(max_workers=2) as pool:
        polls = [pool.submit(get, ats.http_port, f"/poll/{i}") for i in range(2)]
        assert [future.result() for future in polls] == [200, 200]
    origin.wait_for_output(r"^conn 1 answered stream=\d+ path=/late-poll/\d$", count=2)
    assert get(ats.http_port, "/late-0") == 200
    assert retired(ats) == 0

    assert get(ats.http_port, "/ok-after") == 200
    output = origin.wait_for_output(r"^conn \d+ request stream=\d+ path=/ok-after$")
    assert re.search(r"^conn 1 request stream=\d+ path=/ok-after$", output, re.MULTILINE), output
    assert retired(ats) == 0

    finish(services, ats, origin, stop)


def test_h2_origin_session_retired_when_a_looser_rule_answers_among_slow_ones(
    ats_factory: ATSFactory, services: ServiceFactory
) -> None:
    """Retire an origin session that turned slow, even while a looser rule's slow responses keep coming.

    Three catch-all requests, sent one after another, each take a second, over the catch-all rule's
    limit. Between them come /poll/ responses that take 1.5 s, within the 50 spreads the /poll/
    rule allows but far over the session's normal. They do not show the session can still answer,
    so they must not start the count again.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--late-delay", "1.5", poll_spreads=50)
    warm_up(ats, origin)

    with ThreadPoolExecutor(max_workers=2) as pool:
        polls = []
        for i in range(3):
            if i < 2:
                polls.append(pool.submit(get, ats.http_port, f"/poll/{i}"))
                origin.wait_for_output(rf"^conn 1 request stream=\d+ path=/late-poll/{i}$")
            assert get(ats.http_port, f"/after-1000-slow-{i}") == 200
        assert retired(ats) == 1
        assert [future.result() for future in polls] == [200, 200]
    output = origin.wait_for_output(r"^conn 1 answered stream=\d+ path=/late-poll/\d$", count=2)
    assert len(re.findall(r"^conn 1 request stream=\d+ path=/after-1000-slow-\d$", output, re.MULTILINE)) == 3, output
    assert "3 of 3 responses sent since the last fast one took over their limits" in debug_log(ats)

    finish(services, ats, origin, stop)


def test_h2_origin_session_retired_with_streams_waiting_when_a_slow_response_comes(
    ats_factory: ATSFactory, services: ServiceFactory
) -> None:
    """Retire an origin session when a slow response comes while several of its streams wait.

    Three streams the origin never answers and one it answers after a second go out together. When
    that answer comes, the three have waited past the limit, so the session is retired then, with no
    new request needed to look at them. The 700 ms floor keeps the request that goes out last from
    finding them past the limit itself.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, floor_ms=700)
    warm_up(ats, origin)

    with ThreadPoolExecutor(max_workers=4) as pool:
        stalled = [pool.submit(get, ats.http_port, f"/stall-{i}") for i in range(3)]
        for i in range(3):
            origin.wait_for_output(rf"^conn 1 request stream=\d+ path=/stall-{i}$")
        slow = pool.submit(get, ats.http_port, "/after-1000-slow")
        origin.wait_for_output(r"^conn 1 request stream=\d+ path=/after-1000-slow$")
        assert retired(ats) == 0
        assert slow.result() == 200
        assert retired(ats) == 1
        assert "streams have waited over their limits" in debug_log(ats)

        assert [future.result() for future in stalled] == [504, 504, 504]
    assert retired(ats) == 1

    finish(services, ats, origin, stop)


def test_h2_origin_session_retired_with_streams_waiting_when_a_looser_rule_answers(
    ats_factory: ATSFactory, services: ServiceFactory
) -> None:
    """Retire an origin session when a looser rule's slow response comes while several streams wait.

    Three catch-all streams the origin never answers and one /poll/ stream it answers after a
    second go out together. That answer is within the 50 spreads the /poll/ rule allows, so it is
    not counted, but when it comes the three catch-all streams have waited past their limit, so the
    session is retired then, with no new request needed to look at them.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--late-delay", "1.0", poll_spreads=50, floor_ms=700)
    warm_up(ats, origin)

    with ThreadPoolExecutor(max_workers=4) as pool:
        stalled = [pool.submit(get, ats.http_port, f"/stall-{i}") for i in range(3)]
        for i in range(3):
            origin.wait_for_output(rf"^conn 1 request stream=\d+ path=/stall-{i}$")
        poll = pool.submit(get, ats.http_port, "/poll/0")
        origin.wait_for_output(r"^conn 1 request stream=\d+ path=/late-poll/0$")
        assert retired(ats) == 0
        assert poll.result() == 200
        assert retired(ats) == 1
        assert "streams have waited over their limits" in debug_log(ats)

        assert [future.result() for future in stalled] == [504, 504, 504]
    assert retired(ats) == 1

    finish(services, ats, origin, stop)


@pytest.mark.parametrize("poll_spreads, retires", [(0, 0), (3, 1)], ids=["check-off", "check-on"])
def test_h2_origin_session_streams_waiting_through_another_rule(
    ats_factory: ATSFactory, services: ServiceFactory, poll_spreads: float, retires: int
) -> None:
    """Count streams waiting through another rule only when that rule leaves the check on.

    Four /poll/ requests wait past the limit, and a request through the catch-all rule then looks
    at them. Through a rule that sets proxy.config.http2.slow_session_spreads_out to 0 they are
    left out of the check, so the session is kept; through one that sets 3 they count, so it is
    retired, which shows the check did look at them.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Runs the origin.
    :param poll_spreads: The /poll/ rule's value.
    :param retires: How many sessions the check should retire.
    """
    ats, origin, stop = start_origin(ats_factory, services, "--late-delay", "2.0", poll_spreads=poll_spreads)
    warm_up(ats, origin)

    with ThreadPoolExecutor(max_workers=4) as pool:
        polls = [pool.submit(get, ats.http_port, f"/poll/{i}") for i in range(4)]
        for i in range(4):
            origin.wait_for_output(rf"^conn 1 request stream=\d+ path=/late-poll/{i}$")
        # Past the 200 ms floor, and far past the warm-up's few milliseconds.
        time.sleep(0.5)
        assert get(ats.http_port, "/ok-trigger") == 200
        assert retired(ats) == retires
        assert [future.result() for future in polls] == [200] * 4
    assert retired(ats) == retires

    finish(services, ats, origin, stop)
