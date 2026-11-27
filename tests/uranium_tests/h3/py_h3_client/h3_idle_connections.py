#!/usr/bin/env python3
#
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
"""Hold HTTP/3 connections open and quiet, then check that each still answers at once.

Each connection first completes a GET, so that every long-lived stream is set up, then
leaves a request in the state --hold names:

- partial-post: a POST with only part of its body sent, which it finishes after the idle period.
- finished-post: a POST it finishes before the idle period, so that no request is open.
- stopped-get: a large GET whose response it stops with STOP_SENDING partway through, while
  flow control still holds most of the response in ATS.
- delayed-get: a GET whose origin answers only after the idle period, so that ATS has read
  the request's FIN and has nothing to send yet.

All connections then stay silent for the idle period. Afterwards each one sends another GET,
and the slowest answer of each kind is reported.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import time

from h3_client import REUSED_HEADER_VALUE, H3ClientProtocol, RequestCase, ResponseState, connect_h3, generated_body, verify_response

GET_CASE = RequestCase("py-get-small", b"GET", "/py-get-small", response_size=100)
POST_CASE = RequestCase("py-post-small", b"POST", "/py-post-small", request_size=100, response_size=100)
STOPPED_CASE = RequestCase("py-get-large", b"GET", "/py-get-large", response_size=300000)
DELAYED_CASE = RequestCase("py-get-delayed", b"GET", "/py-get-delayed", response_size=100)
# A stream window this small keeps most of the large response queued in ATS when it is stopped.
STOPPED_STREAM_WINDOW = 65536
STOPPED_AFTER_BYTES = 16384
HOLDS = ("partial-post", "finished-post", "stopped-get", "delayed-get")
# Part of the POST body goes before the idle period and the rest after it, so that a request
# stream ATS is reading from is open the whole time.
POST_BODY_SENT_BEFORE_IDLE = 40
ANSWER_TIMEOUT = 30


def request_headers(authority: str, request_case: RequestCase) -> list[tuple[bytes, bytes]]:
    """Return a copy of the headers h3_client sends, which the replay matches requests by."""
    return [
        (b":method", request_case.method),
        (b":scheme", b"https"),
        (b":authority", authority.encode()),
        (b":path", request_case.path.encode()),
        (b"user-agent", b"ats-h3-aioquic-uranium"),
        (b"x-h3-python-client", b"aioquic"),
        (b"x-h3-reused-header", REUSED_HEADER_VALUE),
        (b"x-h3-test-case", request_case.name.encode()),
        (b"uuid", request_case.name.encode()),
        (b"content-type", b"application/octet-stream"),
        (b"content-length", str(request_case.request_size).encode()),
    ]


def start_partial_post(client: H3ClientProtocol, authority: str) -> tuple[int, asyncio.Future[ResponseState]]:
    """Send the POST headers and the first part of its body, leaving the request stream open."""
    stream_id = client._quic.get_next_available_stream_id()
    waiter: asyncio.Future[ResponseState] = asyncio.get_running_loop().create_future()
    client._waiters[stream_id] = waiter
    body = generated_body(POST_CASE.request_size)
    client._http.send_headers(stream_id, request_headers(authority, POST_CASE), end_stream=False)
    client._http.send_data(stream_id, body[:POST_BODY_SENT_BEFORE_IDLE], end_stream=False)
    client.transmit()
    return stream_id, waiter


async def finish_post(client: H3ClientProtocol, stream_id: int, waiter: asyncio.Future[ResponseState]) -> float:
    """Send the rest of the POST body and return how long the response took."""
    body = generated_body(POST_CASE.request_size)
    started = time.monotonic()
    client._http.send_data(stream_id, body[POST_BODY_SENT_BEFORE_IDLE:], end_stream=True)
    client.transmit()
    verify_response(POST_CASE, await asyncio.wait_for(waiter, timeout=ANSWER_TIMEOUT))
    return time.monotonic() - started


async def timed_get(client: H3ClientProtocol, authority: str) -> float:
    """Send a GET and return how long the response took."""
    started = time.monotonic()
    verify_response(GET_CASE, await client.request(authority, GET_CASE))
    return time.monotonic() - started


async def async_main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--addr", required=True, help="ATS HTTP/3 address in host:port form")
    parser.add_argument("--authority", required=True, help="HTTP/3 request authority")
    parser.add_argument("--server-name", required=True, help="TLS SNI server name")
    parser.add_argument("--connections", type=int, required=True, help="Number of connections to hold idle")
    parser.add_argument("--idle-seconds", type=float, required=True, help="How long every connection stays silent")
    parser.add_argument("--hold", choices=HOLDS, default="partial-post", help="What each connection leaves open while idle")
    args = parser.parse_args()

    host, port_text = args.addr.rsplit(":", 1)
    port = int(port_text)

    window = STOPPED_STREAM_WINDOW if args.hold == "stopped-get" else None
    contexts = [await connect_h3(host, port, args.server_name, max_stream_data=window) for _ in range(args.connections)]
    clients = [await context.__aenter__() for context in contexts]
    try:
        for client in clients:
            await timed_get(client, args.authority)
        posts = []
        delayed = []
        if args.hold in ("partial-post", "finished-post"):
            posts = [start_partial_post(client, args.authority) for client in clients]
        if args.hold == "finished-post":
            post_seconds = [await finish_post(client, stream_id, waiter) for client, (stream_id, waiter) in zip(clients, posts)]
            print(f"slowest POST finished before idle: {max(post_seconds) * 1000:.0f} ms")
        if args.hold == "stopped-get":
            for client in clients:
                stream_id, response = await client.start_request(args.authority, STOPPED_CASE)
                await client.wait_for_body_bytes(stream_id, STOPPED_AFTER_BYTES)
                client.stop_sending(stream_id)
                with contextlib.suppress(asyncio.CancelledError):
                    await response
            print(f"stopped {STOPPED_CASE.name} on {len(clients)} connections")
        if args.hold == "delayed-get":
            delayed = [(await client.start_request(args.authority, DELAYED_CASE))[1] for client in clients]
        delayed_sent = time.monotonic()

        # time.time() so that the test can compare these with the timestamps in traffic.out.
        print(f"idle start {time.time():.3f}", flush=True)
        await asyncio.sleep(args.idle_seconds)
        print(f"idle end {time.time():.3f}", flush=True)

        if args.hold == "partial-post":
            post_seconds = [await finish_post(client, stream_id, waiter) for client, (stream_id, waiter) in zip(clients, posts)]
            print(f"slowest POST finished after idle: {max(post_seconds) * 1000:.0f} ms")
        if delayed:
            for response in delayed:
                verify_response(DELAYED_CASE, await asyncio.wait_for(response, timeout=ANSWER_TIMEOUT))
            print(f"delayed GETs answered {(time.monotonic() - delayed_sent) * 1000:.0f} ms after they were sent")
        get_seconds = [await timed_get(client, args.authority) for client in clients]
    finally:
        for context in reversed(contexts):
            await context.__aexit__(None, None, None)

    print(f"slowest GET after idle: {max(get_seconds) * 1000:.0f} ms")
    print(f"completed the idle checks on {args.connections} HTTP/3 connections")


def main() -> None:
    asyncio.run(async_main())


if __name__ == "__main__":
    main()
