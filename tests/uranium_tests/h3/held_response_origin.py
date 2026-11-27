#!/usr/bin/env python3
"""An origin that holds its responses, so an HTTP/3 client can leave while Traffic Server still waits on them."""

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

import argparse
import socket
import sys
import threading
import time

RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int, help="The port to listen on.")
    parser.add_argument("--delay", type=float, default=3.0, help="Seconds to hold a /held response after its request arrives.")
    parser.add_argument("--no-response", action="store_true", help="Close a held request without answering it.")
    parser.add_argument(
        "--partial-body",
        action="store_true",
        help="Answer a held request at once with the header and part of a cacheable body, then hold the rest of the body.",
    )
    return parser.parse_args()


def read_head(connection: socket.socket) -> tuple[bytes, bytes] | None:
    """Read the request headers.

    :param connection: The accepted connection to read from.
    :returns: The header block and any body bytes read with it, or None if the peer closed first.
    """
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = connection.recv(4096)
        if not chunk:
            return None
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest


def content_length(head: bytes) -> int:
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            return int(value.strip())
    return 0


def proxy_closed(connection: socket.socket) -> bool:
    """Return whether the proxy has closed its side of the connection.

    A send to a socket whose peer has closed still succeeds, so a held response is only known to reach a waiting proxy
    if the connection is still open when it is sent.

    :param connection: The accepted connection, whose request has been read in full.
    """
    try:
        return connection.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
    except BlockingIOError:
        return False
    except OSError:
        return True


def serve(connection: socket.socket, delay: float, no_response: bool, partial_body: bool) -> None:
    """Read one request, hold the response if the path asks for it, then answer.

    :param connection: The accepted connection.
    :param delay: Seconds to hold a /held response.
    :param no_response: Close a held request without answering it.
    """
    with connection:
        request = read_head(connection)
        if request is None:
            # Readiness probes connect and close without a request.
            return
        head, body = request
        path = head.split(b"\r\n")[0].split(b" ")[1].decode(errors="replace")
        remaining = content_length(head) - len(body)
        while remaining > 0:
            chunk = connection.recv(min(remaining, 16384))
            if not chunk:
                print(f"{path}: proxy closed during the body", flush=True)
                return
            remaining -= len(chunk)
        print(f"{path}: request complete", flush=True)
        if path.startswith("/held") and partial_body:
            body = b"x" * (1 << 20)
            try:
                connection.sendall(
                    b"HTTP/1.1 200 OK\r\nCache-Control: max-age=300\r\nContent-Length: %d\r\n\r\n" % len(body) + body[:65536]
                )
                print(f"{path}: sent part of the body", flush=True)
                time.sleep(delay)
                if proxy_closed(connection):
                    print(f"{path}: proxy closed during the response body", flush=True)
                    return
                connection.sendall(body[65536:])
                print(f"{path}: responded", flush=True)
            except OSError:
                print(f"{path}: proxy closed during the response body", flush=True)
            return
        if path.startswith("/held"):
            time.sleep(delay)
            if no_response:
                print(f"{path}: closed without a response", flush=True)
                return
        if proxy_closed(connection):
            print(f"{path}: proxy closed before the response", flush=True)
            return
        try:
            connection.sendall(RESPONSE)
            print(f"{path}: responded", flush=True)
        except OSError:
            print(f"{path}: proxy closed before the response", flush=True)


def main() -> int:
    args = parse_args()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", args.port))
        listener.listen(64)
        print(f"Listening on port {args.port}", flush=True)
        while True:
            connection, _ = listener.accept()
            threading.Thread(target=serve, args=(connection, args.delay, args.no_response, args.partial_body), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
