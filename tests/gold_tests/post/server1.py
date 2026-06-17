#!/usr/bin/env python3
'''An origin server that replies before reading the POST body.'''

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

import socket
import sys
import threading
import time

RESPONSE = b'HTTP/1.1 420 Be Calm\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'


def read_headers(conn: socket.socket) -> bytes:
    '''Read through the end of the HTTP request headers.'''
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = conn.recv(4096)
        if not chunk:
            return b''
        data += chunk
    return data


def drain_request(conn: socket.socket) -> None:
    '''Drain bytes already sent by ATS after sending the early response.'''
    conn.settimeout(1)
    while True:
        try:
            chunk = conn.recv(4096)
        except socket.timeout:
            return
        if not chunk:
            return


def handle_connection(conn: socket.socket, outfile: str, done: threading.Event) -> None:
    '''Send the early response to the first connection with request headers.'''
    with conn:
        data = read_headers(conn)
        if not data or done.is_set():
            return

        with open(outfile, 'wb') as f:
            f.write(data)
        conn.sendall(RESPONSE)
        conn.shutdown(socket.SHUT_WR)
        done.set()
        drain_request(conn)


def main() -> int:
    port = int(sys.argv[1])
    outfile = sys.argv[2]
    done = threading.Event()
    deadline = time.monotonic() + 120

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', port))
        listener.listen(5)
        listener.settimeout(1)

        while not done.is_set() and time.monotonic() < deadline:
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue

            threading.Thread(target=handle_connection, args=(conn, outfile, done), daemon=True).start()

    return 0 if done.is_set() else 1


if __name__ == '__main__':
    sys.exit(main())
