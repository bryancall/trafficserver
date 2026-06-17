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
'''A simple slow HTTP origin server for post_slow_server tests.'''

import socket
import sys
import time


def read_request(conn: socket.socket) -> bytes:
    '''Read until the end of the request header.'''
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def response_body() -> bytes:
    '''Generate 200 KB of filler data.'''
    return b''.join(f'{i * 8:07d}\n'.encode() for i in range(1, (200 * 1024) // 8 + 1))


def main() -> int:
    port = int(sys.argv[1])

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', port))
        listener.listen(1)

        conn, _ = listener.accept()
        with conn:
            if b'\r\n\r\n' not in read_request(conn):
                return 0

            print(time.ctime(), file=sys.stderr, flush=True)
            time.sleep(120)
            print(time.ctime(), file=sys.stderr, flush=True)

            body = response_body()
            header = f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n'.encode()
            conn.sendall(header + body)

    return 0


if __name__ == '__main__':
    sys.exit(main())
