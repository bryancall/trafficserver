#!/usr/bin/env python3
'''
Drive an OpenSSL s_client connection that completes a TLSv1.2 handshake and
then requests a client-initiated renegotiation. Used to verify that Traffic
Server refuses the renegotiation without crashing.
'''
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
import shlex
import subprocess
import sys
import threading
import time


class OutputCollector:
    '''Accumulate a subprocess's merged output from a reader thread.'''

    def __init__(self, stream):
        self._stream = stream
        self._lock = threading.Lock()
        self._data = b''
        self._thread = threading.Thread(target=self._read, daemon=True)
        self._thread.start()

    def _read(self):
        while True:
            chunk = self._stream.read1(4096)
            if not chunk:
                break
            with self._lock:
                self._data += chunk

    def data(self) -> bytes:
        with self._lock:
            return self._data

    def join(self, timeout: float) -> None:
        self._thread.join(timeout)


def wait_for(predicate, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return predicate()


def main() -> None:
    parser = argparse.ArgumentParser(description='Trigger a TLSv1.2 client renegotiation against ATS.')
    parser.add_argument('-p', '--ats-port', type=int, dest='ats_port', required=True, help='ATS TLS port number')
    parser.add_argument('-s', '--server-name', type=str, dest='sni', default='example.com', help='SNI server name')
    args = parser.parse_args()

    # -tls1_2 forces a protocol that supports renegotiation (TLS 1.3 has none).
    # No -quiet: it suppresses s_client's interpretation of the "R" command, so
    # the renegotiation request would otherwise be sent as plain application data.
    cmd = shlex.split(
        f'openssl s_client -connect 127.0.0.1:{args.ats_port} -tls1_2 -servername {args.sni} -cipher DEFAULT@SECLEVEL=0'
    )
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    # Drain s_client's output from the start. Once a user holds more pipe pages
    # than fs.pipe-user-pages-soft allows, as on a busy CI host, a new pipe holds
    # only two pages. s_client's handshake summary then fills it, s_client blocks
    # writing it, and it reads none of stdin until the pipe is read.
    output = OutputCollector(proc.stdout)
    request = b'GET / HTTP/1.1\r\nHost: ' + args.sni.encode() + b'\r\n\r\n'

    try:
        proc.stdin.write(request)
        proc.stdin.flush()
        # Send "R" only after the first response, so that s_client reads it on
        # its own: s_client takes "R" as the renegotiate command only when it is
        # the first byte of a read, so an "R" read along with the request goes
        # out as data.
        wait_for(lambda: b'HTTP/1.1 200 OK' in output.data(), 5)
        # s_client interprets a line containing just "R" as a request to
        # renegotiate the session.
        proc.stdin.write(b'R\n')
        proc.stdin.flush()
        time.sleep(2)
        try:
            proc.stdin.write(request)
            proc.stdin.close()
        except BrokenPipeError:
            # s_client already exited on the refusal alert. Closing again drops
            # the unsent bytes, so nothing retries the write at exit.
            try:
                proc.stdin.close()
            except BrokenPipeError:
                pass
        proc.wait(timeout=10)
    except (subprocess.TimeoutExpired, BrokenPipeError):
        proc.kill()
        proc.wait()
    output.join(timeout=5)

    sys.stdout.write(output.data().decode('utf-8', errors='replace'))
    # The client's own exit status is irrelevant: ATS legitimately tears down
    # the connection on the refused renegotiation. The test asserts on ATS
    # staying alive, not on this process.
    exit(0)


if __name__ == '__main__':
    main()
