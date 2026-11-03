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

from pathlib import Path
import re
import shutil
import subprocess

import pytest

from tools.uranium.services import ATS, ATSFactory, OriginServer, ServiceFactory, assert_matches_gold, wait_for_file_lines

TEST_DIRECTORY = Path(__file__).parent
PATHS = ("/tls12-full", "/tls12-resumed", "/tls13-full", "/tls13-resumed")


def require_openssl() -> None:
    """Skip when the command-line client predates TLS 1.3."""

    if shutil.which("openssl") is None:
        pytest.skip("openssl is required")
    output = subprocess.check_output(("openssl", "version"), text=True)
    match = re.search(r"\d+(?:\.\d+)+", output)
    version = tuple(int(part) for part in match.group().split(".")) if match else ()
    if version < (1, 1, 1):
        pytest.skip("OpenSSL 1.1.1 or newer is required")


def configure_origin(services: ServiceFactory) -> OriginServer:
    """Create an origin that answers every handshake run's request.

    :param services: Factory owning support services and their cleanup.
    """

    origin = services.origin("server")
    for path in PATHS:
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"},
            {"headers": "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"},
        )
    return origin


def configure_ats(ats_factory: ATSFactory, *, origin: OriginServer) -> ATS:
    """Log the offered and negotiated signature algorithms for each transaction.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param origin: Origin receiving the proxied requests.
    """

    ats = ats_factory.create("ts", enable_tls=True)
    ats.copy_to_ssl(TEST_DIRECTORY / "ssl" / "server.pem", TEST_DIRECTORY / "ssl" / "server.key")
    ats.set_ssl_multicert_yaml({"ssl_multicert": [{"dest_ip": "*", "ssl_cert_name": "server.pem", "ssl_key_name": "server.key"}]})
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}")
    ats.records.update(
        {
            "proxy.config.ssl.server.session_ticket.enable": 1,
            "proxy.config.ssl.server.session_ticket.number": 2,
            "proxy.config.log.max_secs_per_buffer": 1,
        })
    ats.set_logging_yaml(
        {
            "logging":
                {
                    "formats": [{
                        "name": "tls_signature_algorithms",
                        "format": "%<cqup> %<cqssv> %<cqssig> %<cqssin> %<cqssr>"
                    }],
                    "logs": [{
                        "filename": "tls_signature_algorithms",
                        "format": "tls_signature_algorithms"
                    }],
                }
        })
    return ats


def handshake(ats: ATS, path: str, tls_option: str, sigalgs: str, session_option: str) -> None:
    """Send one request over a TLS connection with the given handshake options.

    :param ats: Traffic Server terminating the TLS connection.
    :param path: The request path.
    :param tls_option: The option selecting the TLS version.
    :param sigalgs: The signature algorithms to offer.
    :param session_option: The option for reading or writing a session.
    """

    request = f"GET {path} HTTP/1.1\\r\\nHost: example.com\\r\\nConnection: close\\r\\n\\r\\n"
    result = ats.run_shell(
        f'printf "{request}" | openssl s_client -quiet -connect 127.0.0.1:{ats.https_port} '
        f"-servername example.com {tls_option} -sigalgs {sigalgs} {session_option}")
    assert result.returncode == 0, result.output


def test_tls_signature_algorithms(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Verify offered and negotiated TLS signature-algorithm log fields.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    """

    require_openssl()
    origin = configure_origin(services)
    ats = configure_ats(ats_factory, origin=origin)
    tls12_session = ats_factory.run_directory / "tls12.session"
    tls13_session = ats_factory.run_directory / "tls13.session"

    origin.start()
    ats.start()

    handshake(ats, "/tls12-full", "-tls1_2", "rsa_pkcs1_sha256", f"-sess_out {tls12_session}")
    handshake(ats, "/tls12-resumed", "-tls1_2", "rsa_pkcs1_sha256", f"-sess_in {tls12_session}")
    handshake(ats, "/tls13-full", "-tls1_3", "rsa_pss_rsae_sha256:rsa_pkcs1_sha256", f"-sess_out {tls13_session}")
    handshake(ats, "/tls13-resumed", "-tls1_3", "rsa_pss_rsae_sha256:rsa_pkcs1_sha256", f"-sess_in {tls13_session}")

    log_path = ats.log_directory / "tls_signature_algorithms.log"
    wait_for_file_lines(log_path, r"^tls1[23]-", len(PATHS), timeout=30)
    assert_matches_gold(log_path, TEST_DIRECTORY / "gold" / "tls_signature_algorithms.gold")
