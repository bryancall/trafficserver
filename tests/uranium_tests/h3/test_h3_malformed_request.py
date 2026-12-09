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
"""Verify ATS refuses a malformed HTTP/3 request at once instead of leaving it to time out."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from tools.uranium.services import ATS, ATSFactory, ServiceFactory, VerifierServer, wait_for_file_lines

H3_PY_CLIENT = Path(__file__).parent / "py_h3_client" / "h3_client.py"

H3_PYTHON_CLIENT__replay = "replays/h3_server_for_python_client.replay.yaml"

# The cases in h3_client.py's malformed_request_cases(): HeaderValidator refuses all but one, which
# VersionConverter refuses.
MALFORMED_CASES = 8
VALIDATOR_CASES = 7
CONVERTER_CASES = 1

# What diags.log says once for each refused request.
REFUSED_LINE = r"HTTP/3 connection error code=0x10e .* header section was refused"


def configure_ats(ats_factory: ATSFactory, *, _server: VerifierServer) -> ATS:
    """Configure an HTTP/3 listener in front of the replay origin.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param _server: Test-local server configured by the test.
    """

    ats = ats_factory.create("ts-h3-malformed-request", enable_tls=True, enable_quic=True, enable_cache=False)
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
            "proxy.config.diags.debug.tags": "http3",
            "proxy.config.quic.max_send_udp_payload_size_in": 1200,
            "proxy.config.quic.server.stateless_retry_enabled": 0,
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{_server.http_port}")
    ats.allow_errors(REFUSED_LINE)
    return ats


def test_h3_malformed_request(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Each malformed request ends its connection with H3_MESSAGE_ERROR, and valid requests, one with trailers, still work.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    """
    if not ats_factory.has_feature("TS_USE_QUIC"):
        pytest.skip("ATS was built without QUIC")
    server = services.verifier_server(
        "server-h3-malformed-request", H3_PYTHON_CLIENT__replay, verbose=False, other_args="--poll-timeout 30000"
    )
    ats = configure_ats(ats_factory, _server=server)
    client = services.process(
        "client",
        (
            sys.executable,
            H3_PY_CLIENT,
            "--addr",
            f"127.0.0.1:{ats.https_port}",
            "--authority",
            f"py.example.com:{ats.https_port}",
            "--server-name",
            "py.example.com",
            "--scenario",
            "malformed-request",
        ),
    )

    server.start()
    ats.start()
    result = client.run(timeout=120)
    assert result.returncode == 0, result.output
    assert result.stdout.count("error=0x10e") == MALFORMED_CASES, result.output
    assert "ok py-get-small" in result.stdout, result.output
    assert "ok py-post-small" in result.stdout, result.output
    assert "completed malformed-request" in result.stdout, result.output
    wait_for_file_lines(ats.traffic_out, r"Header is invalid", VALIDATOR_CASES)
    wait_for_file_lines(ats.traffic_out, r"ParseResult::ERROR", CONVERTER_CASES)
    wait_for_file_lines(ats.diags_log, REFUSED_LINE, MALFORMED_CASES)
