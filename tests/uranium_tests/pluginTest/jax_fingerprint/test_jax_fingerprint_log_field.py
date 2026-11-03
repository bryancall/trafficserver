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
import sys

import pytest

from tools.uranium.services import ATS, ATSFactory, ServiceFactory, wait_for_file_lines

TEST_DIRECTORY = Path(__file__).parent
REPLAY_FILE = "jax_fingerprint_log_field.replay.yaml"
CLIENT_SCRIPT = TEST_DIRECTORY / "tls_partial_client.py"
SNI = "jax.server.test"

JA3_PATTERN = r"ja3=[0-9a-f]{32}"
JA4_PATTERN = r"ja4=t13[0-9a-z_]+"
JA4H_PATTERN = r"ja4h=ge[0-9a-z_]{9,}"
# Seven comma-separated fields. The last, ALPN, is empty when the client offers none.
JA3_RAW_GREASE_V2_PATTERN = r"ja3rawg2=771[-0-9]*(,[-0-9a-f]*){6}"
JAWSV2_PATTERN = r"jawsv2=j2:[-|0-9a-fg]+"
FINGERPRINTS = f"{JA3_PATTERN} {JA3_RAW_GREASE_V2_PATTERN} {JAWSV2_PATTERN} {JA4_PATTERN}"


def configure_ats(ats_factory: ATSFactory, *, dns_port: int, server_https_port: int) -> ATS:
    """Configure ATS with connection-based fingerprint log fields.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param dns_port: Port of the test nameserver.
    :param server_https_port: TLS port of the verifier origin.
    """
    ats = ats_factory.create("ts", enable_tls=True, enable_cache=False)
    if not ats.plugin_exists("jax_fingerprint.so"):
        pytest.skip("jax_fingerprint.so is required")
    ats.records.update(
        {
            "proxy.config.ssl.client.verify.server.policy": "PERMISSIVE",
            "proxy.config.dns.nameservers": f"127.0.0.1:{dns_port}",
            "proxy.config.dns.resolv_conf": "NULL",
            "proxy.config.diags.debug.enabled": 1,
            "proxy.config.diags.debug.tags": "jax_fingerprint|http",
            "proxy.config.log.max_secs_per_buffer": 1,
            # Time out stalled clients quickly so the partial request and
            # handshake-only connections close within the test.
            "proxy.config.http.transaction_no_activity_timeout_in": 2,
            "proxy.config.http.accept_no_activity_timeout": 2,
        })
    ats.plugin_config.add_lines(
        [
            "jax_fingerprint.so --method JA3 --header x-ja3 --log-field jaxja3 --standalone",
            "jax_fingerprint.so --method JA4H --header x-ja4h --log-field jaxja4h --standalone",
            # The production Edge configuration.
            "jax_fingerprint.so --method JA3_RAW_GREASE_V2 --header x-ja3-raw-grease-v2 --log-field jaxja3rawg2 --standalone",
            "jax_fingerprint.so --method JAWSV2 --header x-jaws-v2 --jaws-grease-tracking --log-field jaxjawsv2 --standalone",
            "jax_fingerprint.so --method JA4 --header x-ja4 --via-header x-ja4-via --log-field jaxja4 --standalone",
        ])
    ats.remap_config.add_line(f"map https://{SNI} https://jax.backend.test:{server_https_port}")
    ats.set_logging_yaml(
        {
            "logging":
                {
                    "formats":
                        [
                            {
                                "name": "jax_custom",
                                "format":
                                    "path=%<cqup> crc=%<crc> ja3=%<jaxja3> ja3rawg2=%<jaxja3rawg2> "
                                    "jawsv2=%<jaxjawsv2> ja4=%<jaxja4> ja4h=%<jaxja4h>",
                            }
                        ],
                    "logs": [{
                        "filename": "jax_log_field",
                        "format": "jax_custom"
                    }],
                }
        })
    return ats


def run_stalled_client(ats: ATS, *arguments: str) -> None:
    """Hold a TLS connection open until ATS times it out.

    :param ats: Traffic Server receiving the connection.
    :param arguments: Extra tls_partial_client.py options.
    """
    result = ats.run(sys.executable, CLIENT_SCRIPT, str(ats.https_port), SNI, *arguments, timeout=60)
    assert result.returncode == 0, result.output
    assert "ATS closed the connection" in result.output, result.output


def test_jax_fingerprint_log_field(ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """--log-field logs connection fingerprints after the client connection closes.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    """
    dns = services.dns("dns", default="127.0.0.1")
    server = services.verifier_server("server", REPLAY_FILE)
    ats = configure_ats(ats_factory, dns_port=dns.port, server_https_port=server.https_port)
    client = services.verifier_client("client", REPLAY_FILE, https_ports=[ats.https_port])

    dns.start()
    server.start()
    ats.start()

    # A complete request with Connection: close. ATS closes the client
    # connection before it writes the transaction log entry, so the
    # --log-field callbacks run after the client vconn is gone.
    result = client.run()
    assert result.returncode == 0, result.output

    # Complete the TLS handshake but never finish the request header.
    run_stalled_client(ats, "--path", "/partial")
    # Complete the TLS handshake but send no request bytes at all. ATS does
    # not start a transaction until request bytes arrive, so this connection
    # produces no transaction log entry. It must not crash ATS.
    run_stalled_client(ats)

    # The incomplete request has no JA4H fingerprint because JA4H is computed
    # from the complete request header.
    log_path = ats.log_directory / "jax_log_field.log"
    wait_for_file_lines(log_path, f"path=connection-close crc=\\S+ {FINGERPRINTS} {JA4H_PATTERN}", 1, timeout=30)
    content = wait_for_file_lines(log_path, f"path=partial crc=ERR_CLIENT_ABORT {FINGERPRINTS}", 1, timeout=30)
    assert not re.search(r"(ja3|ja3rawg2|jawsv2|ja4)=-", content), \
        f"Every logged transaction should carry its connection fingerprints.\n{content}"

    assert ats.is_running, ats.process_output
    traffic_out = ats.traffic_out.read_text(errors="replace")
    assert "failed assertion" not in traffic_out, "Logging the fingerprint fields tripped an assertion."
