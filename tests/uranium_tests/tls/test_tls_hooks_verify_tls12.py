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

from tools.uranium.services import ATS, ATSFactory, Curl, OriginServer, ServiceFactory

TEST_DIRECTORY = Path(__file__).parent


def configure_origin(services: ServiceFactory) -> OriginServer:
    """Create the HTTPS origin whose certificate the plugin fails.

    :param services: Factory owning support services and their cleanup.
    """

    origin = services.origin("server", ssl=True)
    origin.add_response(
        {"headers": "GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"},
        {"headers": "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"},
    )
    return origin


def configure_ats(ats_factory: ATSFactory, *, _origin: OriginServer) -> ATS:
    """Force TLS 1.2 to the origin without an origin session cache.

    With TLS 1.2 the verify hook runs while the handshake is still in
    progress, and without the session cache every retry would run it again.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param _origin: Test-local origin configured by the test.
    """

    ats = ats_factory.create("ts", enable_tls=True)
    ats.copy_to_ssl(TEST_DIRECTORY / "ssl" / "server.pem", TEST_DIRECTORY / "ssl" / "server.key")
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
            "proxy.config.diags.debug.tags": "ssl_verify_test",
            "proxy.config.ssl.client.verify.server.policy": "ENFORCED",
            "proxy.config.ssl.client.verify.server.properties": "NONE",
            "proxy.config.ssl.client.TLSv1_3.enabled": 0,
            "proxy.config.ssl.origin_session_cache.enabled": 0,
            "proxy.config.url_remap.pristine_host_hdr": 1,
        }
    )
    ats.remap_config.add_line(f"map https://bar.com:{ats.https_port}/ https://127.0.0.1:{_origin.https_port}")
    ats.write_config_file("sni.yaml", "sni:\n- fqdn: bar.com\n  verify_server_policy: PERMISSIVE\n")
    ats.copy_custom_plugin("{AtsTestPluginsDir}/ssl_verify_test.so")
    ats.plugin_config.add_line("ssl_verify_test.so -count=1 -bad=bar.com")
    return ats


def test_tls_hooks_verify_tls12(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """A failed verify hook under PERMISSIVE lets a TLS 1.2 origin handshake finish once.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    """
    _origin = configure_origin(services)
    _ats = configure_ats(ats_factory, _origin=_origin)

    _origin.start()
    _ats.start()
    result = curl.run_for(
        _ats,
        (
            f"--resolve 'bar.com:{_ats.https_port}:127.0.0.1' --insecure --silent --output /dev/null "
            f"--write-out 'status=%{{http_code}}\\n' 'https://bar.com:{_ats.https_port}'"
        ),
    )
    assert result.returncode == 0, result.output
    assert "status=200" in result.stdout, f"The permissive origin connection should succeed.\n{result.output}"

    _ats.stop()
    diags = _ats.diags_log.read_text(errors="replace")
    assert (
        "WARNING: TS_EVENT_SSL_VERIFY_SERVER plugin failed the origin certificate check for 127.0.0.1.  Action=Continue SNI=bar.com"
    ) in diags, diags

    traffic_out = _ats.traffic_out.read_text(errors="replace")
    assert re.search(r"Server verify callback 0 [\da-fx]+? - event is good SNI=bar\.com error HS", traffic_out), (
        f"The verify callback should run.\n{traffic_out}"
    )
    callbacks = re.findall(r"Server verify callback 0 [^\n]*SNI=bar\.com", traffic_out)
    assert len(callbacks) == 1, f"The origin handshake should not be retried.\n{traffic_out}"
