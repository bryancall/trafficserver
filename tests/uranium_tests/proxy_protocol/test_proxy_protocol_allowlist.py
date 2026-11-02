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

from tools.uranium.services import ATS, ATSFactory, Curl, OriginServer, ServiceFactory


def configure_origin(services: ServiceFactory) -> OriginServer:
    """Create the origin that serves requests ATS accepts.

    :param services: Factory owning support services and their cleanup.
    """

    origin = services.origin("pp-allowlist-server")
    origin.add_response(
        {
            "headers": "GET /get HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "body": ""
        },
        {
            "headers": "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
            "body": "allowlist ok"
        },
    )
    return origin


def configure_ats(ats_factory: ATSFactory, *, _origin: OriginServer) -> ATS:
    """Allow PROXY protocol only from an address the test client never uses.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param _origin: Test-local origin configured by the test.
    """

    ats = ats_factory.create("ts_pp_allowlist", enable_tls=True, enable_cache=False, enable_proxy_protocol=True)
    ats.remap_config.add_line(f"map / http://127.0.0.1:{_origin.port}/")
    ats.records.update(
        {
            "proxy.config.http.proxy_protocol_allowlist": "192.0.2.1",
            "proxy.config.diags.debug.enabled": 1,
            "proxy.config.diags.debug.tags": "proxyprotocol",
        })
    return ats


def test_proxy_protocol_allowlist(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """The PROXY protocol allowlist applies only to PROXY-prefaced traffic.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    """
    _origin = configure_origin(services)
    _ats = configure_ats(ats_factory, _origin=_origin)

    _origin.start()
    _ats.start()

    http_url = f"http://127.0.0.1:{_ats.proxy_protocol_port}/get"
    https_url = f"https://127.0.0.1:{_ats.proxy_protocol_https_port}/get"

    result = curl.run(f"-sS -o /dev/null -w '%{{http_code}}' {http_url}", timeout=10)
    assert result.returncode == 0, result.output
    assert "200" in result.stdout, f"Non-PP HTTP traffic should bypass proxy_protocol_allowlist.\n{result.output}"

    result = curl.run(f"-k -sS -o /dev/null -w '%{{http_code}}' {https_url}", timeout=10)
    assert result.returncode == 0, result.output
    assert "200" in result.stdout, f"Non-PP TLS traffic should bypass proxy_protocol_allowlist.\n{result.output}"

    result = curl.run(f"-sS -o /dev/null --max-time 5 --haproxy-protocol {http_url}", timeout=10)
    assert result.returncode in (52, 56), \
        f"PP-prefaced HTTP traffic should be rejected when the peer is not allowlisted.\n{result.output}"

    result = curl.run(f"-k -sS -o /dev/null --max-time 5 --haproxy-protocol {https_url}", timeout=10)
    assert result.returncode in (35, 52, 56), \
        f"PP-prefaced TLS traffic should be rejected when the peer is not allowlisted.\n{result.output}"
