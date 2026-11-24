#  Licensed to the Apache Software Foundation (ASF) under one
#  or more contributor license agreements. See the NOTICE file
#  distributed with this work for additional information regarding
#  copyright ownership. The ASF licenses this file to you under the Apache
#  License, Version 2.0 (the "License"); you may not use this file except in
#  compliance with the License. You may obtain a copy of the License at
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
import subprocess

import pytest

from tools.uranium.services import ATS, ATSFactory, Curl, OriginServer, ServiceFactory, wait_for_file_lines

TEST_DIRECTORY = Path(__file__).parent
BODY = "h3-tls-hook-reject-body"


def _skip_without_http3(ats_factory: ATSFactory, curl: Curl) -> None:
    """Skip unless Traffic Server speaks HTTP/3 through quiche and curl speaks HTTP/3.

    OpenSSL's native QUIC replaces the ClientHello and certificate callbacks
    that run the TLS hooks, so these tests need the quiche backend.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param curl: Transport-aware curl command runner.
    """
    curl_help = subprocess.check_output(("curl", "--help", "all"), text=True)
    if not ats_factory.has_feature("TS_HAS_QUICHE") or not Curl.supports("http3") or "--http3-only" not in curl_help:
        pytest.skip("ATS QUIC through quiche and curl HTTP/3 support are required")
    if curl.uses_uds:
        pytest.skip("HTTP/3 requires a UDP listener")


def _start(
    ats_factory: ATSFactory,
    services: ServiceFactory,
    plugin_lines: list[str],
    records: dict[str, int | str] | None = None,
) -> ATS:
    """Start an origin and a QUIC-enabled Traffic Server with TLS hook plugins.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param plugin_lines: The plugin.config lines for the hook plugins, in load order.
    :param records: Extra records.yaml settings.
    """
    origin: OriginServer = services.origin("server")
    origin.add_response(
        {"headers": "GET /reject HTTP/1.1\r\nHost: foo.com\r\n\r\n"},
        {"headers": f"HTTP/1.1 200 OK\r\nContent-Length: {len(BODY)}\r\n\r\n", "body": BODY},
    )

    ats = ats_factory.create("ts", enable_tls=True, enable_quic=True, enable_cache=False)
    ats.set_startup_timeout(60)
    ats.add_default_ssl_files()
    ats.copy_to_ssl(
        TEST_DIRECTORY.parent / "tls" / "ssl" / "signed-foo.pem",
        TEST_DIRECTORY.parent / "tls" / "ssl" / "signed-foo.key",
    )
    ats.ssl_multicert_config.add_lines(
        (
            "ssl_multicert:",
            "  - ssl_cert_name: signed-foo.pem",
            "    ssl_key_name: signed-foo.key",
            "  - ssl_cert_name: server.pem",
            "    ssl_key_name: server.key",
            '    dest_ip: "*"',
        )
    )
    ats.records.update(
        {
            "proxy.config.diags.debug.enabled": 1,
            "proxy.config.diags.debug.tags": "tls_hook_reject|ssl|quic",
            "proxy.config.quic.server.stateless_retry_enabled": 0,
            **(records or {}),
        }
    )
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}")
    for plugin_line in plugin_lines:
        ats.copy_custom_plugin(f"{{AtsTestPluginsDir}}/{plugin_line.split()[0]}")
        ats.plugin_config.add_line(plugin_line)

    origin.start()
    ats.start()
    return ats


def _request_h3(curl: Curl, ats: ATS, host: str, max_time: float = 10) -> str:
    """Send one HTTP/3 request and return curl's output, its exit code and its errors.

    :param curl: Transport-aware curl command runner.
    :param ats: Traffic Server instance under test.
    :param host: Host for the URL. An IP address sends no SNI.
    :param max_time: curl's --max-time in seconds.
    """
    result = curl.run_for(
        ats,
        (
            f"--silent --show-error --ipv4 --http3-only --insecure --max-time {max_time} "
            f"--resolve 'foo.com:{ats.https_port}:127.0.0.1' 'https://{host}:{ats.https_port}/reject'"
        ),
        timeout=30,
    )
    return f"{result.stdout}\ncurl exit code {result.returncode}\n{result.stderr}"


ESTABLISHED = "Enter state_connection_established"


def _assert_clean_diagnostics(ats: ATS) -> None:
    """Fail if Traffic Server logged an error, a sanitizer report or a fatal signal.

    :param ats: Stopped Traffic Server instance under test.
    """
    diagnostics = ats.diags_log.read_text(errors="replace")
    assert not re.search(r"ERROR:|FATAL:", diagnostics), diagnostics
    output = ats.traffic_out.read_text(errors="replace")
    assert not re.search(r"AddressSanitizer|LeakSanitizer|received signal", output), output


@pytest.mark.parametrize("hook", ("client_hello", "cert"))
@pytest.mark.parametrize("reject_async", (False, True), ids=("synchronous", "asynchronous"))
@pytest.mark.parametrize("host", ("foo.com", "127.0.0.1"), ids=("sni", "no_sni"))
def test_h3_tls_hooks_reject(
    ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, hook: str, reject_async: bool, host: str
) -> None:
    """A TLS hook rejection stops an HTTP/3 handshake as it stops a TLS one.

    Without SNI, Traffic Server drops the connection once the handshake ends,
    so a handshake that ran past an asynchronous rejection would free the
    connection before the plugin reenables it.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    :param hook: TLS hook at which the plugin rejects the connection.
    :param reject_async: Whether to reenable from a scheduled continuation.
    :param host: Host the client connects to, which decides whether it sends SNI.
    """
    _skip_without_http3(ats_factory, curl)
    ats = _start(ats_factory, services, [f"tls_hook_reject.so --hook={hook}" + (" --async" if reject_async else "")])

    output = _request_h3(curl, ats, host)

    assert BODY not in output
    wait_for_file_lines(ats.traffic_out, r"Rejecting connection", 1)
    # Wait for the connection to go after the rejection, so that a reenable on a freed
    # connection would take effect before the stop.
    wait_for_file_lines(ats.traffic_out, r"(?s)Rejecting connection.*Destroy connection", 1)
    ats.stop()
    # Without SNI, Traffic Server drops a connection once its handshake ends, so the request
    # fails either way: only the handshake never ending shows that the rejection took effect.
    assert ESTABLISHED not in ats.traffic_out.read_text(errors="replace")
    _assert_clean_diagnostics(ats)


@pytest.mark.parametrize("hook", ("client_hello", "cert"))
def test_h3_tls_hook_async_continue(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, hook: str) -> None:
    """An HTTP/3 handshake waits on a held TLS hook and goes on once the plugin continues.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    :param hook: TLS hook the plugin holds.
    """
    _skip_without_http3(ats_factory, curl)
    ats = _start(ats_factory, services, [f"tls_hook_reject.so --hook={hook} --async --continue"])

    output = _request_h3(curl, ats, "foo.com")

    assert BODY in output, output
    ats.stop()
    traffic_out = ats.traffic_out.read_text(errors="replace")
    assert re.search(r"(?s)Continuing connection .* asynchronously.*" + ESTABLISHED, traffic_out), traffic_out
    _assert_clean_diagnostics(ats)


def test_h3_held_client_hello_hook_is_not_driven_again(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl) -> None:
    """While a ClientHello hook is held, QUIC driving the handshake leaves the ClientHello alone.

    quiche calls the ClientHello callback again whenever it drives the
    handshake. Processing the ClientHello again would free the SNI buffer
    that the plugin holding the hook may have read, so the callback must
    return before it and before the hook walk until the plugin reenables.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    """
    _skip_without_http3(ats_factory, curl)
    ats = _start(ats_factory, services, ["tls_hook_reject.so --hook=client_hello --async --continue --delay=1000"])

    output = _request_h3(curl, ats, "foo.com")

    assert BODY in output, output
    ats.stop()
    traffic_out = ats.traffic_out.read_text(errors="replace")
    # The hook walk logs this only when the ClientHello callback ran past the held hook's check.
    assert "sslHandshakeHookState=TS_SSL_HOOK_CLIENT_HELLO_INVOKE " not in traffic_out, traffic_out
    # The handshake was driven at least once during the hold, or the check above proves nothing.
    assert "Called back while a ClientHello hook is held" in traffic_out, traffic_out
    _assert_clean_diagnostics(ats)


@pytest.mark.parametrize("sni_hooks", (1, 2))
def test_h3_cert_hook_after_servername_hooks(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, sni_hooks: int) -> None:
    """Servername hooks that reenable from within the hook leave the cert hooks to run as usual.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    :param sni_hooks: How many servername hooks to add ahead of the rejecting cert hook.
    """
    _skip_without_http3(ats_factory, curl)
    ats = _start(ats_factory, services, [f"ssl_hook_test.so -sni={sni_hooks}", "tls_hook_reject.so --hook=cert"])

    output = _request_h3(curl, ats, "foo.com")

    assert BODY not in output, output
    ats.stop()
    traffic_out = ats.traffic_out.read_text(errors="replace")
    for sni_hook in range(sni_hooks):
        assert f"SNI callback {sni_hook} " in traffic_out, traffic_out
    # A servername hook handed the cert event logs it as bad.
    assert "event is bad" not in traffic_out, traffic_out
    assert "Rejecting connection" in traffic_out, traffic_out
    assert ESTABLISHED not in traffic_out, traffic_out
    _assert_clean_diagnostics(ats)


@pytest.mark.parametrize("hook", ("client_hello", "cert"))
def test_h3_tls_hook_reenable_from_another_thread(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, hook: str) -> None:
    """A TLS hook reenabled from another thread runs the next hook on the connection's thread.

    The plugin keeps the connection's thread busy while a task thread
    reenables the held hook. The QUIC handshake does not run under the lock
    that TSVConnReenableEx takes, so the reenable has to wait for the
    connection's thread rather than walk the hooks from the task thread.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    :param hook: TLS hook the plugin holds, with a second hook behind it.
    """
    _skip_without_http3(ats_factory, curl)
    ats = _start(
        ats_factory,
        services,
        [f"tls_hook_reject.so --hook={hook} --async --continue --pool=task --delay=100 --block-thread=1000 --check-thread"],
    )

    output = _request_h3(curl, ats, "foo.com")

    assert BODY in output, output
    ats.stop()
    traffic_out = ats.traffic_out.read_text(errors="replace")
    assert "Blocking the hook's thread" in traffic_out, traffic_out
    assert "Moving a TLS hook reenable to the connection's thread" in traffic_out, traffic_out
    assert "The second hook runs on the first hook's thread" in traffic_out, traffic_out
    _assert_clean_diagnostics(ats)


@pytest.mark.parametrize("hook", ("client_hello", "cert"))
def test_h3_close_while_tls_hook_held(ats_factory: ATSFactory, services: ServiceFactory, curl: Curl, hook: str) -> None:
    """A QUIC connection that times out during a held TLS hook outlives the hook.

    The plugin holds the hook for ten seconds. The client gives up after half a
    second, so the idle timeout closes the connection while the hook is held,
    after a few seconds since quiche stretches a short timeout to three probe
    timeouts. The connection must not be freed before the plugin reenables it.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    :param curl: Transport-aware curl command runner.
    :param hook: TLS hook the plugin holds.
    """
    _skip_without_http3(ats_factory, curl)
    ats = _start(
        ats_factory,
        services,
        [f"tls_hook_reject.so --hook={hook} --async --delay=10000"],
        {"proxy.config.quic.no_activity_timeout_in": 1000},
    )

    output = _request_h3(curl, ats, "foo.com", max_time=0.5)

    assert BODY not in output
    # The close must come while the plugin holds the hook, and the connection
    # must go only after the plugin reenables it.
    wait_for_file_lines(
        ats.traffic_out,
        r"(?s)Holding close event.*Rejecting connection .* asynchronously.*Destroy connection",
        1,
        timeout=30,
    )
    ats.stop()
    # A close that arrives while one is already held is not held again.
    traffic_out = ats.traffic_out.read_text(errors="replace")
    assert len(re.findall(r"Holding close event", traffic_out)) == 1, traffic_out
    _assert_clean_diagnostics(ats)
