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
import sys

import pytest

from tools.uranium.services import ATS, ATSFactory, ServiceFactory, wait_for_file_lines, wait_for_metric

TEST_DIRECTORY = Path(__file__).parent


def configure_ats(ats_factory: ATSFactory, *, _hook: str, _reject_async: bool) -> ATS:
    """Configure TLS and the tls_hook_reject plugin for one hook.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param _hook: Hook to reject at: vconn_start, client_hello, or cert.
    :param _reject_async: Whether the plugin reenables from a scheduled
        continuation rather than from within the hook.
    """

    ats = ats_factory.create("ts", enable_tls=True)
    ats.add_default_ssl_files()
    ats.records.update(
        {
            "proxy.config.diags.debug.enabled": 1,
            "proxy.config.diags.debug.tags": "tls_hook_reject|ssl",
        }
    )
    plugin_arguments = f"--hook={_hook}"
    if _reject_async:
        plugin_arguments += " --async"
    ats.copy_custom_plugin("{AtsTestPluginsDir}/tls_hook_reject.so")
    ats.plugin_config.add_line(f"tls_hook_reject.so {plugin_arguments}")
    return ats


@pytest.mark.parametrize("reject_async", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize("hook", ["vconn_start", "client_hello", "cert"])
def test_tls_hooks_reject(hook: str, reject_async: bool, ats_factory: ATSFactory, services: ServiceFactory) -> None:
    """Reenabling a TLS hook with TS_EVENT_ERROR closes the connection.

    :param hook: Hook at which the plugin rejects every connection.
    :param reject_async: Whether the plugin rejects from a scheduled continuation.
    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory owning support services and their cleanup.
    """
    _ats = configure_ats(ats_factory, _hook=hook, _reject_async=reject_async)
    _ats.start()

    for attempt in range(2):
        probe = services.process(
            f"reject-probe-{attempt}",
            [sys.executable, TEST_DIRECTORY / "reject_probe.py", str(_ats.https_port)],
        )
        result = probe.run(timeout=15)
        assert result.returncode == 0, result.output
        assert "ATS rejected the connection" in result.stdout, result.output

    wait_for_metric(_ats, "proxy.process.net.connections_currently_open", 0)

    if reject_async:
        wait_for_file_lines(_ats.traffic_out, r"Rejecting connection .* asynchronously", 1)
    else:
        wait_for_file_lines(_ats.traffic_out, r"Rejecting connection 0x[0-9a-f]+(?![0-9a-f]| asynchronously)", 1)
