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
"""Verify internal JAWS providers remain usable through the ASF registry."""

from pathlib import Path
import re
import sys
import time

import pytest

from tools.uranium.services import ATSFactory, ServiceFactory

TEST_DIRECTORY = Path(__file__).parent

# Fingerprints of the fixed ClientHello 771,49199,0-10-11-13-43,29,0 sent by tls_client_hello.py.
JAWS_FINGERPRINTS = {
    "JAWS": "1-100|5-44000000680|1-10",
    "JAWSV2": "j2:1-8|1-2|5-6e|1-8|1-2",
}


@pytest.mark.parametrize("is_matching", (False, True), ids=("allow-nonmatching", "reject-matching"))
@pytest.mark.parametrize("method", tuple(JAWS_FINGERPRINTS))
def test_abuse_shield_jaws(ats_factory: ATSFactory, services: ServiceFactory, method: str, is_matching: bool) -> None:
    """JAWS and JAWSV2 export fingerprints that abuse_shield rules enforce.

    :param ats_factory: Factory for isolated Traffic Server instances.
    :param services: Factory for the deterministic ClientHello helper.
    :param method: JAX fingerprint method exported to the registry.
    :param is_matching: Whether the rule lists the client's fingerprint.
    """

    ats = ats_factory.create("ts", enable_tls=True)
    for plugin in ("abuse_shield.so", "jax_fingerprint.so"):
        if not ats.plugin_exists(plugin):
            pytest.skip(f"{plugin} is required")
    ats.add_default_ssl_files()
    options = " --jaws-grease-tracking" if method == "JAWSV2" else ""
    ats.plugin_config.add_lines(
        [f"jax_fingerprint.so --method {method} --export shield.jaws{options}", "abuse_shield.so shield.yaml"]
    )
    value = JAWS_FINGERPRINTS[method] if is_matching else "nonmatching-fingerprint"
    ats.write_config_file(
        "shield.yaml",
        "global: {fingerprint_registry: shield.jaws}\n"
        "rules:\n"
        f"  - name: {method.lower()}\n"
        f"    filter: {{fingerprints: {{{method}: ['{value}']}}}}\n"
        "    action: [close]\n",
    )
    ats.start()

    expectation = "reject" if is_matching else "response"
    client = services.process(
        "client-hello",
        (
            sys.executable,
            TEST_DIRECTORY / "tls_client_hello.py",
            "--host",
            "127.0.0.1",
            "--port",
            str(ats.https_port),
            "--expect",
            expectation,
        ),
    )
    result = client.run(timeout=30)
    assert result.returncode == 0, result.output

    expected = {
        "matched": int(is_matching),
        "rejected": int(is_matching),
        "unavailable": 0,
        "missing_methods": 0,
    }
    deadline = time.monotonic() + 10
    while True:
        metrics = ats.traffic_ctl("metric", "get", *(f"abuse_shield.fingerprints.{name}" for name in expected))
        mismatched = [
            name
            for name, count in expected.items()
            if metrics.returncode != 0 or not re.search(rf"abuse_shield.fingerprints.{name}\s+{count}\b", metrics.stdout)
        ]
        if not mismatched or time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    assert not mismatched, f"Unexpected {method} fingerprint metrics {mismatched}:\n{metrics.output}"
