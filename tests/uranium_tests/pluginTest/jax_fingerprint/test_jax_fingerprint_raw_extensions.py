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

from tools.uranium.services import ATS, ATSFactory, wait_for_file_lines
from uranium_tests.pluginTest.jax_fingerprint.chrome_client_hello import expected_ja3_raw, expected_ja3_raw_v2, expected_ja4

CLIENT_SCRIPT = Path(__file__).parent / "chrome_client_hello.py"

# Wireshark's JA4 for this Chrome ClientHello: 15 non-GREASE ciphers and 16
# non-GREASE extensions, including ALPS.
CHROME_JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"

# The v1 strings below assume OpenSSL, which drops GREASE and ALPS from its
# extension list.
EXPECTED = {
    "JA4": CHROME_JA4,
    "JA3_RAW": expected_ja3_raw(preserve_grease=False),
    "JA3_RAW_GREASE": expected_ja3_raw(preserve_grease=True),
    "JA3_RAW_V2": expected_ja3_raw_v2(preserve_grease=False),
    "JA3_RAW_GREASE_V2": expected_ja3_raw_v2(preserve_grease=True),
}


def send_client_hello(ats: ATS, *arguments: str) -> None:
    """Send the canned Chrome ClientHello and require a ServerHello.

    :param ats: Traffic Server receiving the ClientHello.
    :param arguments: Extra chrome_client_hello.py options.
    """
    result = ats.run(sys.executable, CLIENT_SCRIPT, *arguments, str(ats.https_port))
    assert result.returncode == 0, result.output
    assert f"Expected JA4: {CHROME_JA4}" in result.stdout, result.output


def test_jax_fingerprint_raw_extensions(ats_factory: ATSFactory) -> None:
    """Fingerprints of a real Chrome ClientHello match their reference values.

    :param ats_factory: Factory owning the TLS server.
    """
    assert expected_ja4() == CHROME_JA4, expected_ja4()
    ats = ats_factory.create("ts", enable_tls=True)
    if not ats.plugin_exists("jax_fingerprint.so"):
        pytest.skip("jax_fingerprint.so is required")
    ats.records.update(
        {
            "proxy.config.diags.debug.enabled": 1,
            "proxy.config.diags.debug.tags": "jax_fingerprint",
        }
    )
    ats.plugin_config.add_lines([f"jax_fingerprint.so --method {method}" for method in EXPECTED])
    ats.plugin_config.add_line("jax_fingerprint.so --method JAWSV2 --jaws-grease-tracking")
    ats.start()

    send_client_hello(ats)
    wait_for_file_lines(ats.traffic_out, "Fingerprint: ", len(EXPECTED) + 1)

    # OpenSSL reassembles a ClientHello split across records before handing it
    # to the message callback, so the fragmented ClientHello must fingerprint
    # the same.
    send_client_hello(ats, "--fragment-size", "100")
    content = wait_for_file_lines(ats.traffic_out, f"Fingerprint: {re.escape(CHROME_JA4)}", 2)

    for method, fingerprint in EXPECTED.items():
        assert re.search(f"Fingerprint: {re.escape(fingerprint)}$", content, re.MULTILINE), f"Missing {method} fingerprint"
    # The third JAWS v2 section summarizes the extensions; g marks GREASE.
    assert re.search(r"JAWSV2: j2:[^|]+\|[^|]+\|\d+g-", content), "JAWSV2 should flag the GREASE extensions"

    result = ats.traffic_ctl("metric", "get", "proxy.process.ssl.client_hello_raw_parse_failure")
    assert result.returncode == 0, result.output
    assert re.search(r"^proxy\.process\.ssl\.client_hello_raw_parse_failure\s+0$", result.output, re.MULTILINE), result.output
