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

import re
import shutil

import pytest

from tools.uranium.services import ATSFactory, wait_for_file_lines

# Each entry is an openssl -sigalgs list and the IANA code points it puts on
# the wire. Every list includes an algorithm the RSA test certificate can sign
# with so that the handshake and request complete.
SIGALGS = [
    ("rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256", "2052-1027"),
    ("ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256", "1027-2052"),
    ("rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha384", "2052-1027-2053"),
]
METHODS = ["JA3_RAW_V2", "JA3_RAW_GREASE_V2"]


def test_jax_fingerprint_raw_v2_sigalgs(ats_factory: ATSFactory) -> None:
    """The raw v2 strings end with the signature algorithms in wire order.

    :param ats_factory: Factory owning the TLS server.
    """
    if shutil.which("openssl") is None:
        pytest.skip("openssl is required")
    ats = ats_factory.create("ts", enable_tls=True, enable_cache=False)
    if not ats.plugin_exists("jax_fingerprint.so"):
        pytest.skip("jax_fingerprint.so is required")
    ats.records.update(
        {
            "proxy.config.diags.debug.enabled": 1,
            "proxy.config.diags.debug.tags": "jax_fingerprint",
            "proxy.config.log.max_secs_per_buffer": 1,
        }
    )
    # The fingerprint is logged when the request header is read, before remap,
    # so no remap rule or origin is needed.
    ats.plugin_config.add_lines(
        [f"jax_fingerprint.so --standalone --method {method} --log-filename {method.lower()}" for method in METHODS]
    )
    ats.start()

    for sigalgs, _ in SIGALGS:
        result = ats.run_shell(
            "printf 'GET / HTTP/1.1\\r\\nHost: jax.server.test\\r\\nConnection: close\\r\\n\\r\\n' | "
            f"openssl s_client -connect 127.0.0.1:{ats.https_port} -servername jax.server.test "
            f"-sigalgs '{sigalgs}' -ign_eof"
        )
        assert result.returncode == 0, result.output
        assert re.search(r"HTTP/1\.1 \d{3}", result.output), result.output

    # The raw v2 string has seven comma-separated fields; the sixth holds the
    # signature algorithms. openssl s_client sends no ALPN extension here, so
    # the seventh is empty. One line is logged per connection, in order.
    for method in METHODS:
        content = wait_for_file_lines(ats.log_directory / f"{method.lower()}.log", f"{method}: ", len(SIGALGS))
        expected = r"[^\n]*".join(rf"{method}: [0-9-]+(,[0-9-]*){{4}},{code_points},\n" for _, code_points in SIGALGS)
        assert re.search(expected, content, re.MULTILINE), content
