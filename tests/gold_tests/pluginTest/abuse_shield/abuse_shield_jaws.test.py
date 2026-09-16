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

import sys

Test.Summary = "JAWS and JAWSV2 export fingerprints to abuse_shield"
Test.SkipUnless(Condition.PluginExists('abuse_shield.so'), Condition.PluginExists('jax_fingerprint.so'))


class JawsRegistryTest:

    def __init__(self, method: str, fingerprint: str, is_matching: bool) -> None:
        name = f"{method.lower()}{int(is_matching)}"
        ts = Test.MakeATSProcess(name, enable_tls=True)
        ts.addDefaultSSLFiles()
        ts.Disk.ssl_multicert_config.AddLine('dest_ip=* ssl_cert_name=server.pem ssl_key_name=server.key')
        ts.Disk.records_config.update(
            {
                'proxy.config.ssl.server.cert.path': ts.Variables.SSLDir,
                'proxy.config.ssl.server.private_key.path': ts.Variables.SSLDir,
            })
        options = " --jaws-grease-tracking" if method == "JAWSV2" else ""
        ts.Disk.plugin_config.AddLines(
            [f"jax_fingerprint.so --method {method} --export shield.jaws{options}", "abuse_shield.so shield.yaml"])
        value = fingerprint if is_matching else "nonmatching-fingerprint"
        ts.Disk.File(
            f"{ts.Variables.CONFIGDIR}/shield.yaml", typename="ats:config").AddLines(
                [
                    "global: {fingerprint_registry: shield.jaws}", "rules:", f"  - name: {method.lower()}",
                    f"    filter: {{fingerprints: {{{method}: ['{value}']}}}}", "    action: [close]"
                ])
        tr = Test.AddTestRun(f"{method}: {'reject matching' if is_matching else 'allow nonmatching'} ClientHello")
        expectation = "reject" if is_matching else "response"
        tr.Processes.Default.Command = (
            f"{sys.executable} {Test.TestDirectory}/tls_client_hello.py "
            f"--host 127.0.0.1 --port {ts.Variables.ssl_port} --expect {expectation}")
        tr.Processes.Default.ReturnCode = 0
        tr.Processes.Default.StartBefore(ts)
        tr.StillRunningAfter = ts

        tr = Test.AddTestRun(f"{method}: verify registry and enforcement metrics")
        tr.Processes.Default.Command = (
            "traffic_ctl metric get abuse_shield.fingerprints.matched abuse_shield.fingerprints.rejected "
            "abuse_shield.fingerprints.unavailable abuse_shield.fingerprints.missing_methods")
        tr.Processes.Default.Env = ts.Env
        tr.Processes.Default.ReturnCode = 0
        for metric in ["matched", "rejected", "unavailable", "missing_methods"]:
            expected = int(is_matching) if metric in ["matched", "rejected"] else 0
            tr.Processes.Default.Streams.stdout += Testers.ContainsExpression(
                rf"abuse_shield.fingerprints.{metric}\s+{expected}\b", f"Verify {method} {metric}")
        tr.StillRunningAfter = ts


# Fixed ClientHello: 771,49199,0-10-11-13-43,29,0 (tls_client_hello.py).
for is_matching in [False, True]:
    JawsRegistryTest("JAWS", "1-100|5-44000000680|1-10", is_matching)
    JawsRegistryTest("JAWSV2", "j2:1-8|1-2|5-6e|1-8|1-2", is_matching)
