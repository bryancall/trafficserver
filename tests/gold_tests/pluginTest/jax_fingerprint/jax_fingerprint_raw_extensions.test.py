'''
Verify which jax_fingerprint methods see every ClientHello extension on the wire.

OpenSSL's ClientHello API omits GREASE and extension types it does not
recognize, such as ALPS. JA4 and the v2 methods must still see them, while
the v1-compatible methods must keep the list OpenSSL reports so that their
output matches ja3_fingerprint and previously logged data.
'''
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
import sys

sys.path.insert(0, Test.TestDirectory)
from chrome_client_hello import expected_ja3_raw, expected_ja3_raw_v2, expected_ja4

Test.Summary = __doc__
Test.SkipUnless(Condition.PluginExists('jax_fingerprint.so'))

# Wireshark's JA4 for this Chrome ClientHello: 15 non-GREASE ciphers and 16
# non-GREASE extensions, including ALPS.
CHROME_JA4 = 't13d1516h2_8daaf6152771_e5627efa2ab1'
assert expected_ja4() == CHROME_JA4, expected_ja4()

# The v1 strings below assume OpenSSL, which drops GREASE and ALPS from its
# extension list.
EXPECTED = {
    'JA4': CHROME_JA4,
    'JA3_RAW': expected_ja3_raw(preserve_grease=False),
    'JA3_RAW_GREASE': expected_ja3_raw(preserve_grease=True),
    'JA3_RAW_V2': expected_ja3_raw_v2(preserve_grease=False),
    'JA3_RAW_GREASE_V2': expected_ja3_raw_v2(preserve_grease=True),
}

ts = Test.MakeATSProcess('ts', enable_tls=True)
ts.addDefaultSSLFiles()
ts.Disk.ssl_multicert_config.AddLine('dest_ip=* ssl_cert_name=server.pem ssl_key_name=server.key')
ts.Disk.records_config.update(
    {
        'proxy.config.ssl.server.cert.path': ts.Variables.SSLDir,
        'proxy.config.ssl.server.private_key.path': ts.Variables.SSLDir,
        'proxy.config.diags.debug.enabled': 1,
        'proxy.config.diags.debug.tags': 'jax_fingerprint',
    })
ts.Disk.plugin_config.AddLines([f'jax_fingerprint.so --method {method}' for method in EXPECTED])
ts.Disk.plugin_config.AddLine('jax_fingerprint.so --method JAWSV2 --jaws-grease-tracking')

for method, fingerprint in EXPECTED.items():
    ts.Disk.traffic_out.Content += Testers.ContainsExpression(
        f'Fingerprint: {re.escape(fingerprint)}$', f'Verify the {method} fingerprint.', reflags=re.MULTILINE)
# The third JAWS v2 section summarizes the extensions; g marks GREASE.
ts.Disk.traffic_out.Content += Testers.ContainsExpression(
    r'JAWSV2: j2:[^|]+\|[^|]+\|\d+g-', 'Verify JAWSV2 flags the GREASE extensions.')

tr = Test.AddTestRun('Send a Chrome ClientHello')
tr.Setup.Copy('chrome_client_hello.py')
tr.Processes.Default.Command = f'{sys.executable} chrome_client_hello.py {ts.Variables.ssl_port}'
tr.Processes.Default.ReturnCode = 0
tr.Processes.Default.Streams.stdout += Testers.ContainsExpression(
    f'Expected JA4: {CHROME_JA4}', 'The client should get a ServerHello.')
tr.Processes.Default.StartBefore(ts)
tr.StillRunningAfter = ts

Test.AddAwaitFileContainsTestRun(
    'Await every fingerprint', ts.Disk.traffic_out.AbsPath, 'Fingerprint: ', desired_count=len(EXPECTED) + 1)

# OpenSSL reassembles a ClientHello split across records before handing it to
# the message callback, so the fragmented ClientHello must fingerprint the same.
tr = Test.AddTestRun('Send a Chrome ClientHello split across records')
tr.Setup.Copy('chrome_client_hello.py')
tr.Processes.Default.Command = f'{sys.executable} chrome_client_hello.py --fragment-size 100 {ts.Variables.ssl_port}'
tr.Processes.Default.ReturnCode = 0
tr.Processes.Default.Streams.stdout += Testers.ContainsExpression(
    f'Expected JA4: {CHROME_JA4}', 'The client should get a ServerHello.')
tr.StillRunningAfter = ts

Test.AddAwaitFileContainsTestRun(
    'Await both JA4 fingerprints', ts.Disk.traffic_out.AbsPath, f'Fingerprint: {CHROME_JA4}', desired_count=2)

tr = Test.AddTestRun('Verify the raw ClientHello parsed')
tr.Processes.Default.Command = 'traffic_ctl metric get proxy.process.ssl.client_hello_raw_parse_failure'
tr.Processes.Default.Env = ts.Env
tr.Processes.Default.ReturnCode = 0
tr.Processes.Default.Streams.All = Testers.ContainsExpression(
    r'^proxy\.process\.ssl\.client_hello_raw_parse_failure\s+0$', 'The Chrome ClientHello should parse.', reflags=re.MULTILINE)
tr.StillRunningAfter = ts
