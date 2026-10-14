'''
Verify that jax_fingerprint's JA3_RAW_V2 and JA3_RAW_GREASE_V2 strings end with
the ALPN protocol IDs of a live ClientHello, hex encoded and in the order the
client sent them.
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

import os
import re

Test.Summary = __doc__
Test.SkipUnless(Condition.PluginExists('jax_fingerprint.so'))

# Each entry is an openssl -alpn list, or None to send no ALPN extension, and
# the field it should produce. Every list offers only HTTP/1.1 among the
# protocols Traffic Server speaks so that the HTTP/1.1 request completes.
ALPNS = [
    ('http/1.1', '687474702f312e31'),
    ('acme-tls/1,http/1.1', '61636d652d746c732f31-687474702f312e31'),
    ('http/1.1,h3-29,http/1.1', '687474702f312e31-68332d3239-687474702f312e31'),
    (None, ''),
]
METHODS = ['JA3_RAW_V2', 'JA3_RAW_GREASE_V2']

ts = Test.MakeATSProcess('ts', enable_cache=False, enable_tls=True)
ts.addDefaultSSLFiles()
ts.Disk.ssl_multicert_config.AddLine('dest_ip=* ssl_cert_name=server.pem ssl_key_name=server.key')
ts.Disk.records_config.update(
    {
        'proxy.config.ssl.server.cert.path': ts.Variables.SSLDir,
        'proxy.config.ssl.server.private_key.path': ts.Variables.SSLDir,
        'proxy.config.diags.debug.enabled': 1,
        'proxy.config.diags.debug.tags': 'jax_fingerprint',
        'proxy.config.log.max_secs_per_buffer': 1,
    })
# The fingerprint is logged when the request header is read, before remap, so
# no remap rule or origin is needed.
ts.Disk.plugin_config.AddLines(
    [f'jax_fingerprint.so --standalone --method {method} --log-filename {method.lower()}' for method in METHODS])

# The raw v2 string has seven comma-separated fields; the seventh holds the
# ALPN protocol IDs. One line is logged per connection, in order.
logs = []
for method in METHODS:
    log = ts.Disk.File(os.path.join(ts.Variables.LOGDIR, f'{method.lower()}.log'), id=method.lower())
    log.Content += Testers.ContainsExpression(
        r'[^\n]*'.join(rf'{method}: [0-9-]+(,[0-9-]*){{5}},{field}\n' for _, field in ALPNS),
        f'Verify each {method} string ends with the hex-encoded ALPN protocol IDs in wire order.',
        reflags=re.MULTILINE)
    logs.append((method, log))

for i, (alpn, _) in enumerate(ALPNS):
    alpn_arg = f"-alpn '{alpn}' " if alpn else ''
    tr = Test.AddTestRun(f'Connect with -alpn {alpn}' if alpn else 'Connect without ALPN')
    tr.Processes.Default.Command = (
        "printf 'GET / HTTP/1.1\\r\\nHost: jax.server.test\\r\\nConnection: close\\r\\n\\r\\n' | "
        f"openssl s_client -connect 127.0.0.1:{ts.Variables.ssl_port} -servername jax.server.test "
        f"{alpn_arg}-ign_eof")
    tr.ReturnCode = 0
    tr.Processes.Default.Streams.All += Testers.ContainsExpression(
        r'HTTP/1\.1 \d{3}', 'Verify the request reached Traffic Server over TLS.')
    if i == 0:
        tr.Processes.Default.StartBefore(ts)
    tr.StillRunningAfter = ts

for method, log in logs:
    Test.AddAwaitFileContainsTestRun(
        f'Await a {method} string for every connection', log.AbsPath, f'{method}: ', desired_count=len(ALPNS))
