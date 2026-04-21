'''
Verify that ja3_fingerprint.so --jaws and jax_fingerprint.so --method JAWS
produce identical JAWS v1 fingerprints for the same TLS ClientHello.

Both plugins are loaded globally.  A single TLS request is sent through ATS
so both plugins process the same ClientHello.  The ja3_fingerprint plugin
adds the fingerprint in the x-jaws header (on the server request) and the
jax_fingerprint plugin adds it in the x-jax header (on the client request,
which ATS copies to the server request).  After verifying that the origin
server receives both headers, a comparison step extracts the JAWS values
from the two plugin log files and asserts they are identical.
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
Test.SkipUnless(
    Condition.PluginExists('ja3_fingerprint.so'),
    Condition.PluginExists('jax_fingerprint.so'),
)

REPLAY_FILE = 'jax_jaws_check.replay.yaml'

# ======================================================================
# Process configuration
# ======================================================================

dns = Test.MakeDNServer('dns', default='127.0.0.1')

tr = Test.AddTestRun('Cross-check JAWS v1 fingerprints')

server = tr.AddVerifierServerProcess('server', REPLAY_FILE)
server.Streams.All += Testers.ContainsExpression(
    r'x-jaws:', 'Verify the ja3_fingerprint JAWS header reached the origin.', reflags=re.IGNORECASE)
server.Streams.All += Testers.ContainsExpression(
    r'x-jax:', 'Verify the jax_fingerprint JAWS header reached the origin.', reflags=re.IGNORECASE)

ts = Test.MakeATSProcess('ts', enable_cache=False, enable_tls=True)
ts.addDefaultSSLFiles()
ts.Disk.ssl_multicert_config.AddLine('dest_ip=* ssl_cert_name=server.pem ssl_key_name=server.key')

ts.Disk.records_config.update(
    {
        'proxy.config.ssl.server.cert.path': ts.Variables.SSLDir,
        'proxy.config.ssl.server.private_key.path': ts.Variables.SSLDir,
        'proxy.config.ssl.client.verify.server.policy': 'PERMISSIVE',
        'proxy.config.dns.nameservers': f'127.0.0.1:{dns.Variables.Port}',
        'proxy.config.dns.resolv_conf': 'NULL',
        'proxy.config.proxy_name': 'test.proxy.test',
        'proxy.config.diags.debug.enabled': 1,
        'proxy.config.diags.debug.tags': 'ja3_fingerprint|jax_fingerprint|http',
    })

# Plugin 1: ja3_fingerprint.so computes the JAWS v1 score from its own
# internal JA3 string and adds it as x-jaws on the server request
# (SEND_REQUEST_HDR hook).
ts.Disk.plugin_config.AddLine('ja3_fingerprint.so --jaws --ja3log')

# Plugin 2: jax_fingerprint.so computes the JAWS v1 score from its own
# JA3 construction and adds it as x-jax on the client request
# (READ_REQUEST_HDR hook via --standalone).
ts.Disk.plugin_config.AddLine(
    'jax_fingerprint.so --method JAWS --header x-jax --via-header x-jax-via '
    '--log-filename jax_fingerprint --standalone')

ts.Disk.remap_config.AddLine(f'map https://jaws.server.test https://jaws.backend.test:{server.Variables.https_port}')

# Register log files so we can await and compare their contents.
ja3_log_path = os.path.join(ts.Variables.LOGDIR, 'ja3_fingerprint.log')
ts.Disk.File(ja3_log_path, id='ja3_log')

jax_log_path = os.path.join(ts.Variables.LOGDIR, 'jax_fingerprint.log')
ts.Disk.File(jax_log_path, id='jax_log')

# ======================================================================
# Client
# ======================================================================

client = tr.AddVerifierClientProcess('client', REPLAY_FILE, http_ports=[ts.Variables.port], https_ports=[ts.Variables.ssl_port])

client.StartBefore(dns)
client.StartBefore(server)
client.StartBefore(ts)
tr.StillRunningAfter = ts

# ======================================================================
# Await log entries from both plugins before comparing
# ======================================================================

Test.AddAwaitFileContainsTestRun('Await ja3_fingerprint.log', ts.Disk.ja3_log.AbsPath, 'JAWS')
Test.AddAwaitFileContainsTestRun('Await jax_fingerprint.log', ts.Disk.jax_log.AbsPath, 'JAWS')

# ======================================================================
# Compare JAWS values from the two log files
# ======================================================================

tr_compare = Test.AddTestRun('Compare JAWS fingerprints from both plugins')
p = tr_compare.Processes.Default
p.Command = (f'python3 {Test.TestDirectory}/compare_jaws_headers.py '
             f'{ts.Disk.ja3_log.AbsPath} {ts.Disk.jax_log.AbsPath}')
p.ReturnCode = 0
p.Streams.All += Testers.ContainsExpression('PASS', 'The comparison script should report PASS.')
