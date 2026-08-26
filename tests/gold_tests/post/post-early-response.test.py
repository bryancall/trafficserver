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
import tempfile

### IMPORTANT NOTE ###
# This test requires nginx to be installed and in PATH.
###

from ports import get_port

Test.Summary = '''
Handle early response properly.
Using nginx as origin server as this was the only one that showed the issue.
Some of the tests may sound redundant, but it is to make sure we are not breaking anything with the latest changes.
'''

Test.ContinueOnFail = True
Test.SkipUnless(Condition.HasProgram("nginx", "nginx needs to be installed and in PATH for this test to run"))

# Original issue.
#
# In the nginx access log or in the terminal, we would see something like this if things go wrong:
# 127.0.0.1 - - [14/Oct/2025:13:28:47 +0100] "POST /?i=10 HTTP/1.1" < 286200 43 "-" "curl/8.7.0-DEV" "127.0.0.1"
# 127.0.0.1 - - [14/Oct/2025:13:28:47 +0100] "POST /?i=3 HTTP/1.1" < 285200 42 "-" "curl/8.7.0-DEV" "127.0.0.1"
# Down below is the truncated request, this shows as 400 in ATS as nginx thinks the request is malformed or something.
# 127.0.0.1 - - [14/Oct/2025:13:28:47 +0100] "456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123 ...
# 127.0.0.1 - - [14/Oct/2025:13:28:47 +0100] "POST /?i=12 HTTP/1.1" < 286200 43 "-" "curl/8.7.0-DEV" "127.0.0.1"
# 127.0.0.1 - - [14/Oct/2025:13:28:47 +0100] "POST /?i=13 HTTP/1.1" < 286200 43 "-" "curl/8.7.0-DEV" "127.0.0.1"
# This means that the incoming request is not fully read.
#
# The patch would let ATS to handle the early return properly and avoid leaving unprocessed data in the session.
#

# HTTP Connection Management Behavior Table
# ==========================================
# | Action        | 1xx                    | 2xx                    | 3xx                    | 4xx                    | 5xx                    |
# |---------------|------------------------|------------------------|------------------------|------------------------|------------------------|
# | Keep-Alive *5 | Keep the tunnel open *1| Keep the tunnel open *1| Keep the tunnel open *2| Keep the tunnel open *2| Keep the tunnel open *2|
# | Close         | Keep the tunnel open *3| Keep the tunnel open *3| Close the tunnel *4    | Close the tunnel *4    | Close the tunnel *4    |
#
# Footnotes:
# *1: Nothing suggests that the server is willing to close the connection
# *2: Although the status code indicates an error, the server is willing to keep the connection open for next request.
# *3: Connection: close header only means the server do not want to reuse the connection and it is not a request for immediate close
# *4: The server indicated an error so no need to send the rest of request, and the server is willing to close the connection
# *5: On HTTP/1.1 and above, Keep-Alive is the default behavior. Connections should be kept open unless there is Connection: close.
#
# Additional Guidance:
# - If the tunnel is kept open, the request body should be sent out completely unless the client stops sending it.
# - If the tunnel is closed, the server connection should be cleaned up and returned to the pool for future use.
#
# Test coverage matrix:
#                1xx              2xx                 3xx               4xx               5xx
# Keep-Alive    Test 2 (100)     Test 0 (buffered)   Test 3 (307)      Test 1 (420)      Test 6 (500)
#                                Test 0b (unbuf)
# Conn:close    N/A *6           Test 8 (200)        Test 4 (307)      Test 5 (420)      Test 7 (500)
#
# *6: 1xx + Connection: close is contradictory (informational response implying connection teardown).
#     nginx cannot produce this combination, so it is intentionally not tested.
#
# Test 9: HT_STATIC crash regression (server drops connection immediately).

# Common ATS configuration template (request buffering enabled — body is buffered before sending to server)
ATS_COMMON_CONFIG = '''
diags:
    debug:
        enabled: 1
        tags: http|http_tproxy
http:
    request_buffer_enabled: 1
    post_copy_size: 919430601
'''

# Unbuffered ATS configuration template (no request buffering — body streams directly client→server)
# Used for "tunnel alive" tests where we need the POST body tunnel to still be active when the
# server response arrives.  With buffering + localhost, the body completes too fast.
ATS_UNBUFFERED_CONFIG = '''
diags:
    debug:
        enabled: 1
        tags: http|http_tproxy
http:
    request_buffer_enabled: 0
    transaction_no_activity_timeout_in: 5
'''


# Helper function to configure an ATS process with common settings
def ConfigureATS(ts_process, server_process, path, number_of_redirections=0, buffered=True):
    """Configure ATS with common settings and remap rule."""
    base_config = ATS_COMMON_CONFIG if buffered else ATS_UNBUFFERED_CONFIG
    config = base_config + f"    number_of_redirections: {number_of_redirections}\n"
    ts_process.Disk.records_config.update(config)
    ts_process.Disk.remap_config.AddLine(f'map /{path}/ http://127.0.0.1:{server_process.Variables.Port}')


# Helper function to create a sleep test run
def AddSleepTest(test, name, seconds):
    """Create a test run that sleeps for a specified number of seconds.

    Useful for adding delays between tests or waiting for processes to settle.

    Args:
        test: The test object
        name: Name for the test run
        seconds: Number of seconds to sleep

    Returns:
        The created test run
    """
    tr = test.AddTestRun(name)
    tr.Command = f"sleep {seconds}"
    tr.Processes.Default.ReturnCode = 0
    return tr


# Function to create and configure an nginx server process
# status_code: HTTP status code to return (default: 200)
# connection_close: Whether to add Connection: close header (default: False)
def MakeNginxServer(test, name, status_code=200, ip='127.0.0.1', connection_close=False) -> 'Process':
    data_dir = os.path.join(test.RunDirectory, name)
    p = test.Processes.Process(name)
    port = get_port(p, "Port")

    # Config file
    temp_dir = tempfile.mkdtemp(prefix=f'nginx_test_{name}_', dir=test.RunDirectory)

    # Build response message based on status code
    if status_code == 200:
        response_message = "OK\\nargs: $args\\nhttp_content_length: $http_content_length\\n"
    elif status_code == 100:
        # For 100 Continue, use empty body (informational responses typically have no body)
        response_message = ""
    else:
        response_message = f"Status {status_code}\\n"

    # Force Connection: close by setting keepalive_timeout to 0
    # This makes nginx send "Connection: close" instead of "Connection: keep-alive"
    keepalive_setting = "keepalive_timeout 0;" if connection_close else "keepalive_timeout 65;"

    nginx_conf = f'''
    worker_processes 1;
    daemon off;
    error_log /dev/stderr info;
    pid {temp_dir}/nginx.pid;

    events {{
        worker_connections 1024;
    }}

    http {{
        # Setting most of the *_path variables so we can run this unprivileged and from a command line
        # Temp folders will be created in the test run directory. Nginx will create the dirs as needed.

        client_body_temp_path {temp_dir}/nginx_client_body;
        proxy_temp_path {temp_dir}/nginx_proxy;
        fastcgi_temp_path {temp_dir}/nginx_fastcgi;
        scgi_temp_path {temp_dir}/nginx_scgi;
        uwsgi_temp_path {temp_dir}/nginx_uwsgi;
        log_format  main  '$remote_addr - $remote_user [$time_local] "$request" < $request_length'
                        '$status $body_bytes_sent "$http_referer" '
                        '"$http_user_agent" "$http_x_forwarded_for"';
        access_log /dev/stdout main;

        sendfile            on;
        {keepalive_setting}
        server {{
            listen {port};
            client_max_body_size 300m;
            location / {{
                client_max_body_size 100M;
                add_header Content-Type text/plain;
                return {status_code} "{response_message}";
            }}
        }}
    }}
    '''

    # Save nginx config to file in test run directory (unique per server instance)
    nginx_conf_file = os.path.join(test.RunDirectory, f'nginx_{name}.conf')
    with open(nginx_conf_file, 'w') as f:
        f.write(nginx_conf)
    p.Command = f"nginx -c {nginx_conf_file}  -p {temp_dir}"
    p.Setup.MakeDir(data_dir)
    p.Variables.DataDir = data_dir
    p.Ready = When.PortOpen(port, ip)
    p.ReturnCode = Any(None, 0)
    return p


server = MakeNginxServer(Test, "server")
ts = Test.MakeATSProcess("ts")
ConfigureATS(ts, server, "200", number_of_redirections=1)

# Test case for server returning 2xx (200 OK) - Keep-Alive, unbuffered
# According to the table (*1), Keep-Alive should keep the tunnel open
# Using unbuffered so the client→server tunnel is still alive when the response arrives
server_200 = MakeNginxServer(Test, "server_200", status_code=200, connection_close=False)
ts_200 = Test.MakeATSProcess("ts_200")
ConfigureATS(ts_200, server_200, "200_unbuf", buffered=False)

# Test case for server returning 4xx (420) - Keep-Alive behavior
# According to the table (*2), Keep-Alive should keep the tunnel open
server_400 = MakeNginxServer(Test, "server_400", status_code=420)
ts_400 = Test.MakeATSProcess("ts_400")
ConfigureATS(ts_400, server_400, "400", buffered=False)

# Test case for server returning 1xx (100 Continue) - Keep-Alive behavior
# Note: nginx will send 100 Continue automatically when client sends Expect: 100-continue
# and then return 200 OK after receiving the body
# According to the table (*1), Keep-Alive should keep the tunnel open
server_100 = MakeNginxServer(Test, "server_100", status_code=200, connection_close=False)
ts_100 = Test.MakeATSProcess("ts_100")
ConfigureATS(ts_100, server_100, "100", number_of_redirections=1)

# Test case for server returning 3xx (307 Temporary Redirect) - Keep-Alive behavior
# Using 307 because it explicitly preserves the POST method
# number_of_redirections: 0 prevents ATS from following the redirect
# This allows us to test tunnel behavior when origin returns 3xx while tunnel is alive
# Using buffered=False so the client→server tunnel stays alive when nginx responds with 307
server_307 = MakeNginxServer(Test, "server_307", status_code=307)
ts_307 = Test.MakeATSProcess("ts_307")
ConfigureATS(ts_307, server_307, "307", buffered=False)

# Test case for server returning 3xx (307 Temporary Redirect) with Connection: close
# According to the table (*4), Connection: close should abort the tunnel for 3xx
server_307_close = MakeNginxServer(Test, "server_307_close", status_code=307, connection_close=True)
ts_307_close = Test.MakeATSProcess("ts_307_close")
ConfigureATS(ts_307_close, server_307_close, "307", buffered=False)

# Test case for server returning 4xx (420 Bad Request) with Connection: close
# According to the table (*4), Connection: close should abort the tunnel for 4xx
server_400_close = MakeNginxServer(Test, "server_400_close", status_code=420, connection_close=True)
ts_400_close = Test.MakeATSProcess("ts_400_close")
ConfigureATS(ts_400_close, server_400_close, "400", buffered=False)

# Test case for server returning 5xx (500 Internal Server Error) - Keep-Alive behavior
# According to the table (*2), Keep-Alive should keep the tunnel open
server_500 = MakeNginxServer(Test, "server_500", status_code=500, connection_close=False)
ts_500 = Test.MakeATSProcess("ts_500")
ConfigureATS(ts_500, server_500, "500", buffered=False)

# Test case for server returning 5xx (500 Internal Server Error) with Connection: close
# According to the table (*4), Connection: close should close the tunnel and abort POST body
server_500_close = MakeNginxServer(Test, "server_500_close", status_code=500, connection_close=True)
ts_500_close = Test.MakeATSProcess("ts_500_close")
ConfigureATS(ts_500_close, server_500_close, "500", buffered=False)

big_post_body = "0123456789" * 731070
big_post_body_path = os.path.join(Test.RunDirectory, "big_post_body")
with open(big_post_body_path, "w") as f:
    f.write(big_post_body)

large_post_body = "0123456789" * 73107  # ~731KB - smaller body for rate-limited and metric tests
large_post_body_path = os.path.join(Test.RunDirectory, "large_post_body")
with open(large_post_body_path, "w") as f:
    f.write(large_post_body)
# Test 0
test_run = Test.AddTestRun("post buffer test")
test_run.Processes.Default.StartBefore(server)
test_run.Processes.Default.StartBefore(ts)

test_run.Command = f"for i in {{{{1..50}}}}; do curl -H \"Expect:\" -d @big_post_body \"http://127.0.0.1:{ts.Variables.port}/200/?i=$$i\" -H \"Content-Type: text/plain\" -fsSv || exit 1; done"
ts.Disk.traffic_out.Content += Testers.ContainsExpression("HTTP/1.1 200", "Should receive 200 response")
ts.Disk.traffic_out.Content += Testers.ExcludesExpression("HTTP/1.1 4", "Should have no 4xx errors")
ts.Disk.traffic_out.Content += Testers.ExcludesExpression("HTTP/1.1 5", "Should have no 5xx errors")
test_run.StillRunningAfter = server
test_run.StillRunningAfter = ts
test_run.Processes.Default.ReturnCode = 0

# Test 0b: 2xx (200 OK) - Keep-Alive, unbuffered
# According to the table (*1), Keep-Alive should keep the tunnel open
# Unlike Test 0 (buffered), here the body is still streaming when the response arrives,
# so this exercises the "tunnel alive + 2xx → defer" path.
test_run_200 = Test.AddTestRun("post unbuffered test with 200 OK (Keep-Alive)")
test_run_200.Processes.Default.StartBefore(server_200)
test_run_200.Processes.Default.StartBefore(ts_200)

test_run_200.Command = f"for i in {{{{1..2}}}}; do curl --limit-rate 500k -H \"Expect:\" -d @large_post_body \"http://127.0.0.1:{ts_200.Variables.port}/200_unbuf/?i=$$i\" -H \"Content-Type: text/plain\" -sSv ; done"
# nginx `return 200` doesn't drain the POST body.  ATS holds the response until the body
# completes and then delivers it, so the client receives the 200 rather than a timeout.
ts_200.Disk.traffic_out.Content += Testers.ContainsExpression("status 200", "ATS should receive and defer the 200 response")
ts_200.Disk.traffic_out.Content += Testers.ContainsExpression("Tunnel alive", "Tunnel should be alive when 200 arrives")
ts_200.Disk.traffic_out.Content += Testers.ExcludesExpression(
    "Aborting tunnel", "Tunnel should NOT be aborted for 2xx with Keep-Alive")
ts_200.Disk.traffic_out.Content += Testers.ExcludesExpression(
    "HTTP/1.1 400 Bad Request", "Should all be OK, well, at least no 400 Bad Request.")
test_run_200.Processes.Default.Streams.stderr += Testers.ContainsExpression(
    "HTTP/1.1 200 OK", "Client should receive the deferred 200 response")
test_run_200.Processes.Default.Streams.stderr += Testers.ExcludesExpression(
    "HTTP/1.1 408", "Client should not receive a request timeout")
test_run_200.StillRunningAfter = server_200
test_run_200.StillRunningAfter = ts_200
test_run_200.Processes.Default.ReturnCode = 0

# Test 1: 4xx (420) - Keep-Alive behavior
# According to the table (*2), Keep-Alive should keep the tunnel open
test_run_400 = Test.AddTestRun("post unbuffered test with 420 response (Keep-Alive)")
test_run_400.Processes.Default.StartBefore(server_400)
test_run_400.Processes.Default.StartBefore(ts_400)

test_run_400.Command = f"for i in {{{{1..2}}}}; do curl --limit-rate 500k -H \"Expect:\" -d @large_post_body \"http://127.0.0.1:{ts_400.Variables.port}/400/?i=$$i\" -H \"Content-Type: text/plain\" -sSv ; done"
# nginx `return 420` doesn't read the POST body.  ATS holds the response until the body
# completes and then delivers it, so the client receives the 420 rather than a timeout.
ts_400.Disk.traffic_out.Content += Testers.ContainsExpression("status 420", "ATS should receive and defer the 420 response")
ts_400.Disk.traffic_out.Content += Testers.ContainsExpression("Tunnel alive", "Tunnel should be alive when 420 arrives")
ts_400.Disk.traffic_out.Content += Testers.ExcludesExpression(
    "Aborting tunnel", "Tunnel should NOT be aborted due to Connection: keep-alive")
ts_400.Disk.traffic_out.Content += Testers.ExcludesExpression(
    "HTTP/1.1 400 Bad Request", "Should all be OK, well, at least no 400 Bad Request.")
test_run_400.Processes.Default.Streams.stderr += Testers.ContainsExpression(
    "HTTP/1.1 420", "Client should receive the deferred 420 response")
test_run_400.Processes.Default.Streams.stderr += Testers.ExcludesExpression(
    "HTTP/1.1 408", "Client should not receive a request timeout")
test_run_400.StillRunningAfter = server_400
test_run_400.StillRunningAfter = ts_400
test_run_400.Processes.Default.ReturnCode = 0

# Test 2: 1xx (100 Continue) - Keep-Alive behavior. (only covered here, check below note.)
# According to the table (*1), Keep-Alive should keep the tunnel open.
# Main reason is to make sure we do not break anything here with the latest changes.
test_run_100 = Test.AddTestRun("post buffer test with 100 Continue response (Keep-Alive)")
test_run_100.Processes.Default.StartBefore(server_100)
test_run_100.Processes.Default.StartBefore(ts_100)

test_run_100.Command = f"for i in {{{{1..50}}}}; do curl -H \"Expect: 100-continue\" -d @big_post_body \"http://127.0.0.1:{ts_100.Variables.port}/100/?i=$$i\" -H \"Content-Type: text/plain\" -fsSv || exit 1; done"
ts_100.Disk.traffic_out.Content += Testers.ContainsExpression("HTTP/1.1 100 Continue", "Should receive 100 Continue response")
ts_100.Disk.traffic_out.Content += Testers.ContainsExpression("HTTP/1.1 200 OK", "Should receive 200 OK after POST body")
ts_100.Disk.traffic_out.Content += Testers.ExcludesExpression("HTTP/1.1 4", "Should have no 4xx errors")
ts_100.Disk.traffic_out.Content += Testers.ExcludesExpression("HTTP/1.1 5", "Should have no 5xx errors")
test_run_100.StillRunningAfter = server_100
test_run_100.StillRunningAfter = ts_100
test_run_100.Processes.Default.ReturnCode = 0

#
# Note: having a 100-continue with connection: close seems a bit contradictory, this could be the reason I couldn't find how to
# make nginx send a 100-continue response with Connection: close.

# Test 3: 3xx (307 Temporary Redirect) - Keep-Alive behavior
# With number_of_redirections: 0, ATS won't follow the redirect
# nginx will return 307 immediately while tunnel is still alive
# According to the table (*2), Keep-Alive should keep the tunnel open (no Connection: close)
# Using unbuffered + --limit-rate so the POST body tunnel is still active when nginx responds
test_run_307 = Test.AddTestRun("post unbuffered test with 307 redirect (Keep-Alive)")
test_run_307.Processes.Default.StartBefore(server_307)
test_run_307.Processes.Default.StartBefore(ts_307)

test_run_307.Command = f"for i in {{{{1..2}}}}; do curl --limit-rate 500k -H \"Expect:\" -d @large_post_body \"http://127.0.0.1:{ts_307.Variables.port}/307/?i=$$i\" -H \"Content-Type: text/plain\" -sSv ; done"
# nginx `return 307` doesn't read the POST body.  ATS holds the response until the body
# completes and then delivers it, so the client receives the 307 rather than a timeout.
ts_307.Disk.traffic_out.Content += Testers.ContainsExpression("status 307", "ATS should receive and defer the 307 response")
ts_307.Disk.traffic_out.Content += Testers.ContainsExpression("Tunnel alive", "Tunnel should be alive when 307 arrives")
ts_307.Disk.traffic_out.Content += Testers.ExcludesExpression(
    "Aborting tunnel", "Tunnel should NOT be aborted due to Connection: keep-alive")
ts_307.Disk.traffic_out.Content += Testers.ExcludesExpression(
    "HTTP/1.1 400 Bad Request", "Should all be OK, well, at least no 400 Bad Request.")
test_run_307.Processes.Default.Streams.stderr += Testers.ContainsExpression(
    "HTTP/1.1 307 Temporary Redirect", "Client should receive the deferred 307 response")
test_run_307.Processes.Default.Streams.stderr += Testers.ExcludesExpression(
    "HTTP/1.1 408", "Client should not receive a request timeout")
test_run_307.StillRunningAfter = server_307
test_run_307.StillRunningAfter = ts_307
test_run_307.Processes.Default.ReturnCode = 0

# Test 4: 3xx (307 Temporary Redirect) with Connection: close
# According to the table (*4), Connection: close should abort the tunnel
test_run_307_close = Test.AddTestRun("post unbuffered test with 307 redirect + Connection: close")
test_run_307_close.Processes.Default.StartBefore(server_307_close)
test_run_307_close.Processes.Default.StartBefore(ts_307_close)

test_run_307_close.Command = f"for i in {{{{1..5}}}}; do curl --limit-rate 500k -H \"Expect:\" -d @large_post_body \"http://127.0.0.1:{ts_307_close.Variables.port}/307/?i=$$i\" -H \"Content-Type: text/plain\" -fsSv || exit 1; done"
ts_307_close.Disk.traffic_out.Content += Testers.ContainsExpression("HTTP/1.1 307", "Should receive 307 response")
ts_307_close.Disk.traffic_out.Content += Testers.ContainsExpression("Tunnel alive", "Tunnel should be alive when 307 arrives")
ts_307_close.Disk.traffic_out.Content += Testers.ContainsExpression(
    "Aborting tunnel", "Tunnel should be aborted due to Connection: close")
ts_307_close.Disk.traffic_out.Content += Testers.ExcludesExpression("HTTP/1.1 4", "Should have no 4xx errors")
ts_307_close.Disk.traffic_out.Content += Testers.ExcludesExpression("HTTP/1.1 5", "Should have no 5xx errors")
test_run_307_close.StillRunningAfter = server_307_close
test_run_307_close.StillRunningAfter = ts_307_close
test_run_307_close.Processes.Default.ReturnCode = 0

# Test 5: 4xx (420) with Connection: close
# According to the table (*4), Connection: close should abort the tunnel
test_run_400_close = Test.AddTestRun("post unbuffered test with 420 error + Connection: close")
test_run_400_close.Processes.Default.StartBefore(server_400_close)
test_run_400_close.Processes.Default.StartBefore(ts_400_close)

test_run_400_close.Command = f"for i in {{{{1..5}}}}; do curl --limit-rate 500k -H \"Expect:\" -d @large_post_body \"http://127.0.0.1:{ts_400_close.Variables.port}/400/?i=$$i\" -H \"Content-Type: text/plain\" -fsSv ; done"
ts_400_close.Disk.traffic_out.Content += Testers.ContainsExpression("HTTP/1.1 420", "Should receive 420 response")
ts_400_close.Disk.traffic_out.Content += Testers.ContainsExpression("Tunnel alive", "Tunnel should be alive when 420 arrives")
ts_400_close.Disk.traffic_out.Content += Testers.ContainsExpression(
    "Aborting tunnel", "Tunnel should be aborted due to Connection: close")
ts_400_close.Disk.traffic_out.Content += Testers.ExcludesExpression("HTTP/1.1 400 Bad Request", "Should all be OK")
test_run_400_close.StillRunningAfter = server_400_close
test_run_400_close.StillRunningAfter = ts_400_close
test_run_400_close.Processes.Default.ReturnCode = 22  # curl returns 22 for HTTP 4xx/5xx errors

# Test 6: 5xx (500 Internal Server Error) - Keep-Alive behavior
# According to the table (*2), Keep-Alive should keep the tunnel open
test_run_500 = Test.AddTestRun("post unbuffered test with 500 Internal Server Error (Keep-Alive)")
test_run_500.Processes.Default.StartBefore(server_500)
test_run_500.Processes.Default.StartBefore(ts_500)

test_run_500.Command = f"for i in {{{{1..2}}}}; do curl --limit-rate 500k -H \"Expect:\" -d @large_post_body \"http://127.0.0.1:{ts_500.Variables.port}/500/?i=$$i\" -H \"Content-Type: text/plain\" -sSv ; done"
# nginx `return 500` doesn't read the POST body.  ATS holds the response until the body
# completes and then delivers it, so the client receives the 500 rather than a timeout.
ts_500.Disk.traffic_out.Content += Testers.ContainsExpression("status 500", "ATS should receive and defer the 500 response")
ts_500.Disk.traffic_out.Content += Testers.ContainsExpression("Tunnel alive", "Tunnel should be alive when 500 arrives")
ts_500.Disk.traffic_out.Content += Testers.ExcludesExpression(
    "Aborting tunnel", "Tunnel should NOT be aborted due to Connection: keep-alive")
ts_500.Disk.traffic_out.Content += Testers.ExcludesExpression(
    "HTTP/1.1 400 Bad Request", "Should all be OK, well, at least no 400 Bad Request.")
test_run_500.Processes.Default.Streams.stderr += Testers.ContainsExpression(
    "HTTP/1.1 500 Internal Server Error", "Client should receive the deferred 500 response")
test_run_500.Processes.Default.Streams.stderr += Testers.ExcludesExpression(
    "HTTP/1.1 408", "Client should not receive a request timeout")
test_run_500.StillRunningAfter = server_500
test_run_500.StillRunningAfter = ts_500
test_run_500.Processes.Default.ReturnCode = 0

# Test 7: 5xx (500 Internal Server Error) with Connection: close
# According to the table (*4), Connection: close should close the tunnel and abort POST body
test_run_500_close = Test.AddTestRun("post unbuffered test with 500 Internal Server Error + Connection: close")
test_run_500_close.Processes.Default.StartBefore(server_500_close)
test_run_500_close.Processes.Default.StartBefore(ts_500_close)

test_run_500_close.Command = f"for i in {{{{1..5}}}}; do curl --limit-rate 500k -H \"Expect:\" -d @large_post_body \"http://127.0.0.1:{ts_500_close.Variables.port}/500/?i=$$i\" -H \"Content-Type: text/plain\" -fsSv ; done"
ts_500_close.Disk.traffic_out.Content += Testers.ContainsExpression("HTTP/1.1 500", "Should receive 500 response")
ts_500_close.Disk.traffic_out.Content += Testers.ContainsExpression("Tunnel alive", "Tunnel should be alive when 500 arrives")
ts_500_close.Disk.traffic_out.Content += Testers.ContainsExpression(
    "Aborting tunnel", "Tunnel should be aborted due to Connection: close")
ts_500_close.Disk.traffic_out.Content += Testers.ExcludesExpression("HTTP/1.1 400 Bad Request", "Should all be OK")
test_run_500_close.StillRunningAfter = server_500_close
test_run_500_close.StillRunningAfter = ts_500_close
test_run_500_close.Processes.Default.ReturnCode = 22  # curl returns 22 for HTTP 4xx/5xx errors

# Test case for server returning 2xx (200 OK) with Connection: close
# According to the table (*3), Connection: close should keep the tunnel open for 2xx
server_200_close = MakeNginxServer(Test, "server_200_close", status_code=200, connection_close=True)
ts_200_close = Test.MakeATSProcess("ts_200_close")
ConfigureATS(ts_200_close, server_200_close, "200", buffered=False)

# Test 8: 2xx (200 OK) with Connection: close
# According to the table (*3), Connection: close should keep the tunnel open for 2xx
test_run_200_close = Test.AddTestRun("post unbuffered test with 200 OK + Connection: close")
test_run_200_close.Processes.Default.StartBefore(server_200_close)
test_run_200_close.Processes.Default.StartBefore(ts_200_close)

test_run_200_close.Command = f"for i in {{{{1..2}}}}; do curl --limit-rate 500k -H \"Expect:\" -d @large_post_body \"http://127.0.0.1:{ts_200_close.Variables.port}/200/?i=$$i\" -H \"Content-Type: text/plain\" -sSv ; done"
# nginx `return 200` + Connection: close doesn't drain the POST body.  Per the table (*3),
# Connection: close is not a request for immediate abort, so ATS keeps the tunnel open, lets the
# body finish, and then delivers the 200 to the client.
ts_200_close.Disk.traffic_out.Content += Testers.ContainsExpression("status 200", "ATS should receive and defer the 200 response")
ts_200_close.Disk.traffic_out.Content += Testers.ContainsExpression("Tunnel alive", "Tunnel should be alive when 200 arrives")
ts_200_close.Disk.traffic_out.Content += Testers.ExcludesExpression(
    "Aborting tunnel", "Tunnel should NOT be aborted for 2xx even with Connection: close")
ts_200_close.Disk.traffic_out.Content += Testers.ExcludesExpression(
    "HTTP/1.1 400 Bad Request", "Should all be OK, well, at least no 400 Bad Request.")
test_run_200_close.Processes.Default.Streams.stderr += Testers.ContainsExpression(
    "HTTP/1.1 200 OK", "Client should receive the deferred 200 response")
test_run_200_close.Processes.Default.Streams.stderr += Testers.ExcludesExpression(
    "HTTP/1.1 408", "Client should not receive a request timeout")
test_run_200_close.StillRunningAfter = server_200_close
test_run_200_close.StillRunningAfter = ts_200_close
test_run_200_close.Processes.Default.ReturnCode = 0

# Test 9: Server drops connection immediately (no response) with request_buffer_enabled + no redirections
# This exercises the tunnel_handler_post_server path where ua_producer is HT_STATIC (vc=0x1)
# and enable_redirection=false.  Before the fix, ATS would SIGSEGV calling do_io_read on the
# STATIC sentinel (0x1) because the code assumed ua_producer->vc was always a real VConnection.
# We use a simple TCP server that accepts the connection and immediately closes it.
server_drop_script = os.path.join(Test.RunDirectory, "server_drop.py")
with open(server_drop_script, "w") as f:
    f.write(
        '''
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(128)
# Handle enough connections for all test iterations
for _ in range(60):
    try:
        conn, _ = s.accept()
        # Read a bit of headers then immediately close - simulate server drop
        conn.recv(4096)
        conn.close()
    except Exception:
        pass
s.close()
''')

ts_drop = Test.MakeATSProcess("ts_drop")
drop_port = get_port(ts_drop, "drop_server_port")
ts_drop.Disk.records_config.update(
    f'''
diags:
    debug:
        enabled: 1
        tags: http
http:
    request_buffer_enabled: 1
    post_copy_size: 919430601
    number_of_redirections: 0
    connect_attempts_timeout: 2
    transaction_active_timeout_in: 3
''')
ts_drop.Disk.remap_config.AddLine(f'map /drop/ http://127.0.0.1:{drop_port}')

test_run_drop = Test.AddTestRun("post buffer test with server dropping connection (HT_STATIC crash regression)")
p_drop_server = test_run_drop.Processes.Process("drop_server")
p_drop_server.Command = f"python3 {server_drop_script} {drop_port}"
p_drop_server.Ready = When.PortOpen(drop_port)
p_drop_server.ReturnCode = Any(None, 0, -2, -9, -15)
test_run_drop.Processes.Default.StartBefore(p_drop_server)
test_run_drop.Processes.Default.StartBefore(ts_drop)

# Send a few POST requests with a reasonably large body.  Without the fix, ATS would crash
# (SIGSEGV in tunnel_handler_post_server) on the first or second request.
test_run_drop.Command = f"for i in {{{{1..5}}}}; do curl -H \"Expect:\" -d @large_post_body \"http://127.0.0.1:{ts_drop.Variables.port}/drop/?i=$$i\" -H \"Content-Type: text/plain\" -sSo /dev/null --max-time 5 ; done; true"
# ATS should stay alive (not crash) and return 502 Bad Gateway for the failed connections.
ts_drop.Disk.traffic_out.Content += Testers.ExcludesExpression("FATAL", "ATS should not crash")
test_run_drop.StillRunningAfter = ts_drop
test_run_drop.Processes.Default.ReturnCode = 0

#--------------------------------------------------------------------------
# All tests completed - Now verify metrics (could be another better way to verify this, but this works for now)
#--------------------------------------------------------------------------

# ToDo: This could be done better, just not success cases here.

# Wait for all transactions to fully complete and update stats. Just checking for errors here, if any error in success cases, then this will fail early.
AddSleepTest(Test, "wait for all stats to update", 10)

# Note: Metric checks via traffic_ctl are not used here because the JSONRPC Unix domain
# socket path exceeds the 107-character kernel limit for some of the longer process names
# (e.g. ts_400_close, ts_500_close). The important verification is already done above via
# content checks on traffic.out: Tunnel alive, no Aborting tunnel, correct status codes,
# and no 400 Bad Request errors.

#-----
