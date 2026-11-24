/** @file

  A test plugin that rejects every TLS connection by reenabling a TLS hook with
  TS_EVENT_ERROR, or with --continue lets every connection go on, optionally
  after holding the hook for a while.

  Options:
    --hook=<vconn_start|client_hello|cert>  The hook to reject at (default vconn_start).
    --async                                 Reenable from a scheduled continuation rather
                                            than from within the hook.
    --delay=<milliseconds>                  How long --async waits before it reenables
                                            (default 100).
    --pool=<net|task>                       The thread pool --async reenables from
                                            (default net).
    --continue                              Reenable with TS_EVENT_CONTINUE instead, so the
                                            handshake goes on.
    --block-thread=<milliseconds>           Keep the hook's thread busy for this long right
                                            after the hook returns.
    --check-thread                          Add a second hook on the same hook that logs
                                            whether it runs on the first hook's thread.

  @section license License

  Licensed to the Apache Software Foundation (ASF) under one
  or more contributor license agreements.  See the NOTICE file
  distributed with this work for additional information
  regarding copyright ownership.  The ASF licenses this file
  to you under the Apache License, Version 2.0 (the
  "License"); you may not use this file except in compliance
  with the License.  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
 */

#include <charconv>
#include <chrono>
#include <string_view>
#include <thread>

#include <ts/ts.h>

namespace
{
constexpr char PLUGIN_NAME[] = "tls_hook_reject";

DbgCtl dbg_ctl{PLUGIN_NAME};

bool         reenable_async = false;
TSHRTime     reenable_delay = 100;
TSThreadPool reenable_pool  = TS_THREAD_POOL_NET;
TSEvent      reenable_event = TS_EVENT_ERROR;
TSHRTime     block_thread   = 0;
int          thread_arg     = -1;

char const *
reenable_verb()
{
  return reenable_event == TS_EVENT_ERROR ? "Rejecting" : "Continuing";
}

/// Parse a positive number of milliseconds, or return false.
bool
parse_milliseconds(std::string_view text, TSHRTime &value)
{
  TSHRTime parsed   = 0;
  auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), parsed);
  if (error != std::errc{} || end != text.data() + text.size() || parsed <= 0) {
    return false;
  }
  value = parsed;
  return true;
}

int
reenable_later(TSCont cont, TSEvent /* event */, void * /* edata */)
{
  auto vconn = static_cast<TSVConn>(TSContDataGet(cont));

  Dbg(dbg_ctl, "%s connection %p asynchronously", reenable_verb(), vconn);
  TSVConnReenableEx(vconn, reenable_event);
  TSContDestroy(cont);
  return TS_SUCCESS;
}

int
block_hook_thread(TSCont cont, TSEvent /* event */, void * /* edata */)
{
  Dbg(dbg_ctl, "Blocking the hook's thread for %lld ms", static_cast<long long>(block_thread));
  std::this_thread::sleep_for(std::chrono::milliseconds(block_thread));
  TSContDestroy(cont);
  return TS_SUCCESS;
}

int
handle_tls_hook(TSCont /* cont */, TSEvent /* event */, void *edata)
{
  auto vconn = static_cast<TSVConn>(edata);

  if (thread_arg >= 0) {
    TSUserArgSet(vconn, thread_arg, TSThreadSelf());
  }
  if (block_thread > 0) {
    TSContScheduleOnThread(TSContCreate(block_hook_thread, TSMutexCreate()), 0, TSEventThreadSelf());
  }

  if (reenable_async) {
    TSCont later = TSContCreate(reenable_later, TSMutexCreate());

    TSContDataSet(later, vconn);
    TSContScheduleOnPool(later, reenable_delay, reenable_pool);
    return TS_SUCCESS;
  }

  Dbg(dbg_ctl, "%s connection %p", reenable_verb(), vconn);
  TSVConnReenableEx(vconn, reenable_event);
  return TS_SUCCESS;
}

int
check_hook_thread(TSCont /* cont */, TSEvent /* event */, void *edata)
{
  auto vconn = static_cast<TSVConn>(edata);
  bool same  = TSUserArgGet(vconn, thread_arg) == TSThreadSelf();

  Dbg(dbg_ctl, "The second hook runs on %s", same ? "the first hook's thread" : "another thread");
  TSVConnReenable(vconn);
  return TS_SUCCESS;
}

} // namespace

void
TSPluginInit(int argc, const char *argv[])
{
  TSPluginRegistrationInfo info;

  info.plugin_name   = PLUGIN_NAME;
  info.vendor_name   = "Apache Software Foundation";
  info.support_email = "dev@trafficserver.apache.org";
  if (TSPluginRegister(&info) != TS_SUCCESS) {
    TSError("[%s] Plugin registration failed", PLUGIN_NAME);
    return;
  }

  TSHttpHookID hook         = TS_VCONN_START_HOOK;
  bool         check_thread = false;

  for (int i = 1; i < argc; ++i) {
    std::string_view const arg{argv[i]};

    if (arg == "--async") {
      reenable_async = true;
    } else if (arg.starts_with("--delay=")) {
      if (!parse_milliseconds(arg.substr(sizeof("--delay=") - 1), reenable_delay)) {
        TSError("[%s] --delay needs a positive number of milliseconds: %s", PLUGIN_NAME, argv[i]);
      }
    } else if (arg == "--pool=net") {
      reenable_pool = TS_THREAD_POOL_NET;
    } else if (arg == "--pool=task") {
      reenable_pool = TS_THREAD_POOL_TASK;
    } else if (arg == "--continue") {
      reenable_event = TS_EVENT_CONTINUE;
    } else if (arg.starts_with("--block-thread=")) {
      if (!parse_milliseconds(arg.substr(sizeof("--block-thread=") - 1), block_thread)) {
        TSError("[%s] --block-thread needs a positive number of milliseconds: %s", PLUGIN_NAME, argv[i]);
      }
    } else if (arg == "--check-thread") {
      check_thread = true;
    } else if (arg == "--hook=vconn_start") {
      hook = TS_VCONN_START_HOOK;
    } else if (arg == "--hook=client_hello") {
      hook = TS_SSL_CLIENT_HELLO_HOOK;
    } else if (arg == "--hook=cert") {
      hook = TS_SSL_CERT_HOOK;
    } else {
      TSError("[%s] Unknown argument: %s", PLUGIN_NAME, argv[i]);
    }
  }

  if (check_thread &&
      TSUserArgIndexReserve(TS_USER_ARGS_VCONN, PLUGIN_NAME, "thread of the first hook", &thread_arg) != TS_SUCCESS) {
    TSError("[%s] Could not reserve a connection argument", PLUGIN_NAME);
    check_thread = false;
  }

  TSHttpHookAdd(hook, TSContCreate(handle_tls_hook, nullptr));
  if (check_thread) {
    TSHttpHookAdd(hook, TSContCreate(check_hook_thread, nullptr));
  }
}
