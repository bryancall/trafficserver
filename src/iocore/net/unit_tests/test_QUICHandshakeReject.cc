/** @file

  Catch based unit test for how an OpenSSL QUIC connection reports a plugin's
  TLS handshake reject.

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

#include "../P_QUICNetVConnection.h"
#include "iocore/net/SSLAPIHooks.h"
#include "ts/InkAPIPrivateIOCore.h"

#include <catch2/catch_test_macros.hpp>

namespace
{
// A ClientHello hook that neither accepts nor rejects, so the connection stays parked in the
// hook until the test reenables it, as it would while a plugin works asynchronously.
int
park_in_client_hello_hook(TSCont, TSEvent, void *)
{
  return 0;
}

using HookState = TLSEventSupport::SSLHandshakeHookState;
} // namespace

TEST_CASE("OpenSSL QUIC connection reports a ClientHello hook reject")
{
  auto *hook = new INKContInternal(park_in_client_hello_hook, nullptr);
  SSLAPIHooks::instance()->append(TSSslHookInternalID(TS_SSL_CLIENT_HELLO_HOOK), hook);

  auto *vc = new QUICNetVConnection();
  CHECK_FALSE(vc->is_handshake_rejected());

  vc->callHooks(TS_EVENT_SSL_CLIENT_HELLO);
  REQUIRE(vc->get_handshake_hook_state() == HookState::HANDSHAKE_HOOKS_CLIENT_HELLO_INVOKE);

  SECTION("a reject is reported")
  {
    vc->reenable(TS_EVENT_ERROR);
    CHECK(vc->is_handshake_rejected());
  }

  SECTION("an accept is not reported as a reject")
  {
    vc->reenable(TS_EVENT_CONTINUE);
    CHECK_FALSE(vc->is_handshake_rejected());
  }

  delete vc;
  SSLAPIHooks::instance()->clear();
  delete hook;
}
