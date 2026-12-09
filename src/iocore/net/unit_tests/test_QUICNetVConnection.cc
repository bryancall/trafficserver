/** @file

  Catch based unit test for recycling a QUICNetVConnection through its allocator.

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

#include "../P_QUICNetProcessor.h"
#include "../P_QUICNetVConnection.h"
#include "iocore/eventsystem/EThread.h"
#include "iocore/net/ConnectionTracker.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <string>

namespace
{
// A tracking group pointer that shares ownership of @a token but points at no group, so
// release_inbound_connection_tracking() passes over it and only the member's destructor gives
// back the reference it holds. Its use count tells, without a sanitizer, whether the destructor ran.
std::shared_ptr<ConnectionTracker::Group>
tracking_token(std::shared_ptr<int> const &token)
{
  return {token, nullptr};
}

QUICNetVConnection *
allocate(EThread *t)
{
  return static_cast<QUICNetVConnection *>(quic_NetProcessor.allocate_vc(t));
}
} // end anonymous namespace

// destroy() returns a closed connection's memory to the allocator, and the next allocate_vc()
// constructs over it. free_thread() never clears the SNI name or _context, so only the destructor
// releases them, as it does the OpenSSL QUIC build's _cid_text and stream map buckets. Under
// AddressSanitizer, LeakSanitizer also reports the SNI names a skipped destructor drops.
TEST_CASE("A recycled QUICNetVConnection releases what the last connection held", "[QUICNetVConnection]")
{
  EThread *const t = this_ethread();
  REQUIRE(t != nullptr);

  std::string const name{"recycled.example.com"};

  SECTION("allocated on a net thread")
  {
    auto *vc = allocate(t);
    REQUIRE(vc != nullptr);
    for (int i = 0; i < 4; ++i) {
      auto const token = std::make_shared<int>(i);
      vc->set_sni_server_name(name);
      vc->enable_inbound_connection_tracking(tracking_token(token));
      REQUIRE(token.use_count() == 2);
      vc->destroy(t);
      CHECK(token.use_count() == 1);

      auto *next = allocate(t);
      INFO("the thread freelist must hand back the memory just freed, or nothing is constructed over it");
      REQUIRE(next == vc);
      vc = next;
    }
    vc->destroy(t);
  }

  SECTION("allocated on an accept thread")
  {
    auto *vc = allocate(nullptr);
    REQUIRE(vc != nullptr);
    REQUIRE(vc->from_accept_thread);

    auto const token = std::make_shared<int>(0);
    vc->set_sni_server_name(name);
    vc->enable_inbound_connection_tracking(tracking_token(token));
    vc->destroy(t);
    CHECK(token.use_count() == 1);
  }
}
