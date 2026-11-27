/** @file

  Tests for the list of peers an OpenSSL QUIC listener read datagrams from.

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

#include "../P_QUICPeerList.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

namespace
{
IpEndpoint
peer(int port)
{
  IpEndpoint endpoint;
  REQUIRE(ats_ip_pton("127.0.0.1:" + std::to_string(port), &endpoint) == 0);
  return endpoint;
}

std::vector<int>
ports(std::vector<IpEndpoint> const &peers)
{
  std::vector<int> result;
  for (auto const &endpoint : peers) {
    result.push_back(ats_ip_port_host_order(&endpoint.sa));
  }
  return result;
}
} // namespace

TEST_CASE("A run of datagrams from one peer takes one entry", "[quic]")
{
  QUICPeerList list(4);
  list.record(peer(1000));
  list.record(peer(1000));
  list.record(peer(1001));
  list.record(peer(1000));

  CHECK(ports(list.peers()) == std::vector<int>{1000, 1001, 1000});
  CHECK_FALSE(list.full());
}

TEST_CASE("A peer the list has no room for fills it", "[quic]")
{
  QUICPeerList list(2);
  list.record(peer(1000));
  list.record(peer(1001));
  CHECK_FALSE(list.full());

  list.record(peer(1002));
  CHECK(list.full());
  CHECK(ports(list.peers()) == std::vector<int>{1000, 1001});
}

TEST_CASE("A datagram from the last peer does not fill a list at its limit", "[quic]")
{
  // The last entry already covers the datagram, so the listener can still check only the listed peers.
  QUICPeerList list(2);
  list.record(peer(1000));
  list.record(peer(1001));
  list.record(peer(1001));

  CHECK_FALSE(list.full());
  CHECK(ports(list.peers()) == std::vector<int>{1000, 1001});
}

TEST_CASE("Taking the list empties it and clears full", "[quic]")
{
  QUICPeerList list(1);
  list.record(peer(1000));
  list.record(peer(1001));
  REQUIRE(list.full());

  std::vector<IpEndpoint> taken;
  list.take(taken);
  CHECK(ports(taken) == std::vector<int>{1000});
  CHECK(list.peers().empty());
  CHECK_FALSE(list.full());

  // The next pass's datagrams go on the new list, and a run that began before the take still gets an entry.
  list.record(peer(1000));
  CHECK(ports(list.peers()) == std::vector<int>{1000});
}

TEST_CASE("Taking the list into one that still holds peers keeps only the new ones", "[quic]")
{
  // The two vectors trade buffers, so whatever the caller left in its own goes into the live list unless take()
  // clears it first. A leftover peer would be checked again, and could leave a full list with no room to record.
  QUICPeerList list(2);
  list.record(peer(1000));

  std::vector<IpEndpoint> taken{peer(2000), peer(2001)};
  list.take(taken);
  CHECK(ports(taken) == std::vector<int>{1000});
  CHECK(list.peers().empty());

  list.record(peer(1001));
  list.record(peer(1002));
  CHECK(ports(list.peers()) == std::vector<int>{1001, 1002});
  CHECK_FALSE(list.full());
}
