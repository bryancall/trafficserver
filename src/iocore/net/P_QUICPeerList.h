/** @file

  The peers an OpenSSL QUIC listener read datagrams from between its passes.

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

#pragma once

#include "tscore/ink_inet.h"

#include <cstddef>
#include <vector>

/** The peers a listener read datagrams from since it last checked its connections, so that it checks only theirs.
 *
 * The list holds at most a fixed number of entries rather than grow with a burst of datagrams. It is full once a
 * datagram came from a peer it had no room for, not merely once it reaches its limit, and the listener then checks
 * every connection instead.
 */
class QUICPeerList
{
public:
  explicit QUICPeerList(size_t limit) : _limit(limit) {}

  /// Notes a datagram from @a peer.
  void
  record(IpEndpoint const &peer)
  {
    // Datagrams from one peer tend to arrive together, and one entry covers the run, even in a full list.
    if (!this->_peers.empty() && ats_ip_addr_port_eq(&this->_peers.back().sa, &peer.sa)) {
      return;
    }
    if (this->_peers.size() < this->_limit) {
      this->_peers.push_back(peer);
    } else {
      this->_full = true;
    }
  }

  /// Whether a datagram came from a peer the list had no room for.
  bool
  full() const
  {
    return this->_full;
  }

  /// The peers recorded, in the order their datagrams arrived.
  std::vector<IpEndpoint> const &
  peers() const
  {
    return this->_peers;
  }

  /** Hands the recorded peers to @a out, in place of what it held, and starts a new, empty list that is not full.
   *
   * The two vectors trade buffers, so that taking the list from pass to pass does not allocate. @a out is cleared
   * first, since what it held would otherwise become the new list.
   */
  void
  take(std::vector<IpEndpoint> &out)
  {
    out.clear();
    out.swap(this->_peers);
    this->_full = false;
  }

private:
  size_t const            _limit;
  std::vector<IpEndpoint> _peers;
  bool                    _full = false;
};
