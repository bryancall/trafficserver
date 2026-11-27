/** @file
 *
 *  Unit tests for how QUICApplicationMap counts the transactions that keep a closed connection
 *
 *  @section license License
 *
 *  Licensed to the Apache Software Foundation (ASF) under one
 *  or more contributor license agreements.  See the NOTICE file
 *  distributed with this work for additional information
 *  regarding copyright ownership.  The ASF licenses this file
 *  to you under the Apache License, Version 2.0 (the
 *  "License"); you may not use this file except in compliance
 *  with the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

#include <catch2/catch_test_macros.hpp>

#include <memory>

#include "iocore/net/quic/QUICApplication.h"
#include "iocore/net/quic/QUICApplicationMap.h"

namespace
{
// An application that reports a fixed number of held transactions, the first on a given stream.
class HeldApp : public QUICApplication
{
public:
  HeldApp(size_t held, QUICStreamId first_stream_id) : QUICApplication(nullptr), _held(held), _first_stream_id(first_stream_id) {}

  void
  on_stream_open(QUICStream & /* stream ATS_UNUSED */) override
  {
  }

  void
  on_stream_close(QUICStream & /* stream ATS_UNUSED */) override
  {
  }

  size_t
  held_transactions(QUICStreamId &first_stream_id) const override
  {
    if (this->_held > 0) {
      first_stream_id = this->_first_stream_id;
    }
    return this->_held;
  }

private:
  size_t       _held;
  QUICStreamId _first_stream_id;
};

// No stream has this id. The callers start the output with it, and it shows whether held_transactions() set it.
constexpr QUICStreamId UNSET = UINT64_MAX;
} // namespace

TEST_CASE("QUICApplicationMap counts held transactions over every application", "[quic]")
{
  QUICApplicationMap map;

  SECTION("Nothing held")
  {
    map.set_default(new HeldApp(0, 0));
    map.set(4, std::make_unique<HeldApp>(0, 4));

    QUICStreamId first_stream_id = UNSET;
    CHECK(map.held_transactions(first_stream_id) == 0);
    CHECK(first_stream_id == UNSET);
    CHECK_FALSE(map.is_in_use());
  }

  SECTION("The first application that holds a transaction names the stream")
  {
    // The default application holds nothing, so its stream must not be the one reported.
    map.set_default(new HeldApp(0, 0));
    map.set(4, std::make_unique<HeldApp>(2, 8));
    map.set(12, std::make_unique<HeldApp>(1, 12));

    QUICStreamId first_stream_id = UNSET;
    CHECK(map.held_transactions(first_stream_id) == 3);
    CHECK(first_stream_id == 8);
    CHECK(map.is_in_use());
  }

  SECTION("The default application alone")
  {
    map.set_default(new HeldApp(5, 16));

    QUICStreamId first_stream_id = UNSET;
    CHECK(map.held_transactions(first_stream_id) == 5);
    CHECK(first_stream_id == 16);
    CHECK(map.is_in_use());
  }
}
