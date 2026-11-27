/** @file
 *
 *  A brief file description
 *
 *  @par License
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

#include "iocore/net/quic/QUICApplicationMap.h"

QUICApplication *
QUICApplicationMap::get(QUICStreamId id)
{
  auto it = this->_map.find(id);
  if (it == this->_map.end()) {
    return this->_default_app;
  } else {
    return it->second.get();
  }
}

void
QUICApplicationMap::set(QUICStreamId id, std::unique_ptr<QUICApplication> app)
{
  this->_map[id] = std::move(app);
}

void
QUICApplicationMap::set_default(QUICApplication *app)
{
  this->_default_app = app;
}

// Derived from held_transactions(), so that the free of a closed connection and the warning about one that is kept
// cannot disagree on what holds it.
bool
QUICApplicationMap::is_in_use() const
{
  QUICStreamId first_stream_id = 0;
  return this->held_transactions(first_stream_id) > 0;
}

size_t
QUICApplicationMap::held_transactions(QUICStreamId &first_stream_id) const
{
  size_t held = 0;
  auto   add  = [&](QUICApplication const *app) {
    // No stream has this id, so an application that holds a transaction but names no stream cannot pass for stream 0.
    QUICStreamId first = UINT64_MAX;
    size_t const n     = app->held_transactions(first);
    if (held == 0 && n > 0) {
      first_stream_id = first;
    }
    held += n;
  };
  if (this->_default_app != nullptr) {
    add(this->_default_app);
  }
  for (auto const &[id, app] : this->_map) {
    add(app.get());
  }
  return held;
}
