/** @file

  What an origin's HTTP/2 responses normally take, learned from the streams sent to it.

  @par License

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

#include "proxy/http2/Http2OriginLatency.h"

#include <algorithm>

void
Http2OriginLatency::add(double log_seconds)
{
  if (_count < WARMUP_SAMPLES) {
    _warmup[_count++] = static_cast<float>(log_seconds);
    if (_count == WARMUP_SAMPLES) {
      std::array<float, WARMUP_SAMPLES> sorted = _warmup;
      std::sort(sorted.begin(), sorted.end());
      _q50 = sorted[WARMUP_SAMPLES / 2];
      _q90 = sorted[(WARMUP_SAMPLES * 9) / 10];
    }
    return;
  }
  // Each estimate moves up by STEP * q when a response is above it and down by STEP * (1 - q) when
  // it is below, so it settles where a fraction q of responses fall below it.
  _q50 += log_seconds > _q50 ? STEP * 0.5 : -STEP * 0.5;
  _q90 += log_seconds > _q90 ? STEP * 0.9 : -STEP * 0.1;
}

double
Http2OriginLatency::threshold(double spreads, double floor_log_seconds) const
{
  double const spread = std::max((_q90 - _q50) / Z90, MIN_SPREAD);
  return std::min(MAX_THRESHOLD, std::max(floor_log_seconds, _q50 + spreads * spread));
}

Http2OriginLatency &
Http2OriginLatencyTable::get(uint64_t origin_key)
{
  if (_origins.size() >= MAX_ORIGINS && _origins.find(origin_key) == _origins.end()) {
    _origins.clear();
  }
  return _origins[origin_key];
}

Http2OriginLatency *
Http2OriginLatencyTable::find(uint64_t origin_key)
{
  auto const spot = _origins.find(origin_key);
  return spot == _origins.end() ? nullptr : &spot->second;
}

Http2OriginLatencyTable &
Http2OriginLatencyTable::for_this_thread()
{
  static thread_local Http2OriginLatencyTable table;
  return table;
}
