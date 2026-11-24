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
#include <cmath>

namespace
{
int32_t
to_units(double log_seconds)
{
  return static_cast<int32_t>(std::lround(log_seconds / Http2OriginLatency::UNIT));
}

// The steps, in units (STEP is 10 units): each estimate moves up by STEP * q when a response is
// above it and down by STEP * (1 - q) when it is below, so it settles where a fraction q of
// responses fall below it.
constexpr int32_t Q50_STEP      = 5;
constexpr int32_t Q90_STEP_UP   = 9;
constexpr int32_t Q90_STEP_DOWN = 1;
} // namespace

void
Http2OriginLatency::add(double log_seconds)
{
  int32_t const sample = to_units(log_seconds);
  if (!this->ready()) {
    std::lock_guard<std::mutex> lock(_warmup_mutex);
    if (!_ready.load(std::memory_order_relaxed)) {
      _warmup[_count++] = static_cast<float>(log_seconds);
      if (_count == WARMUP_SAMPLES) {
        std::array<float, WARMUP_SAMPLES> sorted = _warmup;
        std::sort(sorted.begin(), sorted.end());
        _q50.store(to_units(sorted[WARMUP_SAMPLES / 2]), std::memory_order_relaxed);
        _q90.store(to_units(sorted[(WARMUP_SAMPLES * 9) / 10]), std::memory_order_relaxed);
        _ready.store(true, std::memory_order_release);
      }
      return;
    }
  }
  // Two threads can read the same estimate and both move it; each still moves it one step.
  _q50.fetch_add(sample > _q50.load(std::memory_order_relaxed) ? Q50_STEP : -Q50_STEP, std::memory_order_relaxed);
  _q90.fetch_add(sample > _q90.load(std::memory_order_relaxed) ? Q90_STEP_UP : -Q90_STEP_DOWN, std::memory_order_relaxed);
}

double
Http2OriginLatency::threshold(double spreads, double floor_log_seconds) const
{
  double const q50    = this->median();
  double const spread = std::max((this->q90() - q50) / Z90, MIN_SPREAD);
  return std::min(MAX_THRESHOLD, std::max(floor_log_seconds, q50 + spreads * spread));
}

bool
Http2OriginLatency::claim_retirement(int64_t now, int64_t interval)
{
  int64_t last = _last_retired.load(std::memory_order_relaxed);
  do {
    if (last != 0 && now - last < interval) {
      return false;
    }
  } while (!_last_retired.compare_exchange_weak(last, now, std::memory_order_relaxed));
  return true;
}

std::shared_ptr<Http2OriginLatency>
Http2OriginLatencyTable::get(uint64_t origin_key)
{
  std::lock_guard<std::mutex> lock(_mutex);
  auto                        spot = _origins.find(origin_key);
  if (spot != _origins.end()) {
    return spot->second;
  }
  if (_origins.size() >= MAX_ORIGINS) {
    _origins.clear();
  }
  auto model = std::make_shared<Http2OriginLatency>();
  _origins.emplace(origin_key, model);
  return model;
}

size_t
Http2OriginLatencyTable::size() const
{
  std::lock_guard<std::mutex> lock(_mutex);
  return _origins.size();
}

Http2OriginLatencyTable &
Http2OriginLatencyTable::instance()
{
  static Http2OriginLatencyTable table;
  return table;
}
