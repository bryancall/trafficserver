/** @file

  What one HTTP/2 origin session's responses normally take, learned from its own streams.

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

void
Http2OriginLatency::add(double log_seconds)
{
  if (_count < WARMUP_SAMPLES) {
    _warmup[_count++] = static_cast<float>(log_seconds);
    if (_count == WARMUP_SAMPLES) {
      std::array<float, WARMUP_SAMPLES> sorted = _warmup;
      std::sort(sorted.begin(), sorted.end());
      _q50 = sorted[WARMUP_SAMPLES / 2];
      // Seed the 90th percentile from the median absolute deviation rather than the 19th of 20
      // samples: two slow responses among the first 20 would otherwise set a limit many times the
      // usual one, and the session could then turn slow without ever crossing it.
      for (float &sample : sorted) {
        sample = std::abs(sample - static_cast<float>(_q50));
      }
      std::sort(sorted.begin(), sorted.end());
      _q90 = _q50 + Z90 * MAD_TO_SIGMA * sorted[WARMUP_SAMPLES / 2];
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

Http2SlowResponses::Verdict
Http2SlowResponses::note(bool judged, double log_seconds, double threshold, double normal, float spreads, int64_t sent_at,
                         int64_t now)
{
  if (!judged || log_seconds <= std::min(threshold, normal)) {
    _last_fast_at = now;
    _count        = 0;
    return Verdict::FAST;
  }
  if (log_seconds <= threshold) {
    // Within its own limit, so the slow ones counted restart if every one was judged by a rule at
    // least as loose: this response is within their limits too. One from a looser rule cannot
    // speak for a stricter rule's slow ones. Being over the session's normal, it does not show the
    // session answers quickly, so it leaves the time of the last fast response alone.
    if (spreads <= _counted_spreads) {
      _count = 0;
    }
    return Verdict::NEUTRAL;
  }
  if (sent_at <= _last_fast_at) {
    return Verdict::HELD;
  }
  _counted_spreads = _count == 0 ? spreads : std::min(_counted_spreads, spreads);
  _count           = std::min<uint8_t>(_count + 1, MAX_SAMPLES);
  return Verdict::COUNTED;
}
