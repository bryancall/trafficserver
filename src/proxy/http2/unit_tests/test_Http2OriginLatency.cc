/** @file

    Unit tests for Http2OriginLatency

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

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_floating_point.hpp>

#include <cmath>
#include <random>

#include "proxy/http2/Http2OriginLatency.h"

using Catch::Matchers::WithinAbs;

TEST_CASE("Http2OriginLatency warms up before judging", "[http2][origin_latency]")
{
  Http2OriginLatency model;
  for (uint32_t i = 0; i + 1 < Http2OriginLatency::WARMUP_SAMPLES; ++i) {
    model.add(std::log(0.025));
    CHECK_FALSE(model.ready());
  }
  model.add(std::log(0.025));
  CHECK(model.ready());
  CHECK_THAT(model.median(), WithinAbs(std::log(0.025), 1e-5));
}

TEST_CASE("Http2OriginLatency seeds its quantiles from the warm-up", "[http2][origin_latency]")
{
  Http2OriginLatency model;
  // 1 ms to 20 ms, out of order: the median is the 11th smallest, and the 90th percentile sits
  // Z90 * MAD_TO_SIGMA median absolute deviations above it, about 26 ms.
  for (uint32_t i = 0; i < Http2OriginLatency::WARMUP_SAMPLES; ++i) {
    uint32_t const ms = (i * 7) % Http2OriginLatency::WARMUP_SAMPLES + 1;
    model.add(std::log(ms / 1000.0));
  }
  CHECK_THAT(model.median(), WithinAbs(std::log(0.011), 1e-5));
  CHECK_THAT(model.q90(), WithinAbs(std::log(0.02596), 1e-3));
}

namespace
{
// The first 20 response times, in ms, of a lab connection whose detector never fired (hera, 12/4,
// fz-turn-s5-dbg-r2): mostly about 20 ms, with two slow outliers.
constexpr double WIDE_WARMUP_MS[] = {67, 294, 52, 16, 19, 11, 14, 6, 359, 17, 12, 47, 28, 25, 76, 11, 19, 4, 23, 88};
// What the same connection answered once it turned sick: a queue building up behind slow responses.
constexpr double SICK_RAMP_MS[] = {334,  689,  663,  1433, 2120, 1911, 2904, 3626, 4166, 3922,
                                   4682, 4451, 4274, 4269, 4061, 4324, 4077, 4080, 4061, 4572};
} // namespace

TEST_CASE("Http2OriginLatency is not widened by two slow warm-up responses", "[http2][origin_latency]")
{
  Http2OriginLatency model;
  for (double const ms : WIDE_WARMUP_MS) {
    model.add(std::log(ms / 1000.0));
  }
  REQUIRE(model.ready());
  CHECK_THAT(model.median(), WithinAbs(std::log(0.023), 1e-5));
  // Seeding the 90th percentile from the second-largest of 20 set this at about 9 s.
  CHECK(std::exp(model.threshold(3, std::log(0.5))) < 1.0);
}

TEST_CASE("Http2OriginLatency catches a session that turns slow after a wide warm-up", "[http2][origin_latency]")
{
  // The same steps as Http2ConnectionState::note_outbound_response with every request through one
  // rule at Http2OriginLatency::LEARN_SPREADS: a response over the threshold is not learned, and the
  // session is retired once 5 responses over it follow the last fast one. Requests go out one at a
  // time, each when the one before it is answered.
  Http2OriginLatency model;
  for (double const ms : WIDE_WARMUP_MS) {
    model.add(std::log(ms / 1000.0));
  }
  for (int i = 0; i < 27; ++i) {
    model.add(std::log(0.025));
  }
  Http2SlowResponses slow;
  int                caught_at = -1;
  int                i         = 0;
  int64_t            clock_ms  = 1;
  for (double const ms : SICK_RAMP_MS) {
    double const x         = std::log(ms / 1000.0);
    double const threshold = model.threshold(Http2OriginLatency::LEARN_SPREADS, std::log(0.5));
    if (x <= threshold) {
      model.add(x);
    }
    int64_t const sent_at  = clock_ms;
    clock_ms              += static_cast<int64_t>(ms);
    slow.note(true, x, threshold, threshold, Http2OriginLatency::LEARN_SPREADS, sent_at, clock_ms);
    if (slow.count() >= 5) {
      caught_at = i;
      break;
    }
    ++i;
  }
  // The lab connection was never caught; it should be within its first 10 slow responses.
  CHECK(caught_at >= 0);
  CHECK(caught_at < 10);
}

namespace
{
// Limits for the counter tests, in log seconds: a rule at 1 spread, the session's normal at
// LEARN_SPREADS, and looser rules at 5 and 50 spreads.
double const T1     = std::log(0.1);
double const NORMAL = std::log(0.3);
double const T5     = std::log(1.0);
double const T50    = std::log(60.0);

using Verdict = Http2SlowResponses::Verdict;

/// One response through a rule with @a spreads and limit @a threshold, sent at @a sent_at, taking @a seconds.
Verdict
respond(Http2SlowResponses &slow, float spreads, double threshold, double seconds, int64_t sent_at, int64_t now)
{
  double const normal = spreads > Http2OriginLatency::LEARN_SPREADS ? NORMAL : std::max(threshold, NORMAL);
  return slow.note(true, std::log(seconds), threshold, normal, spreads, sent_at, now);
}
} // namespace

TEST_CASE("Http2SlowResponses counts slow responses sent since the last fast one", "[http2][origin_latency]")
{
  Http2SlowResponses slow;

  SECTION("a response during the warm-up is fast")
  {
    CHECK(slow.note(false, std::log(30.0), 0, 0, 3, 1, 2) == Verdict::FAST);
    CHECK(slow.last_fast_at() == 2);
    CHECK(slow.count() == 0);
  }

  SECTION("a fast response restarts the count")
  {
    CHECK(respond(slow, 3, NORMAL, 1.0, 10, 20) == Verdict::COUNTED);
    CHECK(respond(slow, 3, NORMAL, 1.0, 11, 21) == Verdict::COUNTED);
    CHECK(slow.count() == 2);
    CHECK(respond(slow, 3, NORMAL, 0.05, 22, 23) == Verdict::FAST);
    CHECK(slow.count() == 0);
    CHECK(slow.last_fast_at() == 23);
    CHECK(respond(slow, 3, NORMAL, 1.0, 24, 30) == Verdict::COUNTED);
    CHECK(slow.count() == 1);
  }

  SECTION("a slow response sent before the last fast one is held, not counted")
  {
    CHECK(respond(slow, 3, NORMAL, 0.05, 10, 11) == Verdict::FAST);
    CHECK(respond(slow, 3, NORMAL, 1.0, 12, 20) == Verdict::COUNTED);
    CHECK(respond(slow, 3, NORMAL, 5.0, 5, 21) == Verdict::HELD);
    CHECK(slow.count() == 1);
    // One sent on the same tick as the fast one came is held too.
    CHECK(respond(slow, 3, NORMAL, 5.0, 11, 22) == Verdict::HELD);
    CHECK(slow.count() == 1);
  }

  SECTION("the count stops at MAX_SAMPLES")
  {
    for (int i = 0; i < 20; ++i) {
      respond(slow, 3, NORMAL, 1.0, 10 + i, 100 + i);
    }
    CHECK(slow.count() == Http2SlowResponses::MAX_SAMPLES);
  }

  SECTION("a rule stricter than the session's normal counts by its own limit")
  {
    // 200 ms is within the session's normal but over a 1-spread rule's 100 ms limit.
    CHECK(respond(slow, 1, T1, 0.2, 10, 20) == Verdict::COUNTED);
    CHECK(slow.count() == 1);
    CHECK(slow.last_fast_at() == 0);
  }

  SECTION("a looser rule's response within its limit neither restarts a stricter rule's count nor counts")
  {
    CHECK(respond(slow, 3, NORMAL, 1.0, 10, 20) == Verdict::COUNTED);
    CHECK(respond(slow, 50, T50, 30.0, 11, 21) == Verdict::NEUTRAL);
    CHECK(slow.count() == 1);
    CHECK(slow.last_fast_at() == 0);
    CHECK(respond(slow, 3, NORMAL, 1.0, 12, 22) == Verdict::COUNTED);
    CHECK(slow.count() == 2);
  }

  SECTION("a response within its own rule's limit restarts that rule's count, though over the session's normal")
  {
    // One rule at 5 spreads: 600 ms is within its 1 s limit, over the 300 ms normal.
    CHECK(respond(slow, 5, T5, 2.0, 10, 20) == Verdict::COUNTED);
    CHECK(respond(slow, 5, T5, 2.0, 11, 21) == Verdict::COUNTED);
    CHECK(respond(slow, 5, T5, 0.6, 22, 23) == Verdict::NEUTRAL);
    CHECK(slow.count() == 0);
    // It does not show the session answers within its normal, so a slow response sent before it still counts.
    CHECK(slow.last_fast_at() == 0);
    CHECK(respond(slow, 5, T5, 2.0, 12, 24) == Verdict::COUNTED);
    CHECK(slow.count() == 1);
  }

  SECTION("a response within its rule's limit restarts the count only if every counted one was judged as loosely")
  {
    CHECK(respond(slow, 50, T50, 90.0, 10, 100) == Verdict::COUNTED);
    CHECK(respond(slow, 5, T5, 2.0, 11, 101) == Verdict::COUNTED);
    // A 50-spread response within its limit cannot speak for the 5-spread one counted.
    CHECK(respond(slow, 50, T50, 30.0, 12, 102) == Verdict::NEUTRAL);
    CHECK(slow.count() == 2);
    // A 5-spread one can: it is within both rules' limits.
    CHECK(respond(slow, 5, T5, 0.6, 13, 103) == Verdict::NEUTRAL);
    CHECK(slow.count() == 0);
    // The count starts over, so a 50-spread response within its limit restarts the 50-spread count.
    CHECK(respond(slow, 50, T50, 90.0, 14, 200) == Verdict::COUNTED);
    CHECK(respond(slow, 50, T50, 30.0, 15, 201) == Verdict::NEUTRAL);
    CHECK(slow.count() == 0);
  }
}

TEST_CASE("Http2OriginLatency threshold", "[http2][origin_latency]")
{
  Http2OriginLatency model;
  for (uint32_t i = 0; i < Http2OriginLatency::WARMUP_SAMPLES; ++i) {
    model.add(std::log(0.025));
  }

  SECTION("an origin with no spread is held to the floor")
  {
    CHECK_THAT(model.threshold(3, std::log(0.5)), WithinAbs(std::log(0.5), 1e-9));
  }

  SECTION("without a floor, an origin with no spread gets the smallest spread")
  {
    CHECK_THAT(model.threshold(3, -HUGE_VAL), WithinAbs(model.median() + 3 * Http2OriginLatency::MIN_SPREAD, 1e-9));
  }
}

TEST_CASE("Http2OriginLatency caps its threshold", "[http2][origin_latency]")
{
  Http2OriginLatency model;
  for (uint32_t i = 0; i < Http2OriginLatency::WARMUP_SAMPLES; ++i) {
    model.add(std::log(0.025));
  }
  // A huge number of spreads still gives a threshold that converts to a time.
  CHECK(model.threshold(1e9, -HUGE_VAL) == Http2OriginLatency::MAX_THRESHOLD);
  CHECK(std::exp(Http2OriginLatency::MAX_THRESHOLD) < 3601);
}

TEST_CASE("Http2OriginLatency follows a steady origin", "[http2][origin_latency]")
{
  // Log-normal response times: median 25 ms, sigma 0.5 in log seconds.
  std::mt19937                     rng(14052);
  std::normal_distribution<double> noise(0, 0.5);
  Http2OriginLatency               model;
  double const                     median = std::log(0.025);
  for (int i = 0; i < 20000; ++i) {
    model.add(median + noise(rng));
  }
  CHECK_THAT(model.median(), WithinAbs(median, 0.1));
  CHECK_THAT(model.q90(), WithinAbs(median + 1.2816 * 0.5, 0.15));

  // Three spreads above the median is about 4.5 times it, about 112 ms.
  double const t = model.threshold(3, -HUGE_VAL);
  CHECK_THAT(t, WithinAbs(median + 3 * 0.5, 0.2));
  // The floor wins over that.
  CHECK_THAT(model.threshold(3, std::log(0.5)), WithinAbs(std::log(0.5), 1e-9));
}

TEST_CASE("Http2OriginLatency follows an origin that slows down", "[http2][origin_latency]")
{
  Http2OriginLatency model;
  for (uint32_t i = 0; i < Http2OriginLatency::WARMUP_SAMPLES; ++i) {
    model.add(std::log(0.025));
  }
  for (int i = 0; i < 2000; ++i) {
    model.add(std::log(2.0));
  }
  CHECK_THAT(model.median(), WithinAbs(std::log(2.0), 0.01));
}

TEST_CASE("Http2OriginLatency flags a session that turns slow", "[http2][origin_latency]")
{
  // A session that answered in about 25 ms and then takes 20 s, as a connection whose path turns
  // lossy partway through does.
  std::mt19937                     rng(48);
  std::normal_distribution<double> noise(0, 0.3);
  Http2OriginLatency               model;
  for (int i = 0; i < 200; ++i) {
    model.add(std::log(0.025) + noise(rng));
  }
  double const threshold = model.threshold(3, std::log(0.5));
  CHECK(std::log(20.0) > threshold);
  // A few slow responses barely move the normal, so the session is still judged against its past.
  for (int i = 0; i < 3; ++i) {
    model.add(std::log(20.0));
  }
  CHECK_THAT(model.threshold(3, std::log(0.5)), WithinAbs(threshold, 0.05));
}
