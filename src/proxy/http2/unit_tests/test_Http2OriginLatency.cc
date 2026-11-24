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
#include <thread>
#include <vector>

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
  CHECK_THAT(model.median(), WithinAbs(std::log(0.025), Http2OriginLatency::UNIT));
}

TEST_CASE("Http2OriginLatency seeds its quantiles from the warm-up", "[http2][origin_latency]")
{
  Http2OriginLatency model;
  // 1 ms to 20 ms, out of order: the median is the 11th smallest, the 90th percentile the 19th.
  for (uint32_t i = 0; i < Http2OriginLatency::WARMUP_SAMPLES; ++i) {
    uint32_t const ms = (i * 7) % Http2OriginLatency::WARMUP_SAMPLES + 1;
    model.add(std::log(ms / 1000.0));
  }
  CHECK_THAT(model.median(), WithinAbs(std::log(0.011), Http2OriginLatency::UNIT));
  CHECK_THAT(model.q90(), WithinAbs(std::log(0.019), Http2OriginLatency::UNIT));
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

TEST_CASE("Http2OriginLatency spaces out retirements", "[http2][origin_latency]")
{
  Http2OriginLatency model;
  CHECK(model.claim_retirement(1000, 100));
  CHECK_FALSE(model.claim_retirement(1050, 100));
  CHECK(model.claim_retirement(1100, 100));
}

TEST_CASE("Http2OriginLatency learns from many threads at once", "[http2][origin_latency]")
{
  Http2OriginLatency       model;
  std::vector<std::thread> threads;
  for (int t = 0; t < 8; ++t) {
    threads.emplace_back([&model, t]() {
      std::mt19937                     rng(t);
      std::normal_distribution<double> noise(0, 0.5);
      for (int i = 0; i < 5000; ++i) {
        model.add(std::log(0.025) + noise(rng));
      }
    });
  }
  for (auto &thread : threads) {
    thread.join();
  }
  CHECK(model.ready());
  CHECK_THAT(model.median(), WithinAbs(std::log(0.025), 0.1));
}

TEST_CASE("Http2OriginLatencyTable keeps one model per origin", "[http2][origin_latency]")
{
  Http2OriginLatencyTable table;
  auto const              first = table.get(1);
  first->add(std::log(0.025));
  table.get(2);
  CHECK(table.size() == 2);
  CHECK(table.get(1) == first);
  CHECK(table.size() == 2);

  for (uint64_t key = 3; table.size() < Http2OriginLatencyTable::MAX_ORIGINS; ++key) {
    table.get(key);
  }
  // A known origin in a full table is still found.
  CHECK(table.get(1) == first);
  CHECK(table.size() == Http2OriginLatencyTable::MAX_ORIGINS);
  // A new one clears the table; a session holding a model keeps it.
  table.get(Http2OriginLatencyTable::MAX_ORIGINS + 10);
  CHECK(table.size() == 1);
  CHECK(table.get(1) != first);
}
