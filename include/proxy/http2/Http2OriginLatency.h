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

#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <unordered_map>

/** The usual response time of one origin, as a median and a spread.
 *
 * Response times go in as the natural log of seconds, so the spread is a ratio: an origin that
 * answers in 20 ms and one that answers in 2 s are judged by how far a response sits from their own
 * normal, not by a fixed number of milliseconds. The first WARMUP_SAMPLES responses are kept and
 * sorted to seed the median and 90th percentile. After that each response nudges both estimates by
 * a small step (a streaming quantile estimate), so the model follows an origin whose speed drifts
 * but keeps no history.
 *
 * One model serves every thread. A session that is slow from its first response must be judged
 * against the origin's other sessions, and a thread often has only one session to an origin. The
 * estimates are kept in thousandths of a log second so each step is one atomic add; only the
 * warm-up takes a lock.
 */
class Http2OriginLatency
{
public:
  /// Responses seen before the model judges anything.
  static constexpr uint32_t WARMUP_SAMPLES = 20;
  /// How far one response moves the estimates, in log seconds.
  static constexpr double STEP = 0.01;
  /// The distance from the median to the 90th percentile of a normal distribution, in standard deviations.
  static constexpr double Z90 = 1.2816;
  /** The smallest spread, in log seconds.
   *
   * An origin that always answers in the same time has almost no spread, and ordinary jitter would
   * then look far slower than normal. With 3 spreads this keeps the threshold at least about twice
   * the median.
   */
  static constexpr double MIN_SPREAD = 0.25;
  /// The highest threshold, in log seconds (an hour), so it always converts to a time.
  static constexpr double MAX_THRESHOLD = 8.1887;
  /// The estimates' unit: a thousandth of a log second, so STEP * 0.1 is a whole number of units.
  static constexpr double UNIT = 0.001;

  /** Learn from one response time.
   *
   * @param[in] log_seconds The natural log of the response time in seconds.
   */
  void add(double log_seconds);

  /// Whether the model has seen enough responses to judge one.
  bool
  ready() const
  {
    return _ready.load(std::memory_order_acquire);
  }

  /** The response time above which a response counts as far slower than normal.
   *
   * It is @a spreads robust standard deviations above the median, with the spread at least MIN_SPREAD,
   * never below @a floor_log_seconds and never above MAX_THRESHOLD.
   * Only meaningful once ready() is true.
   *
   * @param[in] spreads How many spreads above the median.
   * @param[in] floor_log_seconds The lowest threshold, as the natural log of seconds.
   * @return The threshold, as the natural log of seconds.
   */
  double threshold(double spreads, double floor_log_seconds) const;

  double
  median() const
  {
    return _q50.load(std::memory_order_relaxed) * UNIT;
  }

  double
  q90() const
  {
    return _q90.load(std::memory_order_relaxed) * UNIT;
  }

  /** Claim the right to retire a session to this origin as slow.
   *
   * Retirements are spaced out, so an origin that slows down everywhere, faster than the model
   * follows, costs at most one new connection per @a interval instead of one for every few
   * responses.
   *
   * @param[in] now The caller's clock.
   * @param[in] interval The least time between two retirements, in the same clock.
   * @return Whether the caller may retire its session.
   */
  bool claim_retirement(int64_t now, int64_t interval);

private:
  std::mutex                        _warmup_mutex;
  uint32_t                          _count = 0; ///< Warm-up responses seen, under _warmup_mutex.
  std::array<float, WARMUP_SAMPLES> _warmup{};
  std::atomic<bool>                 _ready{false};
  std::atomic<int32_t>              _q50{0};
  std::atomic<int32_t>              _q90{0};
  std::atomic<int64_t>              _last_retired{0};
};

/** The origin models, keyed by the caller's hash of an origin.
 *
 * A session looks its origin's model up once and keeps a reference to it, so the table's lock is
 * only taken when a session starts judging its origin. A full table is cleared, which only costs
 * a warm-up; sessions that hold a model keep using it.
 */
class Http2OriginLatencyTable
{
public:
  static constexpr size_t MAX_ORIGINS = 4096;

  /// The model for @a origin_key, made empty if it is new.
  std::shared_ptr<Http2OriginLatency> get(uint64_t origin_key);

  size_t size() const;

  /// The table every thread shares.
  static Http2OriginLatencyTable &instance();

private:
  mutable std::mutex                                                _mutex;
  std::unordered_map<uint64_t, std::shared_ptr<Http2OriginLatency>> _origins;
};
