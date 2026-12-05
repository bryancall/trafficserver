/** @file

  What an HTTP/2 origin session's responses normally take, learned from its own streams.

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
#include <cstdint>

/** The usual response time of one origin session, as a median and a spread.
 *
 * Response times go in as the natural log of seconds, so the spread is a ratio: an origin that
 * answers in 20 ms and one that answers in 2 s are judged by how far a response sits from their own
 * normal, not by a fixed number of milliseconds. The first WARMUP_SAMPLES responses are kept to
 * seed the median and 90th percentile: the median is their middle value, and the 90th percentile is
 * set from their median absolute deviation, so a few slow outliers among them do not widen it.
 * After that each response nudges both estimates by a small step (a streaming quantile estimate),
 * so the model follows an origin whose speed drifts but keeps no history.
 *
 * Each session keeps its own model and only its own thread touches it, so there is no lock, no
 * atomic and no state shared between sessions. A session is judged against how it answered before,
 * which catches a connection that starts healthy and turns slow partway through.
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
  /// The median absolute deviation of a normal distribution times this is its standard deviation.
  static constexpr double MAD_TO_SIGMA = 1.4826;
  /** The smallest spread, in log seconds.
   *
   * An origin that always answers in the same time has almost no spread, and ordinary jitter would
   * then look far slower than normal. With 3 spreads this keeps the threshold at least about twice
   * the median.
   */
  static constexpr double MIN_SPREAD = 0.25;
  /** How many spreads above the median a response may be for a session to learn from it.
   *
   * Http2ConnectionState uses it whatever each request's own
   * proxy.config.http2.slow_session_spreads_out, so a session's normal does not depend on which
   * rules have used it. It is also the most a response may take and still count as fast
   * (Http2SlowResponses), so a looser rule cannot hide a stricter one's slow responses.
   */
  static constexpr float LEARN_SPREADS = 3;
  /// The highest threshold, in log seconds (an hour), so it always converts to a time.
  static constexpr double MAX_THRESHOLD = 8.1887;

  /** Learn from one response time.
   *
   * @param[in] log_seconds The natural log of the response time in seconds.
   */
  void add(double log_seconds);

  /// Whether the model has seen enough responses to judge one.
  bool
  ready() const
  {
    return _count >= WARMUP_SAMPLES;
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
    return _q50;
  }

  double
  q90() const
  {
    return _q90;
  }

private:
  uint32_t                          _count = 0; ///< Responses seen, up to WARMUP_SAMPLES.
  std::array<float, WARMUP_SAMPLES> _warmup{};
  double                            _q50 = 0;
  double                            _q90 = 0;
};

/** The responses over their limits since an origin session last answered fast.
 *
 * Http2ConnectionState retires a session once this reaches
 * proxy.config.http2.slow_session_samples_out. Each response is judged by the rule its own request
 * came through (its proxy.config.http2.slow_session_spreads_out), against the session's
 * Http2OriginLatency. Times are on one monotonic clock, in any unit.
 */
class Http2SlowResponses
{
public:
  /// The most this counts to; proxy.config.http2.slow_session_samples_out allows 1 to this.
  static constexpr uint8_t MAX_SAMPLES = 8;

  /// What one response did to the count.
  enum class Verdict : uint8_t {
    FAST,    ///< Within its own limit and the session's normal, or in the warm-up: the count restarts.
    NEUTRAL, ///< Within its own limit, but over the session's normal.
    HELD,    ///< Over its limit, but a fast response came while it was out.
    COUNTED, ///< Over its limit, and sent after the last fast response: counted.
  };

  /** Judge one response.
   *
   * @param[in] judged Whether the session's model is ready; if not, the response is fast.
   * @param[in] log_seconds The response time, as the natural log of seconds.
   * @param[in] threshold The limit of the response's own rule, in log seconds.
   * @param[in] normal The session's normal, its limit at Http2OriginLatency::LEARN_SPREADS, in log seconds.
   * @param[in] spreads The spreads of the response's own rule.
   * @param[in] sent_at When its request went out.
   * @param[in] now When its response came.
   */
  Verdict note(bool judged, double log_seconds, double threshold, double normal, float spreads, int64_t sent_at, int64_t now);

  /// The responses counted since the last fast one, at most MAX_SAMPLES.
  uint8_t
  count() const
  {
    return _count;
  }

  /// When the last fast response came, or 0 if none has.
  int64_t
  last_fast_at() const
  {
    return _last_fast_at;
  }

private:
  int64_t _last_fast_at    = 0;
  float   _counted_spreads = 0; ///< The strictest rule among the responses counted; only meaningful while _count is not 0.
  uint8_t _count           = 0;
};
