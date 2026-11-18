/** @file

  Catch2 unit tests for what a timed event schedules on its own event thread.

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

#define CATCH_CONFIG_THREAD_SAFE_ASSERTIONS
#include "inkevent_test_fixtures.h"

#include <algorithm>
#include <atomic>
#include <vector>

using inkevent_test::AtomicFlag;
using inkevent_test::EventProcessorListener;

CATCH_REGISTER_LISTENER(EventProcessorListener)

namespace
{

// An event thread that has nothing else to do sleeps up to DELAY_FOR_RETRY (10 ms) while its local queue holds
// anything, so each bound below sits well under that sleep and well over what an unloaded thread needs.
constexpr ink_hrtime FOLLOW_UP_DELAY_MAX = HRTIME_MSECONDS(5);
constexpr int        FOLLOW_UP_TRIALS    = 20;

constexpr ink_hrtime REARM_INTERVAL    = HRTIME_MSECONDS(1);
constexpr int        REARM_COUNT       = 50;
constexpr ink_hrtime REARM_ELAPSED_MAX = HRTIME_MSECONDS(250);

class FollowUp : public Continuation
{
public:
  explicit FollowUp(ProxyMutex *m) : Continuation(m) { SET_HANDLER(&FollowUp::on_event); }

  std::atomic<ink_hrtime> ran_at{0};
  AtomicFlag              done;

private:
  int
  on_event(int /* event ATS_UNUSED */, Event * /* e ATS_UNUSED */)
  {
    this->ran_at.store(ink_get_hrtime(), std::memory_order_relaxed);
    this->done.set();
    return EVENT_DONE;
  }
};

// A timed event that schedules an immediate event on its own thread, as a listener's periodic pass does when it
// wakes a connection.
class TimerSchedulingFollowUp : public Continuation
{
public:
  TimerSchedulingFollowUp(ProxyMutex *m, FollowUp &follow_up) : Continuation(m), follow_up(follow_up)
  {
    SET_HANDLER(&TimerSchedulingFollowUp::on_event);
  }

  std::atomic<ink_hrtime> fired_at{0};

private:
  FollowUp &follow_up;

  int
  on_event(int /* event ATS_UNUSED */, Event * /* e ATS_UNUSED */)
  {
    this->fired_at.store(ink_get_hrtime(), std::memory_order_relaxed);
    this_ethread()->schedule_imm(&this->follow_up);
    return EVENT_DONE;
  }
};

// A timer that re-arms itself on its own thread for less than DELAY_FOR_RETRY, as a listener's 2 ms pass does.
class RearmingTimer : public Continuation
{
public:
  explicit RearmingTimer(ProxyMutex *m) : Continuation(m) { SET_HANDLER(&RearmingTimer::on_event); }

  int        fired = 0;
  AtomicFlag done;

private:
  int
  on_event(int /* event ATS_UNUSED */, Event * /* e ATS_UNUSED */)
  {
    if (++this->fired < REARM_COUNT) {
      this_ethread()->schedule_in(this, REARM_INTERVAL);
    } else {
      this->done.set();
    }
    return EVENT_DONE;
  }
};

} // namespace

TEST_CASE("An immediate event scheduled by a timed event runs before the thread sleeps", "[iocore][eventsystem]")
{
  std::vector<ink_hrtime> delays;
  for (int trial = 0; trial < FOLLOW_UP_TRIALS; ++trial) {
    FollowUp                follow_up{new_ProxyMutex()};
    TimerSchedulingFollowUp timer{new_ProxyMutex(), follow_up};
    eventProcessor.schedule_in(&timer, HRTIME_MSECONDS(1), ET_CALL);
    REQUIRE(follow_up.done.wait_until_set());
    delays.push_back(follow_up.ran_at.load() - timer.fired_at.load());
  }

  std::sort(delays.begin(), delays.end());
  ink_hrtime const median = delays[delays.size() / 2];
  INFO("median delay " << ink_hrtime_to_usec(median) << " us, slowest " << ink_hrtime_to_usec(delays.back()) << " us");
  CHECK(median < FOLLOW_UP_DELAY_MAX);
}

TEST_CASE("A timer re-armed by its own event fires at its own interval", "[iocore][eventsystem]")
{
  RearmingTimer    timer{new_ProxyMutex()};
  ink_hrtime const start = ink_get_hrtime();
  eventProcessor.schedule_in(&timer, REARM_INTERVAL, ET_CALL);
  REQUIRE(timer.done.wait_until_set());
  ink_hrtime const elapsed = ink_get_hrtime() - start;

  INFO(REARM_COUNT << " firings " << ink_hrtime_to_msec(REARM_INTERVAL) << " ms apart took " << ink_hrtime_to_msec(elapsed)
                   << " ms");
  CHECK(elapsed < REARM_ELAPSED_MAX);
}
