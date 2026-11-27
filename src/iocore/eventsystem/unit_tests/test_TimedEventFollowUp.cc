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
#include <condition_variable>
#include <mutex>
#include <vector>

using inkevent_test::AtomicFlag;
using inkevent_test::EventProcessorListener;

CATCH_REGISTER_LISTENER(EventProcessorListener)

namespace
{

// An event thread sleeps up to DELAY_FOR_RETRY (10 ms) while its local queue holds anything, so each bound below
// sits well under that sleep and well over what an unloaded thread needs.
constexpr ink_hrtime FOLLOW_UP_DELAY_MAX = HRTIME_MSECONDS(5);
constexpr int        FOLLOW_UP_TRIALS    = 20;

// The timer queue checks its nearest bucket every 2.5 ms, so a timer re-armed for 1 ms fires about that often. One
// the loop leaves in the local queue while the thread sleeps fires only when the 10 ms sleep ends. The bound on the
// median interval sits between the two, and the median ignores the odd firing a loaded host delays.
constexpr ink_hrtime REARM_INTERVAL            = HRTIME_MSECONDS(1);
constexpr int        REARM_COUNT               = 50;
constexpr ink_hrtime REARM_MEDIAN_INTERVAL_MAX = HRTIME_MSECONDS(6);

/** Sleeps for as long as the event loop asks unless another thread signals, as a net thread's poll does.

    The default tail handler does not sleep at all while the thread's local queue holds an event, which would hide
    a loop that leaves an event there when it goes to sleep.
*/
class SleepingTailHandler : public EThread::LoopTailHandler
{
public:
  int
  waitForActivity(ink_hrtime timeout) override
  {
    std::unique_lock<std::mutex> lock(this->_mutex);
    if (timeout > 0) {
      this->_cond.wait_for(lock, std::chrono::nanoseconds(timeout), [this] { return this->_signaled; });
    }
    this->_signaled = false;
    return 0;
  }

  void
  signalActivity() override
  {
    {
      std::lock_guard<std::mutex> lock(this->_mutex);
      this->_signaled = true;
    }
    this->_cond.notify_one();
  }

private:
  std::mutex              _mutex;
  std::condition_variable _cond;
  bool                    _signaled = false;
};

class InstallTailHandler : public Continuation
{
public:
  explicit InstallTailHandler(ProxyMutex *m) : Continuation(m) { SET_HANDLER(&InstallTailHandler::on_event); }

  AtomicFlag done;

private:
  int
  on_event(int /* event ATS_UNUSED */, Event * /* e ATS_UNUSED */)
  {
    // The thread keeps using the handler until the process exits, so it is never freed.
    this_ethread()->set_tail_handler(new SleepingTailHandler);
    this->done.set();
    return EVENT_DONE;
  }
};

/// The event thread the tests run on, once its tail handler is in place.
EThread *
test_thread()
{
  static EThread *thread = [] {
    EThread           *t = eventProcessor.thread_group[ET_CALL]._thread[0];
    InstallTailHandler install{new_ProxyMutex()};
    t->schedule_imm(&install);
    REQUIRE(install.done.wait_until_set());
    return t;
  }();
  return thread;
}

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

  /// Read only once done is set, after the last firing.
  std::vector<ink_hrtime> fired_at;
  AtomicFlag              done;

private:
  int
  on_event(int /* event ATS_UNUSED */, Event * /* e ATS_UNUSED */)
  {
    this->fired_at.push_back(ink_get_hrtime());
    if (static_cast<int>(this->fired_at.size()) < REARM_COUNT) {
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
  EThread *thread = test_thread();

  std::vector<ink_hrtime> delays;
  for (int trial = 0; trial < FOLLOW_UP_TRIALS; ++trial) {
    FollowUp                follow_up{new_ProxyMutex()};
    TimerSchedulingFollowUp timer{new_ProxyMutex(), follow_up};
    thread->schedule_in(&timer, HRTIME_MSECONDS(1));
    REQUIRE(follow_up.done.wait_until_set());
    delays.push_back(follow_up.ran_at.load() - timer.fired_at.load());
  }

  std::sort(delays.begin(), delays.end());
  ink_hrtime const median = delays[delays.size() / 2];
  INFO("median delay " << ink_hrtime_to_usec(median) << " us, slowest " << ink_hrtime_to_usec(delays.back()) << " us");
  CHECK(median < FOLLOW_UP_DELAY_MAX);
}

TEST_CASE("A timer re-armed by its own event fires without waiting out the thread's sleep", "[iocore][eventsystem]")
{
  EThread *thread = test_thread();

  RearmingTimer timer{new_ProxyMutex()};
  timer.fired_at.reserve(REARM_COUNT);
  thread->schedule_in(&timer, REARM_INTERVAL);
  REQUIRE(timer.done.wait_until_set());
  REQUIRE(timer.fired_at.size() == static_cast<size_t>(REARM_COUNT));

  std::vector<ink_hrtime> intervals;
  for (size_t i = 1; i < timer.fired_at.size(); ++i) {
    intervals.push_back(timer.fired_at[i] - timer.fired_at[i - 1]);
  }
  std::sort(intervals.begin(), intervals.end());
  ink_hrtime const median = intervals[intervals.size() / 2];
  INFO("timer re-armed for " << ink_hrtime_to_msec(REARM_INTERVAL) << " ms: median interval " << ink_hrtime_to_usec(median)
                             << " us, longest " << ink_hrtime_to_usec(intervals.back()) << " us");
  CHECK(median < REARM_MEDIAN_INTERVAL_MAX);
}
