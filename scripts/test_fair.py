import unittest

from host_cpp import run_cpp


class QueueTests(unittest.TestCase):
    def test_throttling_filters_local_and_stolen_work(self):
        run_cpp(r"""
#include <assert.h>
#include <sched/detail/fair_queue.hpp>

int main() {
    using namespace sched;
    constexpr u32 MINIOS_TEST_FAIR_BLOCKED_PID = 7;
    detail::FairQueue queue;
    queue.init([](Task& task) { return task.pid != MINIOS_TEST_FAIR_BLOCKED_PID; });
    Task blocked{};
    Task idle{};
    blocked.pid = MINIOS_TEST_FAIR_BLOCKED_PID;
    idle.cgroup_idle.store(true);
    queue.enqueue(&blocked);
    queue.enqueue(&idle);
    assert(queue.pick_next() == &idle);
    assert(!queue.has_ready() && !queue.steal_tail(0));
    assert(!queue.pick_next() && queue.load_hint() == 1);
    Task normal{};
    normal.vruntime = MINIOS_SCHED_TASK_NICE0_WEIGHT;
    queue.enqueue(&normal);
    assert(queue.has_ready() && queue.pick_next() == &normal);
    blocked.pid = 1;
    assert(queue.has_ready() && queue.steal_tail(0) == &blocked);
    assert(!queue.load_hint());
}
""", "kernel/src/sched/fair_queue.cpp")

    def test_per_thread_dispatch_and_sleep_accounting(self):
        run_cpp(r"""
#include <assert.h>
#include <sched/task.hpp>

int main() {
    constexpr u64 MINIOS_TEST_SCHED_QUANTUM_US = 10;
    const auto tick = MINIOS_TEST_SCHED_QUANTUM_US;
    sched::ScheduleStats stats{};
    stats.enter(tick, 1);
    assert(stats.dispatches == 1 && stats.waiting_us == tick - 1);
    assert(stats.runtime_us(tick + 1) == 1);
    stats.leave(tick + tick, false);
    assert(stats.voluntary == 1 && !stats.involuntary);
    const auto wake = tick + tick + tick;
    assert(stats.runtime_us(wake) == tick);
    stats.enter(wake + 1, wake);
    assert(stats.waiting_us == tick);
    stats.leave(wake + tick, true);
    assert(stats.voluntary == 1 && stats.involuntary == 1);
    assert(stats.dispatches == stats.voluntary + stats.involuntary);
    assert(stats.running_us == tick + tick - 1);
}
""")

    def test_eligibility_deadline_steal_and_reentry(self):
        run_cpp(r"""
#include <assert.h>
#include <sched/detail/fair_queue.hpp>

int main() {
    using namespace sched;
    detail::FairQueue queue;
    queue.init();
    assert(!queue.pick_next() && !queue.steal_tail(0));
    Task slow{};
    Task fast{};
    Task future{};
    slow.vruntime = 100;
    fast.vruntime = 100;
    fast.weight.store(2 * MINIOS_SCHED_TASK_NICE0_WEIGHT);
    future.vruntime = 4000;
    queue.enqueue(&slow);
    queue.enqueue(&fast);
    queue.enqueue(&future);
    assert(queue.load_hint() == 3);
    future.vdeadline = 0;
    assert(queue.pick_next() == &fast);
    assert(queue.load_hint() == 2);
    assert(queue.steal_tail(0) == &future);
    assert(queue.pick_next() == &slow);
    assert(queue.load_hint() == 0);
    fast.vruntime = 0;
    fast.weight.store(0);
    queue.enqueue(&slow);
    queue.enqueue(&fast);
    assert(fast.vruntime == 100 && fast.vdeadline == slow.vdeadline);
    assert(queue.pick_next() == &slow);
    assert(queue.pick_next() == &fast);
    assert(queue.load_hint() == 0);
    future.vruntime = UINT64_MAX - 1;
    queue.enqueue(&future);
    assert(future.vdeadline == UINT64_MAX);
    assert(queue.pick_next() == &future);

    detail::FairQueue idle_queue;
    idle_queue.init();
    Task idle{};
    Task normal{};
    normal.vruntime = 200;
    idle.vruntime = 0;
    idle.cgroup_idle.store(true);
    idle_queue.enqueue(&idle);
    idle_queue.enqueue(&normal);
    assert(idle_queue.pick_next() == &normal);
    idle_queue.enqueue(&normal);
    assert(idle_queue.pick_next() == &normal);
    assert(idle_queue.pick_next() == &idle);
    assert(idle_queue.load_hint() == 0);
    future.excluded_cpus.add(0);
    queue.enqueue(&fast);
    queue.enqueue(&future);
    assert(queue.steal_tail(0) == &fast);
    assert(!queue.steal_tail(0) && queue.load_hint() == 1);
    future.cpuset_isolated.store(true);
    assert(!queue.steal_tail(1) && queue.load_hint() == 1);
    future.cpuset_isolated.store(false);
    assert(queue.steal_tail(1) == &future);
}
""", "kernel/src/sched/fair_queue.cpp")
