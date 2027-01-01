import unittest

from host_cpp import run_cpp


class QueueTests(unittest.TestCase):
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
