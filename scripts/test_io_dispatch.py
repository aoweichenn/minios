"""Deterministic tests for the synchronous block device arbiter."""

import unittest

from host_cpp import run_cpp


class IoDispatchTests(unittest.TestCase):
    def test_latency_feedback_deadlines_and_progress(self):
        run_cpp(r"""
#include <assert.h>
#include <proc/detail/io_dispatch.hpp>

namespace {
constexpr u64 MINIOS_TEST_IO_LATENCY_TARGET_US = 100;
constexpr usize MINIOS_TEST_IO_LATENCY_BURST = 8;
using Queue = proc::detail::IoDispatchQueue<1>;
using Ticket = Queue::Ticket;

void enqueue(Queue& queue, Ticket& ticket, proc::IoShare& share, u64 block) {
    ticket.path[0] = &share;
    ticket.levels = 1;
    ticket.block = block;
    queue.submit(ticket, 0);
}

void contest(u64 now, bool missed, bool equal, bool expect_boost) {
    Queue queue{};
    Ticket active{};
    Ticket oldest{};
    Ticket urgent{};
    proc::IoShare background{};
    proc::IoShare protected_group{};
    protected_group.latency.configure(MINIOS_TEST_IO_LATENCY_TARGET_US);
    if (missed) {
        protected_group.latency.sample(0, MINIOS_TEST_IO_LATENCY_TARGET_US + 1);
    }
    if (equal) {
        background.latency.configure(MINIOS_TEST_IO_LATENCY_TARGET_US);
    }
    enqueue(queue, active, protected_group, 0);
    enqueue(queue, oldest, background, 1);
    enqueue(queue, urgent, protected_group, 0);
    queue.complete(now);
    assert(urgent.granted.load() == expect_boost);
    assert(oldest.granted.load() != expect_boost);
    queue.complete(now + 1);
    assert(urgent.queued_us == now + !expect_boost);
    queue.complete(now + 1);
}

void progress() {
    Queue queue{};
    Ticket active{};
    Ticket oldest{};
    Ticket pending[MINIOS_TEST_IO_LATENCY_BURST + 1]{};
    proc::IoShare background{};
    proc::IoShare protected_group{};
    protected_group.latency.configure(1);
    enqueue(queue, active, protected_group, 0);
    enqueue(queue, oldest, background, 0);
    for (usize i = 0; i <= MINIOS_TEST_IO_LATENCY_BURST; ++i) {
        enqueue(queue, pending[i], protected_group, i + 1);
    }
    for (usize i = 0; i < MINIOS_TEST_IO_LATENCY_BURST; ++i) {
        queue.complete(i + 1);
        assert(pending[i].granted.load() && !oldest.granted.load());
    }
    queue.complete(MINIOS_TEST_IO_LATENCY_BURST + 1);
    assert(oldest.granted.load());
    queue.complete(MINIOS_TEST_IO_LATENCY_BURST + 1);
    queue.complete(MINIOS_TEST_IO_LATENCY_BURST + 1);
}
}  // namespace

int main() {
    const auto target = MINIOS_TEST_IO_LATENCY_TARGET_US;
    contest(target - 1, false, false, false);
    contest(target, false, false, true);
    contest(1, true, false, true);
    contest(target, true, true, false);
    proc::IoLatency latency{};
    latency.configure(target);
    latency.sample(0, target + 1);
    const auto window = latency.window_us();
    assert(latency.urgent(window - 1, window - 1, target));
    assert(!latency.urgent(window, window, target));
    latency.sample(window, 1);
    assert(latency.average_us() == 1);
    latency.configure(0);
    assert(!latency.average_us() && !latency.urgent(window, 0, 0));
    progress();
}
""")

    def test_backlogged_siblings_nested_weights_and_ordering(self):
        run_cpp(r"""
#include <assert.h>
#include <proc/detail/io_dispatch.hpp>

namespace {
constexpr usize MINIOS_TEST_IO_DISPATCH_DEPTH = 2;
constexpr usize MINIOS_TEST_IO_DISPATCH_REQUESTS = 40;
constexpr usize MINIOS_TEST_IO_DISPATCH_ROUNDS = 16;
constexpr usize MINIOS_TEST_IO_DISPATCH_HIGH_WEIGHT = 300;
constexpr usize MINIOS_TEST_IO_DISPATCH_EXPECTED_HIGH = 12;
constexpr usize MINIOS_TEST_IO_DISPATCH_EXPECTED_CHILD = 6;
using Queue = proc::detail::IoDispatchQueue<MINIOS_TEST_IO_DISPATCH_DEPTH>;
using Ticket = Queue::Ticket;

void submit(Queue& queue, Ticket& request, u64 block, proc::IoShare& top, proc::IoShare* leaf = nullptr) {
    request.block = block;
    request.path[0] = &top;
    request.levels = 1;
    if (leaf) {
        request.path[request.levels++] = leaf;
    }
    queue.submit(request, 0);
}

void shares() {
    Queue queue{};
    proc::IoShare first{};
    proc::IoShare second{};
    proc::IoShare left{};
    proc::IoShare right{};
    proc::IoShare initial{};
    second.weight.store(MINIOS_TEST_IO_DISPATCH_HIGH_WEIGHT);
    Ticket active{};
    submit(queue, active, 0, initial);
    Ticket low[MINIOS_TEST_IO_DISPATCH_REQUESTS]{};
    Ticket high[MINIOS_TEST_IO_DISPATCH_REQUESTS]{};
    for (usize i = 0; i < MINIOS_TEST_IO_DISPATCH_REQUESTS; ++i) {
        submit(queue, low[i], i + 1, first);
        submit(queue, high[i], i + MINIOS_TEST_IO_DISPATCH_REQUESTS + 1, second, (i & 1) ? &left : &right);
    }
    for (usize i = 0; i < MINIOS_TEST_IO_DISPATCH_ROUNDS; ++i) {
        queue.complete(0);
    }
    usize right_count = 0;
    usize high_count = 0;
    usize low_count = 0;
    for (usize i = 0; i < MINIOS_TEST_IO_DISPATCH_REQUESTS; ++i) {
        if (high[i].granted.load()) {
            ++high_count;
            right_count += high[i].path[1] == &right;
        }
        low_count += low[i].granted.load();
    }
    assert(high_count == MINIOS_TEST_IO_DISPATCH_EXPECTED_HIGH);
    assert(right_count == MINIOS_TEST_IO_DISPATCH_EXPECTED_CHILD);
    assert(low_count + high_count == MINIOS_TEST_IO_DISPATCH_ROUNDS);
    for (auto i = MINIOS_TEST_IO_DISPATCH_ROUNDS; i <= MINIOS_TEST_IO_DISPATCH_REQUESTS * 2; ++i) {
        queue.complete(0);
    }
    for (const auto& entry : low) {
        assert(entry.granted.load());
    }
    for (const auto& entry : high) {
        assert(entry.granted.load());
    }
}

void ordering(bool flush) {
    Queue queue{};
    proc::IoShare older{};
    proc::IoShare newer{};
    Ticket active{};
    Ticket first{};
    Ticket fence{};
    Ticket last{};
    submit(queue, active, 0, older);
    submit(queue, first, 1, older);
    fence.barrier = flush;
    submit(queue, fence, flush ? 0 : 1, newer);
    submit(queue, last, 0, newer);
    queue.complete(0);
    assert(first.granted.load() && !fence.granted.load());
    queue.complete(0);
    assert(fence.granted.load() && !last.granted.load());
    queue.complete(0);
    assert(last.granted.load());
    queue.complete(0);
}
}  // namespace

int main() {
    shares();
    ordering(true);
    ordering(false);
}
""")
