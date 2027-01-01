"""Deterministic tests for the synchronous block device arbiter."""

import unittest

from host_cpp import run_cpp


class IoDispatchTests(unittest.TestCase):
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
    queue.submit(request);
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
        queue.complete();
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
        queue.complete();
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
    queue.complete();
    assert(first.granted.load() && !fence.granted.load());
    queue.complete();
    assert(fence.granted.load() && !last.granted.load());
    queue.complete();
    assert(last.granted.load());
    queue.complete();
}
}  // namespace

int main() {
    shares();
    ordering(true);
    ordering(false);
}
""")
