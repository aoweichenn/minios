import unittest

from host_cpp import run_cpp


class HartGroupTests(unittest.TestCase):
    def test_holes_self_and_boundary(self):
        run_cpp(r"""
#include <arch/detail/hart_groups.hpp>
#include <assert.h>
int main() {
    arch::CpuSet<130> online;
    online.add(0);
    online.add(1);
    online.add(63);
    online.add(64);
    online.add(129);
    online.add(130);
    assert(!online.contains(130));
    const auto chosen = [&](usize cpu) { return online.contains(cpu); };
    u64 masks[3]{};
    usize callbacks = 0;
    const auto send = [&](u64 mask, usize base) {
        assert(base % 64 == 0);
        assert(base < 130);
        masks[base / 64] = mask;
        ++callbacks;
    };
    const auto count = arch::smp::detail::visit_hart_groups(130, 1, chosen, send);
    assert(count == 4 && callbacks == 3);
    assert(masks[0] == ((u64{1} << 63) | 1));
    assert(masks[1] == 1 && masks[2] == 2);
    online.clear();
    const auto none = arch::smp::detail::visit_hart_groups(130, 0, chosen, send);
    assert(none == 0 && callbacks == 3);
}
""")
