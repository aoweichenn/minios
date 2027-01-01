import unittest

from host_cpp import run_cpp


class HartGroupTests(unittest.TestCase):
    def test_cpuset_intersection_and_ranges_across_words(self):
        run_cpp(r"""
#include <arch/cpu_set.hpp>
#include <assert.h>
int main() {
    constexpr usize MINIOS_TEST_CPUSET_FIRST_CPU = 63;
    constexpr usize MINIOS_TEST_CPUSET_SECOND_CPU = 64;
    constexpr usize MINIOS_TEST_CPUSET_LAST_CPU = 129;
    constexpr usize MINIOS_TEST_CPUSET_RANGE_COUNT = 2;
    arch::CpuMask parent{};
    arch::CpuMask child{};
    parent.add(MINIOS_TEST_CPUSET_FIRST_CPU);
    parent.add(MINIOS_TEST_CPUSET_SECOND_CPU);
    parent.add(MINIOS_TEST_CPUSET_LAST_CPU);
    child.add(0);
    assert(parent.intersect(child).empty());
    child.add(MINIOS_TEST_CPUSET_SECOND_CPU);
    const auto effective = parent.intersect(child);
    const auto reusable = parent.without(effective);
    assert(reusable.contains(MINIOS_TEST_CPUSET_FIRST_CPU));
    assert(!reusable.contains(MINIOS_TEST_CPUSET_SECOND_CPU));
    assert(!reusable.contains(MINIOS_TEST_CPUSET_LAST_CPU));
    auto restored = reusable;
    restored.include(effective);
    assert(restored == parent);
    assert(effective.contains(MINIOS_TEST_CPUSET_SECOND_CPU));
    assert(!effective.contains(0));
    usize seen = 0;
    parent.visit_ranges([&](usize first, usize last) {
        if (!seen) {
            assert(first == MINIOS_TEST_CPUSET_FIRST_CPU && last == MINIOS_TEST_CPUSET_SECOND_CPU);
        } else {
            assert(first == MINIOS_TEST_CPUSET_LAST_CPU && last == first);
        }
        ++seen;
    });
    assert(seen == MINIOS_TEST_CPUSET_RANGE_COUNT);
    arch::CpuSet<> live;
    live.replace(parent);
    assert(live.contains(MINIOS_TEST_CPUSET_LAST_CPU));
    live.replace(effective);
    assert(!live.contains(MINIOS_TEST_CPUSET_LAST_CPU));
    assert(live.contains(MINIOS_TEST_CPUSET_SECOND_CPU));
}
""", "-DMINIOS_ARCH_SMP_HART_LIMIT=130")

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
