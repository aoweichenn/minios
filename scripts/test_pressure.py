import unittest

from host_cpp import run_cpp


class PressureTests(unittest.TestCase):
    def test_threshold_overlap_and_idle_delivery(self):
        run_cpp(r"""
#include <fs/detail/pressure_window.hpp>
#include <assert.h>
int main() {
    constexpr u64 MINIOS_TEST_PSI_PERIOD_US = 100;
    constexpr u64 MINIOS_TEST_PSI_STALL_US = 40;
    constexpr u64 MINIOS_TEST_PSI_STEP_US = 10;
    const auto period = MINIOS_TEST_PSI_PERIOD_US;
    const auto stall = MINIOS_TEST_PSI_STALL_US;
    const auto step = MINIOS_TEST_PSI_STEP_US;
    fs::detail::PressureWindow window;
    assert(window.arm(0, period, stall, period, true));
    assert(!window.sample(period - step, period + stall - 1, true));
    assert(!window.sample(period + step, period + stall, true));
    assert(window.sample(period + step + 1, period + stall + step, true));
    assert(!window.sample(period + stall, period + stall + stall, true));
    const auto next = period + period + step + 1;
    assert(!window.sample(next - 1, period + stall + stall, true));
    assert(window.sample(next, period + stall + stall, true));
    assert(!window.sample(next + period, period + stall + stall, true));
    assert(!window.sample(next + period + period, period + stall + stall + 1, true));
    assert(!window.sample(next + period + period + step, UINT64_MAX, false));
    assert(!window.sample(next + period + period + stall, UINT64_MAX, true));
}
""")

    def test_limits_disable_and_saturation(self):
        run_cpp(r"""
#include <fs/detail/pressure_window.hpp>
#include <assert.h>
int main() {
    constexpr u64 MINIOS_TEST_PSI_STEP_US = 2000000;
    constexpr u64 MINIOS_TEST_PSI_MAX_US = 10000000;
    const auto step = MINIOS_TEST_PSI_STEP_US;
    fs::detail::PressureWindow window;
    assert(!window.arm(0, 0, 0, 1, true));
    assert(!window.arm(0, 0, step, 1, true));
    assert(!window.arm(0, 0, 1, MINIOS_TEST_PSI_MAX_US + 1, true));
    assert(!window.arm(0, 0, 1, step - 1, false));
    assert(window.arm(0, 0, 1, step, false));
    assert(!window.arm(0, 0, 1, step, true));
    assert(window.sample(1, 1, true));
    assert(!window.sample(step, step, true));
    assert(!window.sample(step + 1, step, false));
    assert(!window.sample(step + step, step, true));
    assert(window.sample(step + step + 1, UINT64_MAX, true));
    assert(!window.sample(step + step + step + 1, UINT64_MAX, true));
}
""")
