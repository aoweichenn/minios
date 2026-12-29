#include <arch/csr.hpp>
#include <arch/timer.hpp>
#include <arch/trap.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <tests/interrupts.hpp>

namespace tests {
namespace {
constexpr u64 MINIOS_TEST_BREAKPOINT_EXPECTED_COUNT = 1;
constexpr u64 MINIOS_TEST_TIMER_MIN_TICKS = 5;
constexpr u64 MINIOS_TEST_TIMER_TIMEOUT_MS = 200;
constexpr u64 MINIOS_TEST_TIMER_MS_PER_SECOND = 1000;
constexpr u64 MINIOS_TEST_TIMER_TIMEOUT_CYCLES =
    arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_HZ * MINIOS_TEST_TIMER_TIMEOUT_MS / MINIOS_TEST_TIMER_MS_PER_SECOND;

static_assert(MINIOS_TEST_TIMER_TIMEOUT_CYCLES >
              MINIOS_TEST_TIMER_MIN_TICKS * arch::timer::MINIOS_ARCH_TIMER_INTERVAL_CYCLES);

// 保留两层真实栈帧，禁止编译器将中间调用优化成尾调用。
__attribute__((noinline)) void backtrace_probe_leaf() {
    lib::dump_stack();
}

__attribute__((noinline)) void backtrace_probe_mid() {
    backtrace_probe_leaf();
    asm volatile("" : : : "memory");
}

void check_breakpoint() {
    asm volatile("ebreak");
    const auto count = arch::trap::breakpoint_count();
    const auto* status = count == MINIOS_TEST_BREAKPOINT_EXPECTED_COUNT ? "PASS" : "FAIL";
    lib::kprintf("[phase1] Synchronous ebreak trap: %s (count=%lu)\n", status, count);
}

void check_timer() {
    const auto start = arch::read_time();
    // 在测试线程观察计数。中断处理程序只更新时钟，不与 Shell 争用串口。
    u64 observed = 0;
    arch::enable_irq();
    while (observed < MINIOS_TEST_TIMER_MIN_TICKS) {
        const auto current = arch::timer::ticks();
        if (current != observed) {
            observed = current;
            lib::kprintf("[timer] tick #%lu (time=%lu)\n", observed, arch::read_time());
        }
        if (arch::read_time() - start >= MINIOS_TEST_TIMER_TIMEOUT_CYCLES) {
            break;
        }
        arch::cpu_relax();
    }
    arch::disable_irq();

    const auto ticks = arch::timer::ticks();
    if (ticks < MINIOS_TEST_TIMER_MIN_TICKS) {
        lib::kprintf("[phase1] Periodic timer IRQ: FAIL (ticks=%lu, expected >= %lu)\n", ticks,
                     MINIOS_TEST_TIMER_MIN_TICKS);
        return;
    }
    lib::kprintf("[phase1] Periodic timer IRQ: PASS (ticks=%lu)\n", ticks);
}
}  // namespace

void check_interrupts(u64 previous_vector) {
    lib::kprintf("\n[phase1] Running Phase 1 self-tests (Trap / Timer / Backtrace)\n");
    const auto vector = arch::read_stvec();
    if (vector == 0 || vector == previous_vector) {
        lib::kprintf("[phase1] [TODO] stvec not installed yet (stvec=0x%016lx)\n", vector);
    } else {
        lib::kprintf("[phase1] stvec installed: 0x%016lx (PASS)\n", vector);
        check_breakpoint();
        check_timer();
    }
    backtrace_probe_mid();
}
}  // namespace tests
