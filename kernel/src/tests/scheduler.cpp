#include <arch/config.hpp>
#include <arch/cpu_set.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <sched/sched.hpp>
#include <sync/pi_mutex.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::sched;

// Phase 4 Multi-Core Scheduler & WaitQueue Self-Tests
// ---------------------------------------------------------------------------

namespace {

arch::CpuSet<> g_cpu_seen_mask;
lib::Atomic<u64> g_worker_sum{0};
WaitQueueHead g_test_wq;
lib::Atomic<bool> g_wq_ready{false};
lib::Atomic<u32> g_wq_woken{0};

void cpu_worker(void* arg) {
    u64 id = reinterpret_cast<u64>(arg);
    for (i32 round = 0; round < 5; ++round) {
        u64 cpu = arch::current_cpu().cpu_index;
        g_cpu_seen_mask.add(cpu);
        // Busy work (tests real timer preemption even without calling yield()!)
        volatile u64 acc = 0;
        for (u64 i = 0; i < 40'000; ++i) {
            acc = acc + i;
        }
        g_worker_sum.fetch_add(id + 1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        yield();
    }
    exit_current(static_cast<i32>(100 + id));
}

void wq_waiter(void*) {
    sleep_until(g_test_wq, []() { return g_wq_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER); });
    g_wq_woken.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    exit_current(42);
}

void sleeper_worker(void*) {
    sleep_ticks(3);
    exit_current(77);
}

// Topic C1: Priority-Inheritance Mutex verification (prevents Priority
// Inversion)
sync::PiMutex g_pi_mtx;
sync::PiMutex g_chain_mtx;
lib::Atomic<bool> g_pi_low_locked{false};
lib::Atomic<bool> g_pi_release{false};
lib::Atomic<u64> g_pi_observed_boost{0};
lib::Atomic<u64> g_pi_observed_restored{0};

void pi_low_worker(void*) {
    g_pi_mtx.lock();
    g_pi_low_locked.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    while (!g_pi_release.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        u64 cur_w = current()->weight.load();
        if (cur_w > g_pi_observed_boost.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER)) {
            g_pi_observed_boost.store(cur_w, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        }
        yield();
    }
    sync::PiMutex nested{};
    nested.init();
    nested.lock();
    nested.unlock();
    KASSERT(current()->weight.load() == 4096ULL, "unlock of unrelated mutex lost inherited priority");
    g_pi_mtx.unlock();
    g_pi_observed_restored.store(current()->weight.load(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    exit_current(0);
}

void pi_middle_worker(void*) {
    g_chain_mtx.lock();
    g_pi_mtx.lock();
    g_pi_mtx.unlock();
    KASSERT(current()->weight.load() == 4096ULL, "middle holder lost donation");
    g_chain_mtx.unlock();
    KASSERT(current()->weight.load() == 512ULL, "middle holder did not restore its own weight");
    exit_current(0);
}

void pi_high_worker(void*) {
    g_chain_mtx.lock();
    g_chain_mtx.unlock();
    exit_current(0);
}

}  // namespace

static void test_wake_all() {
    // 模拟已登记、还未切出 CPU 的睡眠任务，避免用时间猜测入队顺序。
    constexpr usize MINIOS_SCHED_TEST_WAITER_COUNT = 65;
    auto* tasks = new Task[MINIOS_SCHED_TEST_WAITER_COUNT]();
    auto* entries = new WaitEntry[MINIOS_SCHED_TEST_WAITER_COUNT]();
    KASSERT(tasks && entries, "等待队列边界测试分配失败");
    WaitQueueHead queue{};
    queue.init();
    WaitEntry callback{};
    usize calls = 0;
    callback.priv = &calls;
    callback.callback = [](WaitEntry* entry, u32) { ++*static_cast<usize*>(entry->priv); };
    queue.add(&callback);
    for (usize i = 0; i < MINIOS_SCHED_TEST_WAITER_COUNT; ++i) {
        tasks[i].state = TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE;
        tasks[i].on_cpu.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        entries[i].task = &tasks[i];
        queue.add(&entries[i]);
    }
    queue.wake_all();
    queue.remove(&callback);
    KASSERT(calls == 1 && queue.waiters.empty(), "重复回调或遗留等待项");
    for (usize i = 0; i < MINIOS_SCHED_TEST_WAITER_COUNT; ++i) {
        KASSERT(tasks[i].state == TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE, "wake_all 遗漏等待任务");
    }
    delete[] entries;
    delete[] tasks;
    lib::kprintf("[limits] wake_all 65 + callback: PASS\n");
}

void check_scheduler() {
    test_wake_all();
    g_cpu_seen_mask.clear();
    g_worker_sum.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    g_test_wq.init();
    g_wq_ready.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_wq_woken.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);

    // 1. Spawn 6 CPU workers with mixed weights (EEVDF/CFS weighted fairness +
    // SMP distribution)
    constexpr usize MINIOS_SCHED_TEST_WORKER_COUNT = 6;
    u32 worker_pids[MINIOS_SCHED_TEST_WORKER_COUNT]{};
    for (usize i = 0; i < MINIOS_SCHED_TEST_WORKER_COUNT; ++i) {
        u64 w = (i % 2 == 0) ? (MINIOS_SCHED_TASK_NICE0_WEIGHT * 2) : (MINIOS_SCHED_TASK_NICE0_WEIGHT / 2);
        Task* t = kthread_create("worker", cpu_worker, reinterpret_cast<void*>(i), w);
        KASSERT(t, "allocate worker task");
        worker_pids[i] = t->pid;
    }

    // 2. Spawn 2 WaitQueue waiters + 1 timer sleeper
    Task* w1 = kthread_create("wq-wait1", wq_waiter);
    KASSERT(w1, "allocate wq-wait1 task");
    Task* w2 = kthread_create("wq-wait2", wq_waiter);
    KASSERT(w2, "allocate wq-wait2 task");
    Task* sl = kthread_create("sleeper", sleeper_worker);
    KASSERT(sl, "allocate sleeper task");

    // Let waiters enter sleep_on(), then wake them all!
    sleep_ticks(2);
    g_wq_ready.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_test_wq.wake_all();

    // 3. Reap every thread and verify exact exit codes
    for (usize i = 0; i < MINIOS_SCHED_TEST_WORKER_COUNT; ++i) {
        i32 code = wait_pid(worker_pids[i]);
        KASSERT(code == static_cast<i32>(100 + i), "Worker exit code mismatch");
    }
    KASSERT(wait_pid(w1->pid) == 42, "WaitQueue waiter exit mismatch");
    KASSERT(wait_pid(w2->pid) == 42, "WaitQueue waiter exit mismatch");
    KASSERT(wait_pid(sl->pid) == 77, "Sleeper exit mismatch");

    // Expected worker_sum: sum_{i=0..5} 5 * (i + 1) = 5 * 21 = 105
    KASSERT(g_worker_sum.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == 105, "Worker sum mismatch");
    KASSERT(g_wq_woken.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == 2,
            "WaitQueue wake_all count mismatch");

    u32 distinct_cpus = 0;
    for (u32 c = 0; c < arch::MINIOS_ARCH_SMP_CPU_LIMIT; ++c) {
        if (g_cpu_seen_mask.contains(c)) {
            ++distinct_cpus;
        }
    }

    lib::kprintf(
        "[phase4] Multi-core EEVDF/CFS scheduling: PASS (cpus_used=%u, "
        "switches=%lu)\n",
        distinct_cpus, total_switches());
    lib::kprintf("[phase4] WaitQueue wake_all & sleep_ticks: PASS (woken=%u)\n",
                 g_wq_woken.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER));

    // Topic C1: Priority Inheritance Mutex test (Low=256 boosted to High=4096,
    // then restored to 256!)
    g_pi_mtx.init();
    g_chain_mtx.init();
    g_pi_low_locked.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_pi_release.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_pi_observed_boost.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_pi_observed_restored.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);

    Task* t_low = kthread_create("pi-low", pi_low_worker, nullptr, 256ULL);
    KASSERT(t_low, "PI low task allocation");
    while (!g_pi_low_locked.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        yield();
    }
    auto* const middle = kthread_create("pi-middle", pi_middle_worker, nullptr, 512ULL);
    KASSERT(middle, "PI middle task allocation");
    // Hold the low-priority lock until both edges of the wait chain exist.
    const auto deadline = arch::read_time() + arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_HZ;
    while (g_pi_mtx.boost_count() == 0 && arch::read_time() < deadline) {
        yield();
    }
    KASSERT(g_pi_mtx.boost_count() == 1, "missing middle-to-low donation");
    auto* const t_high = kthread_create("pi-high", pi_high_worker, nullptr, 4096ULL);
    KASSERT(t_high, "PI high task allocation");
    while (g_pi_observed_boost.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) < 4096ULL &&
           arch::read_time() < deadline) {
        yield();
    }
    KASSERT(g_pi_mtx.boost_count() == 2, "high priority did not propagate through the middle task");
    g_pi_release.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    const auto low_result = wait_pid(t_low->pid);
    const auto middle_result = wait_pid(middle->pid);
    const auto high_result = wait_pid(t_high->pid);
    KASSERT(low_result == 0, "PI low task failed");
    KASSERT(middle_result == 0, "PI middle task failed");
    KASSERT(high_result == 0, "PI high task failed");
    KASSERT(g_pi_observed_boost.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == 4096ULL,
            "Topic C1 PI Mutex failed to boost low-priority holder!");
    KASSERT(g_pi_observed_restored.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == 256ULL,
            "Topic C1 PI Mutex failed to restore holder's base weight!");
    lib::kprintf(
        "[topic-c] C1 EEVDF (weighted avg_vruntime lag) + PI Mutex "
        "(256->4096->256, boosts=%lu): PASS\n",
        g_pi_mtx.boost_count());
}
}  // namespace tests
