#pragma once

#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/types.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace mm {
struct MmStruct;
}
namespace fs {
class FdTable;
}
namespace proc {
struct PidNamespace;
struct MountNamespace;
struct Cgroup;
}  // namespace proc

namespace sched {

constexpr u64 kNice0Weight = 1024ULL;
constexpr u64 kDefaultSlice = 2ULL;  // 2 ticks = 20 ms
constexpr usize kKstackOrder = 2;    // 2^2 * 4 KiB = 16 KiB kernel stack per task
constexpr usize kKstackSize = mm::kPageSize << kKstackOrder;

// RISC-V callee-saved registers persisted across `context_switch(prev, next)`.
// Layout MUST match kernel/src/sched/switch.S!
struct CalleeContext {
    u64 ra = 0;
    u64 sp = 0;
    u64 s0 = 0;
    u64 s1 = 0;
    u64 s2 = 0;
    u64 s3 = 0;
    u64 s4 = 0;
    u64 s5 = 0;
    u64 s6 = 0;
    u64 s7 = 0;
    u64 s8 = 0;
    u64 s9 = 0;
    u64 s10 = 0;
    u64 s11 = 0;
};

static_assert(sizeof(CalleeContext) == 14 * 8, "CalleeContext must be 112 bytes");

enum class TaskState : u8 {
    Runnable = 0,
    Running = 1,
    Sleeping = 2,
    Zombie = 3,
};

using ThreadEntryFn = void (*)(void* arg);

// Process / Kernel-Thread Control Block (analogous to Linux `struct
// task_struct`)
struct Task {
    u32 pid = 0;
    u32 ppid = 0;
    char name[32]{};
    TaskState state = TaskState::Runnable;
    bool is_idle = false;
    bool is_user = false;
    u32 last_cpu = 0;
    i32 exit_code = 0;

    // EEVDF / CFS scheduling attributes
    u64 base_weight = kNice0Weight;
    u64 weight = kNice0Weight;
    u64 vruntime = 0;
    u64 vdeadline = 0;
    u64 slice_ticks = kDefaultSlice;
    u64 slice_remaining = kDefaultSlice;
    u64 runtime_ticks = 0;
    u64 wake_tick = 0;

    // Context & kernel stack
    CalleeContext ctx{};
    paddr_t kstack_base = 0;  // 0 for boot/idle tasks using static boot stacks
    u64 kstack_top = 0;

    // Entry point for freshly spawned kernel threads
    ThreadEntryFn entry_fn = nullptr;
    void* entry_arg = nullptr;

    // User-space resources (Phase 5 & Phase 6) & Container isolation (Topic C3)
    mm::MmStruct* mm = nullptr;
    fs::FdTable* fd_table = nullptr;
    proc::PidNamespace* pid_ns = nullptr;
    u32 ns_pid = 0;
    proc::MountNamespace* mnt_ns = nullptr;
    proc::Cgroup* cgroup = nullptr;
    i32 oom_score_adj = 0;  // Linux /proc/<pid>/oom_score_adj (-1000..+1000)
    lib::Atomic<bool> oom_killed{false};

    // Intrusive list links
    lib::ListHead rq_link{};     // Per-CPU RunQueue link
    lib::ListHead all_link{};    // Global task list link
    lib::ListHead sleep_link{};  // Timer sleep list link

    // Leaf lock protecting `state`, `on_cpu`, and `on_rq` (analogous to Linux
    // `task->pi_lock`) Eliminates SMP lost-wakeup and double-enqueue races
    // between wake_up_task & finish_task_switch!
    sync::IrqSpinLock state_lock{};
    bool on_rq = false;
    lib::Atomic<bool> on_cpu{false};
};

// Linux-style WaitQueue (supports both sleeping tasks and epoll poll
// callbacks!)
struct WaitQueueHead;

struct WaitEntry {
    lib::ListHead link{};
    Task* task = nullptr;
    void (*callback)(WaitEntry* entry, u32 events) = nullptr;
    void* priv = nullptr;
};

struct WaitQueueHead {
    sync::IrqSpinLock lock;
    lib::ListHead waiters;

    void init() { this->waiters.init(); }
    void add(WaitEntry* entry);
    void remove(WaitEntry* entry);
    void wake_one(u32 events = 0);
    void wake_all(u32 events = 0);
};

}  // namespace sched
