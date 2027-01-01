#pragma once

#include <arch/trap.hpp>
#include <lib/types.hpp>
#include <proc/ptrace.hpp>
#include <sched/task.hpp>

namespace proc {
struct Cgroup;
namespace container {
struct CloneNamespaces;
}
namespace seccomp {
struct Filter;
}
}  // namespace proc
namespace fs {
struct File;
}

namespace sched {

// Initialize Per-CPU RunQueues, wrap boot hart as PID 1 ("init"), and enroll
// secondary CPUs.
void init();

// Return the Task* currently executing on this CPU (O(1) via PerCpu `tp`)
Task* current();

#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
// Single-shot injection for the isolated worker creation tests.
void fail_next_kthread_stack();
#endif

// 创建并入队，返回借用指针。任务可在返回前运行，调用方应保证参数活到线程不再使用它。
// 任务或栈分配失败返回空，不发布任务也不接管参数。
[[nodiscard]] Task* kthread_create(const char* name, ThreadEntryFn fn, void* arg = nullptr,
                                   u64 weight = MINIOS_SCHED_TASK_NICE0_WEIGHT);

// 成功后用户任务接管地址空间并继承当前命名空间。资源不足或超出组配额时返回空，调用方仍持有 mm。
// Core pipe helpers receive the recursive-dump sentinel before publication.
Task* spawn_user_task(const char* name, mm::MmStruct* mm, vaddr_t entry_pc, vaddr_t user_sp,
                      const char* const* cmdline = nullptr, usize cmdline_count = 0, fs::File* stdin_file = nullptr,
                      u32 session_keyring_serial = 0, bool core_pipe = false);

// clone3 set_tid 请求：values[0] 为最深层目标 PID 命名空间，依次向祖先命名空间排列。
// The array remains caller-owned and valid through fork. Under the registry,
// check each requested level against tasks, traced exits and jobs before
// committing any number. Failure leaves all PID cursors unchanged.
struct PidRequest {
    const u32* values = nullptr;
    usize count = 0;
};
struct PidfdOutput {
    PidIdentity* identity = nullptr;  // Borrowed until publication; child retains on success.
    vaddr_t address = 0;              // Parent's prepared output word.
    u32 descriptor = 0;               // Reserved until fork returns.
};
struct ForkOptions {
    PidfdOutput pidfd{};
    u32 exit_signal = MINIOS_SCHED_SIGNAL_CHILD_NUMBER;  // Zero suppresses notification, not waitability.
    bool same_parent = false;
    bool inherit_ptrace = false;
    bool untraced = false;
    bool vfork = false;
    bool share_vm = false;
    bool share_files = false;
    bool share_fs = false;
    bool share_sighand = false;
    bool share_io = false;
    bool share_sysvsem = false;
    bool clear_sighand = false;
    vaddr_t user_stack = 0;
};
// 子任务 exec 成功或退出时结束父任务的 CLONE_VFORK 等待；无等待者时无操作。
void complete_vfork(Task& child);
// 取消父任务的 CLONE_VFORK 等待，解除子任务中的等待者指针，避免父任务回收后悬挂。
void cancel_vfork_wait(Task& parent);
// 发布后子进程可能已被自动收割。成功只返回可见 PID，失败返回负 errno。
// new_user_ns 为真时在发布前创建新的用户命名空间并赋予完整 capability，映射由父进程写入。
[[nodiscard]] i64 fork_current_task(arch::trap::TrapFrame* parent_tf, bool new_user_ns = false,
                                    proc::Cgroup* cgroup = nullptr, const PidRequest* requested_pids = nullptr,
                                    u32 ptrace_event = proc::ptrace::MINIOS_PROC_PTRACE_EVENT_FORK,
                                    ForkOptions options = {});
// 将已创建的命名空间集合应用到未发布子进程；失败返回负 errno，调用方释放剩余非空引用。
[[nodiscard]] i64 fork_current_task_with_namespaces(arch::trap::TrapFrame* parent_tf,
                                                    proc::container::CloneNamespaces& namespaces,
                                                    proc::Cgroup* cgroup = nullptr,
                                                    const PidRequest* requested_pids = nullptr,
                                                    u32 ptrace_event = proc::ptrace::MINIOS_PROC_PTRACE_EVENT_FORK,
                                                    ForkOptions options = {});

struct ThreadStart {
    vaddr_t stack;
    vaddr_t tls;
    vaddr_t parent_tid;
    vaddr_t child_tid;
    vaddr_t clear_tid;
    PidfdOutput pidfd{};
    proc::Cgroup* cgroup = nullptr;  // Optional pinned placement in the caller's domain.
    const PidRequest* requested_pids = nullptr;
};

// 复制当前用户寄存器并共享组长资源。发布前分配任务和内核栈，失败返回负 errno。
// 成功后调用者只持有可见 TID，线程切出后自动回收，父任务通过组长等待整组。
[[nodiscard]] i64 spawn_user_thread(arch::trap::TrapFrame& frame, const ThreadStart& start);
// 首次请求决定全组退出状态。遍历任务并唤醒组内等待者，不分配。
void terminate_group(i32 status);
// 核心转储前终止同进程其他线程并等待其切出（有界等待）；不取消当前线程。
void stop_other_threads_for_coredump(Task& current, i32 status);
// 在任务表与 seccomp 状态锁内把已准备过滤链接到当前线程，必要时同步整组。
// 成功时接管 filter 引用并返回 0；失败返回负 errno 或无法同步线程的正 TID，filter 仍归调用者。
[[nodiscard]] i64 seccomp_attach_filter(Task& caller, proc::seccomp::Filter* filter, bool tsync, bool tsync_esrch);

// Enqueue an already-constructed runnable task (used by fork / wakeups)
void enqueue_task(Task* task, i32 preferred_cpu = -1);

#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
struct YieldSample {
    u64 calls;
    u64 cpus;
    u64 peak;
    u64 steals;
    u64 attempts;
};
// 每核独立计数，只在 Linux 对照用例之间合并并清零。
[[nodiscard]] YieldSample take_yield_sample();
#endif
// Core scheduling operations
void yield();
void sleep_ticks(u64 ticks);
void sleep_on(WaitQueueHead& wq);
void prepare_to_wait(WaitQueueHead& wq, WaitEntry* entry);
void finish_wait(WaitQueueHead& wq, WaitEntry* entry);
void schedule_sleep();
// 在 prepare_to_wait 后调用。事件与绝对 tick 截止时间任一到达即返回。
// 复用当前任务的定时节点，返回前注销，调用者仍负责 finish_wait。
void schedule_sleep_until(u64 deadline);
// 成功把睡眠任务变为就绪才返回 true。无分配，可能入队并发出跨核中断。
bool wake_up_task(Task* task);
// 同步唤醒提示：就绪任务优先排入当前 CPU，减少同步交接的跨核迁移。
bool wake_up_task_on_current_cpu(Task* task);
struct CgroupEvents {
    bool populated = false;
    bool frozen = false;
    u64 version = 0;
};

// Caller pins the group. O(depth) consistent snapshot including the
// generation acknowledged by a read. Activity lock only, no allocation.
[[nodiscard]] CgroupEvents cgroup_events(const proc::Cgroup& group);
// One registration per open description. Returns false on removal. Caller
// pins the group through unwatch. O(depth) on open, O(1) on close.
[[nodiscard]] bool watch_cgroup_events(proc::Cgroup& group, u64& version);
void unwatch_cgroup_events(proc::Cgroup& group);
// Called after unlink with a group reference and no hierarchy locks.
// Invalidates all descriptions and wakes subscribers without allocating.
void revoke_cgroup_events(proc::Cgroup& group);
// Publish new membership and transfer live/parked counters together.
// Caller pins the task and both paths, without holding the membership lock.
// O(depth), plus callbacks for changed groups. No allocation.
void move_cgroup_membership(Task& task, proc::Cgroup* target, proc::Cgroup* allocation);
// Serialize request changes with snapshots. A thaw also wakes parked tasks.
// Caller holds a group reference and no scheduler locks.
void set_cgroup_freeze(proc::Cgroup& group, bool frozen);
// Current task only, outside locks. Wait for thaw, migration or fatal
// cancellation, rechecking ownership after every wake. No heap allocation.
void wait_for_cgroup_thaw();
void wake_cgroup_freeze_waiters();
u64 kill_cgroup_tasks(const proc::Cgroup* group);
[[noreturn]] void exit_current(i32 exit_code = 0);
// 仅结束当前线程，不向同进程其他线程传播 group_exit；最后一个线程退出时进程仍正常结算。
[[noreturn]] void exit_current_thread(i32 exit_code = 0);

// Lost-wakeup-free condition wait (Linux wait_event() pattern)
template<typename Pred>
inline void sleep_until(WaitQueueHead& wq, Pred pred) {
    while (!pred()) {
        WaitEntry entry{};
        prepare_to_wait(wq, &entry);
        if (pred()) {
            finish_wait(wq, &entry);
            break;
        }
        schedule_sleep();
        finish_wait(wq, &entry);
    }
}

constexpr isize MINIOS_SCHED_IO_CANCELED_ERROR = -125;
constexpr u64 MINIOS_SCHED_COREDUMP_STOP_TIMEOUT_TICKS = 100;

// Use only around interruptible waits that can be suspended indefinitely.
// Drop all locks and remove wait entries before destruction: it can sleep.
// The task stays at the freeze point across migration and spurious wakeups.
class [[nodiscard]] FreezableWait {
public:
    FreezableWait();
    ~FreezableWait();
    FreezableWait(const FreezableWait&) = delete;
    FreezableWait& operator=(const FreezableWait&) = delete;
};

template<typename Pred>
inline void sleep_freezable_until(WaitQueueHead& queue, Pred ready) {
    if (!ready()) {
        FreezableWait wait;
        sleep_until(queue, ready);
    }
}

// 请求发起者先置位，再唤醒执行任务。入队后的第二次检查覆盖取消和阻塞的竞争窗口。
template<typename Pred>
[[nodiscard]] bool wait_for_io(WaitQueueHead& queue, Pred ready) {
    auto* const task = current();
    sleep_freezable_until(queue, [&] { return task->canceled() || ready(); });
    return !task->canceled();
}

// Wait for a specific child/thread PID to reach Zombie state and reap its
// stack/Task
i32 wait_pid(u32 pid);
// 内核代启的用户任务没有 Process 父链，按全局 PID 等待并回收其 Task。
[[nodiscard]] i64 wait_spawned_task(u32 pid, bool nonblocking, i32& status);
// pid 为 0 时等待任一子进程。扫描任务表，独占摘除已停机的任务，锁外销毁。
// 成功返回可见 PID 并设置退出码。非阻塞未就绪返回 0，没有匹配返回 -1，取消返回 -4。
[[nodiscard]] i64 wait_child(u32 pid, bool nonblocking, i32& status);

// Timer tick hook (updates vruntime, wakes expired sleepers, sets need_resched)
void on_timer_tick();

// Preemption hook invoked at safe exit of outermost IRQ in trap_dispatch()
void preempt_schedule();

// Introspection helpers (used by /proc/stat, shell `ps`, and OOM Killer)
u64 total_tasks();
u64 total_switches();
void dump_ps();
// Visit each registered task, then optionally commit a selection before
// unlocking. Borrowed task pointers must not escape the final callback.
// O(tasks), no allocation; callbacks must not sleep or reenter the registry.
void for_each_task(void (*fn)(Task* task, void* ctx), void* ctx, void (*finish)(void*) = nullptr);
// Visit the leader and workers of a TID visible to the current caller.
// No callbacks for an absent TID. Borrowed pointers are valid only in the
// callback, with the registry locked; no blocking, allocation or re-entry.
// O(tasks + group size) excluding callback work.
void for_each_group_member(u32 tid, void (*fn)(Task*, void*), void* context);

}  // namespace sched
