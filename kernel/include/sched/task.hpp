#pragma once

#include <arch/cpu_set.hpp>
#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/types.hpp>
#include <mm/page.hpp>
#include <proc/io_control.hpp>
#include <proc/seccomp.hpp>
#include <sched/credentials.hpp>
#include <sync/spinlock.hpp>

namespace sync {
class PiMutex;
}
namespace mm {
struct MmStruct;
}
namespace fs {
class FdTable;
struct File;
}  // namespace fs
namespace arch::trap {
struct TrapFrame;
}
namespace proc {
struct PidNamespace;
struct MountNamespace;
struct UtsNamespace;
struct IpcNamespace;
struct NetworkNamespace;
struct TimeNamespace;
struct Cgroup;
struct CgroupNamespace;
}  // namespace proc

namespace sched {
struct PidIdentity;

constexpr i32 MINIOS_SCHED_GROUP_RUNNING_STATUS = INT32_MIN;
constexpr u64 MINIOS_SCHED_TASK_NICE0_WEIGHT = 1024ULL;
constexpr u64 MINIOS_SCHED_TASK_MAX_WEIGHT = 1ULL << 32;
constexpr u64 MINIOS_SCHED_TASK_SLICE_TICKS = 2ULL;  // 2 ticks = 20 ms
constexpr usize MINIOS_SCHED_STACK_PAGE_ORDER = 2;   // 2^2 * 4 KiB = 16 KiB kernel stack per task
constexpr usize MINIOS_SCHED_STACK_SIZE_BYTES = mm::MINIOS_MM_PAGE_SIZE_BYTES << MINIOS_SCHED_STACK_PAGE_ORDER;
constexpr u64 MINIOS_SCHED_TIMER_SLACK_DEFAULT_NS = 50000;
constexpr u32 MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT = 32;
constexpr u32 MINIOS_SCHED_PID_NUMBER_LIMIT = 4'194'304;
constexpr usize MINIOS_SCHED_TASK_NAME_BYTES = 32;
constexpr usize MINIOS_SCHED_TASK_COMM_BYTES = 16;
constexpr u32 MINIOS_SCHED_PERSONALITY_DOMAIN_MASK = 0xff;
constexpr u32 MINIOS_SCHED_PERSONALITY_UNAME26_FLAG = 0x00020000;
constexpr u32 MINIOS_SCHED_PERSONALITY_NO_RANDOMIZE_FLAG = 0x00040000;
constexpr u32 MINIOS_SCHED_PERSONALITY_PAGE_ZERO_FLAG = 0x00100000;
constexpr u32 MINIOS_SCHED_PERSONALITY_COMPAT_LAYOUT_FLAG = 0x00200000;
constexpr u32 MINIOS_SCHED_PERSONALITY_READ_EXEC_FLAG = 0x00400000;
constexpr u32 MINIOS_SCHED_PERSONALITY_CLEAR_ON_SETID_MASK =
    MINIOS_SCHED_PERSONALITY_NO_RANDOMIZE_FLAG | MINIOS_SCHED_PERSONALITY_PAGE_ZERO_FLAG |
    MINIOS_SCHED_PERSONALITY_COMPAT_LAYOUT_FLAG | MINIOS_SCHED_PERSONALITY_READ_EXEC_FLAG;
constexpr u32 MINIOS_SCHED_SIGNAL_CHILD_NUMBER = 17;
constexpr usize MINIOS_SCHED_SIGNAL_INFO_BYTES = 128;
constexpr usize MINIOS_SCHED_SIGNAL_INFO_PAYLOAD_WORDS = 14;

struct SignalInfo {
    i32 number = 0;
    i32 error = 0;
    i32 code = 0;
    u32 padding = 0;
    u64 payload[MINIOS_SCHED_SIGNAL_INFO_PAYLOAD_WORDS]{};
};
static_assert(sizeof(SignalInfo) == MINIOS_SCHED_SIGNAL_INFO_BYTES);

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
    MINIOS_SCHED_TASK_RUNNABLE_STATE = 0,
    MINIOS_SCHED_TASK_RUNNING_STATE = 1,
    MINIOS_SCHED_TASK_SLEEPING_STATE = 2,
    MINIOS_SCHED_TASK_ZOMBIE_STATE = 3,
};

struct Process;
struct ThreadSignals;
using ThreadEntryFn = void (*)(void* arg);

// Per-thread accounting, protected by Task::state_lock. Caller supplies
// monotonic timestamps. A yield that resumes the same task is not a switch.
struct ScheduleStats {
    u64 running_us = 0;
    u64 waiting_us = 0;
    u64 dispatches = 0;
    u64 voluntary = 0;
    u64 involuntary = 0;
    u64 entered_us = 0;
    bool running = false;

    void enter(u64 now_us, u64 ready_us) {
        if (ready_us && now_us > ready_us) {
            this->waiting_us += now_us - ready_us;
        }
        this->entered_us = now_us;
        this->running = true;
        ++this->dispatches;
    }

    [[nodiscard]] u64 runtime_us(u64 now_us) const {
        if (this->running && now_us > this->entered_us) {
            return this->running_us + (now_us - this->entered_us);
        }
        return this->running_us;
    }

    void leave(u64 now_us, bool runnable) {
        this->running_us = this->runtime_us(now_us);
        this->running = false;
        if (runnable) {
            ++this->involuntary;
        } else {
            ++this->voluntary;
        }
    }
};

constexpr usize MINIOS_SCHED_SYSCALL_ARGUMENT_COUNT = 6;
struct SyscallSnapshot {
    bool running = true;
    i32 number = -1;
    u64 arguments[MINIOS_SCHED_SYSCALL_ARGUMENT_COUNT]{};
    u64 stack_pointer = 0;
    u64 instruction_pointer = 0;
};

// One thread, a whole thread group, or the sum of waited-for children.
struct ResourceUsage {
    u64 minor_faults = 0;
    u64 major_faults = 0;
    u64 user_ticks = 0;
    u64 system_ticks = 0;
    u64 max_rss_pages = 0;
    u64 voluntary = 0;
    u64 involuntary = 0;
    u64 input_blocks = 0;
    u64 output_blocks = 0;

    void add(const ResourceUsage& other) {
        this->minor_faults += other.minor_faults;
        this->major_faults += other.major_faults;
        this->user_ticks += other.user_ticks;
        this->system_ticks += other.system_ticks;
        if (other.max_rss_pages > this->max_rss_pages) {
            this->max_rss_pages = other.max_rss_pages;
        }
        this->voluntary += other.voluntary;
        this->involuntary += other.involuntary;
        this->input_blocks += other.input_blocks;
        this->output_blocks += other.output_blocks;
    }
};

// Byte and syscall counters for /proc/<pid>/io. Aggregation follows Linux
// unsigned counter arithmetic. Callers hold the source and destination locks.
struct IoCounters {
    u64 read_chars = 0;
    u64 written_chars = 0;
    u64 read_calls = 0;
    u64 write_calls = 0;
    u64 read_bytes = 0;
    u64 write_bytes = 0;
    u64 cancelled_bytes = 0;

    void add(const IoCounters& source) {
        this->read_chars += source.read_chars;
        this->written_chars += source.written_chars;
        this->read_calls += source.read_calls;
        this->write_calls += source.write_calls;
        this->read_bytes += source.read_bytes;
        this->write_bytes += source.write_bytes;
        this->cancelled_bytes += source.cancelled_bytes;
    }
};

// Process / Kernel-Thread Control Block (analogous to Linux `struct task_struct`)
struct Task {
    u32 pid = 0;
    u32 ppid = 0;
    char name[MINIOS_SCHED_TASK_NAME_BYTES]{};
    // Caller pins this task. Snapshot into a nonempty kernel buffer with
    // zero padding. Return bytes before NUL. Both operations take only
    // state_lock, use bounded copies and never allocate or access user memory.
    [[nodiscard]] usize snapshot_name(char* out, usize capacity) const;
    // Linux comm writes retain at most 15 bytes and stop at embedded NUL.
    void set_comm(const char* text, usize length);
    TaskState state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    bool is_idle = false;
    bool is_user = false;
    u32 last_cpu = 0;
    i32 exit_code = 0;

    // EEVDF / CFS scheduling attributes
    u64 base_weight = MINIOS_SCHED_TASK_NICE0_WEIGHT;
    lib::Atomic<u64> weight{MINIOS_SCHED_TASK_NICE0_WEIGHT};
    lib::Atomic<bool> cgroup_idle{false};
    lib::Atomic<bool> cpuset_isolated{false};
    // Empty exclusions allow boot and idle tasks to run before cgroups exist.
    arch::CpuSet<> excluded_cpus{};
    [[nodiscard]] bool cpu_allowed(usize cpu) const {
        return cpu < arch::MINIOS_ARCH_SMP_CPU_LIMIT && !this->excluded_cpus.contains(cpu);
    }
    // Protected by PiMutex's donation lock. A task can wait on just one mutex.
    sync::PiMutex* held_pi = nullptr;
    sync::PiMutex* waiting_pi = nullptr;
    Task* pi_wait_next = nullptr;
    u64 vruntime = 0;
    u64 vdeadline = 0;
    u64 slice_ticks = MINIOS_SCHED_TASK_SLICE_TICKS;
    u64 slice_remaining = MINIOS_SCHED_TASK_SLICE_TICKS;
    // Updated only by the running task. Readers can sample concurrently,
    // including from the timer interrupt, without acquiring the task registry.
    lib::Atomic<u64> user_ticks{0};
    lib::Atomic<u64> system_ticks{0};
    lib::Atomic<u64> minor_faults{0};
    lib::Atomic<u64> major_faults{0};
    [[nodiscard]] u64 runtime_ticks() const { return this->user_ticks.load() + this->system_ticks.load(); }
    u64 previous_peak_rss_pages = 0;  // Prior exec images, protected by state_lock.
    // Borrow a live or unreaped task. O(1), takes state and I/O locks
    // separately; never locks an address space or allocates memory.
    [[nodiscard]] ResourceUsage resource_usage() const;
    // Registry held after access checks, or unpublished task. O(1), no allocation. Only
    // inspect an inactive remote stack under state_lock. Running tasks
    // yield no register values; non-ecall traps report a negative number.
    [[nodiscard]] SyscallSnapshot syscall_snapshot() const;
    u64 start_tick = 0;
    u64 wake_tick = 0;
    u64 psi_ready_since_us = 0;  // 进入运行队列时的单调时间，用于 CPU PSI some 统计。
    ScheduleStats schedule_stats{};
    const char* wait_channel = nullptr;  // 当前睡眠等待通道（由 state_lock 保护）。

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
    // Publish an owned table on the group leader or detach it at final
    // exit. Procfs pins it under state_lock. Release the returned owner
    // outside the lock since closing files may block.
    [[nodiscard]] fs::FdTable* exchange_fd_table(fs::FdTable* replacement) {
        sync::IrqLockGuard guard(this->state_lock);
        auto* const previous = this->fd_table;
        this->fd_table = replacement;
        return previous;
    }
    fs::File* command_output = nullptr;  // 跨 fork 和 exec 共享，最后一个持有者释放。
    bool inherited_output = false;
    proc::PidNamespace* pid_ns = nullptr;
    // One owned reference while a PID has observers. Attached under the
    // registry; follows the leader's PID through a worker exec.
    PidIdentity* pid_identity = nullptr;
    // 线程借用组长的地址空间和文件表。最后一个线程释放内核栈后，父进程才可回收组长。
    Task* leader = nullptr;
    lib::Atomic<u32> workers{0};
    // 包含组长。最后一个离开用户态的成员关闭共享表，不能等到父进程 wait。
    lib::Atomic<u32> active_members{1};
    lib::Atomic<i32> group_exit{MINIOS_SCHED_GROUP_RUNNING_STATUS};
    Task& group_leader() { return this->leader ? *this->leader : *this; }
    Process* process = nullptr;  // 仅 Linux 任务。线程共享，进程最终被收割时释放。
    // Registry precedes this lock. Do not fault, sleep or nest locks of
    // different tasks while publishing or inspecting credentials.
    mutable sync::IrqSpinLock credential_lock{};
    Credentials credentials{};
    bool reap_ready = false;  // 在任务表锁内，切离最后一个成员的栈后才发布。
    lib::Atomic<bool> exec_canceled{false};
    ThreadSignals* signals = nullptr;  // 仅 Linux 线程拥有，离开最后一次上下文切换后归还。
    lib::Atomic<bool> interrupted{false};
    bool canceled() const { return this->io_canceled.load() || this->interrupted.load(); }
    paddr_t pipe_page = 0;            // 仅当前线程在管道系统调用中复用，首次传输时借一页，exec 或退出时归还。
    vaddr_t clear_child_tid = 0;      // Linux 兼容任务退出时尝试清零的用户地址。
    u32 thread_keyring_serial = 0;    // 每线程独立密钥环；fork/thread 不继承。
    u32 request_key_auth_serial = 0;  // KEYCTL_ASSUME_AUTHORITY 指定的授权密钥。
    u32 ns_pid = 0;
    u32 ns_ppid = 0;
    u32 pid_by_level[MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT + 1]{};  // 0 为全局 PID，1.. 为本级祖先命名空间 PID。
    u32 backing_path_depth = 0;
    // Owned by the run queue until detach, then by the dispatching CPU.
    // One eligibility sample per selection; charge quota wait at dispatch.
    bool rq_budget_available = true;
    bool rq_idle = false;
    u64 cpu_blocked_since_us = 0;
    u64 cpu_blocked_wait_us = 0;
    // 触发 memory.high/memory.swap.high 后累计的待限流计费页数，在返回用户态路径消费。
    u64 memory_high_over_pages = 0;
    u64 swap_high_over_pages = 0;
    proc::IoUsage pending_io{};  // Current task only; consumed before returning to user space.
    u64 proc_io_id = 0;          // Lazy, unique file identity under the task registry.
    // Terminal lock: no allocation, blocking or second lock while held.
    // The current task updates; procfs and the reaper take snapshots.
    mutable sync::IrqSpinLock io_counter_lock{};
    IoCounters io_counters{};
    void account_io(const IoCounters& delta) {
        sync::IrqLockGuard guard(this->io_counter_lock);
        this->io_counters.add(delta);
    }
    [[nodiscard]] IoCounters io_snapshot() const {
        sync::IrqLockGuard guard(this->io_counter_lock);
        return this->io_counters;
    }
    u32 visible_pid() const { return this->pid_ns ? this->ns_pid : this->pid; }
    u32 visible_ppid() const { return this->pid_ns ? this->ns_ppid : this->ppid; }
    proc::MountNamespace* mnt_ns = nullptr;
    proc::UtsNamespace* uts_ns = nullptr;
    proc::IpcNamespace* ipc_ns = nullptr;
    proc::NetworkNamespace* net_ns = nullptr;
    proc::TimeNamespace* time_ns = nullptr;
    proc::TimeNamespace* time_for_children_ns = nullptr;
    proc::CgroupNamespace* cgroup_ns = nullptr;
    // Also guards read-only affinity snapshots during fork and procfs reads.
    mutable sync::IrqSpinLock cgroup_membership_lock{};
    // Guarded by cgroup_membership_lock. A true value promises to check
    // the current hierarchy before leaving this wait or returning to user mode.
    bool at_freeze_point = false;
    bool counted_in_subtree = false;  // Published user task, until final switch off its stack.
    arch::CpuMask requested_cpus{};   // Empty until the first sched_setaffinity.
    proc::Cgroup* cgroup = nullptr;
    proc::Cgroup* allocation_group = nullptr;
    // Current thread only. Borrowed for a synchronous write_page callback.
    proc::Cgroup* writeback_group = nullptr;
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    // 只影响设置计数的任务，迁核后继续计数，不消耗其他核的分配机会。
    struct AllocationFault {
        u32 remaining = 0;
        bool reject() {
            if (!this->remaining) {
                return false;
            }
            --this->remaining;
            return !this->remaining;
        }
    };
    AllocationFault heap_fault;
    AllocationFault page_fault;
#endif
    // Borrow a live task with a stable process pointer. O(1), atomic read;
    // tasks outside a process have the neutral adjustment.
    [[nodiscard]] i32 oom_adjustment() const;
    lib::Atomic<u32> pdeath_signal{0};     // Cleared on credential changes; sampled on parent-thread exit.
    lib::Atomic<u32> personality{0};       // Only the owning thread writes; procfs may read remotely.
    bool no_new_privs = false;             // PR_SET_NO_NEW_PRIVS; fork 继承，exec 禁用提权
    proc::seccomp::ThreadState seccomp{};  // 每线程独立的 seccomp 模式与过滤链头引用

    // CLONE_VFORK 父子同步：子任务保存等待中的父任务，完成后置位父任务的完成标志。
    Task* vfork_parent = nullptr;
    lib::Atomic<bool> vfork_completed{false};

    // Linux ptrace 状态按线程独立。tracer 进程对象在跟踪关系存续期间由任务表保护。
    Process* ptrace_tracer = nullptr;
    u32 ptrace_wait_tid = 0;  // Global TID of the attaching thread; registry protected.
    u32 ptrace_options = 0;
    bool ptrace_seized = false;
    bool ptrace_initial_stop = false;
    bool ptrace_stopped = false;
    bool ptrace_stop_reported = false;
    u32 ptrace_event = 0;
    u32 ptrace_stop_signal = 5;
    u64 ptrace_message = 0;
    arch::trap::TrapFrame* ptrace_frame = nullptr;
    arch::trap::TrapFrame* active_frame = nullptr;
    bool ptrace_syscall_trace = false;
    bool ptrace_syscall_active = false;
    bool ptrace_at_syscall_entry = false;
    bool ptrace_step_syscall = false;
    bool ptrace_step_armed = false;
    vaddr_t ptrace_step_addr = 0;
    u16 ptrace_step_original = 0;
    u32 ptrace_pending_stop = 0;
    u32 ptrace_resume_signal = 0;
    bool ptrace_pending_signal_valid = false;
    bool ptrace_siginfo_valid = false;
    bool ptrace_listening = false;
    SignalInfo ptrace_signal_info{};
    u32 ptrace_busy = 0;
    bool ptrace_worker_zombie = false;
    // Separate references for finish_exit cleanup and tracer wait/detach.
    lib::Atomic<u32> ptrace_zombie_refs{0};
    u32 ptrace_zombie_pid = 0;
    proc::PidNamespace* ptrace_zombie_ns = nullptr;  // Holds the complete PID chain until tracer collection.
    u32 ptrace_zombie_uid = 0;                       // Global UID; process may be gone before the tracer waits.
    u32 ptrace_zombie_pgid = 0;
    u32 ptrace_zombie_global_pgid = 0;
    lib::ListHead ptrace_zombie_link{};
    bool io_flusher = false;  // Current thread only: clean reclaim and bounded order-zero fault reserve.
    lib::Atomic<u64> timer_slack_ns{MINIOS_SCHED_TIMER_SLACK_DEFAULT_NS};  // prctl and remote procfs writes.
    lib::Atomic<bool> io_canceled{false};                                  // 仅在执行可取消请求期间有效。
    lib::Atomic<bool> oom_killed{false};

    // Intrusive list links
    lib::ListHead member_link{};
    lib::ListHead rq_link{};     // Per-CPU RunQueue link
    lib::ListHead all_link{};    // Global task list link
    lib::ListHead sleep_link{};  // Timer sleep list link

    // Leaf lock protecting `state`, `on_cpu`, and `on_rq` (analogous to Linux
    // `task->pi_lock`) Eliminates SMP lost-wakeup and double-enqueue races
    // between wake_up_task & finish_task_switch!
    mutable sync::IrqSpinLock state_lock{};  // Also serializes const resource snapshots.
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
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    u64 wakeups = 0;  // 队列锁内统计睡眠到就绪的转换，排除事件回调。
#endif
    const char* name = nullptr;

    void init(const char* queue_name = nullptr) {
        this->waiters.init();
        this->name = queue_name;
    }
    void add(WaitEntry* entry);
    void remove(WaitEntry* entry);
    void wake_one(u32 events = 0);
    void wake_all(u32 events = 0);
    // 同步唤醒队列中的睡眠任务，优先在当前 CPU 上运行。
    void wake_all_on_current_cpu(u32 events = 0);
};

// Shared by a PID and its open pidfds. No Task/Process back pointer: the
// registry resolves the identity, even after a numeric PID is reused.
struct PidIdentity {
    WaitQueueHead changes{};
    PidIdentity() { this->changes.init("pidfd"); }
    // Borrow an existing reference; return a new owned reference. O(1).
    [[nodiscard]] PidIdentity* retain() {
        this->refs_.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        return this;
    }
    // Drop one owned reference, freeing the queue on the last drop.
    // Thread safe, no allocation. All watchers must hold a file reference
    // or detach before the final file close.
    static void put(PidIdentity* identity) {
        if (identity && identity->refs_.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER) == 1) {
            delete identity;
        }
    }

private:
    lib::Atomic<u32> refs_{1};
};

}  // namespace sched
