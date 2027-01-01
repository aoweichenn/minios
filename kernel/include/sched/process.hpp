#pragma once
#include <abi/limits.hpp>
#include <proc/ptrace.hpp>
#include <sched/task.hpp>

namespace proc::container {
struct CloneNamespaces;
}
namespace proc {
struct PidNamespace;
}  // namespace proc
namespace arch::trap {
struct TrapFrame;
}

namespace sched {
constexpr u32 MINIOS_PROC_CRED_UMASK_DEFAULT = 0022U;
constexpr u64 MINIOS_PROC_COREDUMP_FILTER_DEFAULT = 0x33ULL;
constexpr u64 MINIOS_PROC_COREDUMP_FILTER_MASK = 0x1FFULL;
constexpr usize MINIOS_PROC_EXEC_CMDLINE_BYTES = abi::MINIOS_ABI_EXEC_ARGUMENT_BYTES;
constexpr u64 MINIOS_SCHED_CAPABILITY_BIT_CHOWN = 1ULL << 0;
constexpr u64 MINIOS_SCHED_CAPABILITY_DAC_OVERRIDE = 1ULL << 1;
constexpr u64 MINIOS_SCHED_CAPABILITY_DAC_READ_SEARCH = 1ULL << 2;
constexpr u64 MINIOS_SCHED_CAPABILITY_BIT_FOWNER = 1ULL << 3;
constexpr u64 MINIOS_SCHED_CAPABILITY_BIT_FSETID = 1ULL << 4;
constexpr u64 MINIOS_SCHED_CAPABILITY_BIT_SETGID = 1ULL << 6;
constexpr u64 MINIOS_SCHED_CAPABILITY_BIT_SETUID = 1ULL << 7;
constexpr u64 MINIOS_SCHED_CAPABILITY_BIT_SETPCAP = 1ULL << 8;
constexpr u64 MINIOS_SCHED_CAPABILITY_BIT_SYS_ADMIN = 1ULL << 21;
constexpr u64 MINIOS_SCHED_CAPABILITY_BIT_SETFCAP = 1ULL << 31;
constexpr u64 MINIOS_SCHED_CAPABILITY_BIT_MKNOD = 1ULL << 27;
constexpr u64 MINIOS_SCHED_CAPABILITY_BIT_MAC_OVERRIDE = 1ULL << 32;
constexpr u64 MINIOS_SCHED_CAPABILITY_FS_MASK =
    MINIOS_SCHED_CAPABILITY_BIT_CHOWN | MINIOS_SCHED_CAPABILITY_BIT_MKNOD | MINIOS_SCHED_CAPABILITY_DAC_OVERRIDE |
    MINIOS_SCHED_CAPABILITY_DAC_READ_SEARCH | MINIOS_SCHED_CAPABILITY_BIT_FOWNER | MINIOS_SCHED_CAPABILITY_BIT_FSETID |
    MINIOS_SCHED_CAPABILITY_BIT_MAC_OVERRIDE;
constexpr u64 MINIOS_SCHED_CAPABILITY_FULL_CAPABILITY_INDEX = 40;
constexpr u64 MINIOS_SCHED_SECUREBITS_NOROOT_MASK = 1ULL << 0;
constexpr u64 MINIOS_SCHED_SECUREBITS_NOROOT_MASK_LOCKED = 1ULL << 1;
constexpr u64 MINIOS_SCHED_SECUREBITS_NO_SETUID_FIXUP_MASK = 1ULL << 2;
constexpr u64 MINIOS_SCHED_SECUREBITS_NO_SETUID_FIXUP_MASK_LOCKED = 1ULL << 3;
constexpr u64 MINIOS_SCHED_SECUREBITS_KEEP_CAPS_MASK = 1ULL << 4;
constexpr u64 MINIOS_SCHED_SECUREBITS_KEEP_CAPS_MASK_LOCKED = 1ULL << 5;
constexpr u64 MINIOS_SCHED_SECUREBITS_NO_CAP_AMBIENT_RAISE_MASK = 1ULL << 6;
constexpr u64 MINIOS_SCHED_SECUREBITS_NO_CAP_AMBIENT_RAISE_MASK_LOCKED = 1ULL << 7;
constexpr u64 MINIOS_SCHED_SECUREBITS_FEATURE_MASK = 0x55ULL;
constexpr u64 MINIOS_SCHED_SECUREBITS_LOCK_MASK = 0xAAULL;
constexpr u64 MINIOS_SCHED_SECUREBITS_ALL_MASK = 0xFFULL;
constexpr u32 MINIOS_PROC_TTY_NONE_INDEX = UINT32_MAX;
constexpr u32 MINIOS_SCHED_JOB_INIT_PID = 1;
constexpr u64 MINIOS_SCHED_JOB_SETPGID_NUMBER = 154;
constexpr u64 MINIOS_SCHED_JOB_GETPGID_NUMBER = 155;
constexpr u64 MINIOS_SCHED_JOB_GETSID_NUMBER = 156;
constexpr u64 MINIOS_SCHED_JOB_SETSID_NUMBER = 157;
constexpr usize MINIOS_SCHED_SIGNAL_NUMBER_LIMIT = 64;
constexpr u32 MINIOS_SCHED_SIGNAL_KILL_NUMBER = 9;
constexpr u32 MINIOS_SCHED_SIGNAL_TRAP_NUMBER = 5;
constexpr u32 MINIOS_SCHED_SIGNAL_CONTINUE_NUMBER = 18;
constexpr u32 MINIOS_SCHED_SIGNAL_STOP_NUMBER = 19;
constexpr u32 MINIOS_SCHED_SIGNAL_TSTP_NUMBER = 20;
constexpr u32 MINIOS_SCHED_SIGNAL_TTOU_NUMBER = 22;
constexpr u32 MINIOS_SCHED_SIGNAL_URG_NUMBER = 23;
constexpr u32 MINIOS_SCHED_SIGNAL_WINCH_NUMBER = 28;
constexpr u32 MINIOS_SCHED_SIGNAL_TTYIN_NUMBER = 21;
constexpr u32 MINIOS_SCHED_SIGNAL_HANGUP_NUMBER = 1;
constexpr u32 MINIOS_SCHED_SIGNAL_REALTIME_FIRST = 32;
constexpr i32 MINIOS_SCHED_SIGNAL_USER_CODE = 0;
constexpr i32 MINIOS_SCHED_SIGNAL_TKILL_CODE = -6;
constexpr i32 MINIOS_SCHED_SIGNAL_QUEUE_CODE = -1;
constexpr i32 MINIOS_SCHED_SIGNAL_KERNEL_CODE = 0x80;
constexpr usize MINIOS_SCHED_SIGNAL_QUEUE_LIMIT = 64;
constexpr u64 MINIOS_SCHED_SIGNAL_IGNORE_HANDLER = 1;
constexpr u64 MINIOS_SCHED_SIGNAL_NOCHLDSTOP_FLAG = 1;
constexpr u64 MINIOS_SCHED_SIGNAL_NOCHLDWAIT_FLAG = 2;
constexpr u64 MINIOS_SCHED_SIGNAL_RESET_FLAG = 0x80000000;
constexpr u64 MINIOS_SCHED_SIGNAL_NODEFER_FLAG = 0x40000000;
constexpr u64 MINIOS_SCHED_SIGNAL_RESTART_FLAG = 0x10000000;
constexpr u64 signal_bit(u32 number) {
    return 1ULL << (number - 1);
}
constexpr u64 MINIOS_SCHED_SIGNAL_FIXED_MASK =
    signal_bit(MINIOS_SCHED_SIGNAL_KILL_NUMBER) | signal_bit(MINIOS_SCHED_SIGNAL_STOP_NUMBER);

struct SignalRecord {
    u32 number = 0;
    i32 code = 0;
    u32 sender_pid = 0;
    u32 sender_uid = 0;
    u64 value = 0;
    i32 error = 0;
    u64 payload0 = 0;
    u64 payload1 = 0;
    bool custom_payload = false;
    SignalInfo info{};
};
struct SignalQueue {
    SignalRecord records[MINIOS_SCHED_SIGNAL_QUEUE_LIMIT]{};
    usize count = 0;
};

struct ThreadSignals {
    lib::Atomic<u64> signal_mask{0};
    // rt_sigtimedwait can accept blocked signals without changing the
    // caller's mask or exposing a transient unblocked state to procfs.
    lib::Atomic<u64> wait_mask{0};
    lib::Atomic<u64> thread_pending{0};
    u32 thread_senders[MINIOS_SCHED_SIGNAL_NUMBER_LIMIT]{};
    SignalQueue thread_queue;
    struct SignalReturn {
        bool suspended = false;
        u64 saved_mask = 0;
        bool restart = false;
        bool restart_no_interrupt = false;
        u64 argument = 0;
    } signal_return;
    vaddr_t alt_stack = 0;
    usize alt_size = 0;
};

struct FsContext {
    lib::Atomic<u32> refs{1};
    char cwd[abi::MINIOS_ABI_FILE_PATH_BYTES] = "/";
    u32 umask = MINIOS_PROC_CRED_UMASK_DEFAULT;
};
void get_fs_context(FsContext* fs);
void put_fs_context(FsContext* fs);
[[nodiscard]] FsContext* clone_fs_context(const FsContext* fs);

struct IoContext {
    lib::Atomic<u32> refs{1};
};
void get_io_context(IoContext* io);
void put_io_context(IoContext* io);
// CLONE_SYSVSEM 共享的 System V 信号量 SEM_UNDO 状态；live_refs 统计仍存活并持有该 undo 列表的进程。
struct SemUndoContext {
    lib::Atomic<u32> object_refs{1};
    lib::Atomic<u32> live_refs{1};
};
void get_sem_undo_context(SemUndoContext* context);
void put_sem_undo_context(SemUndoContext* context);
void share_sem_undo_context(SemUndoContext* context);
[[nodiscard]] bool detach_sem_undo_context(SemUndoContext* context);

struct SignalAction {
    vaddr_t handler = 0;
    u64 flags = 0;
    u64 mask = 0;
};
struct SignalHandlers {
    lib::Atomic<u32> refs{1};
    SignalAction actions[MINIOS_SCHED_SIGNAL_NUMBER_LIMIT]{};
};
void get_signal_handlers(SignalHandlers* handlers);
void put_signal_handlers(SignalHandlers* handlers);
[[nodiscard]] SignalHandlers* clone_signal_handlers(const SignalHandlers* handlers);
struct Delivery {
    SignalAction action{};
    u32 number = 0;
    u32 sender = 0;
    u32 sender_uid = 0;
    i32 code = 0;
    u64 value = 0;
    bool directed = false;
    i32 error = 0;
    u64 payload0 = 0;
    u64 payload1 = 0;
    bool custom_payload = false;
    bool has_info = false;
    SignalInfo info{};
};

// Session, process group and IPC records may outlive the process. Keep its
// leader's PID projections by value; namespace IDs disambiguate siblings.
// Assign from a pinned leader under the destination's lock, or before
// publication. Reading needs no task lookup or allocation.
class JobId {
public:
    void assign(const Task& leader);
    [[nodiscard]] u32 global() const { return this->numbers_[0]; }
    [[nodiscard]] u32 visible(const proc::PidNamespace* viewer) const;
    [[nodiscard]] bool operator==(const JobId& other) const { return this->global() == other.global(); }

private:
    u32 numbers_[MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT + 1]{};
    u64 namespaces_[MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT + 1]{};
};

constexpr u64 MINIOS_SCHED_MEMLOCK_DEFAULT_BYTES = 8ULL << 20;
struct ByteLimits {
    u64 soft_bytes;
    u64 hard_bytes;
};
struct ProcessLimits {
    ByteLimits memlock{MINIOS_SCHED_MEMLOCK_DEFAULT_BYTES, MINIOS_SCHED_MEMLOCK_DEFAULT_BYTES};
    ByteLimits core{0, UINT64_MAX};
};

// 每个 Linux 进程一个对象，线程共享。父子链、进程组、信号和 exec 所有权由任务表锁保护。
// 只在生成进程时分配，发送信号和通知父进程不分配。
struct Process {
    Process();
    ~Process();
    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;

    FsContext* fs = nullptr;
    SignalHandlers* handlers = nullptr;
    IoContext* io = nullptr;
    // Task registry lock. Includes retired workers and waited-for children.
    // The leader contributes separately for as long as it remains registered.
    IoCounters collected_io{};
    u64 proc_io_id = 0;
    ResourceUsage retired_usage{};
    ResourceUsage children_usage{};
    // Task registry held. Includes the leader, current and retired workers;
    // excludes children. O(group size), no allocation or blocking.
    [[nodiscard]] ResourceUsage resource_usage_locked() const;
    SemUndoContext* sem_undo = nullptr;
    lib::ListHead sibling;
    // 无哨兵双向环。只含存活进程，每组可从任一成员出发。组长提前退出不会使环失效。
    lib::ListHead job_link;
    Task* owner = nullptr;
    Process* parent = nullptr;
    // Registry protected. The parent TID follows reparenting within a group.
    // Preserve the requested signal for wait classification across parent exec.
    u32 parent_tid = 0;
    u32 exit_signal = MINIOS_SCHED_SIGNAL_CHILD_NUMBER;
    u64 exec_generation = 0;
    u64 parent_generation = 0;
    bool may_have_tracees = false;
    // Registry held. No allocation, O(1). Only SIGCHLD notifications can
    // trigger automatic reaping by the real parent.
    [[nodiscard]] u32 exit_notification_locked() const;
    [[nodiscard]] bool auto_reap_locked() const;
    lib::ListHead members;
    lib::ListHead children;
    WaitQueueHead changes;
    lib::Atomic<u64> version{0};
    // Writers hold both the registry and this lock. Terminal and core
    // readers can take this lock alone without nesting the task registry.
    mutable sync::IrqSpinLock job_lock{};
    JobId pgid{};
    JobId sid{};
    bool adopted = false;
    bool executed = false;
    bool leader_done = false;
    lib::Atomic<bool> dumpable{true};
    // Registry serializes policy changes, fork inheritance and propagation
    // among CLONE_VM peers. The reclaim path can read the score independently.
    lib::Atomic<i32> oom_score_adj{0};
    i32 oom_score_adj_min = 0;
    lib::Atomic<u32> dumped_signal{0};  // Published after a complete kernel core stream.
    bool child_subreaper = false;
    lib::Atomic<u64> coredump_filter{MINIOS_PROC_COREDUMP_FILTER_DEFAULT};
    lib::Atomic<u32> active_core_dumps{0};
    // Readers snapshot all pairs together, including fork and procfs. Never
    // hold this lock while copying to user memory or entering IPC.
    mutable sync::IrqSpinLock limits_lock{};
    ProcessLimits limits{};
    [[nodiscard]] ProcessLimits resource_limits() const {
        sync::IrqLockGuard guard(this->limits_lock);
        return this->limits;
    }
    Task* executing = nullptr;
    lib::Atomic<bool> stopped{false};
    lib::Atomic<u64> cpu_ticks{0};
    u32 stop_event = 0;
    bool continued = false;
    lib::Atomic<u64> pending{0};
    u32 senders[MINIOS_SCHED_SIGNAL_NUMBER_LIMIT]{};
    SignalQueue queue;
    u32 session_keyring_serial = 0;
    u32 process_keyring_serial = 0;
    u32 request_key_default_keyring = 0;
    lib::Atomic<u32> pending_session_keyring_serial{0};
    lib::Atomic<u64> yama_ptracer_id{0};
    proc::PidNamespace* child_pid_ns = nullptr;  // 下一次 fork 使用的 PID 命名空间（含根命名空间哨兵）。
    u32 tty_index = MINIOS_PROC_TTY_NONE_INDEX;
    u32 tty_generation = 0;
    char exe_path[abi::MINIOS_ABI_FILE_PATH_BYTES] = "/";
    char cmdline[MINIOS_PROC_EXEC_CMDLINE_BYTES]{};
    u32 cmdline_len = 0;
    char environ[MINIOS_PROC_EXEC_CMDLINE_BYTES]{};
    u32 environ_len = 0;
};

// 以 NUL 分隔复制 argv/envp 到定长缓冲；放不下时在完整参数边界截断。
void set_cmdline(Process& process, const char* const* values, usize count);
void set_environ(Process& process, const char* const* values, usize count);

struct WaitOptions {
    i32 pid = -1;  // wait4 convention unless identity or explicit_pgid selects the target.
    bool nonblocking = false;
    bool stopped = false;
    bool continued = false;
    ResourceUsage* usage = nullptr;  // Optional kernel destination. Written only when reporting an event.
    bool exited = true;
    bool keep = false;
    u32 explicit_pgid = 0;                  // Positive P_PGID, including group 1.
    const PidIdentity* identity = nullptr;  // Caller pins the pidfd for the entire wait.
    bool clone_only = false;
    bool all_children = false;
    bool own_thread = false;
};

// Linux SIGCHLD si_code values. The status is the exit byte, signal, or
// ptrace stop event before wait4 encoding. UID is in the waiter's user namespace.
enum class WaitCause : i32 {
    MINIOS_SCHED_WAIT_CAUSE_EXITED = 1,
    MINIOS_SCHED_WAIT_CAUSE_KILLED = 2,
    MINIOS_SCHED_WAIT_CAUSE_DUMPED = 3,
    MINIOS_SCHED_WAIT_CAUSE_TRAPPED = 4,
    MINIOS_SCHED_WAIT_CAUSE_STOPPED = 5,
    MINIOS_SCHED_WAIT_CAUSE_CONTINUED = 6,
};
struct WaitEvent {
    WaitCause cause{};
    i32 status = 0;
    u32 uid = 0;
};

enum class UsageScope : u8 {
    MINIOS_SCHED_USAGE_SCOPE_SELF,
    MINIOS_SCHED_USAGE_SCOPE_THREAD,
    MINIOS_SCHED_USAGE_SCOPE_CHILDREN,
};
// Linux caller only. Snapshot the calling thread, group, or reaped children.
// O(group size) for self, O(1) otherwise. Takes the registry; no allocation.
[[nodiscard]] ResourceUsage current_usage(UsageScope scope);

struct ProcessTimes {
    u64 user_ticks;
    u64 system_ticks;
    u64 child_user_ticks;
    u64 child_system_ticks;
};
// Active Linux caller. Snapshot thread-group and reaped-child times during
// one registry traversal. O(group size), no allocation or blocking.
[[nodiscard]] ProcessTimes current_times();

constexpr i32 MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT = 1000;
// For an open procfs file with a pinned target identity. Score is already
// converted to the modern scale. Returns zero or negative errno. O(tasks)
// under the registry, no allocation; drops any temporary mm pin outside it.
[[nodiscard]] i64 set_oom_adjustment(const PidIdentity& identity, i32 score, bool legacy);

enum class NamespaceChange : u8 { kJoin, kUnshare };
// Active single-threaded caller, after validation. Consume every supplied
// reference under one registry lock. A time namespace is entered on join
// and reserved for children on unshare. No allocation or failure during
// publication; release old references (possibly entire trees) after unlock.
void install_namespaces(proc::container::CloneNamespaces& prepared, NamespaceChange change);
// Exclusive exec or single-threaded unshare. Consume the non-null replacement
// references under the registry (O(1)), then put the old references outside
// it. No allocation. Null arguments leave the corresponding fields intact.
void install_process_contexts(FsContext* fs, SignalHandlers* handlers);

// Active Linux caller. Scan under the registry and optionally sleep until
// an event or signal. O(tasks) per scan, no allocation. Only a positive PID
// writes event/usage; zero indicates no event, negative values are errno.
[[nodiscard]] i64 wait_process(const WaitOptions& options, WaitEvent& event);
// ptrace 核心：按线程保存跟踪关系、停止状态与恢复模式。目标停止时允许检查/改写。
[[nodiscard]] i64 ptrace_traceme(Task& caller);
[[nodiscard]] i64 ptrace_set_options(Task& caller, i32 pid, u64 options);
[[nodiscard]] i64 ptrace_get_eventmsg(Task& caller, i32 pid, u64& message);
[[nodiscard]] i64 ptrace_get_siginfo(Task& caller, i32 pid, SignalInfo& info);
[[nodiscard]] i64 ptrace_set_siginfo(Task& caller, i32 pid, const SignalInfo& info);
[[nodiscard]] i64 ptrace_peek_siginfo(Task& caller, i32 pid, bool shared, u64 offset, SignalInfo& info, bool& found);
[[nodiscard]] i64 ptrace_get_sigmask(Task& caller, i32 pid, u64& mask);
[[nodiscard]] i64 ptrace_set_sigmask(Task& caller, i32 pid, u64 mask);
[[nodiscard]] i64 ptrace_get_regs(Task& caller, i32 pid, u64* regs);
[[nodiscard]] i64 ptrace_set_regs(Task& caller, i32 pid, const u64* regs);
[[nodiscard]] i64 ptrace_get_fpregs(Task& caller, i32 pid, proc::ptrace::Fpregset& state);
[[nodiscard]] i64 ptrace_set_fpregs(Task& caller, i32 pid, const proc::ptrace::Fpregset& state);
[[nodiscard]] i64 ptrace_peek(Task& caller, i32 pid, vaddr_t address, u64& value);
[[nodiscard]] i64 ptrace_poke(Task& caller, i32 pid, vaddr_t address, u64 value);
[[nodiscard]] i64 ptrace_continue(Task& caller, i32 pid, u32 signal);
[[nodiscard]] i64 ptrace_attach(Task& caller, i32 pid, bool seize, u64 options, u64 address);
[[nodiscard]] i64 ptrace_detach(Task& caller, i32 pid, u32 signal);
[[nodiscard]] i64 ptrace_interrupt(Task& caller, i32 pid);
[[nodiscard]] i64 ptrace_listen(Task& caller, i32 pid);
[[nodiscard]] i64 ptrace_kill(Task& caller, i32 pid);
[[nodiscard]] i64 ptrace_get_syscall_info(Task& caller, i32 pid, proc::ptrace::SyscallInfo& info, usize& actual_size);
[[nodiscard]] i64 ptrace_get_seccomp_filter(Task& caller, i32 pid, u64 filter_off, proc::seccomp::Filter*& filter);
[[nodiscard]] i64 ptrace_resume(Task& caller, i32 pid, u32 signal, u32 mode);
struct PtraceSyscallEntry {
    bool skip = false;
    i64 result = 0;
};
[[nodiscard]] PtraceSyscallEntry ptrace_syscall_entry(Task& task, arch::trap::TrapFrame& frame);
void ptrace_syscall_exit(Task& task, arch::trap::TrapFrame& frame);
[[nodiscard]] bool ptrace_seccomp_trace(Task& task, u32 data, arch::trap::TrapFrame& frame);
// 按任务选项在 fork/clone 事件点停止并报告事件消息；未启用选项时立即返回。
[[nodiscard]] bool ptrace_event_stop(Task& task, arch::trap::TrapFrame& frame, u32 event, u64 message);
// exec 成功后的 TRACEEXEC 事件停止；旧式非 SEIZE 跟踪未启用选项时投递 SIGTRAP。
void ptrace_exec_event(Task& task, arch::trap::TrapFrame& frame, u64 old_tid);
// 退出前 TRACEEXIT 事件停止，忽略正在退出的 io_canceled 标志。
void ptrace_exit_event(Task& task, i32 exit_code);
// 自动跟踪子任务首次返回用户态前完成初始 SIGSTOP/STOP 停止。
void ptrace_fork_enter(Task& task, arch::trap::TrapFrame& frame);
[[nodiscard]] bool ptrace_handle_breakpoint(Task& task, arch::trap::TrapFrame& frame);
[[nodiscard]] u32 ptrace_fault_stop(Task& task, arch::trap::TrapFrame& frame, u32 signal, Delivery& delivery);
void ptrace_cancel_orphan_step(Task& task, arch::trap::TrapFrame& frame);
// 将 Delivery 规范化为 128 字节 Linux siginfo_t；显式携带的 info 优先。
void fill_signal_info(SignalInfo& info, const Delivery& delivery);
// 候选映像已全部准备好。选举唯一 exec 调用者，取消其他成员并等待其真正切离内核栈。
// 失败不改变用户映像。成功后调用方必须立即提交新地址空间。
[[nodiscard]] bool begin_exec();
void finish_exec();
// 进程组和信号只在同一 PID 命名空间生效。查找至多线性扫描任务表，返回负 errno 表示失败。
[[nodiscard]] i64 group_operation(u64 operation, i32 pid, i32 pgid);
// Resolve a visible foreground group in the caller's session. Copies its
// identity on success; no allocation. O(tasks), takes the task registry.
[[nodiscard]] bool session_job(u32 pgid, JobId& out);
// Kernel terminal signal to an exact global group. O(tasks), registry
// locked, no allocation. Returns zero or a negative Linux errno.
[[nodiscard]] i64 send_job_signal(u32 global_pgid, u32 number);
// Stop a helper spawned by this task by its global PID. Registry locked,
// O(tasks), no allocation. A missing or already exited helper is harmless.
void terminate_spawned_task(u32 global_pid);
// Authorize each user signal in the target user namespace. Zero probes
// permission only. Optional siginfo is borrowed for this call. O(tasks),
// registry locked, no allocation. Returns zero or negative Linux errno.
[[nodiscard]] i64 send_signal(i32 pid, u32 number, i32 tid = 0, const SignalInfo* info = nullptr);
enum class PidSignalScope : u8 {
    MINIOS_SCHED_PID_SIGNAL_THREAD,
    MINIOS_SCHED_PID_SIGNAL_THREAD_GROUP,
    MINIOS_SCHED_PID_SIGNAL_PROCESS_GROUP,
};
// Borrow a pinned pidfd identity; select and signal under the same registry
// lock. Signal zero checks the target only. O(tasks), no allocation.
[[nodiscard]] i64 signal_pidfd(const PidIdentity& identity, PidSignalScope scope, u32 number, const SignalInfo* info);
[[nodiscard]] bool post_signal_siginfo(Process& process, u32 number, const SignalInfo& info);
// 向同进程指定 TID（全局任务 pid）投递带 siginfo 的线程定向信号。
[[nodiscard]] bool post_thread_signal_siginfo(Process& process, u32 global_pid, u32 number, const SignalInfo& info);
// 读取同进程指定线程当前累计 CPU 节拍；线程不存在返回 false。
[[nodiscard]] bool process_thread_runtime_ticks(Process& process, u32 global_pid, u64& ticks);
// 向当前线程投递带自定义 siginfo 载荷的同步信号（如 seccomp SIGSYS），不覆盖调用者动作。
[[nodiscard]] bool queue_synchronous_signal(Task& target, u32 number, i32 code, i32 error, u64 payload0, u64 payload1);
// 同步等待只消费选中信号，不改变处理器或屏蔽字。未命中时不修改 out。
[[nodiscard]] bool take_signal(u64 wanted, Delivery& out);
[[nodiscard]] bool next_signal(Delivery& out, arch::trap::TrapFrame* frame = nullptr);
[[nodiscard]] u64 pending_signals();
// 调用者已持任务表锁，向目标进程投递内核产生的信号（如 PDEATHSIG）。
void queue_signal_locked(Process& target, u32 number, i32 code, u32 sender_pid, u32 sender_uid);
void change_action(u32 number, const SignalAction* replacement, SignalAction& previous);
u32 parent_id();
}  // namespace sched

// Before first user entry, handle inherited ptrace stops, cgroup freezing
// and termination. May sleep with the child's active frame installed.
extern "C" void ptrace_fork_return(arch::trap::TrapFrame* frame);
