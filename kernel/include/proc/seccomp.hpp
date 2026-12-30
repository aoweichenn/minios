#pragma once

#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace sync {
class IrqSpinLock;
}
namespace sched {
struct Task;
}

namespace proc::seccomp {

constexpr u32 MINIOS_PROC_SECCOMP_MODE_DISABLED = 0;
constexpr u32 MINIOS_PROC_SECCOMP_MODE_STRICT = 1;
constexpr u32 MINIOS_PROC_SECCOMP_MODE_FILTER = 2;
constexpr u32 MINIOS_PROC_SECCOMP_MAX_FILTERS = 8;
constexpr u32 MINIOS_PROC_SECCOMP_MAX_INSNS = 4096;
constexpr usize MINIOS_PROC_SECCOMP_DATA_SIZE_BYTES = 64;
constexpr u32 MINIOS_PROC_SECCOMP_AUDIT_ARCH_RISCV64 = 0xC00000F3U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_KILL_THREAD = 0x00000000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_KILL_PROCESS = 0x80000000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_TRAP = 0x00030000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_ERRNO = 0x00050000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_USER_NOTIF = 0x7FC00000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_TRACE = 0x7FF00000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_LOG = 0x7FFC0000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_ALLOW = 0x7FFF0000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_ACTION_MASK = 0xFFFF0000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_DATA_MASK = 0x0000FFFFU;
constexpr u64 MINIOS_PROC_SECCOMP_STRICT_READ_NUMBER = 63;
constexpr u64 MINIOS_PROC_SECCOMP_STRICT_WRITE_NUMBER = 64;
constexpr u64 MINIOS_PROC_SECCOMP_STRICT_EXIT_NUMBER = 93;
constexpr u64 MINIOS_PROC_SECCOMP_STRICT_SIGRETURN_NUMBER = 139;
constexpr i64 MINIOS_PROC_SECCOMP_ENOMEM_CODE = -12;
constexpr i64 MINIOS_PROC_SECCOMP_ENOENT_CODE = -2;
constexpr i64 MINIOS_PROC_SECCOMP_EINVAL_CODE = -22;
constexpr u64 MINIOS_PROC_SECCOMP_FILTER_FLAG_TSYNC = 1ULL << 0;
constexpr u64 MINIOS_PROC_SECCOMP_FILTER_FLAG_LOG = 1ULL << 1;
constexpr u64 MINIOS_PROC_SECCOMP_FILTER_FLAG_SPEC_ALLOW = 1ULL << 2;
constexpr u64 MINIOS_PROC_SECCOMP_FILTER_FLAG_NEW_LISTENER = 1ULL << 3;
constexpr u64 MINIOS_PROC_SECCOMP_FILTER_FLAG_TSYNC_ESRCH = 1ULL << 4;
constexpr u64 MINIOS_PROC_SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV = 1ULL << 5;
constexpr u64 MINIOS_PROC_SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV = 1ULL << 6;
constexpr u64 MINIOS_PROC_SECCOMP_FILTER_FLAG_KNOWN_MASK =
    MINIOS_PROC_SECCOMP_FILTER_FLAG_TSYNC | MINIOS_PROC_SECCOMP_FILTER_FLAG_LOG |
    MINIOS_PROC_SECCOMP_FILTER_FLAG_SPEC_ALLOW | MINIOS_PROC_SECCOMP_FILTER_FLAG_NEW_LISTENER |
    MINIOS_PROC_SECCOMP_FILTER_FLAG_TSYNC_ESRCH | MINIOS_PROC_SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV |
    MINIOS_PROC_SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV;
constexpr u32 MINIOS_PROC_SECCOMP_LOG_KILL_PROCESS = 1U << 0;
constexpr u32 MINIOS_PROC_SECCOMP_LOG_KILL_THREAD = 1U << 1;
constexpr u32 MINIOS_PROC_SECCOMP_LOG_TRAP = 1U << 2;
constexpr u32 MINIOS_PROC_SECCOMP_LOG_ERRNO = 1U << 3;
constexpr u32 MINIOS_PROC_SECCOMP_LOG_TRACE = 1U << 4;
constexpr u32 MINIOS_PROC_SECCOMP_LOG_LOG = 1U << 5;
constexpr u32 MINIOS_PROC_SECCOMP_LOG_ALLOW = 1U << 6;
constexpr u32 MINIOS_PROC_SECCOMP_LOG_USER_NOTIF = 1U << 7;
constexpr u32 MINIOS_PROC_SECCOMP_LOG_DEFAULT_MASK =
    MINIOS_PROC_SECCOMP_LOG_KILL_PROCESS | MINIOS_PROC_SECCOMP_LOG_KILL_THREAD | MINIOS_PROC_SECCOMP_LOG_TRAP |
    MINIOS_PROC_SECCOMP_LOG_ERRNO | MINIOS_PROC_SECCOMP_LOG_USER_NOTIF | MINIOS_PROC_SECCOMP_LOG_TRACE |
    MINIOS_PROC_SECCOMP_LOG_LOG;
constexpr usize MINIOS_PROC_SECCOMP_AUDIT_RECORD_LIMIT = 32;
constexpr u32 MINIOS_PROC_SECCOMP_USER_NOTIF_FLAG_CONTINUE = 1U << 0;
constexpr u32 MINIOS_PROC_SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP = 1U << 0;
constexpr u32 MINIOS_PROC_SECCOMP_ADDFD_FLAG_SETFD = 1U << 0;
constexpr u32 MINIOS_PROC_SECCOMP_ADDFD_FLAG_SEND = 1U << 1;
constexpr u32 MINIOS_PROC_SECCOMP_ADDFD_O_CLOEXEC = 0x80000U;
constexpr u32 MINIOS_PROC_SECCOMP_IOCTL_NOTIF_RECV = 0xC0502100U;
constexpr u32 MINIOS_PROC_SECCOMP_IOCTL_NOTIF_SEND = 0xC0182101U;
constexpr u32 MINIOS_PROC_SECCOMP_IOCTL_NOTIF_ID_VALID = 0x40082102U;
constexpr u32 MINIOS_PROC_SECCOMP_IOCTL_NOTIF_ID_VALID_WRONG_DIR = 0x80082102U;
constexpr u32 MINIOS_PROC_SECCOMP_IOCTL_NOTIF_ADDFD = 0x40182103U;
constexpr u32 MINIOS_PROC_SECCOMP_IOCTL_NOTIF_SET_FLAGS = 0x40082104U;
constexpr usize MINIOS_PROC_SECCOMP_NOTIF_BYTES = 80;
constexpr usize MINIOS_PROC_SECCOMP_NOTIF_RESP_BYTES = 24;
constexpr usize MINIOS_PROC_SECCOMP_NOTIF_ADDFD_BYTES = 24;
constexpr usize MINIOS_PROC_SECCOMP_MAX_NOTIFICATIONS = 16;

struct SeccompData {
    i32 nr = 0;
    u32 arch = 0;
    u64 instruction_pointer = 0;
    u64 args[6]{};
};
static_assert(sizeof(SeccompData) == MINIOS_PROC_SECCOMP_DATA_SIZE_BYTES);

struct SockFilter {
    u16 code = 0;
    u8 jt = 0;
    u8 jf = 0;
    u32 k = 0;
};
static_assert(sizeof(SockFilter) == 8);

struct Notify;

struct Filter {
    lib::Atomic<u32> refs{1};
    usize count = 0;
    SockFilter* insns = nullptr;
    Filter* next = nullptr;
    Notify* notify = nullptr;
    bool log_requested = false;
    bool wait_killable_recv = false;
    bool restart_before_recv = false;
};

// 每个线程各自持有模式和过滤链头引用；线程组共享同一条不可变链时分别计数。
struct ThreadState {
    Filter* filter = nullptr;
    u32 mode = MINIOS_PROC_SECCOMP_MODE_DISABLED;
    u32 filter_count = 0;
};

struct Snapshot {
    u32 mode = MINIOS_PROC_SECCOMP_MODE_DISABLED;
    u32 filter_count = 0;
    Filter* filter = nullptr;
};

struct AuditRecord {
    u32 pid = 0;
    u32 tgid = 0;
    i32 nr = 0;
    u32 arch = 0;
    u64 instruction_pointer = 0;
    u32 raw_action = 0;
    u32 data = 0;
    u32 requested = 0;
};

enum class Action : u8 {
    MINIOS_PROC_SECCOMP_ACTION_ALLOW,
    MINIOS_PROC_SECCOMP_ACTION_ERRNO,
    MINIOS_PROC_SECCOMP_ACTION_KILL_PROCESS,
    MINIOS_PROC_SECCOMP_ACTION_KILL_THREAD,
    MINIOS_PROC_SECCOMP_ACTION_STRICT_KILL,
    MINIOS_PROC_SECCOMP_ACTION_TRAP,
    MINIOS_PROC_SECCOMP_ACTION_TRACE,
    MINIOS_PROC_SECCOMP_ACTION_USER_NOTIF
};

struct Decision {
    Action action = Action::MINIOS_PROC_SECCOMP_ACTION_ALLOW;
    u32 data = 0;
    u32 raw_action = MINIOS_PROC_SECCOMP_RET_ALLOW;
    bool requested = false;
    Filter* matched = nullptr;
};

struct NotificationOutcome {
    bool continue_syscall = false;
    bool restart_syscall = false;
    i64 value = 0;
};

// 保护所有 ThreadState 与 Filter 链的修改和快照。
sync::IrqSpinLock& state_lock();
void snapshot(const ThreadState& state, Snapshot& out);
void snapshot_status(const ThreadState& state, u32& mode, u32& filter_count);
// 校验并复制程序。成功返回拥有一个引用的 Filter，失败返回空并写入负 errno。
Filter* create(usize count, const SockFilter* insns, i64& error);
void get(Filter* filter);
void put(Filter* filter);
// 评估当前线程的严格模式或过滤链。过滤链从最新到最旧依次执行，取约束最严的动作。
Decision evaluate(u32 mode, Filter* filter, const SeccompData& data);
// 按 Linux 过滤器顺序（0 为最新）取得带引用的 Filter；失败返回空并写入负 errno。
Filter* get_filter_for_ptrace(const sched::Task& target, u64 filter_off, i64& error);
Notify* notify_create();
void notify_destroy(Notify* notify);
void notify_close(Notify* notify);
bool notify_active(const Notify* notify);
// 在当前任务描述符表中安装监听 fd 并取得 filter 的额外引用；失败返回负 errno。
i64 install_listener(sched::Task& task, Filter* filter);
// 阻塞目标线程直到监听者回复、监听关闭、信号中断或任务取消。
NotificationOutcome handle_notification(sched::Task& task, Filter* filter, const SeccompData& data);
// 按 actions_logged 与 filter 的 LOG flag 记录审计项；不分配，满环覆盖最旧项。
void audit(const SeccompData& data, const Decision& decision, u32 pid, u32 tgid);
usize format_actions_logged(char* out, usize capacity);
usize format_actions_avail(char* out, usize capacity);
i64 set_actions_logged(const char* text, usize length);
usize format_audit(char* out, usize capacity);

}  // namespace proc::seccomp
