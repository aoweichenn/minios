#include <arch/timer.hpp>
#include <fs/pipe.hpp>
#include <fs/vfs.hpp>
#include <lib/list.hpp>
#include <lib/string.hpp>
#include <proc/container.hpp>
#include <proc/detail/linux_io.hpp>
#include <proc/detail/linux_timer.hpp>
#include <proc/syscall.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace proc::linux_abi::detail {
namespace {
constexpr u32 MINIOS_PROC_TIMER_CLOCK_REALTIME = 0;
constexpr u32 MINIOS_PROC_TIMER_CLOCK_MONOTONIC = 1;
constexpr u32 MINIOS_PROC_TIMER_CLOCK_PROCESS_CPUTIME = 2;
constexpr u32 MINIOS_PROC_TIMER_CLOCK_THREAD_CPUTIME = 3;
constexpr u32 MINIOS_PROC_TIMER_CLOCK_MONOTONIC_RAW = 4;
constexpr u32 MINIOS_PROC_TIMER_CLOCK_MONOTONIC_COARSE = 6;
constexpr u32 MINIOS_PROC_TIMER_CLOCK_BOOTTIME = 7;
constexpr u32 MINIOS_PROC_TIMER_CLOCK_REALTIME_ALARM = 8;
constexpr u32 MINIOS_PROC_TIMER_CLOCK_BOOTTIME_ALARM = 9;
constexpr u32 MINIOS_PROC_TIMER_CLOCK_TAI = 11;
constexpr i32 MINIOS_PROC_TIMER_NOTIFY_SIGNAL = 0;
constexpr i32 MINIOS_PROC_TIMER_NOTIFY_NONE = 1;
constexpr i32 MINIOS_PROC_TIMER_NOTIFY_THREAD_ID = 4;
constexpr i32 MINIOS_PROC_TIMER_SI_TIMER = -2;
constexpr i32 MINIOS_PROC_TIMER_SIGNAL_ALARM = 14;
constexpr u64 MINIOS_PROC_TIMER_ABSTIME_FLAG = 1;
constexpr u64 MINIOS_PROC_TIMER_CANCEL_ON_SET_FLAG = 2;
constexpr u64 MINIOS_PROC_TIMER_NONBLOCK_FLAG = 0x800;
constexpr u64 MINIOS_PROC_TIMER_CLOEXEC_FLAG = 0x80000;
constexpr u64 MINIOS_PROC_TIMER_NSEC_PER_SEC = 1'000'000'000ULL;
constexpr u64 MINIOS_PROC_TIMER_TICK_NS = 10'000'000ULL;
constexpr u64 MINIOS_PROC_TIMER_MAX_NS = 1ULL << 62;
constexpr usize MINIOS_PROC_TIMER_POSIX_LIMIT = 64;
constexpr usize MINIOS_PROC_TIMER_SIGNAL_LIMIT = 64;
constexpr i64 MINIOS_PROC_TIMER_ERR_EINTR = -4;
constexpr i64 MINIOS_PROC_TIMER_ERR_EBADF = -9;
constexpr i64 MINIOS_PROC_TIMER_ERR_EAGAIN = -11;
constexpr i64 MINIOS_PROC_TIMER_ERR_EFAULT = -14;
constexpr i64 MINIOS_PROC_TIMER_ERR_EINVAL = -22;
constexpr i64 MINIOS_PROC_TIMER_ERR_ENOMEM = -12;
constexpr i64 MINIOS_PROC_TIMER_ERR_EPERM = -1;
constexpr i64 MINIOS_PROC_TIMER_ERR_ECANCELED = -125;

struct UserTimespec {
    i64 seconds;
    i64 nanoseconds;
};
static_assert(sizeof(UserTimespec) == 16);

struct UserItimerspec {
    UserTimespec interval;
    UserTimespec value;
};
static_assert(sizeof(UserItimerspec) == 32);

struct UserSigevent {
    u64 value;
    i32 signal;
    i32 notify;
    u8 reserved[48];
};
static_assert(sizeof(UserSigevent) == 64);

struct PosixTimer {
    bool used = false;
    u32 id = 0;
    sched::Process* owner = nullptr;
    u32 clock_id = MINIOS_PROC_TIMER_CLOCK_MONOTONIC;
    u32 notify = MINIOS_PROC_TIMER_NOTIFY_SIGNAL;
    i32 signal_number = 0;
    u32 target_tid = 0;
    u32 cpu_thread_pid = 0;
    u64 value = 0;
    bool active = false;
    u64 deadline_base_ns = 0;
    u64 interval_ns = 0;
    u64 cpu_deadline_ticks = 0;
    u64 cpu_interval_ticks = 0;
    u32 overrun = 0;
    bool realtime_absolute = false;
};

struct TimerFd {
    lib::ListHead link{};
    u32 clock_id = MINIOS_PROC_TIMER_CLOCK_MONOTONIC;
    bool active = false;
    u64 deadline_base_ns = 0;
    u64 interval_ns = 0;
    u64 expirations = 0;
    bool realtime_absolute = false;
    bool cancel_on_set = false;
    u64 cancel_generation = 0;
    bool cancel_pending = false;
    sched::WaitQueueHead waiters{};

    TimerFd() { this->waiters.init("timerfd"); }
};

sync::IrqSpinLock g_timer_lock;
PosixTimer g_posix_timers[MINIOS_PROC_TIMER_POSIX_LIMIT];
lib::ListHead g_timerfds;
bool g_timerfds_initialized = false;

void ensure_timerfd_list() {
    if (!g_timerfds_initialized) {
        g_timerfds.init();
        g_timerfds_initialized = true;
    }
}

bool clock_is_cpu(u32 clock_id) {
    return clock_id == MINIOS_PROC_TIMER_CLOCK_PROCESS_CPUTIME || clock_id == MINIOS_PROC_TIMER_CLOCK_THREAD_CPUTIME;
}

bool clock_is_realtime(u32 clock_id) {
    if (clock_id == MINIOS_PROC_TIMER_CLOCK_REALTIME || clock_id == MINIOS_PROC_TIMER_CLOCK_REALTIME_ALARM) {
        return true;
    }
    return clock_id == MINIOS_PROC_TIMER_CLOCK_TAI;
}

bool clock_supports_cancel_on_set(u32 clock_id) {
    return clock_id == MINIOS_PROC_TIMER_CLOCK_REALTIME || clock_id == MINIOS_PROC_TIMER_CLOCK_REALTIME_ALARM;
}

bool clock_valid_timer(u32 clock_id) {
    if (clock_is_cpu(clock_id)) {
        return true;
    }
    return clock_id == MINIOS_PROC_TIMER_CLOCK_REALTIME || clock_id == MINIOS_PROC_TIMER_CLOCK_MONOTONIC ||
           clock_id == MINIOS_PROC_TIMER_CLOCK_MONOTONIC_RAW || clock_id == MINIOS_PROC_TIMER_CLOCK_MONOTONIC_COARSE ||
           clock_id == MINIOS_PROC_TIMER_CLOCK_BOOTTIME || clock_id == MINIOS_PROC_TIMER_CLOCK_REALTIME_ALARM ||
           clock_id == MINIOS_PROC_TIMER_CLOCK_BOOTTIME_ALARM || clock_id == MINIOS_PROC_TIMER_CLOCK_TAI;
}

bool clock_valid(u32 clock_id) {
    switch (clock_id) {
        case MINIOS_PROC_TIMER_CLOCK_REALTIME:
        case MINIOS_PROC_TIMER_CLOCK_MONOTONIC:
        case MINIOS_PROC_TIMER_CLOCK_MONOTONIC_RAW:
        case MINIOS_PROC_TIMER_CLOCK_MONOTONIC_COARSE:
        case MINIOS_PROC_TIMER_CLOCK_BOOTTIME:
        case MINIOS_PROC_TIMER_CLOCK_REALTIME_ALARM:
        case MINIOS_PROC_TIMER_CLOCK_BOOTTIME_ALARM:
        case MINIOS_PROC_TIMER_CLOCK_TAI: {
            return true;
        }
        default: {
            return false;
        }
    }
}

bool clock_is_monotonic(u32 clock_id) {
    return clock_id == MINIOS_PROC_TIMER_CLOCK_MONOTONIC || clock_id == MINIOS_PROC_TIMER_CLOCK_MONOTONIC_RAW ||
           clock_id == MINIOS_PROC_TIMER_CLOCK_MONOTONIC_COARSE;
}

bool clock_is_boottime(u32 clock_id) {
    return clock_id == MINIOS_PROC_TIMER_CLOCK_BOOTTIME || clock_id == MINIOS_PROC_TIMER_CLOCK_BOOTTIME_ALARM;
}

u64 now_base_ns() {
    return proc::container::time_namespace_base_ns();
}

i64 clock_offset_ns(sched::Task& task, u32 clock_id) {
    auto* const ns = proc::container::task_time_namespace(&task);
    if (clock_is_monotonic(clock_id)) {
        return proc::container::read_time_namespace_offsets(ns, false);
    }
    if (clock_is_boottime(clock_id)) {
        return proc::container::read_time_namespace_offsets(ns, true);
    }
    if (clock_is_realtime(clock_id)) {
        return proc::container::realtime_clock_offset_ns();
    }
    return 0;
}

i64 negate_offset(i64 value) {
    return value == INT64_MIN ? INT64_MAX : -value;
}

u64 add_saturating(u64 base, u64 add) {
    return base > UINT64_MAX - add ? UINT64_MAX : base + add;
}

u64 user_to_base(sched::Task& task, u32 clock_id, u64 user_ns) {
    const auto offset = clock_offset_ns(task, clock_id);
    if (offset >= 0) {
        const auto magnitude = static_cast<u64>(offset);
        return user_ns <= magnitude ? 0 : user_ns - magnitude;
    }
    const auto magnitude = static_cast<u64>(0) - static_cast<u64>(offset);
    return add_saturating(user_ns, magnitude);
}

bool timespec_to_ns(const UserTimespec& ts, u64& out) {
    if (ts.seconds < 0 || ts.nanoseconds < 0) {
        return false;
    }
    if (ts.nanoseconds >= static_cast<i64>(MINIOS_PROC_TIMER_NSEC_PER_SEC)) {
        return false;
    }
    if (ts.seconds > static_cast<i64>(MINIOS_PROC_TIMER_MAX_NS / MINIOS_PROC_TIMER_NSEC_PER_SEC)) {
        return false;
    }
    const auto base = static_cast<u64>(ts.seconds) * MINIOS_PROC_TIMER_NSEC_PER_SEC;
    if (static_cast<u64>(ts.nanoseconds) > MINIOS_PROC_TIMER_MAX_NS - base) {
        return false;
    }
    out = base + static_cast<u64>(ts.nanoseconds);
    return true;
}

void ns_to_timespec(u64 ns, UserTimespec& out) {
    out.seconds = static_cast<i64>(ns / MINIOS_PROC_TIMER_NSEC_PER_SEC);
    out.nanoseconds = static_cast<i64>(ns % MINIOS_PROC_TIMER_NSEC_PER_SEC);
}

u64 ns_to_ticks_ceil(u64 delta_ns) {
    if (!delta_ns) {
        return 1;
    }
    return (delta_ns + MINIOS_PROC_TIMER_TICK_NS - 1) / MINIOS_PROC_TIMER_TICK_NS;
}

u64 ns_to_cpu_ticks(u64 ns) {
    if (!ns) {
        return 0;
    }
    return (ns - 1) / MINIOS_PROC_TIMER_TICK_NS + 1;
}

u64 cpu_ticks_to_ns(u64 ticks) {
    if (ticks > UINT64_MAX / MINIOS_PROC_TIMER_TICK_NS) {
        return UINT64_MAX;
    }
    return ticks * MINIOS_PROC_TIMER_TICK_NS;
}

u64 proc_cpu_ticks(const PosixTimer& timer) {
    if (!timer.owner) {
        return 0;
    }
    return timer.owner->cpu_ticks.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}

u64 timer_cpu_ticks(const PosixTimer& timer) {
    if (timer.clock_id == MINIOS_PROC_TIMER_CLOCK_PROCESS_CPUTIME) {
        return proc_cpu_ticks(timer);
    }
    if (!timer.owner) {
        return 0;
    }
    u64 ticks = 0;
    (void)sched::process_thread_runtime_ticks(*timer.owner, timer.cpu_thread_pid, ticks);
    return ticks;
}

i64 sleep_until_base(sched::Task& task, u64 deadline_base_ns) {
    auto& process = *task.process;
    for (;;) {
        if (task.canceled()) {
            return MINIOS_PROC_TIMER_ERR_EINTR;
        }
        const auto now = now_base_ns();
        if (now >= deadline_base_ns) {
            return 0;
        }
        const auto delta = deadline_base_ns - now;
        sched::FreezableWait wait;
        sched::WaitEntry entry{};
        sched::prepare_to_wait(process.changes, &entry);
        if (!task.canceled()) {
            const auto ticks = ns_to_ticks_ceil(delta);
            sched::schedule_sleep_until(arch::timer::ticks() + ticks);
        }
        sched::finish_wait(process.changes, &entry);
    }
}

i64 sleep_relative(sched::Task& task, u64 clock_id, u64 duration_ns, u64 start_base_ns, u64& remaining_ns,
                   bool& interrupted) {
    interrupted = false;
    const auto target = add_saturating(start_base_ns, duration_ns);
    const auto result = sleep_until_base(task, target);
    if (result == MINIOS_PROC_TIMER_ERR_EINTR) {
        interrupted = true;
        const auto now = now_base_ns();
        remaining_ns = target > now ? target - now : 0;
    }
    (void)clock_id;
    return result;
}

bool copy_itimerspec_to_user(u64 address, const UserTimespec& interval, const UserTimespec& value) {
    if (!address) {
        return true;
    }
    const UserItimerspec output{interval, value};
    return syscall::copy_to_user(address, &output, sizeof(output));
}

void advance_timer(u64 now, u64& deadline, u64 interval, bool& active, u64& count) {
    if (!active || now < deadline) {
        return;
    }
    if (!interval) {
        count = 1;
        active = false;
        deadline = 0;
        return;
    }
    const auto missed = 1 + (now - deadline) / interval;
    count = missed;
    if (missed > (UINT64_MAX - deadline) / interval) {
        active = false;
        deadline = 0;
    } else {
        deadline += missed * interval;
    }
}

u64 advance_timerfd_locked(TimerFd& tfd, u64 now) {
    u64 count = 0;
    advance_timer(now, tfd.deadline_base_ns, tfd.interval_ns, tfd.active, count);
    if (count) {
        tfd.expirations = add_saturating(tfd.expirations, count);
    }
    return count;
}

void timer_signal_info(sched::SignalInfo& info, u32 signal, u32 timer_id, u32 overrun, u64 value) {
    info = {};
    info.number = static_cast<i32>(signal);
    info.code = MINIOS_PROC_TIMER_SI_TIMER;
    info.payload[0] = static_cast<u64>(timer_id) | (static_cast<u64>(overrun) << 32);
    info.payload[1] = value;
    info.payload[2] = 0;
}

void timerfd_read_complete(fs::File* file, void* buffer, usize count, isize& result) {
    auto* const tfd = file && file->priv ? static_cast<TimerFd*>(file->priv) : nullptr;
    if (!tfd) {
        result = static_cast<isize>(MINIOS_PROC_TIMER_ERR_EINVAL);
        return;
    }
    if (count < sizeof(u64)) {
        result = static_cast<isize>(MINIOS_PROC_TIMER_ERR_EINVAL);
        return;
    }
    auto& task = *sched::current();
    for (;;) {
        u64 expirations = 0;
        {
            sync::IrqLockGuard guard(g_timer_lock);
            if (tfd->cancel_pending) {
                tfd->cancel_pending = false;
                tfd->active = false;
                tfd->deadline_base_ns = 0;
                tfd->expirations = 0;
                result = MINIOS_PROC_TIMER_ERR_ECANCELED;
                return;
            }
            advance_timerfd_locked(*tfd, now_base_ns());
            if (tfd->expirations) {
                expirations = tfd->expirations;
                tfd->expirations = 0;
            }
        }
        if (expirations) {
            memcpy(buffer, &expirations, sizeof(expirations));
            result = static_cast<isize>(sizeof(expirations));
            return;
        }
        if (file->flags & fs::MINIOS_FS_PIPE_NONBLOCK_MASK) {
            result = static_cast<isize>(MINIOS_PROC_TIMER_ERR_EAGAIN);
            return;
        }
        if (task.canceled()) {
            result = static_cast<isize>(MINIOS_PROC_TIMER_ERR_EINTR);
            return;
        }
        sched::sleep_freezable_until(tfd->waiters, [&] {
            if (task.canceled()) {
                return true;
            }
            sync::IrqLockGuard guard(g_timer_lock);
            if (tfd->cancel_pending) {
                return true;
            }
            (void)advance_timerfd_locked(*tfd, now_base_ns());
            return tfd->expirations != 0;
        });
    }
}

isize timerfd_read(fs::File* file, void* buffer, usize count) {
    isize result = 0;
    timerfd_read_complete(file, buffer, count, result);
    return result;
}

u32 timerfd_poll(fs::File* file, sched::WaitQueueHead** out_wq) {
    auto* const tfd = file && file->priv ? static_cast<TimerFd*>(file->priv) : nullptr;
    if (!tfd) {
        return fs::MINIOS_FS_POLL_ERR_MASK;
    }
    if (out_wq) {
        *out_wq = &tfd->waiters;
    }
    sync::IrqLockGuard guard(g_timer_lock);
    if (tfd->cancel_pending) {
        return fs::MINIOS_FS_POLL_IN_MASK;
    }
    const auto count = advance_timerfd_locked(*tfd, now_base_ns());
    if (count || tfd->expirations) {
        return fs::MINIOS_FS_POLL_IN_MASK;
    }
    return 0;
}

void timerfd_close(fs::File* file) {
    if (!file || !file->priv) {
        return;
    }
    auto* const tfd = static_cast<TimerFd*>(file->priv);
    file->priv = nullptr;
    {
        sync::IrqLockGuard guard(g_timer_lock);
        if (!tfd->link.empty()) {
            tfd->link.unlink();
        }
    }
    delete tfd;
}

const fs::FileOps MINIOS_PROC_TIMERFD_FILE_OPS = {
    .read = timerfd_read,
    .write = nullptr,
    .poll = timerfd_poll,
    .sync = nullptr,
    .close = timerfd_close,
};

bool is_timerfd(const fs::File& file) {
    return file.fops == &MINIOS_PROC_TIMERFD_FILE_OPS;
}

bool timer_id_lookup(sched::Task& task, i32 timer_id, PosixTimer*& timer) {
    timer = nullptr;
    if (timer_id <= 0 || static_cast<usize>(timer_id) > MINIOS_PROC_TIMER_POSIX_LIMIT) {
        return false;
    }
    auto& candidate = g_posix_timers[static_cast<usize>(timer_id) - 1];
    if (!candidate.used || candidate.id != static_cast<u32>(timer_id)) {
        return false;
    }
    if (candidate.owner != task.process) {
        return false;
    }
    timer = &candidate;
    return true;
}

void clear_timer(PosixTimer& timer) {
    timer = {};
}

bool valid_notify(i32 notify) {
    if (notify == MINIOS_PROC_TIMER_NOTIFY_SIGNAL || notify == MINIOS_PROC_TIMER_NOTIFY_NONE) {
        return true;
    }
    return notify == MINIOS_PROC_TIMER_NOTIFY_THREAD_ID;
}

i32 sigevent_thread_id(const UserSigevent& event) {
    i32 tid = 0;
    memcpy(&tid, event.reserved, sizeof(tid));
    return tid;
}

struct TimerThreadSearch {
    const sched::Process* process = nullptr;
    const proc::PidNamespace* pid_ns = nullptr;
    u32 tid = 0;
    u32 global_pid = 0;
};

void find_timer_thread(sched::Task* candidate, void* raw) {
    auto& search = *static_cast<TimerThreadSearch*>(raw);
    if (search.global_pid) {
        return;
    }
    if (!candidate || !candidate->process) {
        return;
    }
    if (candidate->process != search.process) {
        return;
    }
    if (proc::container::pid_in_namespace(*candidate, search.pid_ns) == search.tid) {
        search.global_pid = candidate->pid;
    }
}

bool resolve_timer_thread(sched::Task& caller, i32 tid, u32& global_pid) {
    global_pid = 0;
    if (tid <= 0 || !caller.process) {
        return false;
    }
    TimerThreadSearch search{caller.process, caller.pid_ns, static_cast<u32>(tid), 0};
    sched::for_each_task(find_timer_thread, &search);
    global_pid = search.global_pid;
    return global_pid != 0;
}

i64 timerfd_apply(sched::Task& task, TimerFd& tfd, u64 flags, const UserItimerspec& input, u64 old_address) {
    const auto allowed_flags = MINIOS_PROC_TIMER_ABSTIME_FLAG | MINIOS_PROC_TIMER_CANCEL_ON_SET_FLAG;
    if (flags & ~allowed_flags) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    u64 value_ns = 0;
    u64 interval_ns = 0;
    if (!timespec_to_ns(input.value, value_ns)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    if (!timespec_to_ns(input.interval, interval_ns)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    UserTimespec old_interval{};
    UserTimespec old_value{};
    {
        sync::IrqLockGuard guard(g_timer_lock);
        const auto now = now_base_ns();
        advance_timerfd_locked(tfd, now);
        if (tfd.active) {
            ns_to_timespec(tfd.deadline_base_ns > now ? tfd.deadline_base_ns - now : 0, old_value);
            ns_to_timespec(tfd.interval_ns, old_interval);
        }
        const auto absolute = (flags & MINIOS_PROC_TIMER_ABSTIME_FLAG) != 0;
        tfd.realtime_absolute = absolute && clock_is_realtime(tfd.clock_id);
        const auto cancel_requested = absolute && (flags & MINIOS_PROC_TIMER_CANCEL_ON_SET_FLAG) != 0 &&
                                      clock_supports_cancel_on_set(tfd.clock_id);
        tfd.cancel_on_set = cancel_requested && value_ns != 0;
        tfd.cancel_generation = proc::container::realtime_clock_generation();
        tfd.cancel_pending = false;
        if (!value_ns) {
            tfd.active = false;
            tfd.deadline_base_ns = 0;
            tfd.interval_ns = interval_ns;
            tfd.expirations = 0;
        } else {
            tfd.deadline_base_ns =
                absolute ? user_to_base(task, tfd.clock_id, value_ns) : add_saturating(now, value_ns);
            tfd.interval_ns = interval_ns;
            tfd.active = true;
            tfd.expirations = 0;
        }
    }
    if (old_address && !copy_itimerspec_to_user(old_address, old_interval, old_value)) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    return 0;
}
}  // namespace

i64 nanosleep_call(sched::Task& task, u64 request, u64 remaining) {
    if (!request) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    UserTimespec input{};
    if (!syscall::copy_from_user(&input, request, sizeof(input))) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    u64 duration = 0;
    if (!timespec_to_ns(input, duration)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    u64 remaining_ns = 0;
    bool interrupted = false;
    const auto start = now_base_ns();
    const auto result =
        sleep_relative(task, MINIOS_PROC_TIMER_CLOCK_MONOTONIC, duration, start, remaining_ns, interrupted);
    if (remaining && interrupted) {
        UserTimespec output{};
        ns_to_timespec(remaining_ns, output);
        if (!syscall::copy_to_user(remaining, &output, sizeof(output))) {
            return MINIOS_PROC_TIMER_ERR_EFAULT;
        }
    }
    return result;
}

i64 clock_nanosleep_call(sched::Task& task, u64 clock_id, u64 flags, u64 request, u64 remaining) {
    const auto clock = static_cast<u32>(clock_id);
    if (!clock_valid(clock)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    if (!request) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    UserTimespec input{};
    if (!syscall::copy_from_user(&input, request, sizeof(input))) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    u64 duration = 0;
    if (!timespec_to_ns(input, duration)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    const auto now = now_base_ns();
    u64 target = 0;
    if (flags & MINIOS_PROC_TIMER_ABSTIME_FLAG) {
        target = user_to_base(task, clock, duration);
    } else {
        target = add_saturating(now, duration);
    }
    const auto result = sleep_until_base(task, target);
    if (result == MINIOS_PROC_TIMER_ERR_EINTR && remaining) {
        if ((flags & MINIOS_PROC_TIMER_ABSTIME_FLAG) == 0) {
            UserTimespec output{};
            const auto after = now_base_ns();
            ns_to_timespec(target > after ? target - after : 0, output);
            if (!syscall::copy_to_user(remaining, &output, sizeof(output))) {
                return MINIOS_PROC_TIMER_ERR_EFAULT;
            }
        }
    }
    return result;
}

i64 timer_create_call(sched::Task& task, u64 clock_id, u64 event_address, u64 timer_id_address) {
    const auto clock = static_cast<u32>(clock_id);
    if (!clock_valid_timer(clock)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    if (!task.process) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    if (!timer_id_address) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    UserSigevent event{};
    if (event_address) {
        if (!syscall::copy_from_user(&event, event_address, sizeof(event))) {
            return MINIOS_PROC_TIMER_ERR_EFAULT;
        }
    } else {
        event.notify = MINIOS_PROC_TIMER_NOTIFY_SIGNAL;
        event.signal = MINIOS_PROC_TIMER_SIGNAL_ALARM;
    }
    if (!valid_notify(event.notify)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    if (event.notify == MINIOS_PROC_TIMER_NOTIFY_SIGNAL || event.notify == MINIOS_PROC_TIMER_NOTIFY_THREAD_ID) {
        if (event.signal <= 0 || event.signal > static_cast<i32>(MINIOS_PROC_TIMER_SIGNAL_LIMIT)) {
            return MINIOS_PROC_TIMER_ERR_EINVAL;
        }
    }
    u32 target_tid = 0;
    if (event.notify == MINIOS_PROC_TIMER_NOTIFY_THREAD_ID) {
        if (!resolve_timer_thread(task, sigevent_thread_id(event), target_tid)) {
            return MINIOS_PROC_TIMER_ERR_EINVAL;
        }
    }
    u32 cpu_thread_pid = 0;
    if (clock == MINIOS_PROC_TIMER_CLOCK_THREAD_CPUTIME) {
        cpu_thread_pid = task.pid;
    }
    i32 id = 0;
    {
        sync::IrqLockGuard guard(g_timer_lock);
        for (usize i = 0; i < MINIOS_PROC_TIMER_POSIX_LIMIT; ++i) {
            if (g_posix_timers[i].used) {
                continue;
            }
            auto& timer = g_posix_timers[i];
            timer = {};
            timer.used = true;
            timer.id = static_cast<u32>(i + 1);
            timer.owner = task.process;
            timer.clock_id = clock;
            timer.notify = static_cast<u32>(event.notify);
            timer.signal_number = event.signal;
            timer.target_tid = target_tid;
            timer.cpu_thread_pid = cpu_thread_pid;
            timer.value = event.value;
            id = static_cast<i32>(timer.id);
            break;
        }
    }
    if (!id) {
        return -MINIOS_PROC_TIMER_ERR_ENOMEM;
    }
    if (!syscall::copy_to_user(timer_id_address, &id, sizeof(id))) {
        sync::IrqLockGuard guard(g_timer_lock);
        clear_timer(g_posix_timers[static_cast<usize>(id) - 1]);
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    return 0;
}

i64 timer_settime_call(sched::Task& task, u64 timer_id_arg, u64 flags, u64 new_value, u64 old_value) {
    if (flags & ~MINIOS_PROC_TIMER_ABSTIME_FLAG) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    if (!new_value) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    UserItimerspec input{};
    if (!syscall::copy_from_user(&input, new_value, sizeof(input))) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    u64 value_ns = 0;
    u64 interval_ns = 0;
    if (!timespec_to_ns(input.value, value_ns) || !timespec_to_ns(input.interval, interval_ns)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    UserTimespec old_interval{};
    UserTimespec old_value_ts{};
    {
        sync::IrqLockGuard guard(g_timer_lock);
        PosixTimer* timer = nullptr;
        if (!timer_id_lookup(task, static_cast<i32>(timer_id_arg), timer)) {
            return MINIOS_PROC_TIMER_ERR_EINVAL;
        }
        timer->overrun = 0;
        if (clock_is_cpu(timer->clock_id)) {
            const auto current_ticks = timer_cpu_ticks(*timer);
            if (timer->active) {
                const auto remaining_ticks =
                    timer->cpu_deadline_ticks > current_ticks ? timer->cpu_deadline_ticks - current_ticks : 0;
                ns_to_timespec(cpu_ticks_to_ns(remaining_ticks), old_value_ts);
                ns_to_timespec(cpu_ticks_to_ns(timer->cpu_interval_ticks), old_interval);
            }
            auto value_ticks = ns_to_cpu_ticks(value_ns);
            auto interval_ticks = ns_to_cpu_ticks(interval_ns);
            if (value_ns && !value_ticks) {
                value_ticks = 1;
            }
            if (interval_ns && !interval_ticks) {
                interval_ticks = 1;
            }
            timer->cpu_interval_ticks = interval_ticks;
            if (!value_ns) {
                timer->active = false;
                timer->cpu_deadline_ticks = 0;
            } else {
                timer->cpu_deadline_ticks = (flags & MINIOS_PROC_TIMER_ABSTIME_FLAG) != 0
                                                ? value_ticks
                                                : add_saturating(current_ticks, value_ticks);
                timer->active = true;
            }
        } else {
            const auto now = now_base_ns();
            if (timer->active) {
                ns_to_timespec(timer->deadline_base_ns > now ? timer->deadline_base_ns - now : 0, old_value_ts);
                ns_to_timespec(timer->interval_ns, old_interval);
            }
            const auto absolute = (flags & MINIOS_PROC_TIMER_ABSTIME_FLAG) != 0;
            timer->realtime_absolute = absolute && clock_is_realtime(timer->clock_id);
            if (!value_ns) {
                timer->active = false;
                timer->deadline_base_ns = 0;
                timer->interval_ns = interval_ns;
            } else {
                timer->deadline_base_ns =
                    absolute ? user_to_base(task, timer->clock_id, value_ns) : add_saturating(now, value_ns);
                timer->interval_ns = interval_ns;
                timer->active = true;
            }
        }
    }
    if (!copy_itimerspec_to_user(old_value, old_interval, old_value_ts)) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    return 0;
}

i64 timer_gettime_call(sched::Task& task, u64 timer_id_arg, u64 current_value) {
    if (!current_value) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    UserTimespec interval{};
    UserTimespec value{};
    {
        sync::IrqLockGuard guard(g_timer_lock);
        PosixTimer* timer = nullptr;
        if (!timer_id_lookup(task, static_cast<i32>(timer_id_arg), timer)) {
            return MINIOS_PROC_TIMER_ERR_EINVAL;
        }
        if (timer->active) {
            if (clock_is_cpu(timer->clock_id)) {
                const auto current_ticks = timer_cpu_ticks(*timer);
                const auto remaining_ticks =
                    timer->cpu_deadline_ticks > current_ticks ? timer->cpu_deadline_ticks - current_ticks : 0;
                ns_to_timespec(cpu_ticks_to_ns(remaining_ticks), value);
                ns_to_timespec(cpu_ticks_to_ns(timer->cpu_interval_ticks), interval);
            } else {
                const auto now = now_base_ns();
                ns_to_timespec(timer->deadline_base_ns > now ? timer->deadline_base_ns - now : 0, value);
                ns_to_timespec(timer->interval_ns, interval);
            }
        }
    }
    if (!copy_itimerspec_to_user(current_value, interval, value)) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    return 0;
}

i64 timer_getoverrun_call(sched::Task& task, u64 timer_id_arg) {
    PosixTimer* timer = nullptr;
    sync::IrqLockGuard guard(g_timer_lock);
    if (!timer_id_lookup(task, static_cast<i32>(timer_id_arg), timer)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    return static_cast<i64>(timer->overrun);
}

i64 timer_delete_call(sched::Task& task, u64 timer_id_arg) {
    sync::IrqLockGuard guard(g_timer_lock);
    PosixTimer* timer = nullptr;
    if (!timer_id_lookup(task, static_cast<i32>(timer_id_arg), timer)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    clear_timer(*timer);
    return 0;
}

i64 timerfd_create_call(sched::Task& task, u64 clock_id, u64 flags) {
    const auto clock = static_cast<u32>(clock_id);
    if (!clock_valid(clock)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    if ((flags & ~(MINIOS_PROC_TIMER_NONBLOCK_FLAG | MINIOS_PROC_TIMER_CLOEXEC_FLAG)) != 0) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    auto* const tfd = new TimerFd();
    if (!tfd) {
        return -MINIOS_PROC_TIMER_ERR_ENOMEM;
    }
    tfd->clock_id = clock;
    {
        sync::IrqLockGuard guard(g_timer_lock);
        ensure_timerfd_list();
        g_timerfds.push_back(&tfd->link);
    }
    auto* const file =
        fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE, &MINIOS_PROC_TIMERFD_FILE_OPS, tfd);
    if (!file) {
        {
            sync::IrqLockGuard guard(g_timer_lock);
            tfd->link.unlink();
        }
        delete tfd;
        return -MINIOS_PROC_TIMER_ERR_ENOMEM;
    }
    file->flags = fs::MINIOS_FS_OPEN_RDWR_MODE | static_cast<u32>(flags & MINIOS_PROC_TIMER_NONBLOCK_FLAG);
    const auto fd =
        task.fd_table ? task.fd_table->alloc_fd_from(file, 0, (flags & MINIOS_PROC_TIMER_CLOEXEC_FLAG) != 0) : -1;
    if (fd < 0) {
        fs::file_put(file);
        return fd;
    }
    return fd;
}

i64 timerfd_settime_call(sched::Task& task, u64 number, u64 flags, u64 new_value, u64 old_value) {
    auto file = lookup(number);
    if (!file) {
        return MINIOS_PROC_TIMER_ERR_EBADF;
    }
    if (!file->inode || !is_timerfd(*file)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    if (!new_value) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    UserItimerspec input{};
    if (!syscall::copy_from_user(&input, new_value, sizeof(input))) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    auto* const tfd = static_cast<TimerFd*>(file->priv);
    if (!tfd) {
        return MINIOS_PROC_TIMER_ERR_EBADF;
    }
    return timerfd_apply(task, *tfd, flags, input, old_value);
}

i64 timerfd_gettime_call(sched::Task& task, u64 number, u64 current_value) {
    (void)task;
    auto file = lookup(number);
    if (!file) {
        return MINIOS_PROC_TIMER_ERR_EBADF;
    }
    if (!file->inode || !is_timerfd(*file)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    if (!current_value) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    auto* const tfd = static_cast<TimerFd*>(file->priv);
    if (!tfd) {
        return MINIOS_PROC_TIMER_ERR_EBADF;
    }
    UserTimespec interval{};
    UserTimespec value{};
    {
        sync::IrqLockGuard guard(g_timer_lock);
        const auto now = now_base_ns();
        advance_timerfd_locked(*tfd, now);
        if (tfd->active) {
            ns_to_timespec(tfd->deadline_base_ns > now ? tfd->deadline_base_ns - now : 0, value);
            ns_to_timespec(tfd->interval_ns, interval);
        }
    }
    if (!copy_itimerspec_to_user(current_value, interval, value)) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    return 0;
}

i64 clock_settime_call(sched::Task& task, u64 clock_id, u64 request) {
    const auto clock = static_cast<u32>(clock_id);
    if (clock != MINIOS_PROC_TIMER_CLOCK_REALTIME) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    if (!task.process) {
        return MINIOS_PROC_TIMER_ERR_EPERM;
    }
    const auto allowed =
        proc::userns::capable(task.credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_TIME);
    if (!allowed) {
        return MINIOS_PROC_TIMER_ERR_EPERM;
    }
    if (!request) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    UserTimespec input{};
    if (!syscall::copy_from_user(&input, request, sizeof(input))) {
        return MINIOS_PROC_TIMER_ERR_EFAULT;
    }
    u64 clock_ns = 0;
    if (!timespec_to_ns(input, clock_ns)) {
        return MINIOS_PROC_TIMER_ERR_EINVAL;
    }
    const auto old_offset = proc::container::realtime_clock_offset_ns();
    proc::container::set_realtime_clock_ns(clock_ns);
    const auto new_offset = proc::container::realtime_clock_offset_ns();
    i64 delta = 0;
    if (new_offset >= old_offset) {
        const auto difference = static_cast<u64>(new_offset) - static_cast<u64>(old_offset);
        delta = difference > static_cast<u64>(INT64_MAX) ? INT64_MAX : static_cast<i64>(difference);
    } else {
        const auto difference = static_cast<u64>(old_offset) - static_cast<u64>(new_offset);
        delta = difference > static_cast<u64>(INT64_MAX) ? INT64_MIN : -static_cast<i64>(difference);
    }
    const auto deadline_shift = negate_offset(delta);
    const auto generation = proc::container::realtime_clock_generation();
    sync::IrqLockGuard guard(g_timer_lock);
    if (g_timerfds_initialized) {
        for (auto* link = g_timerfds.next; link != &g_timerfds; link = link->next) {
            auto* const tfd = lib::container_of(link, &TimerFd::link);
            if (tfd->active && tfd->realtime_absolute) {
                tfd->deadline_base_ns =
                    proc::container::time_namespace_apply_offset(tfd->deadline_base_ns, deadline_shift);
            }
            if (tfd->cancel_on_set && tfd->cancel_generation != generation) {
                tfd->cancel_generation = generation;
                tfd->cancel_pending = true;
                tfd->waiters.wake_all(fs::MINIOS_FS_POLL_IN_MASK);
            }
        }
    }
    for (auto& timer : g_posix_timers) {
        if (!timer.used || !timer.active) {
            continue;
        }
        if (!timer.realtime_absolute || !clock_is_realtime(timer.clock_id)) {
            continue;
        }
        timer.deadline_base_ns = proc::container::time_namespace_apply_offset(timer.deadline_base_ns, deadline_shift);
    }
    return 0;
}

void timer_tick() {
    sync::IrqLockGuard guard(g_timer_lock);
    const auto now = now_base_ns();
    if (g_timerfds_initialized) {
        for (auto* link = g_timerfds.next; link != &g_timerfds; link = link->next) {
            auto* const tfd = lib::container_of(link, &TimerFd::link);
            if (advance_timerfd_locked(*tfd, now)) {
                tfd->waiters.wake_all(fs::MINIOS_FS_POLL_IN_MASK);
            }
        }
    }
    for (auto& timer : g_posix_timers) {
        if (!timer.used || !timer.active) {
            continue;
        }
        u64 count = 0;
        if (clock_is_cpu(timer.clock_id)) {
            u64 ticks = 0;
            if (timer.clock_id == MINIOS_PROC_TIMER_CLOCK_PROCESS_CPUTIME) {
                ticks = proc_cpu_ticks(timer);
            } else if (!timer.owner ||
                       !sched::process_thread_runtime_ticks(*timer.owner, timer.cpu_thread_pid, ticks)) {
                continue;
            }
            advance_timer(ticks, timer.cpu_deadline_ticks, timer.cpu_interval_ticks, timer.active, count);
        } else {
            advance_timer(now, timer.deadline_base_ns, timer.interval_ns, timer.active, count);
        }
        if (!count) {
            continue;
        }
        timer.overrun = count > 1 ? static_cast<u32>(count - 1 > UINT32_MAX ? UINT32_MAX : count - 1) : 0;
        if (timer.owner && timer.notify == static_cast<u32>(MINIOS_PROC_TIMER_NOTIFY_SIGNAL)) {
            sched::SignalInfo info{};
            timer_signal_info(info, static_cast<u32>(timer.signal_number), timer.id, timer.overrun, timer.value);
            (void)sched::post_signal_siginfo(*timer.owner, static_cast<u32>(timer.signal_number), info);
        } else if (timer.owner && timer.notify == static_cast<u32>(MINIOS_PROC_TIMER_NOTIFY_THREAD_ID)) {
            sched::SignalInfo info{};
            timer_signal_info(info, static_cast<u32>(timer.signal_number), timer.id, timer.overrun, timer.value);
            (void)sched::post_thread_signal_siginfo(*timer.owner, timer.target_tid,
                                                    static_cast<u32>(timer.signal_number), info);
        }
    }
}

void release_process_timers(sched::Process* process) {
    if (!process) {
        return;
    }
    sync::IrqLockGuard guard(g_timer_lock);
    for (auto& timer : g_posix_timers) {
        if (timer.used && timer.owner == process) {
            clear_timer(timer);
        }
    }
}
}  // namespace proc::linux_abi::detail
