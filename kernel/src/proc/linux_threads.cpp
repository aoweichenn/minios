#include <arch/ecall.hpp>
#include <arch/timer.hpp>
#include <mm/vma.hpp>
#include <proc/detail/linux_threads.hpp>
#include <proc/linux_abi.hpp>
#include <proc/syscall.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace proc::linux_abi {
namespace {
constexpr i64 MINIOS_PROC_THREAD_EFAULT_CODE = -14;
constexpr i64 MINIOS_PROC_THREAD_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_THREAD_EAGAIN_CODE = -11;
constexpr i64 MINIOS_PROC_THREAD_TIMEOUT_CODE = -110;
constexpr i64 MINIOS_PROC_THREAD_ENOSYS_CODE = -38;
constexpr i64 MINIOS_PROC_THREAD_INTERRUPTED_CODE = -4;

// RV64 clone 的前五个参数分别是 flags、sp、parent_tid、tls 和 child_tid。
// MiniOS 同组线程共享 VM、FS、FILES、SIGHAND。SYSVSEM 和 DETACHED 无额外对象。
constexpr u64 MINIOS_PROC_CLONE_REQUIRED_FLAGS = 0x10f00;
constexpr u64 MINIOS_PROC_CLONE_IGNORED_FLAGS = 0x440000;
constexpr u64 MINIOS_PROC_CLONE_TLS_FLAG = 0x80000;
constexpr u64 MINIOS_PROC_CLONE_PARENT_TID_FLAG = 0x100000;
constexpr u64 MINIOS_PROC_CLONE_CLEAR_TID_FLAG = 0x200000;
constexpr u64 MINIOS_PROC_CLONE_CHILD_TID_FLAG = 0x1000000;
constexpr u64 MINIOS_PROC_CLONE_ALLOWED_FLAGS = MINIOS_PROC_CLONE_REQUIRED_FLAGS | MINIOS_PROC_CLONE_IGNORED_FLAGS |
                                                MINIOS_PROC_CLONE_TLS_FLAG | MINIOS_PROC_CLONE_PARENT_TID_FLAG |
                                                MINIOS_PROC_CLONE_CLEAR_TID_FLAG | MINIOS_PROC_CLONE_CHILD_TID_FLAG;
// musl 在入口将启动函数压在栈上，clone 返回时 sp 可只按寄存器宽度对齐。
constexpr usize MINIOS_PROC_CLONE_STACK_ALIGNMENT = sizeof(u64);
constexpr u64 MINIOS_PROC_FUTEX_PRIVATE_FLAG = 128;
constexpr u64 MINIOS_PROC_FUTEX_WAIT_OP = 0;
constexpr u64 MINIOS_PROC_FUTEX_WAKE_OP = 1;
constexpr u64 MINIOS_PROC_FUTEX_SECOND_NS = 1000000000;
constexpr u64 MINIOS_PROC_FUTEX_TICK_NS = MINIOS_PROC_FUTEX_SECOND_NS / arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;

struct TimeSpec {
    i64 seconds;
    i64 nanos;
};

struct FutexWaiter {
    sched::Task* task;
    vaddr_t address;
    lib::ListHead link{};
    bool notified = false;
};

sync::IrqSpinLock g_futex_lock;
lib::ListHead g_waiters;

i64 wait_word(vaddr_t address, u32 expected, vaddr_t timeout) {
    u64 deadline = UINT64_MAX;
    if (timeout) {
        const auto result = detail::relative_deadline(timeout, deadline);
        if (result) {
            return result;
        }
    }
    FutexWaiter waiter{sched::current(), address};
    sched::WaitQueueHead queue{};
    queue.init("futex");
    sched::WaitEntry entry{};
    {
        // 在同一把锁内检查用户字、发布睡眠状态和挂接等待者。先唤醒时 schedule_sleep 会复核状态。
        sync::IrqLockGuard guard(g_futex_lock);
        u32 observed = 0;
        const auto loaded = syscall::load_user_word(address, observed);
        if (!loaded) {
            return MINIOS_PROC_THREAD_EFAULT_CODE;
        }
        if (observed != expected) {
            return MINIOS_PROC_THREAD_EAGAIN_CODE;
        }
        sched::prepare_to_wait(queue, &entry);
        g_waiters.push_back(&waiter.link);
    }
    // The waiter must be unlinked before the thaw check can block.
    sched::FreezableWait wait;
    if (!waiter.task->canceled()) {
        if (timeout) {
            sched::schedule_sleep_until(deadline);
        } else {
            sched::schedule_sleep();
        }
    }
    sched::finish_wait(queue, &entry);
    sync::IrqLockGuard guard(g_futex_lock);
    waiter.link.unlink();
    if (waiter.notified) {
        return 0;
    }
    return arch::timer::ticks() >= deadline ? MINIOS_PROC_THREAD_TIMEOUT_CODE : MINIOS_PROC_THREAD_INTERRUPTED_CODE;
}

i64 wake_word(vaddr_t address, u32 limit) {
    const auto* const space = sched::current()->mm;
    sync::IrqLockGuard guard(g_futex_lock);
    u32 count = 0;
    auto* link = g_waiters.next;
    while (link != &g_waiters && count < limit) {
        auto* const waiter = lib::container_of(link, &FutexWaiter::link);
        link = link->next;
        if (waiter->task->mm != space || waiter->address != address) {
            continue;
        }
        waiter->link.unlink();
        waiter->notified = true;
        ++count;
        sched::wake_up_task(waiter->task);
    }
    return count;
}
}  // namespace

void clear_tid(vaddr_t address) {
    const auto cleared = syscall::store_user_word(address, 0);
    if (cleared) {
        wake_word(address, 1);
    }
}

namespace detail {
i64 relative_deadline(vaddr_t timeout, u64& deadline) {
    TimeSpec time{};
    const auto copied = syscall::copy_from_user(&time, timeout, sizeof(time));
    if (!copied) {
        return MINIOS_PROC_THREAD_EFAULT_CODE;
    }
    if (time.seconds < 0 || static_cast<u64>(time.nanos) >= MINIOS_PROC_FUTEX_SECOND_NS) {
        return MINIOS_PROC_THREAD_EINVAL_CODE;
    }
    const auto partial = (static_cast<u64>(time.nanos) + MINIOS_PROC_FUTEX_TICK_NS - 1) / MINIOS_PROC_FUTEX_TICK_NS;
    const auto now = arch::timer::ticks();
    const auto seconds = static_cast<u64>(time.seconds);
    deadline = UINT64_MAX;
    if (partial > UINT64_MAX - now) {
        return 0;
    }
    if (seconds <= (UINT64_MAX - now - partial) / arch::timer::MINIOS_ARCH_TIMER_TICK_HZ) {
        deadline = now + seconds * arch::timer::MINIOS_ARCH_TIMER_TICK_HZ + partial;
    }
    return 0;
}

i64 clone_thread(arch::trap::TrapFrame& frame) {
    const auto flags = frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT];
    if ((flags & MINIOS_PROC_CLONE_REQUIRED_FLAGS) != MINIOS_PROC_CLONE_REQUIRED_FLAGS) {
        return MINIOS_PROC_THREAD_EINVAL_CODE;
    }
    if (flags & ~MINIOS_PROC_CLONE_ALLOWED_FLAGS) {
        return MINIOS_PROC_THREAD_EINVAL_CODE;
    }
    const auto stack = frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT];
    if (!stack || stack % MINIOS_PROC_CLONE_STACK_ALIGNMENT) {
        return MINIOS_PROC_THREAD_EINVAL_CODE;
    }
    const auto writable = syscall::prepare_user_write(stack - 1, 1);
    if (!writable) {
        return MINIOS_PROC_THREAD_EFAULT_CODE;
    }
    const auto parent = frame.regs[arch::MINIOS_ARCH_ECALL_THIRD_ARGUMENT];
    const auto tls = frame.regs[arch::MINIOS_ARCH_ECALL_FOURTH_ARGUMENT];
    const auto child = frame.regs[arch::MINIOS_ARCH_ECALL_FIFTH_ARGUMENT];
    constexpr u64 MINIOS_PROC_CLONE_TID_FLAGS[] = {MINIOS_PROC_CLONE_PARENT_TID_FLAG, MINIOS_PROC_CLONE_CHILD_TID_FLAG};
    for (const auto flag : MINIOS_PROC_CLONE_TID_FLAGS) {
        if (!(flags & flag)) {
            continue;
        }
        const auto address = flag == MINIOS_PROC_CLONE_PARENT_TID_FLAG ? parent : child;
        if (address % alignof(u32)) {
            return MINIOS_PROC_THREAD_EINVAL_CODE;
        }
        const auto ready = syscall::prepare_user_write(address, sizeof(u32));
        if (!ready) {
            return MINIOS_PROC_THREAD_EFAULT_CODE;
        }
    }
    const sched::ThreadStart start{
        .stack = stack,
        .tls = flags & MINIOS_PROC_CLONE_TLS_FLAG ? tls : frame.regs[arch::MINIOS_ARCH_ECALL_TLS_REGISTER],
        .parent_tid = flags & MINIOS_PROC_CLONE_PARENT_TID_FLAG ? parent : 0,
        .child_tid = flags & MINIOS_PROC_CLONE_CHILD_TID_FLAG ? child : 0,
        .clear_tid = flags & MINIOS_PROC_CLONE_CLEAR_TID_FLAG ? child : 0,
    };
    return sched::spawn_user_thread(frame, start);
}

i64 futex(vaddr_t address, u64 operation, u32 value, vaddr_t timeout) {
    if (address % alignof(u32)) {
        return MINIOS_PROC_THREAD_EINVAL_CODE;
    }
    if (address < mm::MINIOS_MM_USER_SPACE_START || address >= mm::MINIOS_MM_USER_SPACE_END) {
        return MINIOS_PROC_THREAD_EFAULT_CODE;
    }
    switch (operation & ~MINIOS_PROC_FUTEX_PRIVATE_FLAG) {
        case MINIOS_PROC_FUTEX_WAIT_OP: {
            return wait_word(address, value, timeout);
        }
        case MINIOS_PROC_FUTEX_WAKE_OP: {
            return wake_word(address, value);
        }
        default: {
            return MINIOS_PROC_THREAD_ENOSYS_CODE;
        }
    }
}

i64 signal_mask(u64 how, vaddr_t input, vaddr_t output, usize size) {
    if (size != sizeof(u64)) {
        return MINIOS_PROC_THREAD_EINVAL_CODE;
    }
    auto& current = sched::current()->signals->signal_mask;
    const auto previous = current.load();
    auto next = previous;
    if (input) {
        u64 mask = 0;
        const auto loaded = syscall::copy_from_user(&mask, input, size);
        if (!loaded) {
            return MINIOS_PROC_THREAD_EFAULT_CODE;
        }
        switch (how) {
            case 0: {
                next |= mask;
                break;
            }
            case 1: {
                next &= ~mask;
                break;
            }
            case 2: {
                next = mask;
                break;
            }
            default: {
                return MINIOS_PROC_THREAD_EINVAL_CODE;
            }
        }
    }
    if (output) {
        const auto saved = syscall::copy_to_user(output, &previous, size);
        if (!saved) {
            return MINIOS_PROC_THREAD_EFAULT_CODE;
        }
    }
    // Linux 不允许屏蔽 SIGKILL (9) 或 SIGSTOP (19)，信号编号从一开始。
    constexpr u64 MINIOS_PROC_SIGNAL_UNBLOCKABLE_MASK = (1ULL << 8) | (1ULL << 18);
    current.store(next & ~MINIOS_PROC_SIGNAL_UNBLOCKABLE_MASK);
    return 0;
}
}  // namespace detail
}  // namespace proc::linux_abi
