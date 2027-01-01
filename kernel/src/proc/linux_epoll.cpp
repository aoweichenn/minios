#include <arch/timer.hpp>
#include <fs/epoll.hpp>
#include <proc/detail/linux_io.hpp>
#include <proc/syscall.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace proc::linux_abi::detail {
namespace {
constexpr u32 MINIOS_PROC_EPOLL_SUPPORTED_MASK = fs::MINIOS_FS_EPOLL_IN_MASK | fs::MINIOS_FS_EPOLL_OUT_MASK |
                                                 fs::MINIOS_FS_EPOLL_ERR_MASK | fs::MINIOS_FS_EPOLL_HUP_MASK |
                                                 fs::MINIOS_FS_EPOLL_PRI_MASK | fs::MINIOS_FS_EPOLL_ET_MASK;
constexpr usize MINIOS_PROC_EPOLL_BATCH_LIMIT = 32;
constexpr u64 MINIOS_PROC_EPOLL_SECOND_MS = 1000;

// RV64 的 data 按八字节对齐。显式清零留白，禁止把内核栈的填充字节带到用户空间。
struct UserEvent {
    u32 events;
    u32 padding;
    u64 data;
};
static_assert(sizeof(UserEvent) == 16);

i64 deadline_ticks(i32 timeout_ms) {
    if (timeout_ms <= 0) {
        return timeout_ms;
    }
    const auto scaled = static_cast<u64>(timeout_ms) * arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
    return static_cast<i64>((scaled + MINIOS_PROC_EPOLL_SECOND_MS - 1) / MINIOS_PROC_EPOLL_SECOND_MS);
}

isize wait_masked(fs::File& ep, fs::EpollEvent* results, usize limit, i64 ticks, vaddr_t mask, usize bytes) {
    if (!mask) {
        return fs::epoll_wait(&ep, results, limit, ticks);
    }
    u64 bits = 0;
    if (bytes != sizeof(bits)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto copied = syscall::copy_from_user(&bits, mask, bytes);
    if (!copied) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    auto& signals = *sched::current()->signals;
    const auto active = bits & ~sched::MINIOS_SCHED_SIGNAL_FIXED_MASK;
    const auto saved = signals.signal_mask.exchange(active);
    // 屏蔽期间入队的信号当时没有唤醒线程。切换后复查，与新信号的直接唤醒覆盖同一窗口。
    if (sched::pending_signals() & ~active) {
        sched::current()->interrupted.store(true);
    }
    const auto n = fs::epoll_wait(&ep, results, limit, ticks);
    if (n == fs::MINIOS_FS_EPOLL_INTERRUPTED_RESULT) {
        signals.signal_return.saved_mask = saved;
        signals.signal_return.suspended = true;
    } else {
        signals.signal_mask.store(saved);
    }
    return n;
}
}  // namespace

i64 epoll_create(u64 flags) {
    if (flags & ~MINIOS_PROC_LINUX_CLOEXEC_FLAG) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    FileRef ep(fs::epoll_create());
    if (!ep) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto fd = sched::current()->fd_table->alloc_fd_from(ep.get(), 0, flags != 0);
    if (fd >= 0) {
        (void)ep.release();
    }
    return fd;
}

i64 epoll_ctl(u64 epfd, i32 op, u64 target, vaddr_t event) {
    const auto ep = lookup(epfd);
    const auto file = lookup(target);
    if (!ep || !file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    fs::EpollEvent watch{};
    if (op != fs::MINIOS_FS_EPOLL_DEL_OP) {
        UserEvent input{};
        const auto copied = syscall::copy_from_user(&input, event, sizeof(input));
        if (!copied) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (input.events & ~MINIOS_PROC_EPOLL_SUPPORTED_MASK) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        watch = {input.events, input.data};
    }
    return fs::epoll_control(*ep, op, *file, static_cast<i32>(target), &watch);
}

i64 epoll_wait(u64 epfd, vaddr_t dst, i32 count, i32 timeout_ms, vaddr_t mask, usize bytes) {
    const auto ep = lookup(epfd);
    if (!ep) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (ep->inode->type != fs::InodeType::MINIOS_FS_INODE_EPOLL_TYPE) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (count <= 0 || static_cast<usize>(count) > INT32_MAX / sizeof(UserEvent)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto requested = static_cast<usize>(count);
    const auto limit = requested < MINIOS_PROC_EPOLL_BATCH_LIMIT ? requested : MINIOS_PROC_EPOLL_BATCH_LIMIT;
    const auto writable = syscall::prepare_user_write(dst, limit * sizeof(UserEvent));
    if (!writable) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    fs::EpollEvent batch[MINIOS_PROC_EPOLL_BATCH_LIMIT]{};
    const auto ready = wait_masked(*ep, batch, limit, deadline_ticks(timeout_ms), mask, bytes);
    if (ready <= 0) {
        return ready;
    }
    UserEvent events[MINIOS_PROC_EPOLL_BATCH_LIMIT]{};
    for (isize i = 0; i < ready; ++i) {
        events[i] = {batch[i].events, 0, batch[i].data};
    }
    const auto stored = syscall::copy_to_user(dst, events, static_cast<usize>(ready) * sizeof(UserEvent));
    if (!stored) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return ready;
}
}  // namespace proc::linux_abi::detail
