#include <arch/ecall.hpp>
#include <drivers/uart.hpp>
#include <fs/output.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <mm/vma.hpp>
#include <proc/detail/calls.hpp>
#include <proc/detail/user_path.hpp>
#include <proc/linux_abi.hpp>
#include <proc/syscall.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace proc::syscall {
namespace {
constexpr i64 MINIOS_PROC_CALL_FAILED_RESULT = -1;
constexpr usize MINIOS_PROC_CALL_UART_CHUNK_BYTES = 256;
constexpr u64 MINIOS_PROC_CALL_STDOUT_FD = 1;
constexpr u64 MINIOS_PROC_CALL_STDERR_FD = 2;

i64 write_console(vaddr_t address, usize length, bool standard) {
    char chunk[MINIOS_PROC_CALL_UART_CHUNK_BYTES];
    usize sent = 0;
    while (sent < length) {
        const auto remaining = length - sent;
        const auto bytes = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
        const auto copied = copy_from_user(chunk, address + sent, bytes);
        if (!copied) {
            return sent ? static_cast<i64>(sent) : MINIOS_PROC_CALL_FAILED_RESULT;
        }
        if (standard) {
            const auto written = fs::output::write(chunk, bytes);
            if (!written) {
                return sent ? static_cast<i64>(sent) : MINIOS_PROC_CALL_FAILED_RESULT;
            }
        } else {
            lib::console_write(chunk, bytes);
        }
        sent += bytes;
    }
    return static_cast<i64>(sent);
}

i64 invoke(sched::Task& task, arch::trap::TrapFrame& frame) {
    const auto nr = frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER];
    const auto a0 = frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT];
    const auto a1 = frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT];
    const auto a2 = frame.regs[arch::MINIOS_ARCH_ECALL_THIRD_ARGUMENT];
    const auto a3 = frame.regs[arch::MINIOS_ARCH_ECALL_FOURTH_ARGUMENT];
    switch (nr) {
        case MINIOS_PROC_SYSCALL_WRITE_NUMBER: {
            const auto fd = static_cast<i32>(a0);
            const auto bytes = detail::bounded_io_size(a2);
            if (fd == MINIOS_PROC_CALL_STDOUT_FD || fd == MINIOS_PROC_CALL_STDERR_FD) {
                return write_console(a1, bytes, fd == MINIOS_PROC_CALL_STDOUT_FD);
            }
            return detail::write_file(task, fd, a1, bytes);
        }
        case MINIOS_PROC_SYSCALL_READ_NUMBER: {
            return detail::read_file(task, static_cast<i32>(a0), a1, detail::bounded_io_size(a2));
        }
        case MINIOS_PROC_SYSCALL_GETC_NB_NUMBER: {
            return drivers::uart::getc();
        }
        case MINIOS_PROC_SYSCALL_OPEN_NUMBER: {
            return detail::open_file(task, a0, static_cast<u32>(a1));
        }
        case MINIOS_PROC_SYSCALL_CLOSE_NUMBER: {
            if (!task.fd_table) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            const auto closed = task.fd_table->close(static_cast<i32>(a0));
            return closed ? 0 : MINIOS_PROC_CALL_FAILED_RESULT;
        }
        case MINIOS_PROC_SYSCALL_REDIRECT_NUMBER: {
            if (a0 == 0) {
                const auto started = fs::output::begin();
                return started ? 0 : MINIOS_PROC_CALL_FAILED_RESULT;
            }
            detail::UserPath path;
            const auto loaded = path.load(a1);
            const auto saved = fs::output::finish(loaded ? path.data() : nullptr, a2 != 0);
            return static_cast<i64>(saved);
        }
        case MINIOS_PROC_SYSCALL_COPY_NUMBER: {
            auto* const input = detail::find_file(task, static_cast<i32>(a0));
            if (!input) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            detail::UserPath path;
            const auto loaded = path.load(a1);
            if (!loaded) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            const auto copied = fs::copy_to_path(input, path.data());
            return static_cast<i64>(copied);
        }
        case MINIOS_PROC_SYSCALL_REPLACE_NUMBER: {
            auto* const input = detail::find_file(task, static_cast<i32>(a0));
            auto* const output = detail::find_file(task, static_cast<i32>(a1));
            const auto replaced = fs::replace_contents(input, output);
            return static_cast<i64>(replaced);
        }
        case MINIOS_PROC_SYSCALL_FSYNC_NUMBER: {
            auto* const file = detail::find_file(task, static_cast<i32>(a0));
            if (!file) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            const auto synced = fs::fsync(file);
            return synced ? 0 : MINIOS_PROC_CALL_FAILED_RESULT;
        }
        case MINIOS_PROC_SYSCALL_SEEK_NUMBER: {
            return detail::seek_file(task, static_cast<i32>(a0), static_cast<i64>(a1), static_cast<i32>(a2));
        }
        case MINIOS_PROC_SYSCALL_STAT_NUMBER: {
            return detail::stat_file(a0, a1);
        }
        case MINIOS_PROC_SYSCALL_MKDIR_NUMBER: {
            return detail::modify_path(a0, fs::mkdir);
        }
        case abi::MINIOS_ABI_SYSCALL_DISTINCT_TARGETS_NUMBER: {
            detail::UserPath first;
            const auto loaded_first = first.load(a0);
            if (!loaded_first) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            detail::UserPath second;
            const auto loaded_second = second.load(a1);
            if (!loaded_second) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            const auto separate = fs::distinct_targets(first.data(), second.data());
            return separate ? 0 : MINIOS_PROC_CALL_FAILED_RESULT;
        }
        case abi::MINIOS_ABI_SYSCALL_RENAME_NUMBER: {
            if (!task.fd_table) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            lib::ScopedOwner<fs::File, fs::file_put> file(task.fd_table->acquire(static_cast<i32>(a2)));
            if (!file || !file->inode) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            detail::UserPath first;
            detail::UserPath second;
            const auto loaded = first.load(a0);
            if (!loaded) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            const auto copied = second.load(a1);
            if (!copied) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            return static_cast<i64>(fs::rename_matching(first.data(), second.data(), *file->inode));
        }
        case abi::MINIOS_ABI_SYSCALL_UNLINK_MATCHING_NUMBER: {
            auto* const file = detail::find_file(task, static_cast<i32>(a1));
            if (!file || !file->inode) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            detail::UserPath path;
            const auto loaded = path.load(a0);
            if (!loaded) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            const auto removed = fs::unlink_matching(path.data(), *file->inode);
            return removed ? 0 : MINIOS_PROC_CALL_FAILED_RESULT;
        }
        case MINIOS_PROC_SYSCALL_UNLINK_NUMBER: {
            return detail::modify_path(a0, fs::unlink);
        }
        case abi::MINIOS_ABI_SYSCALL_GETDENTS_NUMBER: {
            auto* const file = detail::find_file(task, static_cast<i32>(a0));
            return detail::read_entries(file, a1, a2);
        }
        case MINIOS_PROC_SYSCALL_READDIR_NUMBER: {
            return detail::read_directory(a0, a1, a2);
        }
        case MINIOS_PROC_SYSCALL_EXECVE_NUMBER: {
            // 成功时 execve 已将新程序的 argc 写入 a0。
            const auto replaced = detail::replace_image(task, frame, a0, a1, a2);
            if (!replaced) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            return static_cast<i64>(frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT]);
        }
        case MINIOS_PROC_SYSCALL_SYSINFO_NUMBER: {
            return detail::system_info(a0, a1, a2, a3);
        }
        case MINIOS_PROC_SYSCALL_EXIT_NUMBER: {
            sched::exit_current(static_cast<i32>(a0));
        }
        case MINIOS_PROC_SYSCALL_YIELD_NUMBER: {
            sched::yield();
            return 0;
        }
        case MINIOS_PROC_SYSCALL_GETPID_NUMBER: {
            return static_cast<i64>(task.visible_pid());
        }
        case MINIOS_PROC_SYSCALL_FORK_NUMBER: {
            const auto child = sched::fork_current_task(&frame);
            return child ? static_cast<i64>(child) : MINIOS_PROC_CALL_FAILED_RESULT;
        }
        case MINIOS_PROC_SYSCALL_WAIT_NUMBER: {
            return static_cast<i64>(sched::wait_pid(static_cast<u32>(a0)));
        }
        case MINIOS_PROC_SYSCALL_MMAP_NUMBER: {
            vaddr_t hint = a0;
            usize len = static_cast<usize>(a1);
            u32 prot = static_cast<u32>(a2);
            vaddr_t mapped = mm::mm_mmap_anon(task.mm, hint, len, prot);
            return mapped != 0 ? static_cast<i64>(mapped) : MINIOS_PROC_CALL_FAILED_RESULT;
        }
        case MINIOS_PROC_SYSCALL_MUNMAP_NUMBER: {
            const auto removed = mm::mm_munmap(task.mm, a0, static_cast<usize>(a1));
            return removed ? 0 : MINIOS_PROC_CALL_FAILED_RESULT;
        }
        case MINIOS_PROC_SYSCALL_MPROTECT_NUMBER: {
            const auto changed = mm::mm_mprotect(task.mm, a0, static_cast<usize>(a1), static_cast<u32>(a2));
            return changed ? 0 : MINIOS_PROC_CALL_FAILED_RESULT;
        }
        case MINIOS_PROC_SYSCALL_BRK_NUMBER: {
            return static_cast<i64>(mm::mm_brk(task.mm, a0));
        }
        case MINIOS_PROC_SYSCALL_MMAP_FILE_NUMBER: {
            // a0 = fd, a1 = offset, a2 = length, a3 = prot | (shared ? VM_SHARED :
            // 0)
            i32 fd = static_cast<i32>(a0);
            auto* const f = detail::find_file(task, fd);
            if (!f) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            bool shared = (static_cast<u32>(a3) & mm::MINIOS_MM_VMA_SHARED_MASK) != 0;
            vaddr_t mapped = mm::mm_mmap_file(task.mm, f, a1, static_cast<usize>(a2), static_cast<u32>(a3), shared);
            return mapped != 0 ? static_cast<i64>(mapped) : MINIOS_PROC_CALL_FAILED_RESULT;
        }
        case MINIOS_PROC_SYSCALL_MMAP_HUGE_NUMBER: {
            // a0 = length, a1 = prot
            vaddr_t mapped = mm::mm_mmap_huge(task.mm, static_cast<usize>(a0), static_cast<u32>(a1));
            return mapped != 0 ? static_cast<i64>(mapped) : MINIOS_PROC_CALL_FAILED_RESULT;
        }
        case MINIOS_PROC_SYSCALL_SLEEP_NUMBER: {
            sched::sleep_ticks(a0);
            return 0;
        }
        default: {
            lib::kprintf("[syscall] Unknown syscall nr=%lu from pid=%u\n", nr, task.pid);
            return MINIOS_PROC_CALL_FAILED_RESULT;
        }
    }
}
}  // namespace

void dispatch(arch::trap::TrapFrame* frame) {
    // fork 复制的是返回现场，因此必须先越过 ecall 再进入具体调用。
    frame->sepc += arch::MINIOS_ARCH_ECALL_INSTRUCTION_BYTES;
    auto& task = *sched::current();
    if (task.mm && task.mm->linux_abi) {
        const auto entry = sched::ptrace_syscall_entry(task, *frame);
        const auto argument = frame->regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT];
        const auto nr = frame->regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER];
        const auto result = entry.skip ? entry.result : linux_abi::dispatch(*frame);
        constexpr i64 MINIOS_PROC_LINUX_INTERRUPTED_ERROR = -4;
        const auto canceled = result == sched::MINIOS_SCHED_IO_CANCELED_ERROR && task.canceled();
        const auto restart_no_interrupt = result == linux_abi::MINIOS_PROC_LINUX_RESTART_NO_INTERRUPT_CODE;
        const auto interrupted_error = result == MINIOS_PROC_LINUX_INTERRUPTED_ERROR || restart_no_interrupt;
        const auto interrupted = canceled || interrupted_error;
        const auto should_restart = restart_no_interrupt || linux_abi::can_restart(nr);
        if (interrupted && should_restart) {
            task.signals->signal_return.restart = true;
            task.signals->signal_return.restart_no_interrupt = restart_no_interrupt;
            task.signals->signal_return.argument = argument;
        }
        frame->regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT] =
            static_cast<u64>(canceled ? MINIOS_PROC_LINUX_INTERRUPTED_ERROR : result);
        sched::ptrace_syscall_exit(task, *frame);
        return;
    }
    const auto result = invoke(task, *frame);
    frame->regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT] = static_cast<u64>(result);
}

}  // namespace proc::syscall
