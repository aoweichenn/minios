#include <arch/ecall.hpp>
#include <drivers/uart.hpp>
#include <lib/kprintf.hpp>
#include <mm/vma.hpp>
#include <proc/syscall.hpp>
#include <sched/sched.hpp>

namespace proc::syscall {
namespace {
constexpr i64 MINIOS_PROC_CALL_FAILED_RESULT = -1;
constexpr usize MINIOS_PROC_CALL_UART_CHUNK_BYTES = 256;
constexpr u64 MINIOS_PROC_CALL_STDOUT_FD = 1;
constexpr u64 MINIOS_PROC_CALL_STDERR_FD = 2;

i64 write_console(vaddr_t address, usize length) {
    char chunk[MINIOS_PROC_CALL_UART_CHUNK_BYTES];
    usize sent = 0;
    while (sent < length) {
        const auto remaining = length - sent;
        const auto bytes = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
        const auto copied = copy_from_user(chunk, address + sent, bytes);
        if (!copied) {
            return MINIOS_PROC_CALL_FAILED_RESULT;
        }
        for (usize i = 0; i < bytes; ++i) {
            drivers::uart::putc(chunk[i]);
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
    switch (nr) {
        case MINIOS_PROC_SYSCALL_WRITE_NUMBER: {
            if (a0 != MINIOS_PROC_CALL_STDOUT_FD && a0 != MINIOS_PROC_CALL_STDERR_FD) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            if (a2 > mm::MINIOS_MM_PAGE_SIZE_BYTES) {
                return MINIOS_PROC_CALL_FAILED_RESULT;
            }
            return write_console(a1, a2);
        }
        case MINIOS_PROC_SYSCALL_EXIT_NUMBER: {
            sched::exit_current(static_cast<i32>(a0));
        }
        case MINIOS_PROC_SYSCALL_YIELD_NUMBER: {
            sched::yield();
            return 0;
        }
        case MINIOS_PROC_SYSCALL_GETPID_NUMBER: {
            return static_cast<i64>(task.pid);
        }
        case MINIOS_PROC_SYSCALL_FORK_NUMBER: {
            sched::Task* child = sched::fork_current_task(&frame);
            return child ? static_cast<i64>(child->pid) : MINIOS_PROC_CALL_FAILED_RESULT;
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
    const auto result = invoke(task, *frame);
    frame->regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT] = static_cast<u64>(result);
}

}  // namespace proc::syscall
