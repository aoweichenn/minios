#include <arch/csr.hpp>
#include <drivers/uart.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/vma.hpp>
#include <proc/elf.hpp>
#include <proc/syscall.hpp>
#include <sched/sched.hpp>

namespace proc::syscall {

namespace {

// RAII guard enabling RISC-V sstatus.SUM during controlled kernel accesses to
// U-Mode memory. Analogous to Linux arch/riscv/include/asm/uaccess.h
// (user_access_begin / user_access_end).
class UserAccessGuard {
public:
    UserAccessGuard() { asm volatile("csrs sstatus, %0" : : "r"(arch::MINIOS_ARCH_SSTATUS_SUM_MASK) : "memory"); }
    ~UserAccessGuard() { asm volatile("csrc sstatus, %0" : : "r"(arch::MINIOS_ARCH_SSTATUS_SUM_MASK) : "memory"); }
    UserAccessGuard(const UserAccessGuard&) = delete;
    UserAccessGuard& operator=(const UserAccessGuard&) = delete;
};

// 当前课程中每个地址空间只由一个用户任务运行。访问前逐页检查，
// 让合法的按需分配和 COW 在 SUM 关闭时完成，拒绝空洞、越界和只读目标。
bool user_range_valid(vaddr_t addr, usize len, bool write = false) {
    if (len == 0) {
        return true;
    }
    if (addr < mm::MINIOS_MM_USER_SPACE_START || addr >= mm::MINIOS_MM_USER_SPACE_END ||
        len > mm::MINIOS_MM_USER_SPACE_END - addr) {
        return false;
    }
    const auto* const task = sched::current();
    if (!task || !task->mm) {
        return false;
    }
    const auto required = mm::sv39::MINIOS_MM_PTE_USER_MASK |
                          (write ? mm::sv39::MINIOS_MM_PTE_WRITE_MASK : mm::sv39::MINIOS_MM_PTE_READ_MASK);
    const auto cause = write ? arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE : arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE;
    for (auto va = addr & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1); va < addr + len; va += mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        paddr_t pa = 0;
        u64 flags = 0;
        if (mm::sv39::translate(task->mm->page_table, va, pa, &flags) && (flags & required) == required) {
            continue;
        }
        if (!mm::do_page_fault(task->mm, va, cause) || !mm::sv39::translate(task->mm->page_table, va, pa, &flags) ||
            (flags & required) != required) {
            return false;
        }
    }
    return true;
}

}  // namespace

bool copy_from_user(void* dst_kernel, vaddr_t src_user, usize len) {
    if (!user_range_valid(src_user, len)) {
        return false;
    }
    UserAccessGuard sum;
    memcpy(dst_kernel, reinterpret_cast<const void*>(src_user), len);
    return true;
}

bool copy_to_user(vaddr_t dst_user, const void* src_kernel, usize len) {
    if (!user_range_valid(dst_user, len, true)) {
        return false;
    }
    UserAccessGuard sum;
    memcpy(reinterpret_cast<void*>(dst_user), src_kernel, len);
    return true;
}

void dispatch(arch::trap::TrapFrame* tf) {
    // Advance sepc past the 4-byte `ecall` instruction BEFORE potentially
    // forking or yielding
    tf->sepc += 4ULL;

    u64 nr = tf->regs[17];  // a7
    u64 a0 = tf->regs[10];
    u64 a1 = tf->regs[11];
    u64 a2 = tf->regs[12];
    u64 a3 = tf->regs[13];
    (void)a3;

    sched::Task* cur = sched::current();
    i64 ret = -1;

    switch (nr) {
        case MINIOS_PROC_SYSCALL_WRITE_NUMBER: {
            u64 fd = a0;
            vaddr_t ubuf = a1;
            usize len = static_cast<usize>(a2);
            if ((fd == 1 || fd == 2) && len <= 4096) {
                char kbuf[256];
                usize remaining = len;
                vaddr_t cur_va = ubuf;
                usize written = 0;
                while (remaining > 0) {
                    usize chunk = remaining < sizeof(kbuf) ? remaining : sizeof(kbuf);
                    if (!copy_from_user(kbuf, cur_va, chunk)) {
                        ret = -1;
                        goto done;
                    }
                    for (usize i = 0; i < chunk; ++i) {
                        drivers::uart::putc(kbuf[i]);
                    }
                    cur_va += chunk;
                    remaining -= chunk;
                    written += chunk;
                }
                ret = static_cast<i64>(written);
            }
            break;
        }
        case MINIOS_PROC_SYSCALL_EXIT_NUMBER: {
            sched::exit_current(static_cast<i32>(a0));
            break;
        }
        case MINIOS_PROC_SYSCALL_YIELD_NUMBER: {
            sched::yield();
            ret = 0;
            break;
        }
        case MINIOS_PROC_SYSCALL_GETPID_NUMBER: {
            ret = static_cast<i64>(cur->pid);
            break;
        }
        case MINIOS_PROC_SYSCALL_FORK_NUMBER: {
            sched::Task* child = sched::fork_current_task(tf);
            ret = child ? static_cast<i64>(child->pid) : -1;
            break;
        }
        case MINIOS_PROC_SYSCALL_WAIT_NUMBER: {
            ret = static_cast<i64>(sched::wait_pid(static_cast<u32>(a0)));
            break;
        }
        case MINIOS_PROC_SYSCALL_MMAP_NUMBER: {
            vaddr_t hint = a0;
            usize len = static_cast<usize>(a1);
            u32 prot = static_cast<u32>(a2);
            vaddr_t mapped = mm::mm_mmap_anon(cur->mm, hint, len, prot);
            ret = mapped != 0 ? static_cast<i64>(mapped) : -1;
            break;
        }
        case MINIOS_PROC_SYSCALL_MUNMAP_NUMBER: {
            ret = mm::mm_munmap(cur->mm, a0, static_cast<usize>(a1)) ? 0 : -1;
            break;
        }
        case MINIOS_PROC_SYSCALL_SLEEP_NUMBER: {
            sched::sleep_ticks(a0);
            ret = 0;
            break;
        }
        default: {
            lib::kprintf("[syscall] Unknown syscall nr=%lu from pid=%u\n", nr, cur->pid);
            ret = -1;
            break;
        }
    }

done:
    tf->regs[10] = static_cast<u64>(ret);  // Return value in a0
}

}  // namespace proc::syscall
