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

extern "C" {
extern const u8 _binary_user_phase5_start[];
extern const u8 _binary_user_phase5_end[];
}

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

#ifdef MINIOS_MM_VMA_BENCH_ENABLED
// 每个映射之间留一页，避免被合并。倒序插入，每轮查找同样数量的地址。
static void measure_vmas(usize count) {
    auto* const space = mm::mm_create();
    KASSERT(space, "benchmark address space");
    constexpr usize MINIOS_MM_VMA_PROBE_COUNT = 1024;
    constexpr auto MINIOS_MM_VMA_STRIDE_BYTES = 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto base = mm::MINIOS_MM_USER_MMAP_BASE;
    const auto begin = arch::read_time();
    for (usize i = count; i > 0; --i) {
        const auto address = base + (i - 1) * MINIOS_MM_VMA_STRIDE_BYTES;
        KASSERT(mm::mm_mmap_anon(space, address, mm::MINIOS_MM_PAGE_SIZE_BYTES, mm::MINIOS_MM_VMA_READ_MASK) == address,
                "VMA insert");
    }
    const auto lookup = arch::read_time();
    for (usize i = 0; i < MINIOS_MM_VMA_PROBE_COUNT; ++i) {
        const auto index = (i * 4051 + 17) % count;
        const auto va = base + index * MINIOS_MM_VMA_STRIDE_BYTES;
        auto* const area = mm::mm_find_vma(space, va);
        KASSERT(area && area->start == va, "VMA lookup");
    }
    const auto release = arch::read_time();
    KASSERT(mm::mm_munmap(space, base, count * MINIOS_MM_VMA_STRIDE_BYTES) && space->vmas.empty(), "VMA unmap");
    const auto end = arch::read_time();
    mm::mm_destroy(space);
    lib::kprintf("[vma-bench] n=%lu insert=%lu lookup1024=%lu release=%lu ticks\n", count, lookup - begin,
                 release - lookup, end - release);
}
#endif

void run_phase5_selftest() {
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
    measure_vmas(64);
    measure_vmas(1024);
    measure_vmas(16384);
#endif
    // 用未运行的独立页表观察稀疏映射。数据页和各级页表分开计数。
    constexpr usize MINIOS_PROC_TEST_SPARSE_BYTES = 4ULL << 30;
    constexpr u32 MINIOS_PROC_TEST_RW_MASK = mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK;
    auto* const space = mm::mm_create();
    KASSERT(space, "missing sparse test address space");
    const auto base = mm::mm_mmap_anon(space, 0, MINIOS_PROC_TEST_SPARSE_BYTES, MINIOS_PROC_TEST_RW_MASK);
    KASSERT(base == mm::MINIOS_MM_USER_MMAP_BASE && !mm::mm_mmap_anon(space, base, 1, MINIOS_PROC_TEST_RW_MASK),
            "VMA overlap");
    const auto end = base + MINIOS_PROC_TEST_SPARSE_BYTES;
    KASSERT(mm::sv39::next_populated(space->page_table, base, end) == end, "eager allocation");
    const vaddr_t probes[] = {base, base + MINIOS_PROC_TEST_SPARSE_BYTES / 2, end - mm::MINIOS_MM_PAGE_SIZE_BYTES};
    paddr_t pages[3]{};
    for (usize i = 0; i < 3; ++i) {
        KASSERT(mm::do_page_fault(space, probes[i], arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE), "sparse write");
        KASSERT(mm::sv39::translate(space->page_table, probes[i], pages[i]), "missing sparse page");
    }
    KASSERT(space->demand_faults == 3 && pages[0] != pages[1] && pages[1] != pages[2] && pages[0] != pages[2],
            "expected three independent data pages");
    KASSERT(mm::mm_munmap(space, probes[1], mm::MINIOS_MM_PAGE_SIZE_BYTES), "partial munmap");
    KASSERT(!mm::do_page_fault(space, probes[1], arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE), "hole repopulated");
    KASSERT(mm::mm_mmap_anon(space, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_PROC_TEST_RW_MASK) == probes[1],
            "gap not reused");
    KASSERT(space->vmas.next->next == &space->vmas, "adjacent mappings not merged");
    KASSERT(mm::mm_munmap(space, base, MINIOS_PROC_TEST_SPARSE_BYTES), "sparse unmap");
    KASSERT(space->vmas.empty() && mm::sv39::next_populated(space->page_table, base, end) == end, "remaining mapping");
    mm::mm_destroy(space);
    for (const auto page : pages) {
        KASSERT(mm::buddy::pa_to_page(page)->refcount.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == 0,
                "data page leaked");
    }
    lib::kprintf("[phase5] 3 data pages, hole, merge and release: PASS\n");

    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf(
        "[phase5] Loading real RISC-V ELF64 U-Mode program (VMA / COW / "
        "mmap)\n");
    lib::kprintf("------------------------------------------------------------\n");

    usize elf_size = static_cast<usize>(_binary_user_phase5_end - _binary_user_phase5_start);
    mm::MmStruct* mm = mm::mm_create();
    KASSERT(mm != nullptr, "mm_create failed");

    elf::LoadResult loaded = elf::load(mm, _binary_user_phase5_start, elf_size);
    KASSERT(loaded.ok, "ELF64 load failed");
    lib::kprintf("[phase5] ELF64 loaded (%lu bytes): entry=0x%016lx, user_sp=0x%016lx\n", static_cast<u64>(elf_size),
                 loaded.entry_pc, loaded.user_sp);

    sched::Task* user_task = sched::spawn_user_task("phase5_user", mm, loaded.entry_pc, loaded.user_sp);
    KASSERT(user_task != nullptr, "spawn_user_task failed");

    // Wait for U-Mode parent (which also forks and waits for its child) to exit
    u64 demand_before = 0;
    u64 cow_before = 0;
    (void)demand_before;
    (void)cow_before;

    // Wait until zombie, inspect telemetry BEFORE wait_pid destroys MmStruct
    while (user_task->state != sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE ||
           user_task->on_cpu.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        sched::yield();
    }
    u64 parent_demand = user_task->mm->demand_faults;
    u64 parent_cow = user_task->mm->cow_faults;
    i32 exit_code = sched::wait_pid(user_task->pid);

    KASSERT(exit_code == 0, "Phase 5 U-Mode test exited with non-zero status!");
    KASSERT(parent_demand >= 7, "Expected stack + three sparse + one reused + two anonymous pages");
    KASSERT(parent_cow >= 1, "Expected >= 1 COW page fault on parent write after fork!");

    lib::kprintf(
        "[phase5] U-Mode ELF64 + Demand Paging (faults=%lu) + COW fork "
        "(cow=%lu): PASS\n",
        parent_demand, parent_cow);
}

}  // namespace proc::syscall
