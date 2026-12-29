#include <arch/csr.hpp>
#include <arch/trap.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <proc/elf.hpp>
#include <sched/sched.hpp>
#include <tests/boot.hpp>

extern "C" {
extern const u8 _binary_user_phase5_start[];
extern const u8 _binary_user_phase5_end[];
}

namespace tests {
using namespace ::proc;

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
    KASSERT(mm::mm_munmap(space, base, count * MINIOS_MM_VMA_STRIDE_BYTES), "VMA unmap");
    KASSERT(space->vmas.empty(), "VMA unmap");
    const auto end = arch::read_time();
    mm::mm_destroy(space);
    lib::kprintf("[vma-bench] n=%lu insert=%lu lookup1024=%lu release=%lu ticks\n", count, lookup - begin,
                 release - lookup, end - release);
}
#endif

void check_process() {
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
    KASSERT(base == mm::MINIOS_MM_USER_MMAP_BASE, "VMA overlap");
    KASSERT(!mm::mm_mmap_anon(space, base, 1, MINIOS_PROC_TEST_RW_MASK), "VMA overlap");
    const auto end = base + MINIOS_PROC_TEST_SPARSE_BYTES;
    KASSERT(mm::sv39::next_populated(space->page_table, base, end) == end, "eager allocation");
    const vaddr_t probes[] = {base, base + MINIOS_PROC_TEST_SPARSE_BYTES / 2, end - mm::MINIOS_MM_PAGE_SIZE_BYTES};
    paddr_t pages[3]{};
    for (usize i = 0; i < 3; ++i) {
        KASSERT(mm::do_page_fault(space, probes[i], arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE), "sparse write");
        KASSERT(mm::sv39::translate(space->page_table, probes[i], pages[i]), "missing sparse page");
    }
    KASSERT(space->demand_faults == 3, "expected three independent data pages");
    KASSERT(pages[0] != pages[1], "expected three independent data pages");
    KASSERT(pages[1] != pages[2], "expected three independent data pages");
    KASSERT(pages[0] != pages[2], "expected three independent data pages");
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

    const auto before_load = mm::vmscan::stats().rmap_entries;
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    auto* const partial = mm::mm_create();
    KASSERT(partial, "ELF rollback fixture");
    mm::vmscan::fail_next_rmap_allocation();
    const auto rejected = elf::load(partial, _binary_user_phase5_start, elf_size);
    KASSERT(!rejected.ok && partial->rss_pages == 0, "ELF accepted a missing reverse mapping");
    mm::mm_destroy(partial);
#endif
    elf::LoadResult loaded = elf::load(mm, _binary_user_phase5_start, elf_size);
    KASSERT(loaded.ok, "ELF64 load failed");
    const auto tracked = mm::vmscan::stats().rmap_entries - before_load;
    KASSERT(mm->rss_pages && tracked == mm->rss_pages, "ELF image and stack accounting");
    lib::kprintf("[phase5] ELF64 loaded (%lu bytes): entry=0x%016lx, user_sp=0x%016lx\n", static_cast<u64>(elf_size),
                 loaded.entry_pc, loaded.user_sp);

    sched::Task* user_task = sched::spawn_user_task("phase5_user", mm, loaded.entry_pc, loaded.user_sp);
    KASSERT(user_task != nullptr, "spawn_user_task failed");

    for (;;) {
        {
            sync::IrqLockGuard guard(user_task->state_lock);
            const auto zombie = user_task->state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE;
            if (zombie && !user_task->on_cpu.load()) {
                break;
            }
        }
        sched::yield();
    }
    u64 parent_demand = user_task->mm->demand_faults;
    u64 parent_cow = user_task->mm->cow_faults;
    i32 exit_code = sched::wait_pid(user_task->pid);

#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    const auto scan = mm::vmscan::stats();
    KASSERT(scan.swap_ins > 0 && scan.swap_used_slots == 0, "automatic swap readback or cleanup");
    lib::kprintf("[reclaim] swap readback + release: PASS (in=%lu)\n", scan.swap_ins);
#endif
    KASSERT(exit_code == 0, "Phase 5 U-Mode test exited with non-zero status!");
    KASSERT(parent_demand >= 7, "Expected stack + three sparse + one reused + two anonymous pages");
    KASSERT(parent_cow >= 1, "Expected >= 1 COW page fault on parent write after fork!");

    lib::kprintf(
        "[phase5] U-Mode ELF64 + Demand Paging (faults=%lu) + COW fork "
        "(cow=%lu): PASS\n",
        parent_demand, parent_cow);
}
}  // namespace tests
