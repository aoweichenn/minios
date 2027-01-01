#include <arch/csr.hpp>
#include <arch/ecall.hpp>
#include <arch/trap.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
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
namespace {
constexpr usize MINIOS_MM_VMA_PROBE_COUNT = 1024;
constexpr usize MINIOS_MM_VMA_STRIDE_BYTES = 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES;
constexpr usize MINIOS_MM_VMA_PERMUTE_MULTIPLIER = 4051;
constexpr usize MINIOS_MM_VMA_PERMUTE_OFFSET = 17;

enum class Order : u8 { MINIOS_MM_VMA_ORDER_DOWN, MINIOS_MM_VMA_ORDER_UP, MINIOS_MM_VMA_ORDER_MIXED };
using enum Order;

vaddr_t probe_address(usize index) {
    return mm::MINIOS_MM_USER_MMAP_BASE + index * MINIOS_MM_VMA_STRIDE_BYTES;
}

// 规模均为 2 的幂。奇数乘数保证每个索引恰好访问一次。
usize permute(usize index, usize count) {
    return (index * MINIOS_MM_VMA_PERMUTE_MULTIPLIER + MINIOS_MM_VMA_PERMUTE_OFFSET) % count;
}

usize insertion_index(usize i, usize count, Order order) {
    if (order == MINIOS_MM_VMA_ORDER_DOWN) {
        return count - i - 1;
    }
    if (order == MINIOS_MM_VMA_ORDER_UP) {
        return i;
    }
    return permute(i, count);
}

void check_area(mm::MmStruct* space, usize index) {
    const auto va = probe_address(index);
    const auto* const area = mm::mm_find_vma(space, va);
    KASSERT(area && area->start == va, "VMA lookup");
    KASSERT(area->end == va + mm::MINIOS_MM_PAGE_SIZE_BYTES, "VMA span");
    KASSERT(area->flags & mm::MINIOS_MM_VMA_READ_MASK, "VMA permissions");
}

#ifdef MINIOS_MM_VMA_RB_TREE_ENABLED
void check_index(const mm::MmStruct* space, usize expected) {
    KASSERT(space->vma_index.valid(), "invalid VMA red-black tree");
    KASSERT(space->vma_index.size() == expected, "VMA index lost nodes");
}
#else
usize check_avl_index(const mm::VmArea* node, usize& visited) {
    if (!node) {
        return 0;
    }
    ++visited;
    const auto left = check_avl_index(node->lower, visited);
    const auto right = check_avl_index(node->higher, visited);
    KASSERT(left <= right + 1 && right <= left + 1, "unbalanced VMA index");
    const auto height = 1 + (left > right ? left : right);
    KASSERT(height == node->height, "incorrect VMA index height");
    return height;
}

void check_index(const mm::MmStruct* space, usize expected) {
    usize visited = 0;
    check_avl_index(space->lookup_root, visited);
    KASSERT(visited == expected, "VMA index lost nodes");
}
#endif

void measure_vmas(usize count, Order order, const char* label, bool alternate = false) {
    auto* const space = mm::mm_create();
    KASSERT(space, "benchmark address space");
    const auto begin = arch::read_time();
    for (usize i = 0; i < count; ++i) {
        const auto index = insertion_index(i, count, order);
        const auto address = probe_address(index);
        const auto result =
            mm::mm_mmap_anon(space, address, mm::MINIOS_MM_PAGE_SIZE_BYTES, mm::MINIOS_MM_VMA_READ_MASK);
        KASSERT(result == address, "VMA insert");
        if (alternate) {
            check_area(space, index);
        }
    }
    const auto lookup = arch::read_time();
    check_area(space, permute(0, count));
    const auto warm = arch::read_time();
    for (usize i = 1; i < MINIOS_MM_VMA_PROBE_COUNT; ++i) {
        check_area(space, permute(i, count));
    }
    const auto checked = arch::read_time();
    for (usize i = 0; i < count; ++i) {
        check_area(space, i);
        const auto* const hole = mm::mm_find_vma(space, probe_address(i) + mm::MINIOS_MM_PAGE_SIZE_BYTES);
        KASSERT(!hole, "VMA gap filled");
    }
    check_index(space, count);
    const auto release = arch::read_time();
    const auto unmapped = mm::mm_munmap(space, probe_address(0), count * MINIOS_MM_VMA_STRIDE_BYTES);
    KASSERT(unmapped && space->vmas.empty(), "VMA unmap");
    const auto end = arch::read_time();
    const auto visits = space->insertion_visits;
    const auto builds = space->index_builds;
    mm::mm_destroy(space);
    lib::kprintf(
        "[vma-bench] n=%lu insert=%lu lookup1024=%lu release=%lu ticks order=%s "
        "first=%lu next1023=%lu visits=%lu builds=%lu\n",
        count, lookup - begin, checked - lookup, end - release, label, warm - lookup, checked - warm, visits, builds);
    KASSERT(builds == 1, "VMA index rebuilt during stable lookups");
    constexpr usize MINIOS_MM_VMA_SEARCH_LIMIT = 128;  // Covers AVL/RB worst-case paths for at most 2^26 pages.
    KASSERT(visits <= MINIOS_MM_VMA_SEARCH_LIMIT * count, "VMA insertion exceeds bounded search");
    if (order != MINIOS_MM_VMA_ORDER_MIXED) {
        KASSERT(visits <= 2 * count, "ordered VMA insertion scanned the address space");
    }
}

void check_vma_gap() {
    auto* const space = mm::mm_create();
    KASSERT(space, "VMA gap address space");
    constexpr auto MINIOS_MM_VMA_TEST_BYTES = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto first = mm::mm_mmap_anon(space, probe_address(0), MINIOS_MM_VMA_TEST_BYTES, mm::MINIOS_MM_VMA_READ_MASK);
    const auto last = mm::mm_mmap_anon(space, probe_address(1), MINIOS_MM_VMA_TEST_BYTES, mm::MINIOS_MM_VMA_READ_MASK);
    KASSERT(first == probe_address(0) && last == probe_address(1), "VMA tail insert");
    const auto overlap = mm::mm_mmap_anon(space, last, MINIOS_MM_VMA_TEST_BYTES, mm::MINIOS_MM_VMA_READ_MASK);
    KASSERT(!overlap, "VMA tail overlap");
    check_area(space, 1);
    const auto middle = mm::mm_mmap_anon(space, 0, MINIOS_MM_VMA_TEST_BYTES, mm::MINIOS_MM_VMA_READ_MASK);
    KASSERT(middle == first + MINIOS_MM_VMA_TEST_BYTES, "VMA first fit");
    const auto* const joined = mm::mm_find_vma(space, middle);
    KASSERT(joined && joined->start == first, "VMA left merge");
    KASSERT(joined->end == last + MINIOS_MM_VMA_TEST_BYTES, "VMA right merge");
    check_index(space, 1);
    mm::mm_destroy(space);
}

void test_vma_costs() {
    check_vma_gap();
    constexpr usize MINIOS_MM_VMA_TEST_SIZES[]{64, 1024, 16384};
    for (const auto count : MINIOS_MM_VMA_TEST_SIZES) {
        measure_vmas(count, MINIOS_MM_VMA_ORDER_DOWN, "down");
        measure_vmas(count, MINIOS_MM_VMA_ORDER_UP, "up");
        measure_vmas(count, MINIOS_MM_VMA_ORDER_MIXED, "mixed");
    }
    measure_vmas(MINIOS_MM_VMA_PROBE_COUNT, MINIOS_MM_VMA_ORDER_UP, "alternate", true);
    lib::kprintf("[vma-bench] ordered, mixed and alternating mappings: PASS\n");
}
}  // namespace
#endif

usize count_user_page_tables(const mm::sv39::PageTable* root) {
    usize tables = 1;
    for (usize i = 0; i < mm::sv39::MINIOS_MM_SV39_USER_ENTRIES; ++i) {
        const auto entry = root->entries[i];
        if (!(entry & mm::sv39::MINIOS_MM_PTE_VALID_MASK)) {
            continue;
        }
        if (mm::sv39::pte_is_leaf(entry)) {
            continue;
        }
        ++tables;
        const auto* const level1 = arch::direct_ptr<mm::sv39::PageTable>(mm::sv39::pte_to_pa(entry));
        for (usize j = 0; j < mm::sv39::MINIOS_MM_SV39_TABLE_ENTRIES; ++j) {
            const auto leaf_entry = level1->entries[j];
            if (!(leaf_entry & mm::sv39::MINIOS_MM_PTE_VALID_MASK)) {
                continue;
            }
            if (!mm::sv39::pte_is_leaf(leaf_entry)) {
                ++tables;
            }
        }
    }
    return tables;
}

void test_sparse_8mib() {
    constexpr usize MINIOS_PROC_TEST_SPARSE8_BYTES = 8ULL * 1024 * 1024;
    constexpr usize MINIOS_PROC_TEST_SPARSE8_PAGES = MINIOS_PROC_TEST_SPARSE8_BYTES / mm::MINIOS_MM_PAGE_SIZE_BYTES;
    constexpr u32 MINIOS_PROC_TEST_SPARSE8_RW = mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK;
    auto* const space = mm::mm_create();
    KASSERT(space, "sparse 8 MiB address space");
    const auto base = mm::mm_mmap_anon(space, 0, MINIOS_PROC_TEST_SPARSE8_BYTES, MINIOS_PROC_TEST_SPARSE8_RW);
    KASSERT(base == mm::MINIOS_MM_USER_MMAP_BASE, "sparse 8 MiB mapping address");
    const auto* const area = mm::mm_find_vma(space, base);
    KASSERT(area, "sparse 8 MiB VMA");
    KASSERT(area->start == base, "sparse 8 MiB VMA start");
    KASSERT(area->end == base + MINIOS_PROC_TEST_SPARSE8_BYTES, "sparse 8 MiB VMA end");
    KASSERT(space->rss_pages == 0, "sparse 8 MiB eager data allocation");
    KASSERT(space->mappings.virtual_pages == MINIOS_PROC_TEST_SPARSE8_PAGES, "sparse virtual pages");
    KASSERT(space->mappings.data_pages == MINIOS_PROC_TEST_SPARSE8_PAGES, "sparse writable pages");
    const auto tables_before = count_user_page_tables(space->page_table);
    KASSERT(tables_before == 1, "sparse 8 MiB eager page tables");
    const vaddr_t probes[] = {base, base + MINIOS_PROC_TEST_SPARSE8_BYTES / 2,
                              base + MINIOS_PROC_TEST_SPARSE8_BYTES - mm::MINIOS_MM_PAGE_SIZE_BYTES};
    for (const auto address : probes) {
        KASSERT(mm::do_page_fault(space, address, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE), "sparse 8 MiB fault");
    }
    const auto tables_after = count_user_page_tables(space->page_table);
    KASSERT(space->rss_pages == 3 && space->demand_faults == 3, "sparse 8 MiB data page count");
    KASSERT(tables_after == 5, "sparse 8 MiB page table count");
    KASSERT(space->rss_pages < MINIOS_PROC_TEST_SPARSE8_PAGES, "sparse 8 MiB resident page count");
    KASSERT(mm::mm_munmap(space, base, MINIOS_PROC_TEST_SPARSE8_BYTES), "sparse 8 MiB unmap");
    const auto tables_unmapped = count_user_page_tables(space->page_table);
    KASSERT(space->rss_pages == 0, "sparse 8 MiB data pages after unmap");
    KASSERT(!space->mappings.virtual_pages && !space->mappings.data_pages, "sparse mapping counters after unmap");
    KASSERT(space->mappings.peak_virtual_pages == MINIOS_PROC_TEST_SPARSE8_PAGES, "sparse virtual peak");
    KASSERT(space->peak_rss_pages.load() == sizeof(probes) / sizeof(probes[0]), "sparse RSS peak");
    KASSERT(mm::sv39::next_populated(space->page_table, base, base + MINIOS_PROC_TEST_SPARSE8_BYTES) ==
                base + MINIOS_PROC_TEST_SPARSE8_BYTES,
            "sparse 8 MiB translation after unmap");
    lib::kprintf("[limits] sparse 8 MiB (virtual=%lu data=%u tables=%lu/%lu/%lu): PASS\n",
                 static_cast<u64>(MINIOS_PROC_TEST_SPARSE8_PAGES), 3U, static_cast<u64>(tables_before),
                 static_cast<u64>(tables_after), static_cast<u64>(tables_unmapped));
    mm::mm_destroy(space);
}

namespace {
void check_syscall_snapshot() {
    constexpr u64 MINIOS_PROC_TEST_SYSCALL_READ_NUMBER = 63;
    constexpr u64 MINIOS_PROC_TEST_SYSCALL_ORIGINAL_FD = 17;
    lib::ScopedOwner<sched::Task> task(new sched::Task());
    KASSERT(task, "syscall snapshot task");
    arch::trap::TrapFrame frame{};
    frame.sepc = mm::MINIOS_MM_USER_SPACE_START;
    frame.regs[arch::MINIOS_ARCH_ECALL_STACK_REGISTER] = mm::MINIOS_MM_USER_STACK_TOP;
    task->active_frame = &frame;
    KASSERT(task->syscall_snapshot().running, "runnable stack was sampled");
    task->state = sched::TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE;
    task->on_cpu.store(true);
    KASSERT(task->syscall_snapshot().running, "switching stack was sampled");
    task->on_cpu.store(false);
    frame.sstatus = arch::MINIOS_ARCH_SSTATUS_SPP_MASK;
    const auto supervisor = task->syscall_snapshot();
    KASSERT(supervisor.running && !supervisor.instruction_pointer, "supervisor register exposure");
    frame.sstatus = 0;
    frame.scause = arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE;
    const auto fault = task->syscall_snapshot();
    KASSERT(!fault.running && fault.number == -1, "non-syscall trap number");
    KASSERT(fault.stack_pointer == mm::MINIOS_MM_USER_STACK_TOP && fault.instruction_pointer == frame.sepc,
            "fault stack and instruction pointer");
    frame.scause = arch::MINIOS_ARCH_EXC_ECALL_USER_CODE;
    frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER] = MINIOS_PROC_TEST_SYSCALL_READ_NUMBER;
    frame.original_a0 = MINIOS_PROC_TEST_SYSCALL_ORIGINAL_FD;
    frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT] = 1;
    const auto blocked = task->syscall_snapshot();
    KASSERT(blocked.number == MINIOS_PROC_TEST_SYSCALL_READ_NUMBER, "inactive syscall number");
    KASSERT(blocked.arguments[0] == MINIOS_PROC_TEST_SYSCALL_ORIGINAL_FD, "syscall result replaced argument");
    task->active_frame = nullptr;
}
}  // namespace

void check_process() {
    check_syscall_snapshot();
    test_sparse_8mib();
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
    test_vma_costs();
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
    // Replacement needs one new VMA and both descriptors for the split.
    constexpr u32 MINIOS_PROC_TEST_REPLACE_ALLOCATIONS = 3;
    for (u32 nth = 1; nth <= MINIOS_PROC_TEST_REPLACE_ALLOCATIONS; ++nth) {
        sched::current()->heap_fault.remaining = nth;
        const auto mapped =
            mm::mm_mmap_anon(space, probes[1], mm::MINIOS_MM_PAGE_SIZE_BYTES, mm::MINIOS_MM_VMA_READ_MASK, true);
        sched::current()->heap_fault.remaining = 0;
        KASSERT(!mapped, "fixed mapping ignored allocation failure");
        paddr_t preserved = 0;
        KASSERT(mm::sv39::translate(space->page_table, probes[1], preserved) && preserved == pages[1],
                "failed replacement lost the old translation");
        const auto* const area = mm::mm_find_vma(space, probes[1]);
        KASSERT(area && area->start == base && area->end == end, "failed replacement split the old mapping");
    }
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
