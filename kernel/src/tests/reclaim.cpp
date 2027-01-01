#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <arch/trap.hpp>
#include <drivers/virtio_blk.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/kasan.hpp>
#include <mm/page.hpp>
#include <mm/slub.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <proc/container.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sched/task.hpp>
#include <tests/memory.hpp>

namespace tests {
namespace {
using namespace mm;
void check_slot_lifetime() {
    const auto id = vmscan::swap_alloc_slot();
    KASSERT(id >= 0, "swap: reserve");
    const auto slot = static_cast<u64>(id);
    const auto page = buddy::alloc_page(true);
    KASSERT(page != 0, "swap: test page");
    const auto read_empty = vmscan::swap_read(slot, page);
    KASSERT(!read_empty, "swap: reserved slot is not readable");
    const auto stored = vmscan::swap_write(slot, page);
    KASSERT(stored, "swap: first write");
    const auto repeated = vmscan::swap_write(slot, page);
    KASSERT(!repeated, "swap: duplicate write would lose the previous backing");
    vmscan::swap_dup_slot(slot);
    vmscan::swap_free_slot(slot);
    const auto retained = vmscan::swap_read(slot, page);
    KASSERT(retained, "swap: shared backing released too soon");
    vmscan::swap_free_slot(slot);
    const auto freed = vmscan::swap_read(slot, page);
    KASSERT(!freed, "swap: released slot still readable");
    buddy::free_page(page);
}
__attribute__((noinline)) void check_zswap_limits() {
    constexpr char MINIOS_TESTS_ZSWAP_GROUP_PARENT[] = "zswap";
    constexpr char MINIOS_TESTS_ZSWAP_GROUP_CHILD[] = "leaf";
    constexpr u8 MINIOS_TESTS_ZSWAP_PAGE_PATTERN = 0xA5;
    const auto before = proc::container::group_count();
    auto* const parent = proc::container::create_cgroup(MINIOS_TESTS_ZSWAP_GROUP_PARENT, 0, 0);
    auto* const group = proc::container::cgroup_create_child(parent, MINIOS_TESTS_ZSWAP_GROUP_CHILD);
    KASSERT(parent && group, "zswap groups");
    const auto page = buddy::alloc_page(true);
    KASSERT(page, "zswap source");
    auto* const data = arch::direct_ptr<u8>(page);
    const auto id = vmscan::swap_alloc_slot(group);
    KASSERT(id >= 0, "zswap slot");
    const auto slot = static_cast<u64>(id);
    parent->zswap.writeback = false;
    for (usize i = 0; i < MINIOS_MM_PAGE_SIZE_BYTES; ++i) {
        data[i] = static_cast<u8>(i);
    }
    KASSERT(!vmscan::swap_write(slot, page), "incompressible page bypassed parent writeback control");
    memset(data, MINIOS_TESTS_ZSWAP_PAGE_PATTERN, MINIOS_MM_PAGE_SIZE_BYTES);
    parent->zswap.max_bytes = 0;
    KASSERT(!vmscan::swap_write(slot, page), "compression bypassed parent limit");
    KASSERT(!group->zswap.current_bytes && !parent->memory_current_pages, "failed store leaked bytes");
    parent->zswap.max_bytes = MINIOS_MM_PAGE_SIZE_BYTES;
    {
        proc::container::AllocationScope reclaimer(parent);
        KASSERT(vmscan::swap_write(slot, page), "writeback restriction blocked compression");
    }
    KASSERT(!parent->kernel_bytes, "reclaiming task paid for a descendant's compression");
    const auto stored = group->zswap.current_bytes;
    KASSERT(stored && stored < MINIOS_MM_PAGE_SIZE_BYTES, "compressed payload size");
    KASSERT(parent->zswap.current_bytes == stored && parent->zswap.pages == 1, "ancestor compressed bytes");
    KASSERT(parent->memory_current_pages == 1 && !parent->memory_slab_bytes, "compressed bytes charged twice");
    KASSERT(!vmscan::swap_write(slot, page) && group->zswap.stores == 1, "duplicate store charged");
    parent->zswap.max_bytes = 0;
    const auto fallback_id = vmscan::swap_alloc_slot(group);
    KASSERT(fallback_id >= 0, "raw swap reservation");
    const auto fallback = static_cast<u64>(fallback_id);
    parent->zswap.writeback = true;
    group->zswap.writeback = false;
    KASSERT(!vmscan::swap_write(fallback, page), "leaf writeback restriction ignored");
    group->zswap.writeback = true;
    KASSERT(vmscan::swap_write(fallback, page), "raw swap fallback");
    KASSERT(group->zswap.current_bytes == stored && parent->zswap.pages == 1, "raw slot counted as compressed");
    vmscan::swap_free_slot(fallback);
    vmscan::swap_dup_slot(slot);
    KASSERT(proc::container::cgroup_remove_child(parent, MINIOS_TESTS_ZSWAP_GROUP_CHILD), "remove zswap owner");
    proc::container::destroy_cgroup(group);
    vmscan::swap_free_slot(slot);
    KASSERT(parent->zswap.current_bytes == stored, "shared zswap released early");
    data[0] = 0;
    KASSERT(vmscan::swap_read(slot, page) && data[0] == MINIOS_TESTS_ZSWAP_PAGE_PATTERN, "zswap read after removal");
    vmscan::swap_free_slot(slot);
    KASSERT(parent->zswap.loads == 1 && parent->zswap.stores == 1, "zswap event totals");
    KASSERT(!parent->zswap.current_bytes && !parent->zswap.pages, "compressed charge leaked");
    KASSERT(!parent->memory_current_pages && !parent->memory_swap_current_pages, "slot charge leaked");
    buddy::free_page(page);
    proc::container::destroy_cgroup(parent);
    KASSERT(proc::container::group_count() == before, "zswap group leak");
}

void check_swap_slots() {
    constexpr i64 MINIOS_MM_TEST_SWAP_SLOTS = 4096;
    constexpr i64 MINIOS_TEST_SWAP_WORD_BITS = sizeof(u64) * __CHAR_BIT__;
    u64 seen[MINIOS_MM_TEST_SWAP_SLOTS / MINIOS_TEST_SWAP_WORD_BITS]{};
    for (i64 index = 0; index < MINIOS_MM_TEST_SWAP_SLOTS; ++index) {
        const auto slot = vmscan::swap_alloc_slot();
        KASSERT(slot >= 0 && slot < MINIOS_MM_TEST_SWAP_SLOTS, "交换槽提前耗尽");
        const auto mask = 1ULL << (slot % MINIOS_TEST_SWAP_WORD_BITS);
        KASSERT((seen[slot / MINIOS_TEST_SWAP_WORD_BITS] & mask) == 0, "重复分配交换槽");
        seen[slot / MINIOS_TEST_SWAP_WORD_BITS] |= mask;
    }
    const auto overflow_slot = vmscan::swap_alloc_slot();
    KASSERT(overflow_slot < 0, "交换槽超出上限");
    for (i64 slot = 0; slot < MINIOS_MM_TEST_SWAP_SLOTS; ++slot) {
        vmscan::swap_free_slot(static_cast<u64>(slot));
    }
    lib::kprintf("[limits] swap slots 4096: PASS\n");
}

void check_swap_io() {
    MmStruct* smm = mm_create();
    KASSERT(smm != nullptr, "deep-mm: mm_create failed");
    smm->cpu_mask.add(arch::current_cpu().cpu_index);

    vaddr_t base =
        mm_mmap_anon(smm, 0, 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(base != 0, "deep-mm: mm_mmap_anon failed");

#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    vmscan::fail_next_rmap_allocation();
    const auto failed = do_page_fault(smm, base, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(!failed && smm->rss_pages == 0, "missing rmap published an anonymous page");
#endif
    // Demand-fault 2 anonymous pages
    const auto first_fault = do_page_fault(smm, base, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(first_fault, "deep-mm: demand fault page 0 failed");
    const auto second_fault =
        do_page_fault(smm, base + mm::MINIOS_MM_PAGE_SIZE_BYTES, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(second_fault, "deep-mm: demand fault page 1 failed");

    paddr_t pa0 = 0, pa1 = 0;
    const auto first_mapped = sv39::translate(smm->page_table, base, pa0);
    KASSERT(first_mapped, "deep-mm: translate page 0 failed");
    const auto second_mapped = sv39::translate(smm->page_table, base + mm::MINIOS_MM_PAGE_SIZE_BYTES, pa1);
    KASSERT(second_mapped, "deep-mm: translate page 1 failed");

    // Page 0: compressible pattern (exercises RLE zswap!)
    memset(arch::direct_ptr<void>(pa0), 0x5A, mm::MINIOS_MM_PAGE_SIZE_BYTES);
    arch::direct_ptr<u8>(pa0)[0] = 0xAA;
    arch::direct_ptr<u8>(pa0)[mm::MINIOS_MM_PAGE_SIZE_BYTES - 1] = 0x55;

    // Page 1: pseudorandom incompressible pattern (exercises raw swap!)
    auto* p1 = arch::direct_ptr<u8>(pa1);
    for (usize i = 0; i < mm::MINIOS_MM_PAGE_SIZE_BYTES; ++i) {
        p1[i] = static_cast<u8>((i * 131U + 17U) ^ (i >> 3));
    }

    u64 free_before = buddy::stats().free_pages;
    const auto slabs_before = slub::stats().active_slabs;
    VmScanStats vs_before = vmscan::stats();

    // Pass 1: Clear MINIOS_MM_PTE_ACCESSED_MASK (second-chance clock aging)
    vmscan::shrink_active_list(64);
    // Pass 2: Cold pages demoted Active -> Inactive
    usize demoted = vmscan::shrink_active_list(64);
    KASSERT(demoted >= 2,
            "deep-mm: expected >= 2 pages demoted to "
            "Inactive LRU");
    // Pass 3: Reclaim from Inactive -> Swap-Out + rmap try_to_unmap!
    usize swapped = vmscan::shrink_inactive_list(8);
    KASSERT(swapped >= 2, "deep-mm: expected >= 2 pages swapped out");

    u64 free_after = buddy::stats().free_pages;
    const auto slabs_after = slub::stats().active_slabs;
    // zswap 压缩缓冲由 SLUB 持有；新申请的 slab 页也是从 Buddy 取走的一页。
    // 用空闲页加活跃 slab 页的总量验证两个换出帧确实归还，不让缓存增长掩盖回收结果。
    KASSERT(free_after + slabs_after >= free_before + slabs_before + 2,
            "deep-mm: swap-out must return reclaimed frames to Buddy!");

    // Verify Swap PTEs installed in page table
    i32 lvl0 = -1, lvl1 = -1;
    u64* pte0 = sv39::lookup_pte_raw(smm->page_table, base, &lvl0);
    u64* pte1 = sv39::lookup_pte_raw(smm->page_table, base + mm::MINIOS_MM_PAGE_SIZE_BYTES, &lvl1);
    KASSERT(pte0 != nullptr, "missing page table entry");
    KASSERT(lvl0 == 0, "unexpected page table level");
    KASSERT(sv39::is_swap_pte(*pte0), "deep-mm: page 0 should hold Swap PTE");
    KASSERT(pte1 != nullptr, "missing page table entry");
    KASSERT(lvl1 == 0, "unexpected page table level");
    KASSERT(sv39::is_swap_pte(*pte1), "deep-mm: page 1 should hold Swap PTE");

    VmScanStats vs_mid = vmscan::stats();
    KASSERT(vs_mid.zswap_compressed_pages >= 1 && vs_mid.zswap_stored_bytes < 128,
            "deep-mm: compressible page 0 should compress via RLE zswap!");

#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    const auto original = *pte0;
    vmscan::fail_next_rmap_allocation();
    const auto lost = do_page_fault(smm, base, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
    KASSERT(!lost && *pte0 == original, "failed swap-in lost its backing");
#endif
    // Trigger Swap-In on both pages and verify 100% byte-exact restoration!
    const auto first_restored = do_page_fault(smm, base, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
    KASSERT(first_restored, "deep-mm: swap-in page 0 failed");
    const auto second_restored =
        do_page_fault(smm, base + mm::MINIOS_MM_PAGE_SIZE_BYTES, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
    KASSERT(second_restored, "deep-mm: swap-in page 1 failed");
    KASSERT(smm->swap_ins == 2, "deep-mm: expected swap_ins == 2");

    paddr_t rpa0 = 0, rpa1 = 0;
    const auto first_present = sv39::translate(smm->page_table, base, rpa0);
    KASSERT(first_present, "deep-mm: post-swap-in translate 0 failed");
    const auto second_present = sv39::translate(smm->page_table, base + mm::MINIOS_MM_PAGE_SIZE_BYTES, rpa1);
    KASSERT(second_present, "deep-mm: post-swap-in translate 1 failed");

    const auto* rp0 = arch::direct_ptr<const u8>(rpa0);
    KASSERT(rp0[0] == 0xAA, "zswap first byte");
    for (usize i = 1; i < MINIOS_MM_PAGE_SIZE_BYTES - 1; ++i) {
        KASSERT(rp0[i] == 0x5A, "zswap repeated byte");
    }
    KASSERT(rp0[mm::MINIOS_MM_PAGE_SIZE_BYTES - 1] == 0x55, "deep-mm: zswap RLE swap-in data mismatch!");
    const auto* rp1 = arch::direct_ptr<const u8>(rpa1);
    for (usize i = 0; i < mm::MINIOS_MM_PAGE_SIZE_BYTES; ++i) {
        u8 expect = static_cast<u8>((i * 131U + 17U) ^ (i >> 3));
        KASSERT(rp1[i] == expect, "deep-mm: raw swap-in data mismatch!");
    }

    VmScanStats vs_after = vmscan::stats();
    mm_destroy(smm);
    lib::kprintf(
        "[deep-mm] B1 rmap + Active/Inactive LRU + zswap/Swap-Out/In: "
        "PASS (out=+%lu, in=+%lu, zswap=4096B->%luB)\n",
        vs_after.swap_outs - vs_before.swap_outs, vs_after.swap_ins - vs_before.swap_ins, vs_mid.zswap_stored_bytes);
}

__attribute__((noinline)) void check_cgroup_swap_high_throttle(mm::MmStruct& space) {
    constexpr u64 MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_BELOW_LIMIT = 0;
    constexpr u64 MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_SMALL = 2;
    constexpr u64 MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_BATCH = 177;
    constexpr u64 MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_OVERAGE = 100;
    constexpr u64 MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_CLAMP = 200;
    constexpr u64 MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_ARMED = 177;
    constexpr u64 MINIOS_TESTS_RECLAIM_SWAP_HIGH_USAGE_PAGES = 7;
    constexpr u64 MINIOS_TESTS_RECLAIM_SWAP_HIGH_LIMIT_PAGES = 6;
    constexpr u64 MINIOS_TESTS_RECLAIM_SWAP_HIGH_BATCH_PAGES = 64;
    constexpr u64 MINIOS_TESTS_RECLAIM_SWAP_HIGH_CLAMP_CHARGED = 128;
    KASSERT(proc::container::swap_high_delay_ticks(6, 6, 1) == MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_BELOW_LIMIT,
            "swap: equal high produced throttle delay");
    KASSERT(proc::container::swap_high_delay_ticks(7, 6, 1) == MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_SMALL,
            "swap: small overage delay mismatch");
    KASSERT(proc::container::swap_high_delay_ticks(7, 6, MINIOS_TESTS_RECLAIM_SWAP_HIGH_BATCH_PAGES) ==
                MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_BATCH,
            "swap: batch overage delay mismatch");
    KASSERT(proc::container::swap_high_delay_ticks(2, 1, 1) == MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_OVERAGE,
            "swap: overage delay mismatch");
    KASSERT(proc::container::swap_high_delay_ticks(2, 1, MINIOS_TESTS_RECLAIM_SWAP_HIGH_CLAMP_CHARGED) ==
                MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_CLAMP,
            "swap: throttle delay not clamped");
    auto* const task = new sched::Task();
    auto* const process = new sched::Process();
    KASSERT(task && process, "swap: throttle fixture");
    task->process = process;
    auto* const high_group = new proc::Cgroup();
    KASSERT(high_group, "swap: throttle group fixture");
    high_group->memory_swap_high_set = true;
    high_group->memory_swap_high_pages = MINIOS_TESTS_RECLAIM_SWAP_HIGH_LIMIT_PAGES;
    high_group->memory_swap_current_pages = MINIOS_TESTS_RECLAIM_SWAP_HIGH_USAGE_PAGES;
    task->cgroup = high_group;
    task->allocation_group = high_group;
    task->swap_high_over_pages = 1;
    KASSERT(proc::container::take_swap_high_delay_ticks(*task) == MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_SMALL,
            "swap: pending overage delay mismatch");
    KASSERT(task->swap_high_over_pages == 0, "swap: pending overage not consumed");
    auto* const current_task = sched::current();
    auto* const saved_process = current_task->process;
    auto* const saved_cgroup = current_task->cgroup;
    auto* const saved_allocation_group = current_task->allocation_group;
    auto* const saved_mm = current_task->mm;
    high_group->memory_swap_high_pages = MINIOS_TESTS_RECLAIM_SWAP_HIGH_LIMIT_PAGES;
    high_group->memory_swap_current_pages = 0;
    high_group->memory_swap_peak_pages = 0;
    high_group->memory_swap_peak_local_pages = 0;
    high_group->memory_swap_high_events = 0;
    high_group->memory_swap_max_set = false;
    {
        arch::IrqGuard guard;
        current_task->process = process;
        current_task->cgroup = high_group;
        current_task->allocation_group = high_group;
        current_task->mm = &space;
        current_task->swap_high_over_pages = 0;
        const auto charged = high_group->try_charge_swap(MINIOS_TESTS_RECLAIM_SWAP_HIGH_USAGE_PAGES);
        KASSERT(charged, "swap: high throttle charge failed");
        KASSERT(current_task->swap_high_over_pages == MINIOS_TESTS_RECLAIM_SWAP_HIGH_BATCH_PAGES,
                "swap: high throttle pending batch not armed");
        KASSERT(proc::container::take_swap_high_delay_ticks(*current_task) ==
                    MINIOS_TESTS_RECLAIM_SWAP_HIGH_DELAY_ARMED,
                "swap: armed overage delay mismatch");
        current_task->process = saved_process;
        current_task->cgroup = saved_cgroup;
        current_task->allocation_group = saved_allocation_group;
        current_task->mm = saved_mm;
        current_task->swap_high_over_pages = 0;
    }
    delete process;
    delete task;
    delete high_group;
}

__attribute__((noinline)) void check_cgroup_memory_high_throttle(mm::MmStruct& space) {
    constexpr u64 MINIOS_TESTS_RECLAIM_MEMORY_HIGH_DELAY_SMALL = 177;
    constexpr u64 MINIOS_TESTS_RECLAIM_MEMORY_HIGH_DELAY_CLAMP = 200;
    constexpr u64 MINIOS_TESTS_RECLAIM_MEMORY_HIGH_LIMIT_PAGES = 6;
    constexpr u64 MINIOS_TESTS_RECLAIM_MEMORY_HIGH_USAGE_PAGES = 7;
    constexpr u64 MINIOS_TESTS_RECLAIM_MEMORY_HIGH_BATCH_PAGES = 64;
    KASSERT(proc::container::memory_high_delay_ticks(6, 6, 1) == 0, "memory high equal limit produced delay");
    KASSERT(proc::container::memory_high_delay_ticks(7, 6, MINIOS_TESTS_RECLAIM_MEMORY_HIGH_BATCH_PAGES) ==
                MINIOS_TESTS_RECLAIM_MEMORY_HIGH_DELAY_SMALL,
            "memory high batch delay mismatch");
    KASSERT(proc::container::memory_high_delay_ticks(2, 1, 128) == MINIOS_TESTS_RECLAIM_MEMORY_HIGH_DELAY_CLAMP,
            "memory high delay not clamped");
    auto* const task = new sched::Task();
    auto* const process = new sched::Process();
    auto* const group = new proc::Cgroup();
    KASSERT(task, "memory high task fixture");
    KASSERT(process, "memory high process fixture");
    KASSERT(group, "memory high group fixture");
    task->process = process;
    task->cgroup = group;
    task->allocation_group = group;
    task->memory_high_over_pages = MINIOS_TESTS_RECLAIM_MEMORY_HIGH_BATCH_PAGES;
    group->memory_high_set = true;
    group->memory_high_pages = MINIOS_TESTS_RECLAIM_MEMORY_HIGH_LIMIT_PAGES;
    group->memory_current_pages = MINIOS_TESTS_RECLAIM_MEMORY_HIGH_USAGE_PAGES;
    KASSERT(proc::container::take_memory_high_delay_ticks(*task) == MINIOS_TESTS_RECLAIM_MEMORY_HIGH_DELAY_SMALL,
            "memory high pending delay mismatch");
    KASSERT(task->memory_high_over_pages == 0, "memory high pending overage not consumed");
    auto* const current_task = sched::current();
    auto* const saved_process = current_task->process;
    auto* const saved_cgroup = current_task->cgroup;
    auto* const saved_allocation_group = current_task->allocation_group;
    auto* const saved_mm = current_task->mm;
    group->memory_current_pages = MINIOS_TESTS_RECLAIM_MEMORY_HIGH_LIMIT_PAGES;
    group->memory_high_events = 0;
    group->memory_high_events_local = 0;
    auto* const leaf = new proc::Cgroup();
    KASSERT(leaf, "memory high leaf fixture");
    leaf->memory_parent = group;
    {
        arch::IrqGuard guard;
        current_task->process = process;
        current_task->cgroup = leaf;
        current_task->allocation_group = leaf;
        current_task->mm = &space;
        current_task->memory_high_over_pages = 0;
        KASSERT(leaf->try_charge_memory(1), "memory high throttle charge failed");
        KASSERT(!leaf->memory_high_events, "ancestor high event leaked to leaf");
        KASSERT(group->memory_high_events == 1, "memory high throttle event missing");
        KASSERT(group->memory_high_events_local == 1, "memory high local throttle event missing");
        KASSERT(current_task->memory_high_over_pages == MINIOS_TESTS_RECLAIM_MEMORY_HIGH_BATCH_PAGES,
                "memory high throttle pending batch not armed");
        KASSERT(proc::container::take_memory_high_delay_ticks(*current_task) ==
                    MINIOS_TESTS_RECLAIM_MEMORY_HIGH_DELAY_SMALL,
                "memory high armed overage delay mismatch");
        current_task->process = saved_process;
        current_task->cgroup = saved_cgroup;
        current_task->allocation_group = saved_allocation_group;
        current_task->mm = saved_mm;
        current_task->memory_high_over_pages = 0;
    }
    leaf->uncharge_memory(1);
    delete leaf;
    delete group;
    delete process;
    delete task;
}

__attribute__((noinline)) void check_anon_lru_accounting() {
    constexpr char MINIOS_TESTS_RECLAIM_LRU_PARENT[] = "anon-lru";
    constexpr char MINIOS_TESTS_RECLAIM_LRU_LEAF[] = "aliases";
    constexpr usize MINIOS_TESTS_RECLAIM_LRU_ALIASES = 2;
    using Group = lib::ScopedOwner<proc::Cgroup, proc::container::destroy_cgroup>;
    Group parent(proc::container::create_cgroup(MINIOS_TESTS_RECLAIM_LRU_PARENT, 0, 0));
    KASSERT(parent, "anonymous LRU parent");
    Group leaf(proc::container::cgroup_create_child(parent.get(), MINIOS_TESTS_RECLAIM_LRU_LEAF));
    lib::ScopedOwner<MmStruct, mm_destroy> space(mm_create());
    KASSERT(leaf && space, "anonymous LRU fixture");
    const auto base =
        mm_mmap_anon(space.get(), 0, MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(base && do_page_fault(space.get(), base, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE),
            "anonymous LRU fault");
    const auto age = [] {
        vmscan::shrink_active_list();
        vmscan::shrink_active_list();
    };
    const auto check = [&](u64 pages) {
        KASSERT(leaf->inactive_anon_pages == pages, "inactive anonymous leaf charge");
        KASSERT(parent->inactive_anon_pages == pages, "inactive anonymous ancestor charge");
    };
    age();
    KASSERT(space->inactive_anon_pages == 1, "unbound inactive mapping");
    leaf->memory_max_pages = 0;
    KASSERT(!bind_memory_group(space.get(), leaf.get()), "inactive bind ignored memory limit");
    check(0);
    leaf->memory_max_pages = UINT64_MAX;
    KASSERT(bind_memory_group(space.get(), leaf.get()), "bind inactive mapping");
    check(1);
    i32 level = 0;
    auto* const pte = sv39::lookup_pte_raw(space->page_table, base, &level);
    KASSERT(pte && !level, "missing inactive mapping");
    *pte |= sv39::MINIOS_MM_PTE_ACCESSED_MASK;
    KASSERT(!vmscan::shrink_inactive_list(1), "referenced page was swapped out");
    check(0);
    age();
    check(1);
    lib::ScopedOwner<MmStruct, mm_destroy> child(mm_clone_cow(space.get()));
    KASSERT(child, "clone inactive page");
    check(MINIOS_TESTS_RECLAIM_LRU_ALIASES);
    KASSERT(do_page_fault(child.get(), base, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE), "inactive COW fault");
    check(1);
    KASSERT(mm_munmap(space.get(), base, MINIOS_MM_PAGE_SIZE_BYTES), "unmap inactive page");
    check(0);
    age();
    check(1);
    child.reset();
    check(0);
    space.reset();
    KASSERT(proc::container::cgroup_remove_child(parent.get(), MINIOS_TESTS_RECLAIM_LRU_LEAF), "remove LRU leaf");
}

void check_cgroup_swap_limit() {
    constexpr char MINIOS_TESTS_RECLAIM_SWAP_GROUP_NAME[] = "swap-limit";
    constexpr u8 MINIOS_TESTS_RECLAIM_SWAP_PATTERN = 0xA5;
    const auto groups_before = proc::container::group_count();
    auto* const group = proc::container::create_cgroup(MINIOS_TESTS_RECLAIM_SWAP_GROUP_NAME, 0, 0);
    KASSERT(group != nullptr, "swap: cgroup fixture");
    MmStruct* space = mm_create();
    KASSERT(space != nullptr, "swap: mm fixture");
    const auto bound = mm::bind_memory_group(space, group);
    KASSERT(bound, "swap: bind memory group");
    space->cpu_mask.add(arch::current_cpu().cpu_index);
    const vaddr_t base = mm_mmap_anon(space, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES,
                                      mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(base != 0, "swap: mmap fixture");
    const auto faulted = do_page_fault(space, base, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(faulted, "swap: demand fault fixture");
    paddr_t resident = 0;
    KASSERT(sv39::translate(space->page_table, base, resident), "swap: fixture translation");
    memset(arch::direct_ptr<void>(resident), MINIOS_TESTS_RECLAIM_SWAP_PATTERN, mm::MINIOS_MM_PAGE_SIZE_BYTES);
    group->memory_swap_max_set = true;
    group->memory_swap_max_pages = 0;
    vmscan::shrink_active_list(64);
    vmscan::shrink_active_list(64);
    const auto rejected = vmscan::shrink_inactive_list(1);
    KASSERT(rejected == 0, "swap: max=0 still swapped page out");
    KASSERT(group->inactive_anon_pages == 1, "rejected swap lost inactive mapping");
    KASSERT(group->memory_swap_current_pages == 0, "swap: rejected page charged");
    KASSERT(group->memory_swap_max_events == 1, "swap: max event not counted");
    KASSERT(group->memory_swap_fail_events == 1, "swap: fail event not counted");
    KASSERT(group->vm_events.direct.scanned == 1 && !group->vm_events.direct.stolen,
            "swap rejection counted as a successful reclaim");
    paddr_t still_resident = 0;
    KASSERT(sv39::translate(space->page_table, base, still_resident), "swap: rejected page left mapping");
    group->memory_swap_max_pages = 1;
    group->zswap.max_bytes = 0;
    group->zswap.writeback = false;
    KASSERT(!vmscan::shrink_inactive_list(1), "swap: disabled stores reclaimed a page");
    KASSERT(!group->memory_swap_current_pages && !group->zswap.pages, "swap: rejected store retained reservation");
    KASSERT(sv39::translate(space->page_table, base, still_resident), "swap: rejected store lost resident mapping");
    group->zswap.max_bytes = UINT64_MAX;
    group->memory_swap_high_set = true;
    group->memory_swap_high_pages = 0;
    const auto swapped = vmscan::shrink_inactive_list(1);
    KASSERT(swapped == 1, "swap: allowed page not swapped out");
    KASSERT(!group->inactive_anon_pages, "swapped page still counted as inactive");
    KASSERT(group->memory_swap_current_pages == 1, "swap: page not charged to cgroup");
    KASSERT(group->zswap.pages == 1 && group->zswap.current_bytes, "swap: missing compressed charge");
    KASSERT(group->vm_events.direct.stolen == 1 && group->vm_events.swap_outs == 1, "direct reclaim event");
    KASSERT(!group->vm_events.proactive.scanned && !group->vm_events.background.scanned, "wrong reclaim source");
    KASSERT(group->memory_swap_peak_pages == 1, "swap: peak not recorded");
    KASSERT(group->memory_swap_peak_local_pages == 1, "swap: local peak not recorded");
    KASSERT(group->memory_swap_high_events == 1, "swap: high event not counted");
    i32 level = -1;
    u64* const pte = sv39::lookup_pte_raw(space->page_table, base, &level);
    KASSERT(pte != nullptr, "swap: missing PTE after swap-out");
    KASSERT(level == 0, "swap: unexpected PTE level");
    KASSERT(sv39::is_swap_pte(*pte), "swap: page not converted to swap PTE");
    const auto restored = do_page_fault(space, base, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
    KASSERT(restored, "swap: cgroup swap-in failed");
    KASSERT(!group->inactive_anon_pages, "restored page did not enter the active LRU");
    KASSERT(group->memory_swap_current_pages == 0, "swap: swap-in did not uncharge cgroup");
    KASSERT(!group->zswap.pages && !group->zswap.current_bytes, "swap: stale compressed charge after fault");
    constexpr u64 MINIOS_TESTS_SWAP_DEMAND_AND_RESTORE_FAULTS = 2;
    KASSERT(group->vm_events.faults == MINIOS_TESTS_SWAP_DEMAND_AND_RESTORE_FAULTS, "missing swap-in fault");
    KASSERT(group->vm_events.major_faults == 1 && group->vm_events.swap_ins == 1, "major fault accounting");
    KASSERT(group->memory_swap_peak_pages == 1, "swap: peak lost after swap-in");
    KASSERT(group->memory_swap_peak_local_pages == 1, "swap: local peak lost after swap-in");
    KASSERT(group->memory_swap_max_events == 1, "swap: max event changed on swap-in");
    check_cgroup_swap_high_throttle(*space);
    check_cgroup_memory_high_throttle(*space);
    const auto* const restored_ptr = reinterpret_cast<const u8*>(still_resident);
    (void)restored_ptr;
    paddr_t restored_pa = 0;
    KASSERT(sv39::translate(space->page_table, base, restored_pa), "swap: restored translation missing");
    const auto* const restored_bytes = arch::direct_ptr<const u8>(restored_pa);
    KASSERT(restored_bytes[0] == MINIOS_TESTS_RECLAIM_SWAP_PATTERN, "swap: cgroup swap-in data mismatch");
    mm_destroy(space);
    proc::container::destroy_cgroup(group);
    KASSERT(proc::container::group_count() == groups_before, "swap: cgroup fixture leaked");
    lib::kprintf("[reclaim] cgroup memory.swap limit: PASS\n");
}

__attribute__((noinline)) void check_swap_refaults(proc::Cgroup& group) {
    constexpr u64 MINIOS_TESTS_RECLAIM_SWAP_RELOADS = 2;
    const auto& events = group.vm_events.anon;
    lib::ScopedOwner<MmStruct, mm_destroy> space(mm_create());
    KASSERT(space && bind_memory_group(space.get(), &group), "refault address space");
    const auto base = mm_mmap_anon(space.get(), 0, MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK);
    const auto fault = [base](MmStruct* target) {
        return do_page_fault(target, base, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
    };
    KASSERT(base && fault(space.get()), "refault fixture page");
    KASSERT(vmscan::reclaim_cgroup_pages(&group, 1) == 1, "refault fixture eviction");
    lib::ScopedOwner<MmStruct, mm_destroy> child(mm_clone_cow(space.get()));
    KASSERT(child && child->swap_pages == 1, "clone refault slot");
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    vmscan::fail_next_rmap_allocation();
    KASSERT(!fault(child.get()) && !events.refaults, "failed swap-in consumed shadow");
#endif
    KASSERT(fault(child.get()), "first refault");
    KASSERT(events.refaults == 1 && events.activations == 1, "missing swap activation");
    KASSERT(!events.restores && group.memory_swap_current_pages == 1, "shared swap history");
    KASSERT(fault(space.get()), "second swap alias");
    KASSERT(events.refaults == 1 && !group.memory_swap_current_pages, "shared shadow counted twice");
    space.reset();
    KASSERT(vmscan::reclaim_cgroup_pages(&group, 1) == 1, "second refault eviction");
    KASSERT(fault(child.get()), "second refault");
    KASSERT(events.refaults == MINIOS_TESTS_RECLAIM_SWAP_RELOADS && events.restores == 1, "lost swap working set");
}

__attribute__((noinline)) void check_file_refaults(proc::Cgroup& group) {
    constexpr u64 MINIOS_TESTS_RECLAIM_SHADOW_COLLISION_INDEX = 2048;
    constexpr u64 MINIOS_TESTS_RECLAIM_RECENT_RELOADS = 2;
    constexpr u64 MINIOS_TESTS_RECLAIM_TOTAL_RELOADS = 3;
    fs::Inode inode{};
    inode.init_lists();
    fs::InodeOps ops{};
    ops.read_page = [](fs::Inode* file, u64, void*) { return file->size != 0; };
    inode.iops = &ops;
    inode.size = 1;
    const auto load = [&](u64 index) {
        proc::container::AllocationScope scope(&group);
        lib::ScopedOwner<fs::CachedPage, fs::page_cache::release_page> page(fs::page_cache::get_page(&inode, index));
        return static_cast<bool>(page);
    };
    const auto evict = [&] { return vmscan::reclaim_cgroup_pages(&group, 1, 0) == 1; };
    const auto& events = group.vm_events.file;
    KASSERT(load(0), "file refault fixture");
    KASSERT(evict(), "first file eviction");
    inode.size = 0;
    KASSERT(!load(0) && !events.refaults, "failed read consumed shadow");
    inode.size = 1;
    KASSERT(load(0), "file refault");
    KASSERT(load(0), "file cache hit");
    KASSERT(events.refaults == 1 && events.activations == 1, "file activation counted twice");
    KASSERT(!events.restores && group.memory_classes.active_file_bytes, "first file refault");
    KASSERT(evict(), "evict active file page");
    KASSERT(load(0), "restore active file page");
    KASSERT(events.restores == 1 && events.activations == MINIOS_TESTS_RECLAIM_RECENT_RELOADS, "file restore");
    KASSERT(evict(), "seed old file shadow");
    KASSERT(load(1), "load competing page");
    KASSERT(evict(), "age file shadow");
    KASSERT(load(0), "refault expired page");
    KASSERT(events.refaults == MINIOS_TESTS_RECLAIM_TOTAL_RELOADS && !group.memory_classes.active_file_bytes,
            "expired file shadow activated");
    fs::page_cache::discard_inode(&inode);
    KASSERT(load(1) && events.refaults == MINIOS_TESTS_RECLAIM_TOTAL_RELOADS, "discard retained shadow");
    KASSERT(evict(), "seed replacement node");
    KASSERT(load(MINIOS_TESTS_RECLAIM_SHADOW_COLLISION_INDEX + 1), "shadow collision fixture");
    const auto before = group.vm_events.shadow_reclaims;
    KASSERT(evict() && group.vm_events.shadow_reclaims == before + 1, "shadow node replacement");
    KASSERT(load(1) && events.refaults == MINIOS_TESTS_RECLAIM_TOTAL_RELOADS, "unrelated shadow matched");
    KASSERT(evict(), "seed cross-group refault");
    auto& parent = *group.memory_parent;
    const auto before_parent = parent.vm_events.file;
    {
        proc::container::AllocationScope scope(&parent);
        lib::ScopedOwner<fs::CachedPage, fs::page_cache::release_page> page(fs::page_cache::get_page(&inode, 1));
        KASSERT(page, "cross-group refault");
    }
    KASSERT(parent.vm_events.file.refaults == before_parent.refaults + 1, "wrong refault owner");
    KASSERT(parent.vm_events.file.activations == before_parent.activations, "cross-group age comparison");
    KASSERT(events.refaults == MINIOS_TESTS_RECLAIM_TOTAL_RELOADS, "refault charged to eviction owner");
    fs::page_cache::discard_inode(&inode);
}

__attribute__((noinline)) void check_working_set() {
    constexpr char MINIOS_TESTS_RECLAIM_WORKING_PARENT[] = "refault";
    constexpr char MINIOS_TESTS_RECLAIM_WORKING_CHILD[] = "leaf";
    using Group = lib::ScopedOwner<proc::Cgroup, proc::container::destroy_cgroup>;
    Group parent(proc::container::create_cgroup(MINIOS_TESTS_RECLAIM_WORKING_PARENT, 0, 0));
    KASSERT(parent, "working set parent");
    Group leaf(proc::container::cgroup_create_child(parent.get(), MINIOS_TESTS_RECLAIM_WORKING_CHILD));
    KASSERT(leaf, "working set leaf");
    check_swap_refaults(*leaf);
    check_file_refaults(*leaf);
    KASSERT(parent->vm_events.anon.restores == 1 && parent->vm_events.file.restores == 1, "ancestor restore events");
    KASSERT(parent->vm_events.shadow_reclaims == leaf->vm_events.shadow_reclaims, "ancestor shadow reclaims");
    KASSERT(proc::container::cgroup_remove_child(parent.get(), MINIOS_TESTS_RECLAIM_WORKING_CHILD),
            "remove refault group");
    leaf.reset();
    KASSERT(!proc::container::cgroup_descendants(*parent).dying, "file history pinned a removed cgroup");
}

__attribute__((noinline)) void check_cache_writeback_hit(proc::Cgroup& group) {
    fs::Inode inode{};
    inode.init_lists();
    fs::InodeOps ops{};
    ops.write_page = [](fs::Inode* file, u64 index, const void*) {
        auto* const hit = fs::page_cache::get_page(file, index);
        KASSERT(hit, "cache hit during writeback");
        fs::page_cache::release_page(hit);
        return true;
    };
    inode.iops = &ops;
    {
        proc::container::AllocationScope scope(&group);
        auto* const page = fs::page_cache::get_page(&inode, 0);
        KASSERT(page, "writeback hit fixture");
        fs::page_cache::mark_dirty(page);
        fs::page_cache::release_page(page);
    }
    proc::container::MemoryReclaim scan(&group);
    KASSERT(!fs::page_cache::reclaim_pages(scan, 1), "writeback discarded a newly active page");
    KASSERT(group.memory_classes.active_file_bytes == MINIOS_MM_PAGE_SIZE_BYTES, "lost activation during writeback");
    KASSERT(fs::page_cache::invalidate_inode(&inode), "invalidate after writeback hit");
    KASSERT(!group.memory_classes.active_file_bytes, "invalidation retained active charge");
}

__attribute__((noinline)) void check_cache_lru_accounting() {
    constexpr char MINIOS_TESTS_RECLAIM_FILE_LRU_NAME[] = "cache-lru";
    constexpr auto MINIOS_TESTS_RECLAIM_FILE_PAIR_BYTES = MINIOS_MM_PAGE_SIZE_BYTES + MINIOS_MM_PAGE_SIZE_BYTES;
    lib::ScopedOwner<proc::Cgroup, proc::container::destroy_cgroup> group(
        proc::container::create_cgroup(MINIOS_TESTS_RECLAIM_FILE_LRU_NAME, 0, 0));
    KASSERT(group, "file LRU group");
    fs::Inode inode{};
    inode.init_lists();
    inode.shm_segment = true;
    const auto touch = [&](u64 index) {
        proc::container::AllocationScope scope(group.get());
        auto* const page = fs::page_cache::get_page(&inode, index);
        KASSERT(page, "file LRU page");
        fs::page_cache::release_page(page);
    };
    const auto& classes = group->memory_classes;
    touch(0);
    KASSERT(classes.inactive_file_bytes() == MINIOS_MM_PAGE_SIZE_BYTES, "new file page is not inactive");
    touch(0);
    touch(0);
    touch(1);
    KASSERT(classes.active_file_bytes == MINIOS_MM_PAGE_SIZE_BYTES, "duplicate file activation");
    KASSERT(classes.inactive_file_bytes() == MINIOS_MM_PAGE_SIZE_BYTES, "cold file charge");
    KASSERT(vmscan::reclaim_cgroup_pages(group.get(), 1, 0) == 1, "file LRU made no progress");
    KASSERT(fs::page_cache::cached_offset_mask(inode) == 1, "active file lost its second chance");
    KASSERT(!classes.active_file_bytes && !classes.unevictable_bytes, "file aging charge");
    touch(0);
    fs::page_cache::set_shm_locked(inode, true);
    fs::page_cache::set_shm_locked(inode, true);
    touch(0);
    touch(1);
    KASSERT(classes.unevictable_bytes == MINIOS_TESTS_RECLAIM_FILE_PAIR_BYTES, "sparse lock charge");
    KASSERT(group->vm_events.file.refaults == 1 && !group->vm_events.file.activations, "locked refault activated");
    KASSERT(!classes.active_file_bytes && !classes.inactive_file_bytes(), "locked page also on reclaim LRU");
    KASSERT(!vmscan::reclaim_cgroup_pages(group.get(), 1, 0), "locked page reclaimed");
    fs::page_cache::set_shm_locked(inode, false);
    KASSERT(!classes.unevictable_bytes && classes.inactive_file_bytes() == MINIOS_TESTS_RECLAIM_FILE_PAIR_BYTES,
            "unlock did not return both pages to inactive");
    touch(0);
    touch(1);
    KASSERT(vmscan::reclaim_cgroup_pages(group.get(), 1, 0) == 1, "all-active cache blocked reclaim");
    touch(1);
    fs::page_cache::discard_inode(&inode);
    KASSERT(!classes.active_file_bytes && !classes.shmem_cache_bytes, "discard retained active cache");
    check_cache_writeback_hit(*group);
}

__attribute__((noinline)) void check_reclaim_swappiness() {
    constexpr char MINIOS_TESTS_RECLAIM_PREFERENCE_GROUP[] = "reclaim-balance";
    constexpr usize MINIOS_TESTS_RECLAIM_PREFERENCE_PAGES = 2;
    constexpr u32 MINIOS_TESTS_RECLAIM_PREFERENCE_EQUAL = 100;
    lib::ScopedOwner<proc::Cgroup, proc::container::destroy_cgroup> group(
        proc::container::create_cgroup(MINIOS_TESTS_RECLAIM_PREFERENCE_GROUP, 0, 0));
    lib::ScopedOwner<MmStruct, mm_destroy> space(mm_create());
    KASSERT(group && space, "reclaim balance fixture");
    KASSERT(bind_memory_group(space.get(), group.get()), "bind reclaim balance group");
    const auto base = mm_mmap_anon(space.get(), 0, MINIOS_TESTS_RECLAIM_PREFERENCE_PAGES * MINIOS_MM_PAGE_SIZE_BYTES,
                                   MINIOS_MM_VMA_READ_MASK);
    KASSERT(base, "map reclaim balance pages");
    fs::Inode inode{};
    inode.init_lists();
    for (usize index = 0; index < MINIOS_TESTS_RECLAIM_PREFERENCE_PAGES; ++index) {
        const auto address = base + index * MINIOS_MM_PAGE_SIZE_BYTES;
        KASSERT(do_page_fault(space.get(), address, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE), "balance fault");
        proc::container::AllocationScope scope(group.get());
        auto* const page = fs::page_cache::get_page(&inode, index);
        KASSERT(page, "balance cache page");
        fs::page_cache::release_page(page);
    }
    const auto mixed = vmscan::reclaim_cgroup_pages(group.get(), MINIOS_TESTS_RECLAIM_PREFERENCE_PAGES,
                                                    MINIOS_TESTS_RECLAIM_PREFERENCE_EQUAL);
    KASSERT(mixed == MINIOS_TESTS_RECLAIM_PREFERENCE_PAGES && space->swap_pages == 1, "balanced reclaim mix");
    KASSERT(group->memory_classes.cache_bytes == MINIOS_MM_PAGE_SIZE_BYTES, "balanced reclaim file share");
    const auto& proactive = group->vm_events.proactive;
    KASSERT(proactive.stolen == mixed && proactive.scanned >= mixed, "mixed proactive counters");
    KASSERT(!group->vm_events.direct.scanned && !group->vm_events.background.scanned, "proactive counters leaked");
    const auto anon_only = vmscan::MINIOS_MM_RECLAIM_SWAPPINESS_ANON_ONLY;
    KASSERT(vmscan::reclaim_cgroup_pages(group.get(), 1, anon_only) == 1, "anonymous-only reclaim");
    KASSERT(!vmscan::reclaim_cgroup_pages(group.get(), 1, anon_only), "anon-only reclaim used file cache");
    KASSERT(!space->rss_pages && !inode.cached_pages.empty(), "anonymous-only reclaim evicted a file");
    KASSERT(vmscan::reclaim_cgroup_pages(group.get(), 1, vmscan::MINIOS_MM_RECLAIM_SWAPPINESS_MAX) == 1,
            "numeric maximum must permit fallback to files");
    KASSERT(inode.cached_pages.empty(), "file fallback retained page");
    KASSERT(do_page_fault(space.get(), base, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE), "restore balance page");
    KASSERT(!vmscan::reclaim_cgroup_pages(group.get(), 1, 0), "zero swappiness swapped an anonymous page");
    KASSERT(space->rss_pages == 1 && space->swap_pages == 1, "file-only reclaim changed anonymous mappings");
    KASSERT(vmscan::reclaim_cgroup_pages(group.get(), 1) == 1, "swappiness persisted beyond request");
}

__attribute__((noinline)) void check_mixed_reclaim(proc::Cgroup& parent, MmStruct& space) {
    constexpr char MINIOS_TESTS_RECLAIM_CACHE_SIBLING_NAME[] = "cache";
    auto* const cache = proc::container::cgroup_create_child(&parent, MINIOS_TESTS_RECLAIM_CACHE_SIBLING_NAME);
    KASSERT(cache, "protect: cache group");
    fs::Inode inode{};
    inode.init_lists();
    {
        proc::container::AllocationScope scope(cache);
        auto* const page = fs::page_cache::get_page(&inode, 0);
        KASSERT(page, "protect: private cache fixture");
        fs::page_cache::release_page(page);
    }
    cache->memory_low_pages = cache->memory_current_pages;
    KASSERT(cache->memory_low_pages, "protect: cache page has no owner");
    cache->memory_min_pages = cache->memory_low_pages;
    KASSERT(!vmscan::reclaim_cgroup_pages(&parent, 1, 0), "file preference bypassed hard protection");
    cache->memory_min_pages = 0;
    KASSERT(vmscan::reclaim_cgroup_pages(&parent, 1) == 1, "protect: unprotected page unavailable");
    KASSERT(space.swap_pages == 1 && !inode.cached_pages.empty(), "protect: low cache evicted before unprotected RSS");
    KASSERT(space.peak_rss_pages.load() > space.rss_pages, "swap must preserve the RSS high water mark");
    KASSERT(cache->memory_low_events == 0, "protect: premature low event");
    cache->memory_min_pages = cache->memory_low_pages;
    KASSERT(!vmscan::reclaim_cgroup_pages(&parent, 1), "protect: minimum cache evicted");
    cache->memory_min_pages = 0;
    auto* const pinned = fs::page_cache::get_page(&inode, 0);
    KASSERT(pinned, "protect: pin cache page");
    KASSERT(!vmscan::reclaim_cgroup_pages(&parent, 1), "protect: pinned page evicted");
    fs::page_cache::release_page(pinned);
    KASSERT(cache->memory_low_events == 0, "protect: failed eviction counted");
    const auto before = parent.vm_events.proactive.stolen;
    KASSERT(vmscan::reclaim_cgroup_pages(&parent, 1) == 1, "protect: cache fallback failed");
    KASSERT(cache->vm_events.proactive.stolen == 1 && parent.vm_events.proactive.stolen == before + 1,
            "proactive cache eviction not charged to ancestors");
    KASSERT(inode.cached_pages.empty() && cache->memory_low_events_local == 1, "protect: cache low event missing");
    KASSERT(proc::container::cgroup_remove_child(&parent, MINIOS_TESTS_RECLAIM_CACHE_SIBLING_NAME),
            "protect: cache group removal");
    proc::container::destroy_cgroup(cache);
}

__attribute__((noinline)) void check_cgroup_reclaim_protection() {
    constexpr char MINIOS_TESTS_RECLAIM_PROTECTION_PARENT[] = "protect-reclaim";
    constexpr char MINIOS_TESTS_RECLAIM_PROTECTION_LEAF[] = "leaf";
    constexpr u8 MINIOS_TESTS_RECLAIM_PROTECTION_PATTERN = 0x5C;
    const auto groups_before = proc::container::group_count();
    auto* const parent = proc::container::create_cgroup(MINIOS_TESTS_RECLAIM_PROTECTION_PARENT, 0, 0);
    KASSERT(parent != nullptr, "protect: parent fixture");
    auto* const group = proc::container::cgroup_create_child(parent, MINIOS_TESTS_RECLAIM_PROTECTION_LEAF);
    KASSERT(group != nullptr, "protect: leaf fixture");
    auto* const space = mm_create();
    KASSERT(space != nullptr, "protect: mm fixture");
    const auto bound = mm::bind_memory_group(space, group);
    KASSERT(bound, "protect: bind memory group");
    space->cpu_mask.add(arch::current_cpu().cpu_index);
    const auto base =
        mm_mmap_anon(space, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(base != 0, "protect: mmap fixture");
    KASSERT(do_page_fault(space, base, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE), "protect: demand fault fixture");
    paddr_t resident = 0;
    KASSERT(sv39::translate(space->page_table, base, resident), "protect: translation fixture");
    memset(arch::direct_ptr<void>(resident), MINIOS_TESTS_RECLAIM_PROTECTION_PATTERN, mm::MINIOS_MM_PAGE_SIZE_BYTES);
    group->memory_min_pages = 1;
    KASSERT(vmscan::reclaim_cgroup_pages(parent, 1) == 0, "protect: memory.min page reclaimed");
    paddr_t still_resident = 0;
    KASSERT(sv39::translate(space->page_table, base, still_resident), "protect: memory.min page lost mapping");
    KASSERT(arch::direct_ptr<const u8>(still_resident)[0] == MINIOS_TESTS_RECLAIM_PROTECTION_PATTERN,
            "protect: memory.min page contents changed");
    group->memory_min_pages = 0;
    group->memory_low_pages = 1;
    KASSERT(group->memory_low_events == 0, "protect: minimum triggered low event");
    KASSERT(vmscan::reclaim_cgroup_pages(parent, 1) == 1, "protect: memory.low fallback did not reclaim");
    KASSERT(group->memory_low_events == 1 && group->memory_low_events_local == 1,
            "protect: memory.low local event not counted");
    KASSERT(parent->memory_low_events == 1 && parent->memory_low_events_local == 0,
            "protect: memory.low event not propagated");
    KASSERT(do_page_fault(space, base, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE),
            "protect: memory.low swap-in failed");
    paddr_t restored = 0;
    KASSERT(sv39::translate(space->page_table, base, restored), "protect: restored translation missing");
    KASSERT(arch::direct_ptr<const u8>(restored)[0] == MINIOS_TESTS_RECLAIM_PROTECTION_PATTERN,
            "protect: memory.low swap-in data mismatch");
    group->memory_low_pages = 0;
    group->memory_min_pages = 1;
    const auto low_before = group->memory_low_events;
    KASSERT(vmscan::reclaim_cgroup_pages(group, 1) == 1, "protect: explicit target reclaim not bypassing own min");
    KASSERT(group->memory_low_events == low_before, "protect: explicit target reclaim changed low events");
    KASSERT(do_page_fault(space, base, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE),
            "protect: explicit target swap-in failed");
    group->memory_min_pages = 0;
    check_mixed_reclaim(*parent, *space);
    mm_destroy(space);
    KASSERT(proc::container::cgroup_remove_child(parent, MINIOS_TESTS_RECLAIM_PROTECTION_LEAF),
            "protect: leaf removal failed");
    proc::container::destroy_cgroup(group);
    proc::container::destroy_cgroup(parent);
    KASSERT(proc::container::group_count() == groups_before, "protect: cgroup fixture leaked");
    lib::kprintf("[reclaim] cgroup memory.low/min protection: PASS\n");
}

void check_limit_fault_reclaim() {
    constexpr char MINIOS_TESTS_RECLAIM_LIMIT_PARENT[] = "fault-limit";
    constexpr char MINIOS_TESTS_RECLAIM_LIMIT_CHILD[] = "worker";
    constexpr auto MINIOS_TESTS_RECLAIM_LIMIT_CAUSE = arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE;
    constexpr u8 MINIOS_TESTS_RECLAIM_LIMIT_MARKER = 0x59;
    constexpr usize MINIOS_TESTS_RECLAIM_LIMIT_PAIR = MINIOS_MM_PAGE_SIZE_BYTES + MINIOS_MM_PAGE_SIZE_BYTES;
    using Group = lib::ScopedOwner<proc::Cgroup, proc::container::destroy_cgroup>;
    Group parent(proc::container::create_cgroup(MINIOS_TESTS_RECLAIM_LIMIT_PARENT, 1, 0));
    KASSERT(parent, "limit: parent");
    Group leaf(proc::container::cgroup_create_child(parent.get(), MINIOS_TESTS_RECLAIM_LIMIT_CHILD));
    lib::ScopedOwner<MmStruct, mm_put> space(mm_create());
    KASSERT(leaf && space, "limit: fixtures");
    KASSERT(bind_memory_group(space.get(), leaf.get()), "limit: initial binding");
    const auto first = mm_mmap_anon(space.get(), 0, MINIOS_TESTS_RECLAIM_LIMIT_PAIR,
                                    MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(first && do_page_fault(space.get(), first, MINIOS_TESTS_RECLAIM_LIMIT_CAUSE), "limit: first mapping");
    paddr_t page = 0;
    KASSERT(sv39::translate(space->page_table, first, page), "limit: first translation");
    *arch::direct_ptr<u8>(page) = MINIOS_TESTS_RECLAIM_LIMIT_MARKER;
    const auto second = first + MINIOS_MM_PAGE_SIZE_BYTES;
    u32 signal = 0;
    proc::Cgroup* refused = nullptr;
    leaf->memory_min_pages = 1;
    KASSERT(!vmscan::resolve_user_fault(*space, second, MINIOS_TESTS_RECLAIM_LIMIT_CAUSE, signal, refused),
            "limit: reclaimed a protected page");
    KASSERT(refused == parent.get() && !space->swap_pages, "limit: wrong refusal");
    leaf->memory_min_pages = 0;
    leaf->memory_low_pages = 1;
    KASSERT(vmscan::resolve_user_fault(*space, second, MINIOS_TESTS_RECLAIM_LIMIT_CAUSE, signal, refused),
            "limit: fault did not retry after reclaim");
    KASSERT(!refused && space->swap_pages == 1, "limit: stale refusal or missing swap");
    KASSERT(leaf->memory_low_events_local == 1 && parent->memory_current_pages == 1, "limit: low fallback");
    KASSERT(leaf->vm_events.direct.stolen == 1 && !leaf->vm_events.proactive.stolen, "limit: wrong reclaim source");
    KASSERT(!parent->memory_oom_events && !leaf->memory_oom_kills, "limit: retry reported an OOM");
    parent->memory_max_pages = UINT64_MAX;
    KASSERT(do_page_fault(space.get(), first, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE), "limit: swap restore");
    KASSERT(sv39::translate(space->page_table, first, page), "limit: missing restored page");
    KASSERT(*arch::direct_ptr<const u8>(page) == MINIOS_TESTS_RECLAIM_LIMIT_MARKER, "limit: swap data changed");
    space.reset();
    KASSERT(proc::container::cgroup_remove_child(parent.get(), MINIOS_TESTS_RECLAIM_LIMIT_CHILD),
            "limit: leaf cleanup");
}

__attribute__((noinline)) void check_flusher_reclaim() {
    constexpr char MINIOS_TESTS_RECLAIM_FLUSHER_GROUP[] = "flusher";
    constexpr usize MINIOS_TESTS_RECLAIM_FLUSHER_CACHE_PAGES = 2;
    const auto before = proc::container::group_count();
    auto* const group = proc::container::create_cgroup(MINIOS_TESTS_RECLAIM_FLUSHER_GROUP, 0, 0);
    KASSERT(group, "flusher group");
    fs::Inode inode{};
    inode.init_lists();
    fs::InodeOps ops{};
    struct WriteProbe {
        proc::Cgroup* group;
        u32 writes = 0;
    };
    WriteProbe probe{group};
    inode.fs_priv = &probe;
    inode.iops = &ops;
    ops.write_page = [](fs::Inode* target, u64, const void*) {
        auto& current = *static_cast<WriteProbe*>(target->fs_priv);
        const auto& state = current.group->memory_classes;
        KASSERT(state.writeback_bytes == MINIOS_MM_PAGE_SIZE_BYTES && !state.dirty_bytes, "writeback state transition");
        ++current.writes;
        return current.writes > 1;
    };
    {
        proc::container::AllocationScope scope(group);
        auto* const dirty = fs::page_cache::get_page(&inode, 0);
        auto* const clean = fs::page_cache::get_page(&inode, 1);
        KASSERT(dirty && clean, "flusher cache pages");
        fs::page_cache::mark_dirty(dirty);
        fs::page_cache::mark_dirty(dirty);
        fs::page_cache::release_page(dirty);
        fs::page_cache::release_page(clean);
    }
    const auto& state = group->memory_classes;
    KASSERT(state.cache_bytes == MINIOS_TESTS_RECLAIM_FLUSHER_CACHE_PAGES * MINIOS_MM_PAGE_SIZE_BYTES, "cache charge");
    KASSERT(state.dirty_bytes == MINIOS_MM_PAGE_SIZE_BYTES, "duplicate dirty charge");
    auto& flusher = sched::current()->io_flusher;
    const auto previous = flusher;
    flusher = true;
    const auto reclaimed = vmscan::reclaim_cgroup_pages(group, MINIOS_TESTS_RECLAIM_FLUSHER_CACHE_PAGES);
    KASSERT(reclaimed == 1 && !probe.writes, "flusher must skip the dirty LRU tail and reclaim the clean page");
    KASSERT(state.cache_bytes == MINIOS_MM_PAGE_SIZE_BYTES, "clean eviction charge");
    KASSERT(!vmscan::reclaim_cgroup_pages(group, 1) && !probe.writes, "flusher started recursive writeback");
    KASSERT(!fs::page_cache::sync_inode(&inode), "injected cache writeback succeeded");
    KASSERT(!state.writeback_bytes && state.dirty_bytes == MINIOS_MM_PAGE_SIZE_BYTES, "failed writeback charge");
    KASSERT(fs::page_cache::sync_inode(&inode), "explicit flusher writeback");
    KASSERT(!state.writeback_bytes && !state.dirty_bytes, "clean cache retained dirty charge");
    KASSERT(vmscan::reclaim_cgroup_pages(group, 1) == 1, "flusher did not evict a clean page");
    flusher = previous;
    KASSERT(inode.cached_pages.empty(), "flusher left a cache entry");
    KASSERT(!state.cache_bytes, "flusher retained cache charge");
    proc::container::destroy_cgroup(group);
    KASSERT(proc::container::group_count() == before, "flusher leaked a charge");
}

void check_oom_selection() {
    sched::Task* self = sched::current();
    KASSERT(vmscan::oom_badness(self) == 0, "deep-mm: PID 1 / kernel task must be OOM-immune!");

    MmStruct* small_mm = mm_create();
    MmStruct* big_mm = mm_create();
    KASSERT(small_mm && big_mm, "create OOM scoring fixtures");
    small_mm->rss_pages = 8;
    big_mm->rss_pages = 256;

    lib::ScopedOwner<sched::Task> small(new sched::Task());
    lib::ScopedOwner<sched::Task> big(new sched::Task());
    KASSERT(small && big, "OOM scoring tasks");
    auto& small_t = *small;
    small_t.pid = 9001;
    small_t.mm = small_mm;
    small_t.state = sched::TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;

    auto& big_t = *big;
    big_t.pid = 9002;
    big_t.mm = big_mm;
    big_t.state = sched::TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;

    u64 s_small = vmscan::oom_badness(&small_t);
    u64 s_big = vmscan::oom_badness(&big_t);
    KASSERT(s_big > s_small, "larger RSS must rank higher");
    KASSERT(s_big == 256 && s_small == 8, "deep-mm: oom_badness ranking mismatch!");

    lib::ScopedOwner<sched::Process> policy(new sched::Process());
    KASSERT(policy, "OOM policy fixture");
    small_t.process = policy.get();
    policy->oom_score_adj.store(sched::MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT);
    const auto scale = buddy::stats().managed_pages / sched::MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT;
    const auto bonus = scale * sched::MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT;
    KASSERT(vmscan::oom_badness(&small_t) == s_small + bonus, "OOM adjustment ignored the available memory");
    policy->oom_score_adj.store(-sched::MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT);
    KASSERT(!vmscan::oom_badness(&small_t), "OOM selected a protected process");
    policy->oom_score_adj.store(0);
    {
        sync::IrqLockGuard busy(small_mm->lock);
        KASSERT(!vmscan::oom_badness(&small_t), "OOM sampled a busy address space");
    }
    small_t.vfork_parent = &big_t;
    KASSERT(!vmscan::oom_badness(&small_t), "OOM selected a vfork borrower");
    small_t.vfork_parent = nullptr;
    small_t.process = nullptr;
    mm_destroy(small_mm);
    mm_destroy(big_mm);
    lib::kprintf(
        "[deep-mm] B1 OOM Killer oom_badness scoring: PASS "
        "(init=0, small=%lu, big=%lu)\n",
        s_small, s_big);
}

void check_inherited_mappings(MmStruct* fmm, vaddr_t shared_va, paddr_t shared_pa, vaddr_t priv_va,
                              paddr_t priv_rw_pa) {
    // fork 后共享文件仍应可写且共用物理页，私有页恢复写权限也不能绕过 COW。
    const auto read_only = mm_mprotect(fmm, priv_va, MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK);
    KASSERT(read_only, "read-only private mapping");
    auto* const child = mm_clone_cow(fmm);
    KASSERT(child, "file mapping fork");
    KASSERT(child->peak_rss_pages.load() == child->rss_pages, "fork RSS peak");
    KASSERT(child->mappings.peak_virtual_pages == child->mappings.virtual_pages, "fork virtual peak");
    const auto shared = fmm->mappings.mapped.shmem_pages;
    KASSERT(child->mappings.mapped.shmem_pages == shared, "fork cached pages");
    KASSERT(child->group == fmm->group && child->group->mapped.shmem_pages == shared + shared,
            "fork lost file mapping charges");
    KASSERT(!child->mappings.data_pages, "read-only and shared mappings counted as writable private data");
    paddr_t child_pa = 0;
    u64 child_flags = 0;
    const auto inherited = sv39::translate(child->page_table, shared_va, child_pa, &child_flags);
    KASSERT(inherited, "shared mapping missing in child");
    KASSERT(child_pa == shared_pa && (child_flags & sv39::MINIOS_MM_PTE_WRITE_MASK), "shared file lost across fork");
    const auto writable =
        mm_mprotect(child, priv_va, MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(writable, "child private mapping: writable");
    KASSERT(child->mappings.data_pages == 1 && !fmm->mappings.data_pages, "mprotect changed parent accounting");
    const auto copied = do_page_fault(child, priv_va, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(copied, "child private mapping: copied");
    const auto mapped = sv39::translate(child->page_table, priv_va, child_pa);
    KASSERT(mapped, "child private mapping: mapped");
    KASSERT(child_pa != priv_rw_pa, "mprotect bypassed COW");
    mm_destroy(child);
    KASSERT(fmm->group->mapped.shmem_pages == shared, "child retained file mapping charges");
}

void check_file_split(MmStruct* fmm, fs::File* rf) {
    // 从文件第 4 页开始映射，切掉中间页。右段必须仍指向第 6 页。
    const auto file_base = mm_mmap_file(fmm, rf, 4 * MINIOS_MM_PAGE_SIZE_BYTES, 3 * MINIOS_MM_PAGE_SIZE_BYTES,
                                        MINIOS_MM_VMA_READ_MASK, true);
    KASSERT(file_base != 0, "map three file pages");
    const auto removed = mm_munmap(fmm, file_base + MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_PAGE_SIZE_BYTES);
    KASSERT(removed, "file partial munmap");
    const auto crossed_hole =
        mm_mprotect(fmm, file_base, 3 * MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(!crossed_hole, "mprotect crossed a hole");
    {
        sync::IrqLockGuard guard(fmm->lock);
        const auto* const left = mm_find_vma(fmm, file_base);
        const auto* const right = mm_find_vma(fmm, file_base + 2 * MINIOS_MM_PAGE_SIZE_BYTES);
        KASSERT(left && right, "missing split file mapping");
        KASSERT(left->vm_pgoff == 4 && right->vm_pgoff == 6, "file offsets after split");
        KASSERT(!(left->flags & MINIOS_MM_VMA_WRITE_MASK) && !(right->flags & MINIOS_MM_VMA_WRITE_MASK),
                "partial mprotect on failure");
    }
}

void check_file_mappings() {
    const char* fpath = "/tmp/deep_mm_mmap.txt";
    const char* msg = "DeepMM-ZeroCopy-PageCache-2026!";
    const auto length = strlen(msg);
    fs::File* wf = fs::open(fpath, fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                       fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
    KASSERT(wf != nullptr, "deep-mm: create /tmp/deep_mm_mmap.txt failed");
    const auto written = fs::write(wf, msg, length);
    KASSERT(written == static_cast<isize>(length), "deep-mm: write mmap test file failed");
    fs::close(wf);

    fs::File* rf = fs::open(fpath, fs::MINIOS_FS_OPEN_RDWR_MODE);
    KASSERT(rf != nullptr, "deep-mm: reopen mmap test file failed");

    MmStruct* fmm = mm_create();
    KASSERT(fmm != nullptr, "create file mapping fixture");
    constexpr char MINIOS_TESTS_MAPPED_GROUP_NAME[] = "mapped-rss";
    lib::ScopedOwner<proc::Cgroup, proc::container::destroy_cgroup> group(
        proc::container::create_cgroup(MINIOS_TESTS_MAPPED_GROUP_NAME, 0, 0));
    KASSERT(group && bind_memory_group(fmm, group.get()), "bind file accounting group");
    auto* const reader = fs::open(fpath, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    KASSERT(reader, "open read-only mapping fixture");
    const auto readonly = mm_mmap_file(fmm, reader, 0, MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK, true);
    KASSERT(readonly, "map read-only shared file");
    fs::close(reader);
    const auto upgraded =
        mm_mprotect(fmm, readonly, MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(!upgraded, "mprotect must respect shared file access mode");
    const auto dropped = mm_munmap(fmm, readonly, MINIOS_MM_PAGE_SIZE_BYTES);
    KASSERT(dropped, "release read-only shared mapping");
    const auto baseline = rf->inode->refcount.load();
    vaddr_t shared_va =
        mm_mmap_file(fmm, rf, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK,
                     /*shared=*/true);
    vaddr_t priv_va =
        mm_mmap_file(fmm, rf, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK,
                     /*shared=*/false);
    KASSERT(shared_va != 0 && priv_va != 0, "deep-mm: mm_mmap_file failed");

    KASSERT(rf->inode->refcount.load() == baseline + 2, "file mappings must retain inode");
    // Fault shared mapping & verify zero-copy read from Page Cache
    const auto shared_loaded = do_page_fault(fmm, shared_va, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
    KASSERT(shared_loaded, "deep-mm: shared file mmap fault failed");
    paddr_t shared_pa = 0;
    const auto shared_mapped = sv39::translate(fmm->page_table, shared_va, shared_pa);
    KASSERT(shared_mapped, "deep-mm: shared file translate failed");
    KASSERT(memcmp(arch::direct_ptr<const char>(shared_pa), msg, length) == 0,
            "deep-mm: shared file mmap content mismatch");

    // Mutate shared mapping in-place -> VFS read() sees it immediately!
    const auto stored = do_page_fault(fmm, shared_va, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(stored, "first shared store fault");
    arch::direct_ptr<char>(shared_pa)[0] = 'Z';
    char first_byte{};
    rf->offset = 0;
    const auto count = fs::read(rf, &first_byte, sizeof(first_byte));
    KASSERT(count == 1, "read shared byte");
    KASSERT(first_byte == 'Z', "deep-mm: MAP_SHARED mutation not coherent with Page Cache!");

    // Fault private mapping read (shares PA + MINIOS_MM_PTE_COW_MASK), then write (COW!)
    const auto private_loaded = do_page_fault(fmm, priv_va, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
    KASSERT(private_loaded, "deep-mm: private file read fault failed");
    paddr_t priv_ro_pa = 0;
    const auto private_mapped = sv39::translate(fmm->page_table, priv_va, priv_ro_pa);
    KASSERT(private_mapped, "deep-mm: private read translate failed");
    KASSERT(priv_ro_pa == shared_pa, "deep-mm: MAP_PRIVATE read should share Page Cache zero-copy!");
    constexpr u64 MINIOS_TESTS_RECLAIM_FILE_ALIAS_COUNT = 2;
    KASSERT(fmm->mappings.mapped.shmem_pages == MINIOS_TESTS_RECLAIM_FILE_ALIAS_COUNT,
            "tmpfs aliases counted per mapping");
    KASSERT(group->mapped.shmem_pages == MINIOS_TESTS_RECLAIM_FILE_ALIAS_COUNT, "group lost a tmpfs alias");
    KASSERT(!group->mapped.file_pages && group->memory_current_pages == fmm->rss_pages, "file alias charged twice");
    group->memory_max_pages = fmm->rss_pages;
    KASSERT(!mm_clone_cow(fmm), "clone ignored mapping limit");
    KASSERT(group->mapped.shmem_pages == fmm->rss_pages, "failed fork changed mapped usage");
    group->memory_max_pages = UINT64_MAX;

    const auto private_copied = do_page_fault(fmm, priv_va, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(private_copied, "deep-mm: private file COW write fault failed");
    KASSERT(group->mapped.shmem_pages == 1 && group->memory_current_pages == fmm->rss_pages, "COW classification");
    constexpr u64 MINIOS_TESTS_MAPPED_RESOLVED_FAULTS = 4;
    KASSERT(group->vm_events.faults == MINIOS_TESTS_MAPPED_RESOLVED_FAULTS && !group->vm_events.major_faults,
            "tmpfs read, shared write or COW fault misclassified");
    KASSERT(fmm->mappings.mapped.shmem_pages == 1 && fmm->rss_pages == MINIOS_TESTS_RECLAIM_FILE_ALIAS_COUNT,
            "private COW must move one cached page to anonymous RSS");
    paddr_t priv_rw_pa = 0;
    const auto copy_mapped = sv39::translate(fmm->page_table, priv_va, priv_rw_pa);
    KASSERT(copy_mapped, "deep-mm: private write translate failed");
    KASSERT(priv_rw_pa != shared_pa, "deep-mm: MAP_PRIVATE write must allocate COW private page!");
    arch::direct_ptr<char>(priv_rw_pa)[0] = 'P';
    KASSERT(arch::direct_ptr<const char>(shared_pa)[0] == 'Z',
            "deep-mm: MAP_PRIVATE write corrupted shared Page Cache!");

    check_inherited_mappings(fmm, shared_va, shared_pa, priv_va, priv_rw_pa);
    check_file_split(fmm, rf);
    const auto first_sync = fs::fsync(rf);
    KASSERT(first_sync, "initial mapped sync");
    const auto writes = fs::page_cache::stats().writebacks;
    const auto clean = fs::fsync(rf);
    KASSERT(clean && writes == fs::page_cache::stats().writebacks, "clean shared mapping written twice");
    const auto reset =
        mm_mprotect(fmm, shared_va, MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(reset, "shared permissions");
    u64 flags = 0;
    const auto valid = sv39::translate(fmm->page_table, shared_va, shared_pa, &flags);
    KASSERT(valid && !(flags & sv39::MINIOS_MM_PTE_WRITE_MASK), "shared mapping bypassed dirty tracking");
    const auto resident = fmm->rss_pages;
    const auto resumed = do_page_fault(fmm, shared_va, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(resumed && fmm->rss_pages == resident, "repeat store must not allocate");
    arch::direct_ptr<char>(shared_pa)[0] = 'S';
    const auto second_sync = fs::fsync(rf);
    KASSERT(second_sync, "repeat mapped sync");
    auto* const direct = fs::open(fpath, fs::MINIOS_FS_OPEN_DIRECT_MASK | fs::MINIOS_FS_OPEN_RDWR_MODE);
    KASSERT(direct, "open direct reader and writer");
    const auto backed = fs::read(direct, &first_byte, 1);
    KASSERT(backed == 1 && first_byte == 'S', "mapped writes after fsync must reach backing storage");

    // 共享页先改第一个字节，直接写再改第二个字节。两次修改均须保留，私有副本保持隔离。
    const auto dirtied = do_page_fault(fmm, shared_va, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(dirtied, "dirty mapped page before direct write");
    arch::direct_ptr<char>(shared_pa)[0] = 'M';
    const auto stored_direct = fs::write(direct, "D", 1);
    KASSERT(stored_direct == 1, "direct write to mapped page");
    const auto protected_again = sv39::translate(fmm->page_table, shared_va, shared_pa, &flags);
    KASSERT(protected_again && !(flags & sv39::MINIOS_MM_PTE_WRITE_MASK), "direct write left mapping writable");
    const auto* const mapped = arch::direct_ptr<const char>(shared_pa);
    KASSERT(mapped[0] == 'M' && mapped[1] == 'D', "mapped page lost direct or buffered data");
    KASSERT(arch::direct_ptr<const char>(priv_rw_pa)[0] == 'P', "direct write changed private copy");
    direct->offset = 0;
    char pair[2]{};
    const auto direct_count = fs::read(direct, pair, sizeof(pair));
    fs::close(direct);
    KASSERT(direct_count == sizeof(pair), "direct read of mapped bytes");
    KASSERT(memcmp(pair, "MD", sizeof(pair)) == 0, "mapped merge not stored");
    const auto trimmed = rf->inode->iops->truncate(rf->inode, 0);
    KASSERT(trimmed, "truncate mapped file");
    const auto stale = sv39::translate(fmm->page_table, shared_va, shared_pa);
    KASSERT(!stale, "truncate retained stale shared PTE");
    KASSERT(!fmm->mappings.mapped.shmem_pages && fmm->rss_pages == 1, "truncate must retain only private RSS");
    KASSERT(!group->mapped.shmem_pages && group->memory_current_pages == 1, "truncate left mapped file charges");
    const auto beyond = do_page_fault(fmm, shared_va, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
    KASSERT(!beyond, "mapped fault beyond EOF");
    const auto removed = fs::unlink(fpath);
    KASSERT(removed, "unlink mapped file");
    mm_destroy(fmm);
    KASSERT(!group->memory_current_pages, "file mapping group leak");
    KASSERT(rf->inode->refcount.load() == 1, "split and cloned mappings must release inode");
    fs::close(rf);
    lib::kprintf(
        "[deep-mm] B2 File-Backed mmap (MAP_SHARED zero-copy + "
        "MAP_PRIVATE COW): PASS\n");
}

void check_heap_shrink(MmStruct* hmm) {
    // Test brk() grow + demand fault + shrink
    vaddr_t brk0 = mm_brk(hmm, 0);
    vaddr_t brk1 = mm_brk(hmm, brk0 + 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES);
    KASSERT(brk1 == brk0 + 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES, "deep-mm: brk grow failed");
    const auto heap_allocated =
        do_page_fault(hmm, brk0 + mm::MINIOS_MM_PAGE_SIZE_BYTES, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(heap_allocated, "deep-mm: brk heap demand fault failed");
    vaddr_t brk2 = mm_brk(hmm, brk0);
    KASSERT(brk2 == brk0, "deep-mm: brk shrink failed");
    paddr_t dummy_pa = 0;
    const auto still_mapped = sv39::translate(hmm->page_table, brk0 + mm::MINIOS_MM_PAGE_SIZE_BYTES, dummy_pa);
    KASSERT(!still_mapped, "deep-mm: brk shrink did not unmap page!");
}

void check_thp_policy() {
    constexpr usize MINIOS_TEST_THP_POLICY_REGION_COUNT = 2;
    constexpr usize MINIOS_TEST_THP_POLICY_REGION_BYTES = sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
    constexpr usize MINIOS_TEST_THP_POLICY_MAPPING_BYTES =
        MINIOS_TEST_THP_POLICY_REGION_COUNT * MINIOS_TEST_THP_POLICY_REGION_BYTES;
    constexpr auto MINIOS_TEST_THP_POLICY_ADVISED_FLAGS =
        MINIOS_MM_THP_POLICY_DISABLE | MINIOS_MM_THP_POLICY_EXCEPT_ADVISED;
    constexpr auto MINIOS_TEST_THP_POLICY_FAULT_CAUSE = arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE;
    lib::ScopedOwner<MmStruct, mm_destroy> space(mm_create());
    KASSERT(space, "create THP policy fixture");
    const auto start = mm_mmap_huge(space.get(), MINIOS_TEST_THP_POLICY_MAPPING_BYTES, MINIOS_MM_VMA_READ_MASK);
    KASSERT(start, "map THP policy fixture");
    space->thp_disable_flags = MINIOS_MM_THP_POLICY_DISABLE;
    KASSERT(mm_madvise_hugepage(space.get(), start, MINIOS_TEST_THP_POLICY_MAPPING_BYTES, true), "advise THP mapping");
    lib::ScopedOwner<MmStruct, mm_destroy> child(mm_clone_cow(space.get()));
    KASSERT(child, "clone disabled THP address space");
    KASSERT(!child->thp_enabled_locked(), "fork lost THP disable");
    KASSERT(do_page_fault(space.get(), start, MINIOS_TEST_THP_POLICY_FAULT_CAUSE), "fault disabled THP");
    KASSERT(space->rss_pages == 1 && !space->huge_faults, "disabled THP consumed more than one base page");
    space->thp_disable_flags = MINIOS_TEST_THP_POLICY_ADVISED_FLAGS;
    KASSERT(!child->thp_enabled_locked(), "parent changed child THP policy");
    const auto next = start + MINIOS_MM_PAGE_SIZE_BYTES;
    KASSERT(do_page_fault(space.get(), next, MINIOS_TEST_THP_POLICY_FAULT_CAUSE), "fault after THP policy change");
    KASSERT(!space->huge_faults, "existing base page replaced by THP");
    const auto second = start + MINIOS_TEST_THP_POLICY_REGION_BYTES;
    KASSERT(do_page_fault(space.get(), second, MINIOS_TEST_THP_POLICY_FAULT_CAUSE), "fault advised THP");
    KASSERT(space->huge_faults == 1, "advised THP not installed");
    space->thp_disable_flags = MINIOS_MM_THP_POLICY_DISABLE;
    i32 level = -1;
    const auto* const leaf = sv39::lookup_pte_raw(space->page_table, second, &level);
    KASSERT(leaf && level == 1, "disabling THP split a resident megapage");
    child->thp_disable_flags = 0;
    KASSERT(mm_madvise_hugepage(child.get(), start, MINIOS_TEST_THP_POLICY_MAPPING_BYTES, false), "remove THP hint");
    KASSERT(do_page_fault(child.get(), start, MINIOS_TEST_THP_POLICY_FAULT_CAUSE), "fault after removing hint");
    KASSERT(child->rss_pages == 1 && !child->huge_faults, "MADV_NOHUGEPAGE ignored");
}

void check_thp_charge_fallback() {
    constexpr char MINIOS_TEST_THP_FALLBACK_NAME[] = "thp-fallback";
    lib::ScopedOwner<proc::Cgroup, proc::container::destroy_cgroup> group(
        proc::container::create_cgroup(MINIOS_TEST_THP_FALLBACK_NAME, 1, 0));
    lib::ScopedOwner<MmStruct, mm_destroy> space(mm_create());
    KASSERT(space && group, "create THP charge fixture");
    KASSERT(bind_memory_group(space.get(), group.get()), "bind THP charge fixture");
    const auto start = mm_mmap_huge(space.get(), sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES, MINIOS_MM_VMA_READ_MASK);
    KASSERT(start, "map limited THP range");
    KASSERT(do_page_fault(space.get(), start, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE), "THP fallback failed");
    KASSERT(space->rss_pages == 1 && group->memory_current_pages == 1, "THP fallback accounting");
    KASSERT(!group->mapped.thp_pages, "base page counted as THP");
    KASSERT(group->vm_events.faults == 1 && !group->vm_events.thp_faults, "fallback counted as a THP fault");
    KASSERT(!group->memory_oom_rejects && !group->memory_max_events, "optional THP caused an OOM rejection");
    space.reset();
    KASSERT(!group->memory_current_pages, "THP fallback charge retained");
}

void check_thp_statistics() {
    constexpr char MINIOS_TESTS_THP_STATS_NAME[] = "thp-rss";
    constexpr auto MINIOS_TESTS_THP_STATS_BYTES = sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
    constexpr auto MINIOS_TESTS_THP_STATS_PAGES = sv39::MINIOS_MM_SV39_TABLE_ENTRIES;
    lib::ScopedOwner<proc::Cgroup, proc::container::destroy_cgroup> group(
        proc::container::create_cgroup(MINIOS_TESTS_THP_STATS_NAME, 0, 0));
    lib::ScopedOwner<MmStruct, mm_destroy> space(mm_create());
    KASSERT(group && space, "THP statistics fixture");
    const auto fault = [&]() {
        const auto base = mm_mmap_huge(space.get(), MINIOS_TESTS_THP_STATS_BYTES, MINIOS_MM_VMA_READ_MASK);
        KASSERT(base && do_page_fault(space.get(), base, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE), "THP allocation");
        return base;
    };
    const auto base = fault();
    KASSERT(bind_memory_group(space.get(), group.get()), "bind populated THP address space");
    KASSERT(group->mapped.thp_pages == MINIOS_TESTS_THP_STATS_PAGES, "missing initial THP charge");
    KASSERT(mm_munmap(space.get(), base, MINIOS_TESTS_THP_STATS_BYTES), "unmap intact THP");
    KASSERT(!group->mapped.thp_pages && !group->memory_current_pages, "unmapped THP charge");
    const auto split = fault();
    KASSERT(group->mapped.thp_pages == MINIOS_TESTS_THP_STATS_PAGES, "missing THP fault charge");
    KASSERT(group->vm_events.thp_faults == 1 && group->vm_events.faults == 1, "THP fault counted per base page");
    KASSERT(mm_munmap(space.get(), split, MINIOS_MM_PAGE_SIZE_BYTES), "partial THP unmap");
    KASSERT(!group->mapped.thp_pages && group->memory_current_pages == MINIOS_TESTS_THP_STATS_PAGES - 1,
            "split THP retained compound charge");
    (void)fault();
    KASSERT(group->mapped.thp_pages == MINIOS_TESTS_THP_STATS_PAGES, "missing pre-fork THP");
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    vmscan::fail_next_rmap_allocation();
    KASSERT(!mm_clone_cow(space.get()), "clone succeeded with missing rmap");
    KASSERT(!group->mapped.thp_pages && group->memory_current_pages == space->rss_pages,
            "failed clone did not account for parent split");
    (void)fault();
#endif
    lib::ScopedOwner<MmStruct, mm_destroy> child(mm_clone_cow(space.get()));
    KASSERT(child && !group->mapped.thp_pages, "fork retained split THP charge");
    KASSERT(group->memory_current_pages == space->rss_pages + child->rss_pages, "fork lost base pages");
    child.reset();
    (void)fault();
    space.reset();
    KASSERT(!group->mapped.thp_pages && !group->memory_current_pages, "destroy retained THP charge");
}

void check_huge_pages() {
    u64 free_before = buddy::stats().free_pages;
    arch::smp::TlbStats tlb_before = arch::smp::tlb_stats();

    MmStruct* hmm = mm_create();
    KASSERT(hmm != nullptr, "create huge page fixture");
    KASSERT(!sv39::user_table_pages(*hmm->page_table), "empty user space counted shared page tables");
    hmm->cpu_mask.add(arch::current_cpu().cpu_index);

    constexpr usize MINIOS_TEST_HUGE_PAGE_COUNT = sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES / MINIOS_MM_PAGE_SIZE_BYTES;
    // Allocate 2 MiB HugePage VMA and demand-fault it
    vaddr_t huge_va =
        mm_mmap_huge(hmm, sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(huge_va != 0 && (huge_va & (sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES - 1ULL)) == 0,
            "deep-mm: mm_mmap_huge alignment failed");

    const auto before_maps = vmscan::stats().rmap_entries;
    const auto huge_allocated = do_page_fault(hmm, huge_va + 128, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(huge_allocated, "deep-mm: HugePage demand fault failed");
    KASSERT(hmm->huge_faults == 1, "deep-mm: expected huge_faults == 1");
    KASSERT(vmscan::stats().rmap_entries == before_maps + MINIOS_TEST_HUGE_PAGE_COUNT, "huge reverse mapping");
    u64 free_with_huge = buddy::stats().free_pages;
    KASSERT(free_before >= free_with_huge + MINIOS_TEST_HUGE_PAGE_COUNT,
            "deep-mm: 2 MiB HugePage must consume 512 Buddy pages!");

    i32 lvl = -1;
    u64* pte_huge = sv39::lookup_pte_raw(hmm->page_table, huge_va, &lvl);
    KASSERT(pte_huge != nullptr, "missing page table entry");
    KASSERT(lvl == 1, "unexpected page table level");
    KASSERT(sv39::user_table_pages(*hmm->page_table) == 1, "megapage counted as a table");
    KASSERT(sv39::pte_is_leaf(*pte_huge), "deep-mm: expected Level-1 2 MiB leaf PTE!");

    paddr_t hp0 = 0, hp1 = 0;
    const auto first_mapped = sv39::translate(hmm->page_table, huge_va, hp0);
    KASSERT(first_mapped, "deep-mm: translate huge page 0 failed");
    const auto second_mapped = sv39::translate(hmm->page_table, huge_va + mm::MINIOS_MM_PAGE_SIZE_BYTES, hp1);
    KASSERT(second_mapped, "deep-mm: translate huge page 1 failed");
    *arch::direct_ptr<u64>(hp0) = 0x1122334455667788ULL;
    *arch::direct_ptr<u64>(hp1) = 0x8877665544332211ULL;

    // Enforce W^X in mprotect()
    const auto accepted_rwx = mm_mprotect(hmm, huge_va, mm::MINIOS_MM_PAGE_SIZE_BYTES,
                                          MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK | MINIOS_MM_VMA_EXEC_MASK);
    KASSERT(!accepted_rwx, "deep-mm: mprotect must reject W+X (W^X violation)!");

    // Partial mprotect on first 4 KiB -> triggers split_huge_page()!
    const auto protected_first = mm_mprotect(hmm, huge_va, mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK);
    KASSERT(protected_first, "deep-mm: partial mprotect on HugePage failed");
    KASSERT(hmm->huge_splits == 1, "deep-mm: expected split_huge_page() count == 1!");
    constexpr usize MINIOS_TEST_PTE_SPLIT_TABLE_PAGES = 2;
    KASSERT(sv39::user_table_pages(*hmm->page_table) == MINIOS_TEST_PTE_SPLIT_TABLE_PAGES, "missing split page table");

    i32 l0_a = -1, l0_b = -1;
    u64* pa_pte = sv39::lookup_pte_raw(hmm->page_table, huge_va, &l0_a);
    u64* pb_pte = sv39::lookup_pte_raw(hmm->page_table, huge_va + mm::MINIOS_MM_PAGE_SIZE_BYTES, &l0_b);
    KASSERT(pa_pte != nullptr, "missing page table entry");
    KASSERT(l0_a == 0, "unexpected page table level");
    KASSERT((*pa_pte & sv39::MINIOS_MM_PTE_READ_MASK) && !(*pa_pte & sv39::MINIOS_MM_PTE_WRITE_MASK),
            "deep-mm: split page 0 must be 4 KiB read-only!");
    KASSERT(pb_pte != nullptr, "missing page table entry");
    KASSERT(l0_b == 0, "unexpected page table level");
    KASSERT((*pb_pte & sv39::MINIOS_MM_PTE_READ_MASK) && (*pb_pte & sv39::MINIOS_MM_PTE_WRITE_MASK),
            "deep-mm: split page 1 must remain 4 KiB R+W!");
    KASSERT(*arch::direct_ptr<u64>(sv39::pte_to_pa(*pa_pte)) == 0x1122334455667788ULL &&
                *arch::direct_ptr<u64>(sv39::pte_to_pa(*pb_pte)) == 0x8877665544332211ULL,
            "deep-mm: data lost across split_huge_page()!");

    const auto another = mm_mmap_huge(hmm, sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES, MINIOS_MM_VMA_READ_MASK);
    KASSERT(another, "second huge VMA");
    const auto mapped = do_page_fault(hmm, another, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
    KASSERT(mapped && hmm->huge_faults == 2, "second huge page");
    const auto dropped = mm_munmap(hmm, another, sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES);
    KASSERT(dropped, "unsplit huge unmap");
    KASSERT(vmscan::stats().rmap_entries == before_maps + MINIOS_TEST_HUGE_PAGE_COUNT, "unsplit rmap release");
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    vmscan::fail_next_rmap_allocation();
    auto* const incomplete = mm_clone_cow(hmm);
    KASSERT(!incomplete, "clone published without reverse mappings");
    KASSERT(vmscan::stats().rmap_entries == before_maps + MINIOS_TEST_HUGE_PAGE_COUNT, "failed clone rmap leak");
#endif
    auto* const child = mm_clone_cow(hmm);
    KASSERT(child, "clone split huge page");
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    vmscan::fail_next_rmap_allocation();
    const auto second = huge_va + MINIOS_MM_PAGE_SIZE_BYTES;
    const auto copied = do_page_fault(child, second, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(!copied && child->cow_faults == 0, "COW published without a reverse mapping");
    paddr_t retained = 0;
    const auto still_present = sv39::translate(child->page_table, second, retained);
    KASSERT(still_present && retained == hp1, "failed COW lost the original frame");
#endif
    KASSERT(vmscan::stats().rmap_entries == before_maps + 2 * MINIOS_TEST_HUGE_PAGE_COUNT, "fork huge rmap");
    mm_destroy(child);
    check_heap_shrink(hmm);
    mm_destroy(hmm);

    KASSERT(vmscan::stats().rmap_entries == before_maps, "stale huge reverse mapping");
    u64 free_after = buddy::stats().free_pages;
    KASSERT(free_after >= free_with_huge + MINIOS_TEST_HUGE_PAGE_COUNT,
            "deep-mm: HugePage split/destroy leaked 2 MiB pages!");
    KASSERT(free_before <= free_after + 4, "deep-mm: HugePage split/destroy leaked page-table pages!");

    arch::smp::TlbStats tlb_after = arch::smp::tlb_stats();
    KASSERT(tlb_after.targeted_shootdowns > tlb_before.targeted_shootdowns,
            "deep-mm: targeted mm_cpumask TLB shootdown not invoked!");
    lib::kprintf(
        "[deep-mm] B2 2 MiB HugePage + split_huge_page + mprotect(W^X) "
        "+ brk + mm_cpumask: PASS (saved_ipis=%lu)\n",
        tlb_after.remote_ipis_saved);
}

#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
void check_huge_reclaim() {
    const auto before = vmscan::stats();
    auto* const space = mm_create();
    KASSERT(space, "huge reclaim fixture");
    const auto base =
        mm_mmap_huge(space, sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(base, "huge reclaim VMA");
    const auto installed = do_page_fault(space, base, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(installed && space->huge_faults == 1, "huge reclaim allocation");
    paddr_t first = 0;
    const auto present = sv39::translate(space->page_table, base, first);
    KASSERT(present, "huge reclaim translation");
    constexpr u64 MINIOS_TEST_HUGE_RECLAIM_MARKER = 0x19730719;
    *arch::direct_ptr<u64>(first) = MINIOS_TEST_HUGE_RECLAIM_MARKER;

    // During the isolated boot test these are the only anonymous mappings.
    // Age the large leaf and its split children before reclaiming a subpage.
    constexpr usize MINIOS_TEST_HUGE_RECLAIM_PASSES = 3;
    for (usize pass = 0; pass < MINIOS_TEST_HUGE_RECLAIM_PASSES && !space->swap_pages; ++pass) {
        vmscan::shrink_active_list(sv39::MINIOS_MM_SV39_TABLE_ENTRIES);
        vmscan::shrink_inactive_list(1);
    }
    KASSERT(space->huge_splits == 1 && space->swap_pages == 1, "cold huge page was not reclaimed");
    KASSERT(!space->mappings.mapped.thp_pages, "reclaim split retained THP usage");
    KASSERT(space->rss_pages + space->swap_pages == sv39::MINIOS_MM_SV39_TABLE_ENTRIES, "split RSS");
    for (usize index = 0; index < sv39::MINIOS_MM_SV39_TABLE_ENTRIES; ++index) {
        const auto va = base + index * MINIOS_MM_PAGE_SIZE_BYTES;
        auto* const pte = sv39::lookup_pte_raw(space->page_table, va);
        KASSERT(pte, "lost subpage");
        if (sv39::is_swap_pte(*pte)) {
            const auto restored = do_page_fault(space, va, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
            KASSERT(restored, "huge subpage swap-in");
        }
    }
    paddr_t after = 0;
    const auto found = sv39::translate(space->page_table, base, after);
    KASSERT(found && *arch::direct_ptr<u64>(after) == MINIOS_TEST_HUGE_RECLAIM_MARKER, "huge reclaim contents");
    mm_destroy(space);
    const auto released = vmscan::stats();
    KASSERT(released.swap_used_slots == before.swap_used_slots, "huge swap slot leak");
    KASSERT(released.rmap_entries == before.rmap_entries, "huge rmap leak");
}
#endif

void check_kasan() {
    kasan::set_panic_on_error(false);
    kasan::KasanStats kb = kasan::stats();

    // 1. Rear Heap Buffer Overflow (1 byte past payload into 0xBB redzone)
    auto* p_oob = static_cast<u8*>(kasan::alloc(32));
    KASSERT(p_oob != nullptr, "kasan::alloc failed");
    p_oob[32] = 0x99;  // Deliberate 1-byte overflow!
    const auto rear_error = kasan::free(p_oob);
    KASSERT(rear_error == kasan::ViolationKind::MINIOS_MM_KASAN_REAR_OOB_KIND,
            "Mini-KASAN failed to catch Rear Heap Buffer Overflow!");

    // 2. Double-Free detection on quarantined object
    const auto second_free = kasan::free(p_oob);
    KASSERT(second_free == kasan::ViolationKind::MINIOS_MM_KASAN_DOUBLE_FREE_KIND,
            "Mini-KASAN failed to catch Double-Free!");

    // 3. Front Heap Buffer Underflow (1 byte before payload into 0xCC
    // redzone)
    auto* p_under = static_cast<u8*>(kasan::alloc(24));
    KASSERT(p_under != nullptr, "kasan::alloc failed");
    p_under[-1] = 0x77;  // Deliberate 1-byte underflow!
    const auto front_error = kasan::free(p_under);
    KASSERT(front_error == kasan::ViolationKind::MINIOS_MM_KASAN_FRONT_OOB_KIND,
            "Mini-KASAN failed to catch Front Heap Buffer Underflow!");

    // 4. Use-After-Free detection via 64-slot FIFO Quarantine
    auto* p_uaf = static_cast<u8*>(kasan::alloc(48));
    KASSERT(p_uaf != nullptr, "kasan::alloc failed");
    const auto normal_free = kasan::free(p_uaf);
    KASSERT(normal_free == kasan::ViolationKind::MINIOS_MM_KASAN_NONE_KIND,
            "Clean KASAN free unexpectedly reported violation!");
    p_uaf[16] = 0x42;  // Deliberate Use-After-Free write!
    kasan::flush_quarantine();

    kasan::KasanStats ka = kasan::stats();
    kasan::set_panic_on_error(true);

    KASSERT(ka.oob_caught >= kb.oob_caught + 2, "Mini-KASAN oob_caught count mismatch!");
    KASSERT(ka.double_free_caught >= kb.double_free_caught + 1, "Mini-KASAN double_free_caught count mismatch!");
    KASSERT(ka.uaf_caught >= kb.uaf_caught + 1, "Mini-KASAN uaf_caught count mismatch!");

    // Verify /proc/vmstat is live and populated
    fs::File* vf = fs::open("/proc/vmstat", fs::MINIOS_FS_OPEN_RDONLY_MODE);
    KASSERT(vf != nullptr, "/proc/vmstat open failed!");
    char vbuf[512]{};
    isize vn = fs::read(vf, vbuf, sizeof(vbuf));
    fs::close(vf);
    KASSERT(vn > 100, "/proc/vmstat read returned too few bytes!");

    lib::kprintf(
        "[deep-mm] B3 Mini-KASAN (OOB=%lu, UAF=%lu, DoubleFree=%lu) + "
        "/proc/vmstat (%ld B): PASS\n",
        ka.oob_caught, ka.uaf_caught, ka.double_free_caught, static_cast<i64>(vn));
}
}  // namespace
void check_reclaim() {
    lib::kprintf("[deep-mm] Running Deep Memory Management Self-Tests (B1/B2/B3)\n");
    check_swap_slots();
    check_slot_lifetime();
    check_zswap_limits();
    check_swap_io();
    check_anon_lru_accounting();
    check_cgroup_swap_limit();
    check_cache_lru_accounting();
    check_working_set();
    check_reclaim_swappiness();
    check_cgroup_reclaim_protection();
    check_limit_fault_reclaim();
    check_flusher_reclaim();
    check_oom_selection();
    check_file_mappings();
    check_thp_policy();
    check_thp_charge_fallback();
    check_thp_statistics();
    check_huge_pages();
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    check_huge_reclaim();
#endif
    check_kasan();
}
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
static void check_flusher_reserve() {
    const auto watermarks = vmscan::stats();
    KASSERT(watermarks.wmark_flusher < watermarks.wmark_min && watermarks.wmark_flusher, "invalid flusher floor");
    auto& flusher = sched::current()->io_flusher;
    const auto previous = flusher;
    flusher = false;
    paddr_t head = 0;
    while (buddy::stats().free_pages > watermarks.wmark_min) {
        const auto page = buddy::alloc_page(false);
        KASSERT(page, "reserve fixture");
        *arch::direct_ptr<paddr_t>(page) = head;
        head = page;
    }
    KASSERT(!vmscan::alloc_fault_pages(0, false), "ordinary fault used flusher reserve");
    flusher = true;
    KASSERT(!vmscan::alloc_fault_pages(1, false), "higher-order fault used flusher reserve");
    for (auto pages = watermarks.wmark_min; pages > watermarks.wmark_flusher; --pages) {
        const auto page = vmscan::alloc_fault_pages(0, false);
        KASSERT(page, "flusher reserve unavailable");
        *arch::direct_ptr<paddr_t>(page) = head;
        head = page;
    }
    KASSERT(!vmscan::alloc_fault_pages(0, false), "flusher consumed kernel reserve");
    flusher = previous;
    while (head) {
        const auto page = head;
        head = *arch::direct_ptr<paddr_t>(page);
        buddy::free_page(page);
    }
}

void check_pressure() {
    const auto initial = vmscan::stats();
    KASSERT(initial.reclaimed.direct && initial.oom_kills, "expected direct reclaim + bounded OOM");
    lib::kprintf("[reclaim] direct swap: PASS (pages=%lu)\n", initial.reclaimed.direct);
    fs::page_cache::shrink_lru(0);
    check_flusher_reserve();
    auto* const file = fs::open("/mnt/reclaim", fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_RDWR_MODE |
                                                    fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
    // 连同终止字节落盘，读回逐字节核对完整缓冲区。
    constexpr char MINIOS_MM_RECLAIM_TEST_DATA[] = "dirty-page-readback";
    constexpr char MINIOS_MM_RECLAIM_DIRTY_GROUP[] = "reclaim-dirty";
    KASSERT(file, "seed page");
    auto* const owner = proc::container::create_cgroup(MINIOS_MM_RECLAIM_DIRTY_GROUP, 0, 0);
    KASSERT(owner && !sched::current()->cgroup, "background writeback owner");
    proc::container::assign_task_cgroup(*sched::current(), owner);
    KASSERT(fs::write(file, MINIOS_MM_RECLAIM_TEST_DATA, sizeof(MINIOS_MM_RECLAIM_TEST_DATA)) ==
                sizeof(MINIOS_MM_RECLAIM_TEST_DATA),
            "seed page");
    proc::container::assign_task_cgroup(*sched::current(), proc::container::root_cgroup());
    const auto initial_writes = owner->io_usage.writes;
    auto* const root = proc::container::root_cgroup();
    u64 initial_evictions = 0;
    {
        sync::IrqLockGuard guard(root->lock);
        initial_evictions = root->vm_events.background.stolen;
    }
    const auto before = vmscan::stats().reclaimed.background;
    paddr_t head = 0;
    while (!vmscan::below_low_watermark()) {
        const auto page = buddy::alloc_page(false);
        KASSERT(page, "pressure reserve");
        *arch::direct_ptr<paddr_t>(page) = head;
        head = page;
    }
    // 一次真实缓存未命中触发工作线程。测试不直接调用回收器。
    auto* const probe = fs::page_cache::get_page(file->inode, 1);
    KASSERT(probe, "pressure probe");
    fs::page_cache::release_page(probe);
    for (usize round = 0; round < 100000 && vmscan::stats().reclaimed.background == before; ++round) {
        sched::yield();
    }
    KASSERT(vmscan::stats().reclaimed.background > before && fs::page_cache::stats().dirty_pages == 0,
            "worker did not write back page");
    {
        sync::IrqLockGuard guard(root->lock);
        const auto& background = root->vm_events.background;
        KASSERT(background.stolen > initial_evictions && background.scanned >= background.stolen,
                "missing kswapd events on root");
    }
    if (drivers::virtio_blk::is_real_virtio()) {
        sync::IrqLockGuard guard(owner->lock);
        KASSERT(owner->io_usage.writes > initial_writes, "kswapd lost dirty group");
    }
    proc::container::destroy_cgroup(owner);
    while (head) {
        const auto page = head;
        head = *arch::direct_ptr<paddr_t>(page);
        buddy::free_page(page);
    }
    file->offset = 0;
    const auto misses = fs::page_cache::stats().misses;
    char buf[sizeof(MINIOS_MM_RECLAIM_TEST_DATA)]{};
    KASSERT(fs::read(file, buf, sizeof(buf)) == sizeof(buf), "reclaim readback");
    KASSERT(memcmp(buf, MINIOS_MM_RECLAIM_TEST_DATA, sizeof(buf)) == 0, "reclaim readback");
    KASSERT(fs::page_cache::stats().misses > misses, "reclaim expected backing read");
    fs::close(file);
    KASSERT(fs::unlink("/mnt/reclaim"), "reclaim cleanup");
    lib::kprintf("[reclaim] background dirty readback: PASS\n");
}
#endif
}  // namespace tests
