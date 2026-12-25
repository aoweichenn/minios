#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <arch/trap.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/kasan.hpp>
#include <mm/mm.hpp>
#include <mm/page.hpp>
#include <mm/slub.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <sched/sched.hpp>

extern "C" {
extern char __text_start[];
extern char __rodata_start[];
extern char __kernel_end[];
}

namespace mm {

dtb::SystemInfo init(paddr_t dtb_pa) {
    dtb::SystemInfo info = dtb::parse(dtb_pa);
    KASSERT(info.valid, "invalid DTB or unsupported RAM layout");

    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf("[mm] Initializing Memory Subsystem (Phase 2)\n");
    lib::kprintf("------------------------------------------------------------\n");
    lib::kprintf("[mm] DTB parsed: RAM=[0x%016lx, +0x%lx (%lu MiB)], CPUs=%u\n", info.ram_base, info.ram_size,
                 static_cast<u64>(info.ram_size / (1024UL * 1024UL)), info.cpu_count);

    // 1. Buddy physical page frame allocator
    buddy::init(info, arch::physical_address(__kernel_end));
    BuddyStats bst = buddy::stats();
    lib::kprintf("[mm] Buddy ready: total=%lu pages, managed=%lu pages (%lu MiB free)\n", bst.total_pages,
                 bst.managed_pages,
                 static_cast<u64>((bst.free_pages * mm::MINIOS_MM_PAGE_SIZE_BYTES) / (1024UL * 1024UL)));

    // 2. Sv39 3-level page table (with W^X on ELF sections & 2 MiB megapages
    // for RAM)
    lib::kprintf("[mm] usable ranges=%lu, reserved=%lu pages, metadata=%lu bytes\n", info.usable.count,
                 bst.total_pages - bst.managed_pages,
                 ((info.ram_end - info.ram_base) >> MINIOS_MM_PAGE_OFFSET_BITS) * sizeof(Page));
    sv39::init_kernel_mapping(info);
    lib::kprintf("[mm] Sv39 paging enabled: satp=0x%016lx (MODE=Sv39)\n", arch::read_satp());

    // 最终页表和 Buddy 必须对保留区及内存空洞达成一致。
    auto previous_end = arch::physical_address(__kernel_end);
    for (usize i = 0; i < info.usable.count; ++i) {
        const auto range = info.usable.ranges[i];
        if (previous_end < range.start) {
            paddr_t ignored = 0;
            KASSERT(!buddy::pa_to_page(previous_end) &&
                        !sv39::translate(sv39::kernel_root(), arch::direct_address(previous_end), ignored),
                    "RAM gap was mapped or available");
        }
        if (previous_end < range.end) {
            previous_end = range.end;
        }
    }

    // 3. Per-CPU SLUB object cache allocator
    slub::init();
    lib::kprintf("[mm] Per-CPU SLUB initialized (8 size classes: 16B .. 2048B)\n");

    // 4. Deep MM subsystems: Active/Inactive LRU + rmap + zswap + Mini-KASAN
    vmscan::init();
    kasan::init();

    return info;
}

void run_selftests() {
    // --- Test 1: Buddy split & coalesce zero-leak test ---
    u64 free_before = buddy::stats().free_pages;

    paddr_t blocks[7]{};
    for (usize order = 0; order <= 6; ++order) {
        blocks[order] = buddy::alloc_pages(order, /*zeroed=*/true);
        KASSERT(blocks[order] != 0, "Buddy alloc_pages failed");
        // Verify zeroing & alignment
        KASSERT((blocks[order] & ((mm::MINIOS_MM_PAGE_SIZE_BYTES << order) - 1ULL)) == 0,
                "Buddy block alignment violation");
        auto* bytes = arch::direct_ptr<u8>(blocks[order]);
        KASSERT(bytes[0] == 0 && bytes[(mm::MINIOS_MM_PAGE_SIZE_BYTES << order) - 1] == 0,
                "Buddy zeroed page check failed");
        bytes[0] = static_cast<u8>(0xA0 + order);
    }

    // Free in reverse order to force full recursive buddy coalescing
    for (i32 order = 6; order >= 0; --order) {
        buddy::free_pages(blocks[order], static_cast<usize>(order));
    }

    u64 free_after = buddy::stats().free_pages;
    KASSERT(free_before == free_after, "Buddy free_pages mismatch (page leak!)");
    lib::kprintf(
        "[phase2] Buddy split & coalesce (orders 0..6): PASS (free=%lu "
        "pages)\n",
        free_after);

    // --- Test 2: Sv39 translation, W^X permissions, dynamic map/unmap ---
    paddr_t pa = 0;
    u64 flags = 0;
    bool ok = sv39::translate(sv39::kernel_root(), reinterpret_cast<vaddr_t>(__text_start), pa, &flags);
    KASSERT(ok && pa == arch::physical_address(__text_start), ".text VA translation mismatch");
    KASSERT((flags & sv39::MINIOS_MM_PTE_READ_MASK) && (flags & sv39::MINIOS_MM_PTE_EXEC_MASK) &&
                !(flags & sv39::MINIOS_MM_PTE_WRITE_MASK),
            ".text must be R+X and non-writable (W^X)");

    ok = sv39::translate(sv39::kernel_root(), reinterpret_cast<vaddr_t>(__rodata_start), pa, &flags);
    KASSERT(ok && (flags & sv39::MINIOS_MM_PTE_READ_MASK) && !(flags & sv39::MINIOS_MM_PTE_WRITE_MASK) &&
                !(flags & sv39::MINIOS_MM_PTE_EXEC_MASK),
            ".rodata must be read-only");

    // 启动页表不能遗留在工作页表里。低半区全部交给进程。
    for (usize i = 0; i < 256; ++i) {
        KASSERT(sv39::kernel_root()->entries[i] == 0, "low kernel alias after bootstrap");
    }
    KASSERT(!sv39::translate(sv39::kernel_root(), 1ULL << 38, pa), "non-canonical VA translated");
    const auto high = buddy::alloc_pages(MINIOS_MM_BUDDY_MAX_ORDER);
    KASSERT(high != 0, "high RAM test allocation failed");
    const auto last = high + (MINIOS_MM_PAGE_SIZE_BYTES << MINIOS_MM_BUDDY_MAX_ORDER) - sizeof(u64);
    auto* const word = arch::direct_ptr<volatile u64>(last);
    *word = 0xfeed0123456789abULL;
    KASSERT(*word == 0xfeed0123456789abULL &&
                sv39::translate(sv39::kernel_root(), arch::direct_address(last), pa, &flags) && pa == last &&
                (flags & sv39::MINIOS_MM_PTE_WRITE_MASK) &&
                !(flags & (sv39::MINIOS_MM_PTE_EXEC_MASK | sv39::MINIOS_MM_PTE_USER_MASK)),
            "direct map data or permissions");
    buddy::free_pages(high, MINIOS_MM_BUDDY_MAX_ORDER);
    lib::kprintf("[phase2] high half, low half empty, RAM readback PA=0x%016lx: PASS\n", last);

    // 进程私有的两棵子树在销毁后都要归还，不能释放共享的内核高半区。
    const auto before_root = buddy::stats().free_pages;
    auto* const root = sv39::create_user_page_table();
    KASSERT(root != nullptr, "test root allocation");
    constexpr vaddr_t MINIOS_MM_TEST_USER_ADDRESSES[] = {0x10000ULL, (1ULL << 38) - MINIOS_MM_PAGE_SIZE_BYTES};
    for (const auto va : MINIOS_MM_TEST_USER_ADDRESSES) {
        const auto data = buddy::alloc_page();
        KASSERT(data && sv39::map_page(root, va, data, sv39::MINIOS_MM_PTE_USER_MASK | sv39::MINIOS_MM_PTE_READ_MASK),
                "private page mapping");
        KASSERT(!sv39::translate(sv39::kernel_root(), va, pa), "shared low leaf");
    }
    KASSERT(sv39::translate(root, reinterpret_cast<vaddr_t>(__text_start), pa, &flags) &&
                pa == arch::physical_address(__text_start) && !(flags & sv39::MINIOS_MM_PTE_USER_MASK),
            "kernel permissions");
    sv39::destroy_user_page_table(root);
    KASSERT(buddy::stats().free_pages == before_root, "private page table leak");

    // 用直接映射区之外的内核虚拟地址验证别名。
    paddr_t test_pa = buddy::alloc_page(/*zeroed=*/true);
    constexpr vaddr_t MINIOS_MM_TEST_KERNEL_VA = 0xfffffff000000000ULL;
    KASSERT(sv39::map_page(sv39::kernel_root(), MINIOS_MM_TEST_KERNEL_VA, test_pa,
                           sv39::MINIOS_MM_PTE_READ_MASK | sv39::MINIOS_MM_PTE_WRITE_MASK),
            "Dynamic Sv39 map_page failed");
    arch::sfence_vma_addr(MINIOS_MM_TEST_KERNEL_VA);

    *reinterpret_cast<volatile u64*>(MINIOS_MM_TEST_KERNEL_VA) = 0xDEADBEEFCAFEBABEULL;
    KASSERT(*arch::direct_ptr<volatile u64>(test_pa) == 0xDEADBEEFCAFEBABEULL,
            "Sv39 VA->PA alias write verification failed");

    paddr_t unmapped = sv39::unmap_page(sv39::kernel_root(), MINIOS_MM_TEST_KERNEL_VA);
    KASSERT(unmapped == test_pa, "Sv39 unmap_page returned wrong PA");
    buddy::free_page(test_pa);
    lib::kprintf("[phase2] Sv39 W^X & dynamic VA/PA mapping: PASS\n");

    // --- Test 3: Per-CPU SLUB stress test + large allocation + C++20
    // new/delete
    // ---
    constexpr usize MINIOS_MM_TEST_ALLOCATION_COUNT = 256;
    static void* ptrs[MINIOS_MM_TEST_ALLOCATION_COUNT]{};
    for (usize i = 0; i < MINIOS_MM_TEST_ALLOCATION_COUNT; ++i) {
        usize sz = (i % 8 == 0)   ? 16
                   : (i % 8 == 1) ? 48
                   : (i % 8 == 2) ? 120
                   : (i % 8 == 3) ? 250
                   : (i % 8 == 4) ? 500
                   : (i % 8 == 5) ? 1000
                   : (i % 8 == 6) ? 2000
                                  : 8192;
        ptrs[i] = slub::kmalloc(sz);
        KASSERT(ptrs[i] != nullptr, "SLUB kmalloc returned null");
        memset(ptrs[i], static_cast<i32>(i & 0xFF), sz);
    }
    for (usize i = 0; i < MINIOS_MM_TEST_ALLOCATION_COUNT; ++i) {
        auto* bytes = static_cast<u8*>(ptrs[i]);
        KASSERT(bytes[0] == static_cast<u8>(i & 0xFF), "SLUB object corruption detected");
        slub::kfree(ptrs[i]);
    }

    struct CppObj {
        u64 a;
        u64 b;
        CppObj(u64 x, u64 y) : a(x), b(y) {}
        u64 sum() const { return this->a + this->b; }
    };
    auto* obj = new CppObj(12345, 67890);
    KASSERT(obj != nullptr && obj->sum() == 80235, "C++ operator new failed");
    delete obj;

    slub::SlubStats sst = slub::stats();
    KASSERT(sst.live_objects == 0, "SLUB live_objects leak detected");
    lib::kprintf(
        "[phase2] Per-CPU SLUB & C++ new/delete: PASS (allocs=%lu, "
        "frees=%lu, live=%lu)\n",
        sst.total_allocs, sst.total_frees, sst.live_objects);
}

void run_deep_mm_selftests() {
    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf("[deep-mm] Running Deep Memory Management Self-Tests (B1/B2/B3)\n");
    lib::kprintf("------------------------------------------------------------\n");

    // -----------------------------------------------------------------------
    // 交换槽轮转分配，之前的换入和释放可能已移动游标。检查每个槽只返回一次。
    constexpr i64 MINIOS_MM_TEST_SWAP_SLOTS = 4096;
    u64 seen[MINIOS_MM_TEST_SWAP_SLOTS / 64]{};
    for (i64 index = 0; index < MINIOS_MM_TEST_SWAP_SLOTS; ++index) {
        const auto slot = vmscan::swap_alloc_slot();
        KASSERT(slot >= 0 && slot < MINIOS_MM_TEST_SWAP_SLOTS, "交换槽提前耗尽");
        const auto mask = 1ULL << (slot % 64);
        KASSERT((seen[slot / 64] & mask) == 0, "重复分配交换槽");
        seen[slot / 64] |= mask;
    }
    KASSERT(vmscan::swap_alloc_slot() < 0, "交换槽超出上限");
    for (i64 slot = 0; slot < MINIOS_MM_TEST_SWAP_SLOTS; ++slot) {
        vmscan::swap_free_slot(static_cast<u64>(slot));
    }
    lib::kprintf("[limits] swap slots 4096: PASS\n");

    // B1-a: rmap + Active/Inactive MINIOS_MM_PTE_ACCESSED_MASK LRU + zswap/Swap-Out + Swap-In
    // -----------------------------------------------------------------------
    {
        MmStruct* smm = mm_create();
        KASSERT(smm != nullptr, "deep-mm: mm_create failed");
        smm->cpu_mask.add(arch::current_cpu().cpu_index);

        vaddr_t base =
            mm_mmap_anon(smm, 0, 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK);
        KASSERT(base != 0, "deep-mm: mm_mmap_anon failed");

        // Demand-fault 2 anonymous pages
        KASSERT(do_page_fault(smm, base, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE),
                "deep-mm: demand fault page 0 failed");
        KASSERT(do_page_fault(smm, base + mm::MINIOS_MM_PAGE_SIZE_BYTES, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE),
                "deep-mm: demand fault page 1 failed");

        paddr_t pa0 = 0, pa1 = 0;
        KASSERT(sv39::translate(smm->page_table, base, pa0), "deep-mm: translate page 0 failed");
        KASSERT(sv39::translate(smm->page_table, base + mm::MINIOS_MM_PAGE_SIZE_BYTES, pa1),
                "deep-mm: translate page 1 failed");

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
        KASSERT(free_after >= free_before + 2, "deep-mm: swap-out must return reclaimed frames to Buddy!");

        // Verify Swap PTEs installed in page table
        i32 lvl0 = -1, lvl1 = -1;
        u64* pte0 = sv39::lookup_pte_raw(smm->page_table, base, &lvl0);
        u64* pte1 = sv39::lookup_pte_raw(smm->page_table, base + mm::MINIOS_MM_PAGE_SIZE_BYTES, &lvl1);
        KASSERT(pte0 && lvl0 == 0 && sv39::is_swap_pte(*pte0), "deep-mm: page 0 should hold Swap PTE");
        KASSERT(pte1 && lvl1 == 0 && sv39::is_swap_pte(*pte1), "deep-mm: page 1 should hold Swap PTE");

        VmScanStats vs_mid = vmscan::stats();
        KASSERT(vs_mid.zswap_compressed_pages >= 1 && vs_mid.zswap_stored_bytes < 128,
                "deep-mm: compressible page 0 should compress via RLE zswap!");

        // Trigger Swap-In on both pages and verify 100% byte-exact restoration!
        KASSERT(do_page_fault(smm, base, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE), "deep-mm: swap-in page 0 failed");
        KASSERT(do_page_fault(smm, base + mm::MINIOS_MM_PAGE_SIZE_BYTES, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE),
                "deep-mm: swap-in page 1 failed");
        KASSERT(smm->swap_ins == 2, "deep-mm: expected swap_ins == 2");

        paddr_t rpa0 = 0, rpa1 = 0;
        KASSERT(sv39::translate(smm->page_table, base, rpa0), "deep-mm: post-swap-in translate 0 failed");
        KASSERT(sv39::translate(smm->page_table, base + mm::MINIOS_MM_PAGE_SIZE_BYTES, rpa1),
                "deep-mm: post-swap-in translate 1 failed");

        const auto* rp0 = arch::direct_ptr<const u8>(rpa0);
        KASSERT(rp0[0] == 0xAA && rp0[1] == 0x5A && rp0[2048] == 0x5A && rp0[mm::MINIOS_MM_PAGE_SIZE_BYTES - 1] == 0x55,
                "deep-mm: zswap RLE swap-in data mismatch!");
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
            vs_after.swap_outs - vs_before.swap_outs, vs_after.swap_ins - vs_before.swap_ins,
            vs_mid.zswap_stored_bytes);
    }

    // -----------------------------------------------------------------------
    // B1-b: OOM Killer (oom_badness scoring & immunity of PID 1 / kthreads)
    // -----------------------------------------------------------------------
    {
        sched::Task* self = sched::current();
        KASSERT(vmscan::oom_badness(self) == 0, "deep-mm: PID 1 / kernel task must be OOM-immune!");

        MmStruct* small_mm = mm_create();
        MmStruct* big_mm = mm_create();
        small_mm->rss_pages = 8;
        big_mm->rss_pages = 256;

        sched::Task small_t{};
        small_t.pid = 9001;
        small_t.mm = small_mm;
        small_t.state = sched::TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;

        sched::Task big_t{};
        big_t.pid = 9002;
        big_t.mm = big_mm;
        big_t.state = sched::TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;

        u64 s_small = vmscan::oom_badness(&small_t);
        u64 s_big = vmscan::oom_badness(&big_t);
        KASSERT(s_big > s_small && s_big == 256 && s_small == 8, "deep-mm: oom_badness ranking mismatch!");

        mm_destroy(small_mm);
        mm_destroy(big_mm);
        lib::kprintf(
            "[deep-mm] B1 OOM Killer oom_badness scoring: PASS "
            "(init=0, small=%lu, big=%lu)\n",
            s_small, s_big);
    }

    // -----------------------------------------------------------------------
    // B2-a: File-Backed mmap (MAP_SHARED zero-copy Page Cache & MAP_PRIVATE
    // COW)
    // -----------------------------------------------------------------------
    {
        const char* fpath = "/tmp/deep_mm_mmap.txt";
        const char* msg = "DeepMM-ZeroCopy-PageCache-2026!";
        fs::File* wf = fs::open(fpath, fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                           fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(wf != nullptr, "deep-mm: create /tmp/deep_mm_mmap.txt failed");
        KASSERT(fs::write(wf, msg, strlen(msg)) == static_cast<isize>(strlen(msg)),
                "deep-mm: write mmap test file failed");
        fs::close(wf);

        fs::File* rf = fs::open(fpath, fs::MINIOS_FS_OPEN_RDWR_MODE);
        KASSERT(rf != nullptr, "deep-mm: reopen mmap test file failed");

        MmStruct* fmm = mm_create();
        vaddr_t shared_va =
            mm_mmap_file(fmm, rf, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK,
                         /*shared=*/true);
        vaddr_t priv_va =
            mm_mmap_file(fmm, rf, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK,
                         /*shared=*/false);
        KASSERT(shared_va != 0 && priv_va != 0, "deep-mm: mm_mmap_file failed");

        // Fault shared mapping & verify zero-copy read from Page Cache
        KASSERT(do_page_fault(fmm, shared_va, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE),
                "deep-mm: shared file mmap fault failed");
        paddr_t shared_pa = 0;
        KASSERT(sv39::translate(fmm->page_table, shared_va, shared_pa), "deep-mm: shared file translate failed");
        KASSERT(strncmp(arch::direct_ptr<const char>(shared_pa), msg, strlen(msg)) == 0,
                "deep-mm: shared file mmap content mismatch");

        // Mutate shared mapping in-place -> VFS read() sees it immediately!
        arch::direct_ptr<char>(shared_pa)[0] = 'Z';
        char verify_buf[64]{};
        rf->offset = 0;
        fs::read(rf, verify_buf, strlen(msg));
        KASSERT(verify_buf[0] == 'Z', "deep-mm: MAP_SHARED mutation not coherent with Page Cache!");

        // Fault private mapping read (shares PA + MINIOS_MM_PTE_COW_MASK), then write (COW!)
        KASSERT(do_page_fault(fmm, priv_va, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE),
                "deep-mm: private file read fault failed");
        paddr_t priv_ro_pa = 0;
        KASSERT(sv39::translate(fmm->page_table, priv_va, priv_ro_pa), "deep-mm: private read translate failed");
        KASSERT(priv_ro_pa == shared_pa, "deep-mm: MAP_PRIVATE read should share Page Cache zero-copy!");

        KASSERT(do_page_fault(fmm, priv_va, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE),
                "deep-mm: private file COW write fault failed");
        paddr_t priv_rw_pa = 0;
        KASSERT(sv39::translate(fmm->page_table, priv_va, priv_rw_pa), "deep-mm: private write translate failed");
        KASSERT(priv_rw_pa != shared_pa, "deep-mm: MAP_PRIVATE write must allocate COW private page!");
        arch::direct_ptr<char>(priv_rw_pa)[0] = 'P';
        KASSERT(arch::direct_ptr<const char>(shared_pa)[0] == 'Z',
                "deep-mm: MAP_PRIVATE write corrupted shared Page Cache!");

        // fork 后共享文件仍应可写且共用物理页，私有页恢复写权限也不能绕过 COW。
        KASSERT(mm_mprotect(fmm, priv_va, MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK),
                "read-only private mapping");
        auto* const child = mm_clone_cow(fmm);
        KASSERT(child, "file mapping fork");
        paddr_t child_pa = 0;
        u64 child_flags = 0;
        KASSERT(sv39::translate(child->page_table, shared_va, child_pa, &child_flags) && child_pa == shared_pa &&
                    (child_flags & sv39::MINIOS_MM_PTE_WRITE_MASK),
                "shared file lost across fork");
        KASSERT(mm_mprotect(child, priv_va, MINIOS_MM_PAGE_SIZE_BYTES,
                            MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK) &&
                    do_page_fault(child, priv_va, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE) &&
                    sv39::translate(child->page_table, priv_va, child_pa) && child_pa != priv_rw_pa,
                "mprotect bypassed COW");
        mm_destroy(child);

        // 从文件第 4 页开始映射，切掉中间页。右段必须仍指向第 6 页。
        const auto file_base = mm_mmap_file(fmm, rf, 4 * MINIOS_MM_PAGE_SIZE_BYTES, 3 * MINIOS_MM_PAGE_SIZE_BYTES,
                                            MINIOS_MM_VMA_READ_MASK, true);
        KASSERT(file_base && mm_munmap(fmm, file_base + MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_PAGE_SIZE_BYTES),
                "file partial munmap");
        KASSERT(!mm_mprotect(fmm, file_base, 3 * MINIOS_MM_PAGE_SIZE_BYTES,
                             MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK),
                "mprotect crossed a hole");
        {
            sync::IrqLockGuard guard(fmm->lock);
            const auto* const left = mm_find_vma(fmm, file_base);
            const auto* const right = mm_find_vma(fmm, file_base + 2 * MINIOS_MM_PAGE_SIZE_BYTES);
            KASSERT(left && right && left->vm_pgoff == 4 && right->vm_pgoff == 6, "file offsets after split");
            KASSERT(!(left->flags & MINIOS_MM_VMA_WRITE_MASK) && !(right->flags & MINIOS_MM_VMA_WRITE_MASK),
                    "partial mprotect on failure");
        }

        mm_destroy(fmm);
        fs::close(rf);
        fs::unlink(fpath);
        lib::kprintf(
            "[deep-mm] B2 File-Backed mmap (MAP_SHARED zero-copy + "
            "MAP_PRIVATE COW): PASS\n");
    }

    // -----------------------------------------------------------------------
    // B2-b: 2 MiB User HugePage + split_huge_page + mprotect (W^X) + brk +
    //       mm_cpumask targeted TLB shootdown
    // -----------------------------------------------------------------------
    {
        u64 free_before = buddy::stats().free_pages;
        arch::smp::TlbStats tlb_before = arch::smp::tlb_stats();

        MmStruct* hmm = mm_create();
        hmm->cpu_mask.add(arch::current_cpu().cpu_index);

        // Allocate 2 MiB HugePage VMA and demand-fault it
        vaddr_t huge_va =
            mm_mmap_huge(hmm, sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES, MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK);
        KASSERT(huge_va != 0 && (huge_va & (sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES - 1ULL)) == 0,
                "deep-mm: mm_mmap_huge alignment failed");

        KASSERT(do_page_fault(hmm, huge_va + 128, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE),
                "deep-mm: HugePage demand fault failed");
        KASSERT(hmm->huge_faults == 1, "deep-mm: expected huge_faults == 1");
        u64 free_with_huge = buddy::stats().free_pages;
        KASSERT(free_before >= free_with_huge + 512, "deep-mm: 2 MiB HugePage must consume 512 Buddy pages!");

        i32 lvl = -1;
        u64* pte_huge = sv39::lookup_pte_raw(hmm->page_table, huge_va, &lvl);
        KASSERT(pte_huge && lvl == 1 && sv39::pte_is_leaf(*pte_huge), "deep-mm: expected Level-1 2 MiB leaf PTE!");

        paddr_t hp0 = 0, hp1 = 0;
        KASSERT(sv39::translate(hmm->page_table, huge_va, hp0), "deep-mm: translate huge page 0 failed");
        KASSERT(sv39::translate(hmm->page_table, huge_va + mm::MINIOS_MM_PAGE_SIZE_BYTES, hp1),
                "deep-mm: translate huge page 1 failed");
        *arch::direct_ptr<u64>(hp0) = 0x1122334455667788ULL;
        *arch::direct_ptr<u64>(hp1) = 0x8877665544332211ULL;

        // Enforce W^X in mprotect()
        KASSERT(!mm_mprotect(hmm, huge_va, mm::MINIOS_MM_PAGE_SIZE_BYTES,
                             MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK | MINIOS_MM_VMA_EXEC_MASK),
                "deep-mm: mprotect must reject W+X (W^X violation)!");

        // Partial mprotect on first 4 KiB -> triggers split_huge_page()!
        KASSERT(mm_mprotect(hmm, huge_va, mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_READ_MASK),
                "deep-mm: partial mprotect on HugePage failed");
        KASSERT(hmm->huge_splits == 1, "deep-mm: expected split_huge_page() count == 1!");

        i32 l0_a = -1, l0_b = -1;
        u64* pa_pte = sv39::lookup_pte_raw(hmm->page_table, huge_va, &l0_a);
        u64* pb_pte = sv39::lookup_pte_raw(hmm->page_table, huge_va + mm::MINIOS_MM_PAGE_SIZE_BYTES, &l0_b);
        KASSERT(pa_pte && l0_a == 0 && (*pa_pte & sv39::MINIOS_MM_PTE_READ_MASK) &&
                    !(*pa_pte & sv39::MINIOS_MM_PTE_WRITE_MASK),
                "deep-mm: split page 0 must be 4 KiB read-only!");
        KASSERT(pb_pte && l0_b == 0 && (*pb_pte & sv39::MINIOS_MM_PTE_READ_MASK) &&
                    (*pb_pte & sv39::MINIOS_MM_PTE_WRITE_MASK),
                "deep-mm: split page 1 must remain 4 KiB R+W!");
        KASSERT(*arch::direct_ptr<u64>(sv39::pte_to_pa(*pa_pte)) == 0x1122334455667788ULL &&
                    *arch::direct_ptr<u64>(sv39::pte_to_pa(*pb_pte)) == 0x8877665544332211ULL,
                "deep-mm: data lost across split_huge_page()!");

        // Test brk() grow + demand fault + shrink
        vaddr_t brk0 = mm_brk(hmm, 0);
        vaddr_t brk1 = mm_brk(hmm, brk0 + 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES);
        KASSERT(brk1 == brk0 + 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES, "deep-mm: brk grow failed");
        KASSERT(do_page_fault(hmm, brk0 + mm::MINIOS_MM_PAGE_SIZE_BYTES, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE),
                "deep-mm: brk heap demand fault failed");
        vaddr_t brk2 = mm_brk(hmm, brk0);
        KASSERT(brk2 == brk0, "deep-mm: brk shrink failed");
        paddr_t dummy_pa = 0;
        KASSERT(!sv39::translate(hmm->page_table, brk0 + mm::MINIOS_MM_PAGE_SIZE_BYTES, dummy_pa),
                "deep-mm: brk shrink did not unmap page!");

        mm_destroy(hmm);

        u64 free_after = buddy::stats().free_pages;
        KASSERT(free_after >= free_with_huge + 512, "deep-mm: HugePage split/destroy leaked 2 MiB pages!");
        KASSERT(free_before <= free_after + 4, "deep-mm: HugePage split/destroy leaked page-table pages!");

        arch::smp::TlbStats tlb_after = arch::smp::tlb_stats();
        KASSERT(tlb_after.targeted_shootdowns > tlb_before.targeted_shootdowns,
                "deep-mm: targeted mm_cpumask TLB shootdown not invoked!");
        lib::kprintf(
            "[deep-mm] B2 2 MiB HugePage + split_huge_page + mprotect(W^X) "
            "+ brk + mm_cpumask: PASS (saved_ipis=%lu)\n",
            tlb_after.remote_ipis_saved);
    }

    // -----------------------------------------------------------------------
    // B3: Mini-KASAN Fault Injection (OOB Front/Rear + Quarantine UAF +
    //     Double-Free) + /proc/vmstat verification
    // -----------------------------------------------------------------------
    {
        kasan::set_panic_on_error(false);
        kasan::KasanStats kb = kasan::stats();

        // 1. Rear Heap Buffer Overflow (1 byte past payload into 0xBB redzone)
        auto* p_oob = static_cast<u8*>(kasan::alloc(32));
        KASSERT(p_oob != nullptr, "kasan::alloc failed");
        p_oob[32] = 0x99;  // Deliberate 1-byte overflow!
        KASSERT(kasan::free(p_oob) == kasan::ViolationKind::MINIOS_MM_KASAN_REAR_OOB_KIND,
                "Mini-KASAN failed to catch Rear Heap Buffer Overflow!");

        // 2. Double-Free detection on quarantined object
        KASSERT(kasan::free(p_oob) == kasan::ViolationKind::MINIOS_MM_KASAN_DOUBLE_FREE_KIND,
                "Mini-KASAN failed to catch Double-Free!");

        // 3. Front Heap Buffer Underflow (1 byte before payload into 0xCC
        // redzone)
        auto* p_under = static_cast<u8*>(kasan::alloc(24));
        KASSERT(p_under != nullptr, "kasan::alloc failed");
        p_under[-1] = 0x77;  // Deliberate 1-byte underflow!
        KASSERT(kasan::free(p_under) == kasan::ViolationKind::MINIOS_MM_KASAN_FRONT_OOB_KIND,
                "Mini-KASAN failed to catch Front Heap Buffer Underflow!");

        // 4. Use-After-Free detection via 64-slot FIFO Quarantine
        auto* p_uaf = static_cast<u8*>(kasan::alloc(48));
        KASSERT(p_uaf != nullptr, "kasan::alloc failed");
        KASSERT(kasan::free(p_uaf) == kasan::ViolationKind::MINIOS_MM_KASAN_NONE_KIND,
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
        isize vn = fs::read(vf, vbuf, sizeof(vbuf) - 1);
        fs::close(vf);
        KASSERT(vn > 100, "/proc/vmstat read returned too few bytes!");

        lib::kprintf(
            "[deep-mm] B3 Mini-KASAN (OOB=%lu, UAF=%lu, DoubleFree=%lu) + "
            "/proc/vmstat (%ld B): PASS\n",
            ka.oob_caught, ka.uaf_caught, ka.double_free_caught, static_cast<i64>(vn));
    }
}

}  // namespace mm
