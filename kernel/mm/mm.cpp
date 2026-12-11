#include <mm/mm.hpp>

#include <arch/csr.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/slub.hpp>
#include <mm/sv39.hpp>

extern "C" {
extern char __text_start[];
extern char __rodata_start[];
extern char __kernel_end[];
}

namespace mm {

dtb::SystemInfo init(paddr_t dtb_pa) {
    dtb::SystemInfo info = dtb::parse(dtb_pa);
    u64 dtb_sz = dtb::blob_size(dtb_pa);

    kprintf("\n------------------------------------------------------------\n");
    kprintf("[mm] Initializing Memory Subsystem (Phase 2)\n");
    kprintf("------------------------------------------------------------\n");
    kprintf("[mm] DTB parsed: RAM=[0x%016lx, +0x%lx (%lu MiB)], CPUs=%u\n",
            info.ram_base, info.ram_size,
            static_cast<u64>(info.ram_size / (1024UL * 1024UL)),
            info.cpu_count);

    // 1. Buddy physical page frame allocator
    buddy::init(info.ram_base, info.ram_size,
                reinterpret_cast<paddr_t>(__kernel_end), dtb_pa, dtb_sz);
    BuddyStats bst = buddy::stats();
    kprintf(
        "[mm] Buddy ready: total=%lu pages, managed=%lu pages (%lu MiB free)\n",
        bst.total_pages, bst.managed_pages,
        static_cast<u64>((bst.free_pages * PAGE_SIZE) / (1024UL * 1024UL)));

    // 2. Sv39 3-level page table (with W^X on ELF sections & 2 MiB megapages
    // for RAM)
    sv39::init_kernel_mapping(info.ram_base, info.ram_size);
    kprintf("[mm] Sv39 paging enabled: satp=0x%016lx (MODE=Sv39)\n",
            arch::read_satp());

    // 3. Per-CPU SLUB object cache allocator
    slub::init();
    kprintf("[mm] Per-CPU SLUB initialized (8 size classes: 16B .. 2048B)\n");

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
        KASSERT((blocks[order] & ((PAGE_SIZE << order) - 1ULL)) == 0,
                "Buddy block alignment violation");
        auto *bytes = reinterpret_cast<u8 *>(blocks[order]);
        KASSERT(bytes[0] == 0 && bytes[(PAGE_SIZE << order) - 1] == 0,
                "Buddy zeroed page check failed");
        bytes[0] = static_cast<u8>(0xA0 + order);
    }

    // Free in reverse order to force full recursive buddy coalescing
    for (int order = 6; order >= 0; --order) {
        buddy::free_pages(blocks[order], static_cast<usize>(order));
    }

    u64 free_after = buddy::stats().free_pages;
    KASSERT(free_before == free_after,
            "Buddy free_pages mismatch (page leak!)");
    kprintf("[phase2] Buddy split & coalesce (orders 0..6): PASS (free=%lu "
            "pages)\n",
            free_after);

    // --- Test 2: Sv39 translation, W^X permissions, dynamic map/unmap ---
    paddr_t pa = 0;
    u64 flags = 0;
    bool ok =
        sv39::translate(sv39::kernel_root(),
                        reinterpret_cast<vaddr_t>(__text_start), pa, &flags);
    KASSERT(ok && pa == reinterpret_cast<paddr_t>(__text_start),
            ".text VA translation mismatch");
    KASSERT((flags & sv39::PTE_R) && (flags & sv39::PTE_X) &&
                !(flags & sv39::PTE_W),
            ".text must be R+X and non-writable (W^X)");

    ok = sv39::translate(sv39::kernel_root(),
                         reinterpret_cast<vaddr_t>(__rodata_start), pa, &flags);
    KASSERT(ok && (flags & sv39::PTE_R) && !(flags & sv39::PTE_W) &&
                !(flags & sv39::PTE_X),
            ".rodata must be read-only");

    // Dynamically map a high kernel test VA (192 GiB, L2 index 192 — safe even
    // with 64+ GiB RAM!)
    paddr_t test_pa = buddy::alloc_page(/*zeroed=*/true);
    vaddr_t test_va = 0x3000000000ULL;
    KASSERT(sv39::map_page(sv39::kernel_root(), test_va, test_pa,
                           sv39::PTE_R | sv39::PTE_W),
            "Dynamic Sv39 map_page failed");
    arch::sfence_vma_addr(test_va);

    *reinterpret_cast<volatile u64 *>(test_va) = 0xDEADBEEFCAFEBABEULL;
    KASSERT(*reinterpret_cast<volatile u64 *>(test_pa) == 0xDEADBEEFCAFEBABEULL,
            "Sv39 VA->PA alias write verification failed");

    paddr_t unmapped = sv39::unmap_page(sv39::kernel_root(), test_va);
    KASSERT(unmapped == test_pa, "Sv39 unmap_page returned wrong PA");
    buddy::free_page(test_pa);
    kprintf("[phase2] Sv39 W^X & dynamic VA/PA mapping: PASS\n");

    // --- Test 3: Per-CPU SLUB stress test + large allocation + C++20
    // new/delete
    // ---
    constexpr usize N = 256;
    static void *ptrs[N]{};
    for (usize i = 0; i < N; ++i) {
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
        memset(ptrs[i], static_cast<int>(i & 0xFF), sz);
    }
    for (usize i = 0; i < N; ++i) {
        auto *bytes = static_cast<u8 *>(ptrs[i]);
        KASSERT(bytes[0] == static_cast<u8>(i & 0xFF),
                "SLUB object corruption detected");
        slub::kfree(ptrs[i]);
    }

    struct CppObj {
        u64 a;
        u64 b;
        CppObj(u64 x, u64 y) : a(x), b(y) {}
        u64 sum() const { return a + b; }
    };
    auto *obj = new CppObj(12345, 67890);
    KASSERT(obj != nullptr && obj->sum() == 80235, "C++ operator new failed");
    delete obj;

    slub::SlubStats sst = slub::stats();
    KASSERT(sst.live_objects == 0, "SLUB live_objects leak detected");
    kprintf("[phase2] Per-CPU SLUB & C++ new/delete: PASS (allocs=%lu, "
            "frees=%lu, live=%lu)\n",
            sst.total_allocs, sst.total_frees, sst.live_objects);
}

} // namespace mm
