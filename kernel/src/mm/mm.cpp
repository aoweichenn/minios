#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/mm.hpp>
#include <mm/page.hpp>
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

}  // namespace mm
