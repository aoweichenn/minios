#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/sv39.hpp>
#include <mm/vmscan.hpp>

extern "C" {
extern char __text_start[];
extern char __text_end[];
extern char __rodata_start[];
extern char __rodata_end[];
extern char __data_start[];
extern char __kernel_end[];
}

namespace mm::sv39 {

namespace {

constexpr i32 MINIOS_MM_SV39_ROOT_LEVEL = 2;
constexpr u64 MINIOS_MM_SV39_INDEX_MASK = (1ULL << MINIOS_MM_SV39_INDEX_BITS) - 1;
constexpr vaddr_t MINIOS_MM_SV39_USER_END = 1ULL << 38;
constexpr u64 MINIOS_MM_SV39_PCI_WINDOW_BYTES = 16ULL << 20;
constexpr Range MINIOS_MM_SV39_PLIC_REGION = {0x0c000000ULL, 0x0c600000ULL};
constexpr Range MINIOS_MM_SV39_UART_REGION = {0x10000000ULL, 0x10009000ULL};

PageTable* g_kernel_root = nullptr;
u64 g_kernel_satp = 0;

bool is_canonical(vaddr_t va) {
    return va < MINIOS_MM_SV39_USER_END || va >= arch::MINIOS_ARCH_DIRECT_MAP_BASE;
}

usize vpn(vaddr_t va, i32 level) {
    return (va >> (MINIOS_MM_PAGE_OFFSET_BITS + MINIOS_MM_SV39_INDEX_BITS * level)) & MINIOS_MM_SV39_INDEX_MASK;
}

// Walk down from `root` to `target_level` (0 for 4 KiB, 1 for 2 MiB),
// allocating tables if `alloc`
u64* walk(PageTable* root, vaddr_t va, i32 target_level, bool alloc) {
    if (!root || !is_canonical(va)) {
        return nullptr;
    }
    PageTable* pt = root;
    for (i32 level = MINIOS_MM_SV39_ROOT_LEVEL; level > target_level; --level) {
        u64& pte = pt->entries[vpn(va, level)];
        if ((pte & MINIOS_MM_PTE_VALID_MASK) != 0) {
            if (pte_is_leaf(pte)) {
                return &pte;  // Encountered a megapage/gigapage leaf early
            }
            pt = arch::direct_ptr<PageTable>(pte_to_pa(pte));
        } else {
            if (!alloc) {
                return nullptr;
            }
            const auto next_pa = buddy::alloc_kernel_pages(0, true, KernelPageKind::MINIOS_MM_KERNEL_PAGE_TABLE);
            if (next_pa == 0) {
                return nullptr;
            }
            pte = pa_to_pte(next_pa, MINIOS_MM_PTE_VALID_MASK);
            pt = arch::direct_ptr<PageTable>(next_pa);
        }
    }
    return &pt->entries[vpn(va, target_level)];
}

bool fits_large_page(paddr_t pa, paddr_t end, u64 bytes) {
    return (pa & (bytes - 1)) == 0 && bytes <= end - pa;
}

void map_direct_range(PageTable* root, paddr_t start, paddr_t end, u64 flags, bool allow_large) {
    paddr_t addr = start;
    while (addr < end) {
        if (allow_large && fits_large_page(addr, end, MINIOS_MM_SV39_GIGAPAGE_BYTES)) {
            bool ok = map_gigapage(root, arch::direct_address(addr), addr, flags);
            KASSERT(ok, "sv39::map_gigapage failed");
            addr += MINIOS_MM_SV39_GIGAPAGE_BYTES;
        } else if (allow_large && fits_large_page(addr, end, MINIOS_MM_SV39_MEGAPAGE_BYTES)) {
            bool ok = map_megapage(root, arch::direct_address(addr), addr, flags);
            KASSERT(ok, "sv39::map_megapage failed");
            addr += MINIOS_MM_SV39_MEGAPAGE_BYTES;
        } else {
            bool ok = map_page(root, arch::direct_address(addr), addr, flags);
            KASSERT(ok, "sv39::map_page failed");
            addr += mm::MINIOS_MM_PAGE_SIZE_BYTES;
        }
    }
}

}  // namespace

PageTable* create_page_table() {
    const auto pa = buddy::alloc_kernel_pages(0, true, KernelPageKind::MINIOS_MM_KERNEL_PAGE_TABLE);
    return arch::direct_ptr<PageTable>(pa);
}

PageTable* create_user_page_table() {
    PageTable* pt = create_page_table();
    if (!pt) {
        return nullptr;
    }
    // 根页表低 256 项归进程所有，高 256 项只共享内核映射。
    for (usize i = MINIOS_MM_SV39_USER_ENTRIES; i < MINIOS_MM_SV39_TABLE_ENTRIES; ++i) {
        pt->entries[i] = g_kernel_root->entries[i];
    }
    return pt;
}

usize user_table_pages(const PageTable& root) {
    usize pages = 0;
    for (usize index = 0; index < MINIOS_MM_SV39_USER_ENTRIES; ++index) {
        const auto entry = root.entries[index];
        if (!(entry & MINIOS_MM_PTE_VALID_MASK) || pte_is_leaf(entry)) {
            continue;
        }
        ++pages;
        const auto* const directory = arch::direct_ptr<const PageTable>(pte_to_pa(entry));
        for (const auto child : directory->entries) {
            if ((child & MINIOS_MM_PTE_VALID_MASK) && !pte_is_leaf(child)) {
                ++pages;
            }
        }
    }
    return pages;
}

void destroy_user_page_table(PageTable* root) {
    if (!root) {
        return;
    }
    // Only free top-level entries NOT shared with g_kernel_root
    for (usize i2 = 0; i2 < MINIOS_MM_SV39_USER_ENTRIES; ++i2) {
        u64 pte2 = root->entries[i2];
        if ((pte2 & MINIOS_MM_PTE_VALID_MASK) == 0) {
            continue;
        }
        if (!pte_is_leaf(pte2)) {
            auto* l1 = arch::direct_ptr<PageTable>(pte_to_pa(pte2));
            for (usize i1 = 0; i1 < MINIOS_MM_SV39_TABLE_ENTRIES; ++i1) {
                u64 pte1 = l1->entries[i1];
                if ((pte1 & MINIOS_MM_PTE_VALID_MASK) == 0) {
                    continue;
                }
                if (!pte_is_leaf(pte1)) {
                    auto* l0 = arch::direct_ptr<PageTable>(pte_to_pa(pte1));
                    for (usize i0 = 0; i0 < MINIOS_MM_SV39_TABLE_ENTRIES; ++i0) {
                        u64 pte0 = l0->entries[i0];
                        if ((pte0 & MINIOS_MM_PTE_VALID_MASK) && (pte0 & MINIOS_MM_PTE_USER_MASK)) {
                            buddy::put_page(pte_to_pa(pte0));
                        } else if (is_swap_pte(pte0)) {
                            vmscan::swap_free_slot(swap_pte_slot(pte0));
                        }
                    }
                    buddy::free_page(arch::physical_address(l0));
                } else if ((pte1 & MINIOS_MM_PTE_USER_MASK) != 0) {
                    // User 2 MiB Level-1 HugePage
                    buddy::put_huge_page(pte_to_pa(pte1));
                }
            }
            buddy::free_page(arch::physical_address(l1));
        }
    }
    buddy::free_page(arch::physical_address(root));
}

vaddr_t next_populated(PageTable* root, vaddr_t va, vaddr_t end) {
    // 跳过未建立的整棵子树。即使申请几 GiB，也只遍历已经存在的页表。
    while (va < end) {
        auto* table = root;
        for (i32 level = MINIOS_MM_SV39_ROOT_LEVEL; level >= 0; --level) {
            const auto pte = table->entries[vpn(va, level)];
            if (pte == 0) {
                const auto span = 1ULL << (MINIOS_MM_PAGE_OFFSET_BITS + MINIOS_MM_SV39_INDEX_BITS * level);
                va = (va & ~(span - 1)) + span;
                break;
            }
            if (level == 0 || pte_is_leaf(pte)) {
                return va;
            }
            table = arch::direct_ptr<PageTable>(pte_to_pa(pte));
        }
    }
    return end;
}

bool map_page(PageTable* root, vaddr_t va, paddr_t pa, u64 flags) {
    u64* pte = walk(root, va, 0, /*alloc=*/true);
    if (!pte || *pte != 0) {
        return false;
    }
    *pte = pa_to_pte(pa, flags | MINIOS_MM_PTE_VALID_MASK | MINIOS_MM_PTE_ACCESSED_MASK | MINIOS_MM_PTE_DIRTY_MASK);
    return true;
}

bool map_megapage(PageTable* root, vaddr_t va, paddr_t pa, u64 flags) {
    KASSERT((va & (MINIOS_MM_SV39_MEGAPAGE_BYTES - 1ULL)) == 0, "megapage VA must be 2 MiB aligned");
    KASSERT((pa & (MINIOS_MM_SV39_MEGAPAGE_BYTES - 1ULL)) == 0, "megapage PA must be 2 MiB aligned");
    u64* pte = walk(root, va, 1, /*alloc=*/true);
    if (!pte || *pte != 0) {
        return false;
    }
    *pte = pa_to_pte(pa, flags | MINIOS_MM_PTE_VALID_MASK | MINIOS_MM_PTE_ACCESSED_MASK | MINIOS_MM_PTE_DIRTY_MASK);
    return true;
}

u64* prepare_megapage(PageTable* root, vaddr_t va, paddr_t& retired) {
    retired = 0;
    auto* const slot = walk(root, va, 1, true);
    if (!slot || !*slot) {
        return slot;
    }
    if (pte_is_leaf(*slot) || !(*slot & MINIOS_MM_PTE_VALID_MASK)) {
        return nullptr;
    }
    const auto table_pa = pte_to_pa(*slot);
    for (const auto entry : arch::direct_ptr<const PageTable>(table_pa)->entries) {
        if (entry) {
            return nullptr;
        }
    }
    *slot = 0;
    retired = table_pa;
    return slot;
}

bool map_gigapage(PageTable* root, vaddr_t va, paddr_t pa, u64 flags) {
    KASSERT((va & (MINIOS_MM_SV39_GIGAPAGE_BYTES - 1ULL)) == 0, "gigapage VA must be 1 GiB aligned");
    KASSERT((pa & (MINIOS_MM_SV39_GIGAPAGE_BYTES - 1ULL)) == 0, "gigapage PA must be 1 GiB aligned");
    if (root->entries[vpn(va, 2)] != 0) {
        return false;
    }
    root->entries[vpn(va, 2)] =
        pa_to_pte(pa, flags | MINIOS_MM_PTE_VALID_MASK | MINIOS_MM_PTE_ACCESSED_MASK | MINIOS_MM_PTE_DIRTY_MASK);
    return true;
}

paddr_t unmap_page(PageTable* root, vaddr_t va) {
    u64* pte = walk(root, va, 0, /*alloc=*/false);
    if (!pte || (*pte & MINIOS_MM_PTE_VALID_MASK) == 0) {
        return 0;
    }
    paddr_t pa = pte_to_pa(*pte);
    *pte = 0;
    arch::sfence_vma_addr(va);
    return pa;
}

u64* lookup_pte(PageTable* root, vaddr_t va) {
    u64* pte = walk(root, va, 0, /*alloc=*/false);
    if (!pte || (*pte & MINIOS_MM_PTE_VALID_MASK) == 0) {
        return nullptr;
    }
    return pte;
}

u64* lookup_pte_raw(PageTable* root, vaddr_t va, i32* out_level) {
    if (!root) {
        return nullptr;
    }
    if (!root || !is_canonical(va)) {
        return nullptr;
    }
    PageTable* pt = root;
    for (i32 level = MINIOS_MM_SV39_ROOT_LEVEL; level > 0; --level) {
        u64& pte = pt->entries[vpn(va, level)];
        if ((pte & MINIOS_MM_PTE_VALID_MASK) == 0) {
            return nullptr;
        }
        if (pte_is_leaf(pte)) {
            if (out_level) {
                *out_level = level;
            }
            return &pte;
        }
        pt = arch::direct_ptr<PageTable>(pte_to_pa(pte));
    }
    if (out_level) {
        *out_level = 0;
    }
    return &pt->entries[vpn(va, 0)];
}

bool split_huge_page(PageTable* root, vaddr_t va) {
    if (!root) {
        return false;
    }
    vaddr_t mega_va = va & ~(MINIOS_MM_SV39_MEGAPAGE_BYTES - 1ULL);
    i32 level = 0;
    u64* pte1 = lookup_pte_raw(root, mega_va, &level);
    if (!pte1 || level != 1) {
        return false;
    }
    if ((*pte1 & MINIOS_MM_PTE_VALID_MASK) == 0 || !pte_is_leaf(*pte1)) {
        return false;
    }
    if (buddy::pa_to_page(pte_to_pa(*pte1))->is_hugetlb()) {
        return false;
    }

    const auto l0_pa = buddy::alloc_kernel_pages(0, true, KernelPageKind::MINIOS_MM_KERNEL_PAGE_TABLE);
    if (l0_pa == 0) {
        return false;
    }

    paddr_t base_pa = pte_to_pa(*pte1);
    u64 flags = *pte1 & MINIOS_MM_PTE_FLAGS_MASK;

    // Convert single compound order-9 HugePage into 512 independent order-0
    // pages inheriting the head page's refcount!
    buddy::split_compound_huge_page(base_pa);

    auto* l0 = arch::direct_ptr<PageTable>(l0_pa);
    for (usize i = 0; i < MINIOS_MM_SV39_TABLE_ENTRIES; ++i) {
        l0->entries[i] = pa_to_pte(base_pa + i * mm::MINIOS_MM_PAGE_SIZE_BYTES, flags);
    }

    // Atomically swap Level-1 leaf for non-leaf pointer to the new Level-0 PT
    *pte1 = pa_to_pte(l0_pa, MINIOS_MM_PTE_VALID_MASK);
    arch::sfence_vma();
    return true;
}

bool translate(const PageTable* root, vaddr_t va, paddr_t& out_pa, u64* out_flags) {
    if (!root || !is_canonical(va)) {
        return false;
    }
    const PageTable* pt = root;
    for (i32 level = MINIOS_MM_SV39_ROOT_LEVEL; level >= 0; --level) {
        u64 pte = pt->entries[vpn(va, level)];
        if ((pte & MINIOS_MM_PTE_VALID_MASK) == 0) {
            return false;
        }
        if (pte_is_leaf(pte)) {
            if (!(pte & (MINIOS_MM_PTE_READ_MASK | MINIOS_MM_PTE_WRITE_MASK | MINIOS_MM_PTE_EXEC_MASK))) {
                return false;
            }
            u64 offset_mask = (1ULL << (MINIOS_MM_PAGE_OFFSET_BITS + MINIOS_MM_SV39_INDEX_BITS * level)) - 1ULL;
            out_pa = (pte_to_pa(pte) & ~offset_mask) | (va & offset_mask);
            if (out_flags) {
                *out_flags = pte & MINIOS_MM_PTE_FLAGS_MASK;
            }
            return true;
        }
        pt = arch::direct_ptr<const PageTable>(pte_to_pa(pte));
    }
    return false;
}

bool clone_user_cow(PageTable* dst, PageTable* src, usize& splits) {
    splits = 0;
    for (usize i2 = 0; i2 < MINIOS_MM_SV39_USER_ENTRIES; ++i2) {
        u64 pte2 = src->entries[i2];
        if ((pte2 & MINIOS_MM_PTE_VALID_MASK) == 0) {
            continue;
        }
        if (pte_is_leaf(pte2)) {
            continue;
        }

        auto* src_l1 = arch::direct_ptr<PageTable>(pte_to_pa(pte2));
        for (usize i1 = 0; i1 < MINIOS_MM_SV39_TABLE_ENTRIES; ++i1) {
            u64& pte1 = src_l1->entries[i1];
            if ((pte1 & MINIOS_MM_PTE_VALID_MASK) == 0) {
                continue;
            }
            if (pte_is_leaf(pte1)) {
                if ((pte1 & MINIOS_MM_PTE_USER_MASK) == 0) {
                    continue;
                }
                const auto base = (static_cast<u64>(i2) << 30) | (static_cast<u64>(i1) << 21);
                const auto pa = pte_to_pa(pte1);
                if (buddy::pa_to_page(pa)->is_hugetlb()) {
                    if (!(pte1 & MINIOS_MM_PTE_SHARED_HUGE_MASK)) {
                        pte1 = (pte1 & ~MINIOS_MM_PTE_WRITE_MASK) | MINIOS_MM_PTE_COW_MASK;
                    }
                    buddy::get_page(pa);
                    if (!map_megapage(dst, base, pa, pte1 & MINIOS_MM_PTE_FLAGS_MASK)) {
                        buddy::put_huge_page(pa);
                        return false;
                    }
                    continue;
                }
                // Transparent huge pages can still be split for base-page COW.
                if (!split_huge_page(src, base)) {
                    return false;
                }
                ++splits;
            }

            auto* src_l0 = arch::direct_ptr<PageTable>(pte_to_pa(pte1));
            for (usize i0 = 0; i0 < MINIOS_MM_SV39_TABLE_ENTRIES; ++i0) {
                u64& src_pte = src_l0->entries[i0];
                vaddr_t va = (static_cast<u64>(i2) << 30) | (static_cast<u64>(i1) << 21) | (static_cast<u64>(i0) << 12);
                if (is_swap_pte(src_pte)) {
                    // Preserve swapped-out cold pages across fork without
                    // swapping in!
                    u64 slot = swap_pte_slot(src_pte);
                    vmscan::swap_dup_slot(slot);
                    u64* dst_pte = walk(dst, va, 0, /*alloc=*/true);
                    if (!dst_pte) {
                        vmscan::swap_free_slot(slot);
                        return false;
                    }
                    *dst_pte = src_pte;
                    continue;
                }
                if ((src_pte & MINIOS_MM_PTE_VALID_MASK) == 0 || (src_pte & MINIOS_MM_PTE_USER_MASK) == 0) {
                    continue;
                }

                // 私有只读页后续可能被 mprotect 改为可写，仍须保留写时复制语义。
                if ((src_pte & MINIOS_MM_PTE_SHARED_FILE_MASK) == 0) {
                    src_pte = (src_pte & ~MINIOS_MM_PTE_WRITE_MASK) | MINIOS_MM_PTE_COW_MASK;
                }

                paddr_t page_pa = pte_to_pa(src_pte);
                u64 flags = src_pte & MINIOS_MM_PTE_FLAGS_MASK;

                buddy::get_page(page_pa);
                if (!map_page(dst, va, page_pa, flags)) {
                    buddy::put_page(page_pa);
                    return false;
                }
            }
        }
    }
    arch::sfence_vma();
    return true;
}

void init_kernel_mapping(const MemoryMap& usable) {
    g_kernel_root = create_page_table();
    KASSERT(g_kernel_root != nullptr, "Failed to allocate kernel root page table");

    // 1. MMIO Devices on QEMU virt:
    //    - PLIC: 0x0c00_0000 .. 0x0c60_0000 (3 x 2 MiB megapages)
    //    - UART0 & VirtIO MMIO slots: 0x1000_0000 .. 0x1000_9000 (4 KiB pages)
    map_direct_range(g_kernel_root, MINIOS_MM_SV39_PLIC_REGION.start, MINIOS_MM_SV39_PLIC_REGION.end,
                     MINIOS_MM_PTE_READ_MASK | MINIOS_MM_PTE_WRITE_MASK, true);
    map_direct_range(g_kernel_root, MINIOS_MM_SV39_UART_REGION.start, MINIOS_MM_SV39_UART_REGION.end,
                     MINIOS_MM_PTE_READ_MASK | MINIOS_MM_PTE_WRITE_MASK, false);
    for (u64 off = 0; off < MINIOS_MM_SV39_PCI_WINDOW_BYTES; off += MINIOS_MM_SV39_MEGAPAGE_BYTES) {
        map_megapage(g_kernel_root, MINIOS_MM_PCI_ECAM_VA + off, MINIOS_MM_PCI_ECAM_PA + off,
                     MINIOS_MM_PTE_READ_MASK | MINIOS_MM_PTE_WRITE_MASK);
        map_megapage(g_kernel_root, MINIOS_MM_PCI_MMIO_VA + off, MINIOS_MM_PCI_MMIO_PA + off,
                     MINIOS_MM_PTE_READ_MASK | MINIOS_MM_PTE_WRITE_MASK);
    }

    // 2. Kernel ELF sections with strict W^X permissions (4 KiB granularity):
    paddr_t text_start = arch::physical_address(__text_start);
    paddr_t text_end = arch::physical_address(__text_end);
    paddr_t rodata_start = arch::physical_address(__rodata_start);
    paddr_t rodata_end = arch::physical_address(__rodata_end);
    paddr_t data_start = arch::physical_address(__data_start);
    paddr_t kernel_end = arch::physical_address(__kernel_end);

    map_direct_range(g_kernel_root, text_start, text_end, MINIOS_MM_PTE_READ_MASK | MINIOS_MM_PTE_EXEC_MASK, false);
    map_direct_range(g_kernel_root, rodata_start, rodata_end, MINIOS_MM_PTE_READ_MASK, false);
    map_direct_range(g_kernel_root, data_start, kernel_end, MINIOS_MM_PTE_READ_MASK | MINIOS_MM_PTE_WRITE_MASK, false);

    // 映射页描述符和可用 RAM，跳过固件保留区与物理空洞。
    for (const auto range : usable) {
        const auto start = range.start < kernel_end ? kernel_end : range.start;
        if (start < range.end) {
            map_direct_range(g_kernel_root, start, range.end, MINIOS_MM_PTE_READ_MASK | MINIOS_MM_PTE_WRITE_MASK, true);
        }
    }

    g_kernel_satp = make_satp(g_kernel_root, 0);
    enable_kernel_paging();
}

void enable_kernel_paging() {
    arch::write_satp(g_kernel_satp);
    arch::sfence_vma();
}

PageTable* kernel_root() {
    return g_kernel_root;
}
u64 kernel_satp() {
    return g_kernel_satp;
}

}  // namespace mm::sv39
