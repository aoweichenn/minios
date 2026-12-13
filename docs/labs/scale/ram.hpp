#include "mm/buddy.hpp"
#include "mm/sv39.hpp"
#include "lib/string.hpp"
namespace scale {
using namespace mm::sv39;
u64 count[3]{}, tables{};

void walk(PageTable* table, int level) {
    ++tables;
    for (u64 pte : table->entries) {
        if (!(pte & PTE_V)) continue;
        if (pte_is_leaf(pte)) {
            ++count[level];
            u64 align = 1UL << (12 + 9 * level);
            KASSERT(!(pte_to_pa(pte) & (align - 1)), "misaligned leaf");
            KASSERT(!(pte & PTE_U) && !((pte & PTE_W) && (pte & PTE_X)), "permissions");
        } else {
            KASSERT(level > 0, "level");
            walk(reinterpret_cast<PageTable*>(pte_to_pa(pte)), level - 1);
        }
    }
}

void address(vaddr_t va, paddr_t expected) {
    paddr_t pa = 0;
    u64 flags = 0;
    KASSERT(translate(kernel_root(), va, pa, &flags) && pa == expected, "address");
    KASSERT((flags & (PTE_R | PTE_W | PTE_X | PTE_U)) == (PTE_R | PTE_W), "rw");
    kprintf("[scale] va=%lx root=%lu pa=%lx\n", va, (va >> 30) & 511, pa);
}

void inspect() {
    walk(kernel_root(), 2);
    kprintf("[scale] leaves=%lu/%lu/%lu tables=%lu\n", count[2], count[1], count[0], tables);
    address(PCI_ECAM_VA + 0x8010, PCI_ECAM_PA + 0x8010);
    address(PCI_MMIO_VA + 0x104020, PCI_MMIO_PA + 0x104020);
    paddr_t unused;
    KASSERT(!translate(kernel_root(), PCI_MMIO_PA, unused), "reserved user root");
    auto s = mm::buddy::stats();
    address(0x80000000UL + s.total_pages * PAGE_SIZE - 1,
            0x80000000UL + s.total_pages * PAGE_SIZE - 1);
    alignas(8) u8 src[64], dst[64];
    for (usize i = 0; i < 64; ++i) src[i] = static_cast<u8>(i + 1);
    usize checks = 0;
    for (usize a = 0; a < 8; ++a) {
        for (usize b = 0; b < 8; ++b) {
            for (usize n = 0; n <= 48; ++n) {
                memset(dst, 0xaa, sizeof(dst));
                memcpy(dst + b, src + a, n);
                for (usize i = 0; i < 64; ++i)
                    KASSERT(dst[i] == (i >= b && i < b+n ? src[a+i-b] : 0xaa), "copy");
                memset(dst + b, 0x5c, n);
                for (usize i = 0; i < 64; ++i)
                    KASSERT(dst[i] == (i >= b && i < b+n ? 0x5c : 0xaa), "fill");
                ++checks;
            }
        }
    }
    kprintf("[scale] copy+fill cases=%lu\n", checks);
}
}  // namespace scale
