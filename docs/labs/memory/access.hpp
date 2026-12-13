#pragma once
#include "common.hpp"
namespace lab {
inline void run(paddr_t) {
    constexpr u64 bits = PTE_A | PTE_D;
    constexpr vaddr_t va = 0x50000000;
    auto* root = kernel_root();
    const u64 frame = data_page();
    KASSERT(!root->entries[1] && map_page(root, va, frame, PTE_R | PTE_W), "mapping");
    arch::sfence_vma();
    volatile u64* pte = lookup_pte(root, va);
    auto* view = reinterpret_cast<volatile u64*>(va);
    auto* direct = reinterpret_cast<volatile u64*>(frame);
    KASSERT(pte && (*pte & bits) == bits, "pre-set flags");
    const u64 initial = *pte;
    *pte = initial & ~bits;
    arch::sfence_vma_addr(va);
    *direct = 41;
    const u64 after_direct = *pte;
    u64 old = *view;
    const u64 after_read = *pte;
    *view = old + 1;
    const u64 after_write = *pte;
    kprintf("[access] pa=%lx init=%lx direct=%lx read=%lx write=%lx value=%lu\n",
            frame, initial, after_direct, after_read, after_write, u64(*direct));
    KASSERT(old == 41 && *direct == 42, "alias mismatch");
    KASSERT(!(after_direct & PTE_D) && (after_read & bits) == PTE_A &&
            (after_write & bits) == bits, "expected hardware A/D updates");
    // Observe another epoch. Both translations now read the same 42.
    *pte = *pte & ~PTE_D;
    arch::sfence_vma_addr(va);
    *direct = 43;
    const u64 next = *view;
    KASSERT(next == 43 && !(*pte & PTE_D), "D tracked a different alias");
    kprintf("[epoch] value=%lu alias_dirty=%u\n", next, unsigned(!!(*pte & PTE_D)));
    KASSERT(unmap_page(root, va) == frame, "unmap");
    buddy::free_page(frame);
}
}  // namespace lab
