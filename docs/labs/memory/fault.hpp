#pragma once
#include "common.hpp"
namespace lab {
constexpr vaddr_t edge = 0x50001000;
constexpr u64 sum_mask = 1ULL << 18;
inline PageTable* writer;
inline volatile u64 faults;
inline volatile u64 copies;
inline bool shared;
inline paddr_t lookup(PageTable* root, vaddr_t va) {
    paddr_t pa;
    KASSERT(translate(root, va, pa), "missing translation");
    return pa;
}
inline u32 count(PageTable* root) {
    return *reinterpret_cast<volatile u32*>(lookup(root, edge - 4));
}
inline u64 bytes(PageTable* root) {
    return *reinterpret_cast<volatile u64*>(lookup(root, edge));
}

// A deliberately narrow resolver for two private, singly mapped pages.
// The only other possible owner is the inactive clone. No preemption or SMP.
inline void resolve(arch::trap::TrapFrame* tf) {
    const u64 n = faults;
    KASSERT(writer && arch::read_satp() == make_satp(writer), "wrong address space");
    KASSERT(n < 2 && tf->scause == 15 && tf->stval == (n == 0 ? edge - 4 : edge),
            "unexpected fault");
    u64* slot = lookup_pte(writer, tf->stval);
    constexpr u64 mask = PTE_V | PTE_R | PTE_W | PTE_U | PTE_COW;
    KASSERT(slot && (*slot & mask) == (PTE_V | PTE_R | PTE_U | PTE_COW), "not COW");
    paddr_t old = pte_to_pa(*slot);
    const u32 refs = buddy::pa_to_page(old)->refcount.load();
    KASSERT(refs == (shared ? 2 : 1), "unexpected page sharing");
    KASSERT(count(writer) == (n == 0 ? 0xffffffffU : 0) && bytes(writer) == 1000,
            "incorrect state before retry");
    const u16 code = *reinterpret_cast<const u16*>(tf->sepc);
    KASSERT(code == (n == 0 ? 0xc1d4 : 0xe588) && tf->regs[10] == 1024, "store encoding");
    kprintf("[fault] n=%lu pc=%lx op=%x va=%lx count=%u bytes=%lu a0=%lu refs=%u\n",
            n, tf->sepc, unsigned(code), tf->stval, count(writer), bytes(writer), tf->regs[10], refs);
    paddr_t target = old;
    if (refs == 2) {
        target = data_page();
        memcpy(reinterpret_cast<void*>(target), reinterpret_cast<void*>(old), PAGE_SIZE);
        copies = copies + 1;
    }
    u64 flags = ((*slot & 0x3ff) & ~PTE_COW) | PTE_W;
    kprintf("[pte] before=%lx after=%lx\n", *slot, pa_to_pte(target, flags));
    *slot = pa_to_pte(target, flags);
    arch::sfence_vma_addr(tf->stval);
    if (target != old) KASSERT(buddy::put_page(old) == 1, "old page ownership");
    faults = n + 1;
    // Do not advance sepc. Restore the saved registers and retry this store.
}
inline void exercise(bool keep) {
    auto start = buddy::stats();
    KASSERT((kernel_root()->entries[1] & PTE_V) == 0, "experiment requires private L2[1]");
    writer = create_user_page_table();
    auto* peer = create_user_page_table();
    KASSERT(writer && peer, "root allocation");
    paddr_t left = data_page(), right = data_page();
    *reinterpret_cast<u32*>(left + PAGE_SIZE - 4) = 0xffffffffU;
    *reinterpret_cast<u64*>(right) = 1000;
    constexpr u64 rw = PTE_R | PTE_W | PTE_U;
    KASSERT(map_page(writer, edge - PAGE_SIZE, left, rw) &&
            map_page(writer, edge, right, rw) && clone_user_cow(peer, writer), "setup");
    shared = keep;
    if (!keep) destroy_user_page_table(peer);
    faults = 0;
    copies = 0;
    const u64 setup = start.free_pages - free_count();
    KASSERT(setup == (keep ? 8 : 5), "table cost");
    activate(writer);
    const u64 saved = arch::read_sstatus();
    KASSERT(!(saved & (arch::SSTATUS_SIE | sum_mask)), "need SIE=SUM=0 before probe");
    // Single S-mode access window, not an entry to user mode.
    asm volatile("csrs sstatus, %0\n"
                 "mv a1, %1\n"
                 "lw a3, 4(a1)\nld a0, 8(a1)\n"
                 "addi a0, a0, 24\naddi a3, a3, 1\n"
                 "c.sw a3, 4(a1)\nc.sd a0, 8(a1)\n"
                 "csrc sstatus, %0\n"
                 :: "r"(sum_mask), "r"(edge - 8) : "a0", "a1", "a3", "memory");
    activate(kernel_root());
    KASSERT(faults == 2 && copies == (keep ? 2 : 0), "fault totals");
    KASSERT(count(writer) == 0 && bytes(writer) == 1024, "retry lost an update");
    if (keep) KASSERT(count(peer) == 0xffffffffU && bytes(peer) == 1000, "clone changed");
    const u64 peak = start.free_pages - free_count();
    KASSERT(peak == setup + copies, "copy accounting");
    kprintf("[result] keep=%u setup=%lu peak=%lu faults=%lu copies=%lu count=%u bytes=%lu\n",
            unsigned(keep), setup, peak, u64(faults), u64(copies), count(writer), bytes(writer));
    if (keep) destroy_user_page_table(peer);
    destroy_user_page_table(writer);
    writer = nullptr;
    restored(start);
}
inline void run(paddr_t) {
    exercise(true);
    exercise(false);
}
}  // namespace lab
