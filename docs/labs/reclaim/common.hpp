// Appended to kernel/mm/vmscan.cpp in a temporary lesson-16 snapshot.
#include <arch/percpu.hpp>
#include <fs/vfs.hpp>
#include <mm/kasan.hpp>

namespace mm::vmscan {
[[maybe_unused]] constexpr u32 RW = VM_READ | VM_WRITE;
[[maybe_unused]] constexpr u64 READ = arch::EXC_LOAD_PAGE_FAULT;
[[maybe_unused]] constexpr u64 WRITE = arch::EXC_STORE_PAGE_FAULT;
[[maybe_unused]] constexpr usize P = PAGE_SIZE;
[[maybe_unused]] constexpr usize M = sv39::MEGAPAGE_SIZE;
[[maybe_unused]] constexpr vaddr_t B = USER_MMAP_BASE;

[[maybe_unused]] static u64 &leaf(MmStruct *m, vaddr_t va, int want = 0) {
    int level = -1;
    u64 *p = sv39::lookup_pte_raw(m->page_table, va, &level);
    KASSERT(p && level == want, "book: unexpected walk level");
    return *p;
}

[[maybe_unused]] static paddr_t physical(MmStruct *m, vaddr_t va) {
    paddr_t pa = 0;
    KASSERT(sv39::translate(m->page_table, va, pa), "book: unmapped");
    return pa;
}

[[maybe_unused]] static u32 refs(paddr_t pa) {
    return buddy::pa_to_page(pa)->refcount.load(lib::MemoryOrder::Acquire);
}

[[maybe_unused]] static MmStruct *fresh(usize n) {
    auto *m = mm_create();
    KASSERT(m && mm_mmap_anon(m, 0, P*n, RW) == B, "book: mmap");
    for (usize i = 0; i < n; ++i)
        KASSERT(do_page_fault(m, B+i*P, WRITE), "book: demand");
    return m;
}

[[maybe_unused]] static void audit() {
    const auto s = stats();
    KASSERT(!s.active_pages && !s.inactive_pages && !s.rmap_entries &&
            !s.swap_used_slots && !s.zswap_compressed_pages && !s.zswap_stored_bytes,
            "book: leftover tracked pages or slots");
}
