// Included in the loader's translation unit in the temporary build.
namespace proc::elf {
void verify_segment(mm::MmStruct* m, const u8* bytes, const Elf64Phdr* h) {
    u64 copied = 0, zeroed = 0;
    for (u64 i=0; i<h->p_memsz; ++i) {
        u64 va = h->p_vaddr+i;
        auto* pte = mm::sv39::lookup_pte(m->page_table, va);
        KASSERT(pte && (*pte & mm::sv39::PTE_U), "resident image");
        u64 pa = mm::sv39::pte_to_pa(*pte) + (va & (PAGE_SIZE-1));
        u8 got = *reinterpret_cast<const u8*>(pa);
        if (i < h->p_filesz) {
            KASSERT(got == bytes[h->p_offset+i], "segment byte");
            ++copied;
        } else {
            KASSERT(got == 0, "segment tail");
            ++zeroed;
        }
    }
    kprintf("[load] off=%lx va=%lx flags=%x copied=%lu zeros=%lu\n",
            h->p_offset,h->p_vaddr,h->p_flags,copied,zeroed);
}
}
