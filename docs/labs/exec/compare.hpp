// Within elf::load, after all the pages of one PT_LOAD have been populated.
{
    u64 zeros = 0;
    for (u64 j = 0; j < ph->p_memsz; ++j) {
        paddr_t actual = 0;
        KASSERT(mm::sv39::translate(mm->page_table, ph->p_vaddr+j, actual),
                "missing image byte");
        u8 expected = 0;
        if (j < ph->p_filesz)
            expected = elf_data[ph->p_offset+j];
        else
            ++zeros;
        KASSERT(*reinterpret_cast<const u8 *>(actual) == expected,
                "segment content mismatch");
    }
    kprintf("[checked] va=%lx copied=%lu zero=%lu\n",
            ph->p_vaddr, ph->p_filesz, zeros);
}
