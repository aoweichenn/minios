void book_images(mm::MmStruct *old, mm::MmStruct *next, const char *path) {
    auto pa = [](mm::MmStruct *m, vaddr_t va) {
        paddr_t result = 0;
        KASSERT(mm::sv39::translate(m->page_table, va, result), "book image unmapped");
        return result;
    };
    const vaddr_t entry = mm::USER_SPACE_START, stack = mm::USER_STACK_TOP - PAGE_SIZE;
    kprintf("[image] %s old_entry=%lx new_entry=%lx old_stack=%lx new_stack=%lx\n",
            path, pa(old, entry), pa(next, entry), pa(old, stack), pa(next, stack));
    kprintf("[image] entry_diff=%d stack_diff=%d before_old=%d\n",
            pa(old, entry) != pa(next, entry), pa(old, stack) != pa(next, stack),
            arch::read_satp() == mm::sv39::make_satp(old->page_table));
}
