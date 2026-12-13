// Run before launch_user_shell publishes the task. No user instruction has run.
{
    using namespace mm::sv39;
    auto *root = mm->page_table;
    u64 mapped = 0, live = 0;
    for (u64 va = mm::USER_SPACE_START; va < loaded.brk; va += PAGE_SIZE) {
        paddr_t pa = 0;
        u64 flags = 0;
        if (!translate(root, va, pa, &flags))
            continue;
        ++mapped;
        kprintf("[image] va=%lx bits=%lx\n", va, flags & 31UL);
    }
    for (u64 i = 1; i <= mm::USER_STACK_SIZE / PAGE_SIZE; ++i) {
        paddr_t pa = 0;
        if (translate(root, mm::USER_STACK_TOP - i * PAGE_SIZE, pa))
            ++live;
    }
    kprintf("[image] brk=%lx pages=%lu stack_pages=%lu sp=%lx\n",
            loaded.brk, mapped, live, loaded.user_sp);
}
