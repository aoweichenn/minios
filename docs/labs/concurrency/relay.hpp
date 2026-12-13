namespace arch::smp {
static sync::McsSpinLock mcs;
static u64 sequence = 0, guard = 0;
static u64 initial[4]{};
static void pass(u64 cpu) {
    for (usize i = 0; i < 4096; ++i) {
        sync::McsLockGuard g(mcs);
        KASSERT(guard == sequence * 37, "book: handed data");
        ++sequence;
        guard = sequence * 37;
        if (i == 0)
            initial[cpu] = sequence;
    }
}
extern "C" void book_probe() {
    four(pass);
    KASSERT(sequence == 16384 && guard == sequence * 37,
            "book: all increments");
    kprintf("[con] serial=%lu mirror=%lu entries=%lu/%lu/%lu/%lu\n", sequence,
            guard, initial[0], initial[1], initial[2], initial[3]);
    kprintf("[con] node=%lu align=%lu lock=%lu guard=%lu ticket=%lu\n",
            sizeof(sync::McsNode), alignof(sync::McsNode),
            sizeof(sync::McsSpinLock), sizeof(sync::McsLockGuard),
            sizeof(sync::TicketSpinLock));
}
} // namespace arch::smp
