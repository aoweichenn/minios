namespace arch::smp {
static Atomic<u64> step{0};
static sync::McsSpinLock mcs;
static sync::McsNode nodes[3];
static u64 before = 0, after = 0, order = 0;
static bool empty_next = false, c_linked = false, tail_was_c = false;
extern "C" void book_between(sync::McsNode *node, sync::McsNode *prev) {
    if (node == &nodes[1]) {
        KASSERT(prev == &nodes[0], "book: B after A");
        step.store(2, O::Release);
        until(step, 4);
    }
}
extern "C" void book_after(sync::McsNode *node) {
    if (node == &nodes[2])
        step.store(3, O::Release);
}
extern "C" void book_lost(sync::McsNode *expected) {
    tail_was_c = expected == &nodes[2];
    step.store(4, O::Release);
}
static void enter(u64 cpu) {
    auto i = role(cpu);
    if (i == 3)
        return;
    auto &n = nodes[i];
    if (i)
        until(step, i);
    mcs.lock(n);
    order = 10 * order + i + 1;
    if (!i) {
        step.store(1, O::Release);
        until(step, 3);
        empty_next = !n.next.load(O::Acquire);
        c_linked = nodes[1].next.load(O::Acquire) == &nodes[2];
        before = n.locked.load();
    }
    if (i == 1)
        after = n.locked.load();
    mcs.unlock(n);
}
extern "C" void book_probe() {
    four(enter);
    kprintf("[con] a_next_empty=%d b_next_c=%d cas_saw_c=%d order=%lu "
            "flags=%lu/%lu\n",
            empty_next, c_linked, tail_was_c, order, before, after);
}
} // namespace arch::smp
