namespace sched {
extern "C" void book_probe() {
    arch::IrqGuard irq;
    auto *l = setup();
    y.lock();
    auto *h = waiter(x, 4096);
    auto peak = l->weight;
    y.unlock();
    kprintf("[con] peak=%lu after_y=%lu owns_x=%d h_asleep=%d boosts=%lu\n",
            peak, l->weight, x.owner() == l, h->state == TaskState::Sleeping,
            x.boost_count());
    x.unlock();
    join(h);
    kprintf("[con] end=%lu completed=%lu\n", l->weight, completed);
}
} // namespace sched
