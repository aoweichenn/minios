extern "C" void book_net() {
    // Single hart, no timer. Observe only, shut down without another schedule.
    sched::WaitQueueHead channel;
    channel.init();
    sched::WaitEntry entry{};
    auto* self = sched::current();
    auto sample = [self]() {
        kprintf("[handoff] state=%u cpu=%u linked=%u\n",
                static_cast<u32>(self->state),
                static_cast<u32>(self->on_cpu.load(lib::MemoryOrder::Acquire)),
                static_cast<u32>(!self->rq_link.empty()));
    };
    sample();
    sched::prepare_to_wait(channel, &entry);
    sample();
    channel.wake_all(fs::POLLIN);
    sample();
    sched::schedule_sleep();
    sched::finish_wait(channel, &entry);
    sample();
}
