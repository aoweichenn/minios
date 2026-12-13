extern "C" void book_tick(u64) {
    auto *t=sched::current();
    auto chosen=select_oom_victim();
    KASSERT(t==chosen.task && chosen.score==1,"the sole test process");
    KASSERT(oom_kill_victim(&chosen),"mark");
    kprintf("[vm] selected_self=%d score=%lu marked=%d count=%lu return_pending=1\n",
            chosen.task==t, chosen.score, t->oom_killed.load(lib::MemoryOrder::Acquire),
            stats().oom_kills);
}
