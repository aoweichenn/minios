namespace book_readers {
using namespace net;
fs::File* rx;
lib::Atomic<u32> done{0};
char received[2];

void reader(void* dst) {
    KASSERT(fs::read(rx, dst, 1) == 1, "receive");
    done.fetch_add(1, lib::MemoryOrder::Release);
    sched::exit_current(0);
}

void test() {
    rx = sock_create(SOCK_DGRAM);
    auto* tx = sock_create(SOCK_DGRAM);
    SockAddr dst{IP_LOOPBACK, 9001};
    KASSERT(sock_bind(rx, dst), "bind");
    sched::WaitQueueHead* wq = nullptr;
    KASSERT(rx->fops->poll(rx, &wq) == 4 && wq, "wq");
    sched::Task* r[2];
    for (u32 i = 0; i < 2; ++i) r[i] = sched::kthread_create("reader", reader, &received[i]);
    auto count = [wq]() {
        sync::IrqLockGuard guard(wq->lock);
        u32 n = 0;
        for (auto* p = wq->waiters.next; p != &wq->waiters; p = p->next) ++n;
        return n;
    };
    auto sample = [&]() {
        u32 runnable = 0;
        for (auto* t : r) runnable += t->state == sched::TaskState::Runnable;
        kprintf("[wait] queued=%u runnable=%u done=%u mask=%u\n", count(), runnable,
                done.load(lib::MemoryOrder::Acquire), rx->fops->poll(rx, nullptr));
    };
    while (count() != 2) sched::yield();
    sample();
    KASSERT(sock_sendto(tx, "A", 1, dst) == 1, "deliver first");
    sample();
    while (done.load(lib::MemoryOrder::Acquire) != 1 || count() != 1) sched::yield();
    sample();
    KASSERT(sock_sendto(tx, "B", 1, dst) == 1, "deliver second");
    sample();
    while (done.load(lib::MemoryOrder::Acquire) != 2) sched::yield();
    sample();
    KASSERT((received[0] == 'A' && received[1] == 'B') ||
            (received[0] == 'B' && received[1] == 'A'), "content");
    for (auto* t : r) KASSERT(sched::wait_pid(t->pid) == 0, "join");
    fs::close(tx);
    fs::close(rx);
}
}
extern "C" void book_net() {
    book_readers::test();
}
