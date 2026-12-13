namespace net {
namespace {
lib::Atomic<u32> phase{0};
fs::File* rx;
char byte = '-';
isize count = -1;

void first(void*) {
    count = fs::read(rx, &byte, 1);
    phase.store(3, lib::MemoryOrder::Release);
    sched::exit_current(0);
}
}

void book_gap() {
    if (phase.load(lib::MemoryOrder::Acquire) != 0) return;
    phase.store(1, lib::MemoryOrder::Release);
    while (phase.load(lib::MemoryOrder::Acquire) == 1) sched::yield();
}

void contest() {
    rx = sock_create(SOCK_DGRAM);
    auto* tx = sock_create(SOCK_DGRAM);
    SockAddr dst{IP_LOOPBACK, 9001};
    KASSERT(sock_bind(rx, dst), "bind");
    sched::WaitQueueHead* q = nullptr;
    KASSERT(rx->fops->poll(rx, &q) == 4 && q, "queue");
    KASSERT(sock_sendto(tx, "A", 1, dst) == 1, "send A");
    auto* t = sched::kthread_create("first", first, nullptr);
    while (phase.load(lib::MemoryOrder::Acquire) != 1) sched::yield();
    char a = '-';
    KASSERT(fs::read(rx, &a, 1) == 1 && a == 'A', "second takes A");
    phase.store(2, lib::MemoryOrder::Release);
    auto waiting = [q]() {
        sync::IrqLockGuard guard(q->lock);
        return !q->waiters.empty();
    };
    while (phase.load(lib::MemoryOrder::Acquire) != 3 && !waiting()) sched::yield();
    const bool queued = waiting();
    KASSERT(sock_sendto(tx, "B", 1, dst) == 1, "send B");
    KASSERT(sched::wait_pid(t->pid) == 0, "join");
    KASSERT(phase.load(lib::MemoryOrder::Acquire) == 3, "finished");
    const u32 mask = rx->fops->poll(rx, nullptr);
    char rest = '-';
    if (mask & fs::POLLIN) KASSERT(fs::read(rx, &rest, 1) == 1, "remaining B");
    kprintf("[contest] requeued=%u first=%ld/%c second=%c mask=%u rest=%c\n",
            static_cast<u32>(queued), count, byte, a, mask, rest);
    KASSERT(sock_sendto(tx, "", 0, dst) == 0 && fs::read(rx, &rest, 1) == 0 &&
            rx->fops->poll(rx, nullptr) == 4, "genuine empty message");
    fs::close(tx);
    fs::close(rx);
}
}
extern "C" void book_net() { net::contest(); }
