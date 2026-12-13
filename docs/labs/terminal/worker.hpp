namespace net {
extern "C" void book_probe() {
    net::init();
    u64 deadline = arch::timer::ticks() + 100;
    while (!book_done.load() && arch::timer::ticks() < deadline) sched::yield();
    KASSERT(book_done.load(), "worker");
}
}  // namespace net
