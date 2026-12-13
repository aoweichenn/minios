namespace fs::book {
void test() {
    Ends p;
    p.init();
    auto* q = queue(p.r);
    File* ep = epoll_create();
    auto count = [&]() {
        kprintf("[book] [links] refs=%u items=%u callbacks=%u ready=%u\n",
                p.r->refcount.load(lib::MemoryOrder::Acquire), size(instance(ep)->items),
                size(q->waiters), ready(ep));
    };
    add(ep, p.r, EPOLLIN | EPOLLET, 101);
    add(ep, p.r, EPOLLIN | EPOLLET, 102);
    KASSERT(write(p.w, "x", 1) == 1, "write");
    count();
    mod(ep, p.r, EPOLLIN | EPOLLET, 103);
    EpollEvent out[2]{};
    KASSERT(epoll_wait(ep, out, 2, 0) == 2, "two");
    u64 a = out[0].data, b = out[1].data;
    count();
    del(ep, p.r);
    count();
    KASSERT(write(p.w, "y", 1) == 1, "second");
    KASSERT(epoll_wait(ep, out, 2, 0) == 1, "remaining");
    kprintf("[book] [tags] first=%lu,%lu second=%lu\n", a, b, out[0].data);
    close(ep);
    KASSERT(q->waiters.empty(), "detached");
    p.finish();
}
}
