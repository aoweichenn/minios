namespace fs::book {
struct Ends {
    File *r = nullptr, *w = nullptr;
    void init() { KASSERT(create_pipe(r, w), "pipe"); }
    void finish() { close(r); close(w); }
};
u32 mask(File* f) { return f->fops->poll(f, nullptr); }
sched::WaitQueueHead* queue(File* f) {
    sched::WaitQueueHead* q = nullptr;
    f->fops->poll(f, &q);
    KASSERT(q, "target wq");
    return q;
}
EventPoll* instance(File* f) { return static_cast<EventPoll*>(f->priv); }
u32 size(lib::ListHead& head) {
    u32 n = 0;
    for (auto* p = head.next; p != &head; p = p->next) {
        KASSERT(n < 256, "unexpected list length");
        ++n;
    }
    return n;
}
u32 ready(File* ep) { return size(instance(ep)->ready_list); }
void add(File* ep, File* f, u32 flags, u64 id) {
    EpollEvent ev{flags, id};
    KASSERT(epoll_ctl(ep, EPOLL_CTL_ADD, f, &ev), "ADD");
}
void mod(File* ep, File* f, u32 flags, u64 id) {
    EpollEvent ev{flags, id};
    KASSERT(epoll_ctl(ep, EPOLL_CTL_MOD, f, &ev), "MOD");
}
void del(File* ep, File* f) {
    KASSERT(epoll_ctl(ep, EPOLL_CTL_DEL, f, nullptr), "DEL");
}
void test();
}
extern "C" void book_events() { fs::book::test(); }
