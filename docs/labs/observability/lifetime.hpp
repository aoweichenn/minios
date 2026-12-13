namespace io {
static void probe() {
    auto *r = uring_setup();
    auto *f = source();
    char a[] = ".....";
    FixedBuffer v{a, 5};
    KASSERT(uring_register_buffers(r, &v, 1), "register");
    fs::file_get(f);
    send(r, f, 4);
    auto after = f->refcount.load();
    fs::close(f);
    auto left = f->refcount.load();
    uring_enter(r, 1);
    KASSERT(take(r, 4) == 5, "complete");
    kprintf("[obs] queued=%u remaining=%u after=%u text=%s\n", after, left,
            f->refcount.load(), a);
    uring_destroy(r);
    fs::close(f);
}
} // namespace io
