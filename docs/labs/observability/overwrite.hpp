namespace io {
static void probe() {
    auto *f = source();
    auto *r = uring_setup();
    char buf[] = "-----", saved[6]{};
    FixedBuffer v{buf, 5};
    KASSERT(uring_register_buffers(r, &v, 1), "register");
    send(r, f, 1, 0, 5, 0);
    uring_enter(r, 1);
    memcpy(saved, buf, 6);
    send(r, f, 2, 0, 2, 8);
    uring_enter(r, 2);
    auto ready = r->cq_ready();
    auto one = take(r, 1);
    kprintf("[obs] before=%s ready=%u first=%ld now=%s second=%ld\n", saved,
            ready, one, buf, take(r, 2));
    fs::close(f);
    uring_destroy(r);
}
} // namespace io
