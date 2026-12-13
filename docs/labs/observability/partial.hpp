namespace io {
static void probe() {
    auto *r = uring_setup();
    auto *f = source();
    char a[] = "aaaa", b[] = "bbbb", c[] = "cccc";
    FixedBuffer good[] = {{a, 4}, {b, 4}}, update[] = {{c, 4}, {nullptr, 1}};
    KASSERT(uring_register_buffers(r, good, 2), "register");
    bool result = uring_register_buffers(r, update, 2);
    send(r, f, 1, 0, 2, 0);
    send(r, f, 2, 1, 2, 2);
    uring_enter(r, 2);
    KASSERT(take(r, 1) == 2 && take(r, 2) == 2, "read");
    kprintf("[obs] accepted=%d count=%lu old=%s/%s candidate=%s\n", result,
            r->num_fixed_bufs, a, b, c);
    fs::close(f);
    uring_destroy(r);
}
} // namespace io
