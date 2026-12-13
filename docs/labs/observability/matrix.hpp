namespace io {
static void probe() {
    auto *r = uring_setup();
    auto *f = source();
    u64 tries = 0, short_buffer = 0, short_file = 0, empty = 0, full = 0;
    for (usize cap = 1; cap <= 8; ++cap) {
        char buf[10];
        FixedBuffer v{buf + 1, cap};
        KASSERT(uring_register_buffers(r, &v, 1), "register");
        for (usize len = 0; len <= 9; ++len)
            for (u64 pos = 0; pos <= 16; ++pos) {
                memset(buf, '.', sizeof(buf));
                send(r, f, tries, 0, len, pos);
                uring_enter(r, 1);
                u64 remaining = pos < 14 ? 14 - pos : 0;
                u64 allowed = len < cap ? len : cap,
                    n = remaining < allowed ? remaining : allowed;
                KASSERT(take(r, tries) == static_cast<i64>(n) &&
                            f->offset == pos + n,
                        "length or position");
                for (usize i = 0; i < sizeof(buf); i++) {
                    char value = (i > 0 && i <= n)
                                     ? static_cast<char>('A' + pos + i - 1)
                                     : '.';
                    KASSERT(buf[i] == value, "unexpected byte");
                }
                if (n == 0)
                    ++empty;
                else if (n == len)
                    ++full;
                else if (n < allowed)
                    ++short_file;
                else
                    ++short_buffer;
                ++tries;
            }
    }
    kprintf("[obs] reads=%lu full=%lu zero=%lu clipped=%lu eof_short=%lu\n",
            tries, full, empty, short_buffer, short_file);
    fs::close(f);
    uring_destroy(r);
}
} // namespace io
