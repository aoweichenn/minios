namespace fs::book {
static u8 src[4096], out[4096];
void test() {
    Ends p;
    p.init();
    KASSERT(queue(p.r) == queue(p.w) && p.r->inode != p.w->inode, "shared queue only");
    for (usize i = 0; i < sizeof(src); ++i) src[i] = i % 251;
    KASSERT(write(p.w, src, 4094) == 4094, "fill");
    KASSERT(read(p.r, out, 4092) == 4092 && !memcmp(src, out, 4092), "drain");
    KASSERT(write(p.w, "ABCD", 4) == 4, "wrap");
    KASSERT(read(p.r, out, 6) == 6 && !memcmp(out, src+4092, 2) &&
            !memcmp(out+2, "ABCD", 4), "crossing");
    KASSERT(write(p.w, src, 4096) == 4096, "full");
    kprintf("[book] [mask] full=%u/%u\n", mask(p.r), mask(p.w));
    file_get(p.w);
    close(p.w);
    kprintf("[book] [mask] one_ref=%u\n", mask(p.r));
    close(p.w);
    u32 hup = mask(p.r);
    KASSERT(read(p.r, out, 4096) == 4096 && !memcmp(src, out, 4096), "tail");
    kprintf("[book] [mask] closed=%u/%u eof=%ld\n", hup, mask(p.r), read(p.r, out, 1));
    close(p.r);
    p.init();
    close(p.r);
    kprintf("[book] [mask] broken=%u write=%ld\n", mask(p.w), write(p.w, src, 1));
    close(p.w);
}
}
