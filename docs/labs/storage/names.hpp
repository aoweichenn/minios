extern "C" void book_storage() {
    using namespace fs;
    init();
    DcacheStats start = dcache_stats();
    const auto negative = path_lookup("/tmp/s", true);
    KASSERT(negative && !path_lookup("/tmp/s"), "missing");
    DcacheStats end = dcache_stats();
    kprintf("[names] misses=%lu rcu=%lu negative=%lu\n",
            end.misses-start.misses, end.rcu_hits-start.rcu_hits,
            end.negative_hits-start.negative_hits);
    File* out = open("/tmp/s", O_CREAT | O_RDWR);
    KASSERT(out && out->dentry == negative && write(out, "ABCDE", 5) == 5, "create");
    close(out);
    KASSERT(link("/tmp/s", "/tmp/t"), "link");
    FdTable table;
    i32 a = table.alloc_fd(open("/tmp/s", O_RDONLY));
    i32 b = table.dup(a);
    i32 c = table.alloc_fd(open("/tmp/t", O_RDONLY));
    KASSERT(a == 0 && b == 1 && c == 2, "fds");
    File* f = table.get(a);
    File* g = table.get(c);
    KASSERT(f == table.get(b) && f != g && f->dentry != g->dentry &&
            f->inode == g->inode && f->inode->nlink == 2, "identity");
    char bytes[7]{};
    KASSERT(read(f, bytes, 2) == 2 && read(table.get(b), bytes+2, 1) == 1 &&
            read(g, bytes+3, 1) == 1, "reads");
    kprintf("[fd] text=%s offsets=%lu/%lu/%lu refs=%u links=%u\n", bytes, f->offset,
            table.get(b)->offset, g->offset, f->refcount.load(lib::MemoryOrder::Acquire),
            static_cast<u32>(f->inode->nlink));
    KASSERT(unlink("/tmp/s") && table.close(a) && !path_lookup("/tmp/s"), "drop");
    KASSERT(unlink("/tmp/t") && !path_lookup("/tmp/t"), "last name");
    KASSERT(read(table.get(b), bytes+4, 2) == 2, "surviving file");
    kprintf("[unlink] text=%s refs=%u links=%u\n", bytes,
            f->refcount.load(lib::MemoryOrder::Acquire), static_cast<u32>(f->inode->nlink));
    table.close(b);
    table.close(c);

    static u8 content[513];
    memset(content, 'x', sizeof(content));
    content[512] = 'z';
    File* base = open("/lower/test", O_CREAT | O_RDWR);
    KASSERT(base && write(base, content, sizeof(content)) == 513, "seed");
    close(base);
    File* reader = open("/overlay/test", O_RDONLY);
    File* editor = open("/overlay/test", O_RDWR);
    KASSERT(reader && editor && reader->inode == editor->inode, "shared wrapper");
    KASSERT(!path_lookup("/upper/test"), "before copy");
    editor->offset = 511;
    KASSERT(write(editor, "Y", 1) == 1, "patch");
    close(editor);
    auto tail = [](File* file, char* dst) {
        KASSERT(file, "tail open");
        file->offset = 510;
        KASSERT(read(file, dst, 3) == 3, "tail");
        dst[3] = 0;
    };
    char l[4], u[4], r[4];
    base = open("/lower/test", O_RDONLY);
    File* top = open("/upper/test", O_RDONLY);
    tail(base, l);
    tail(top, u);
    tail(reader, r);
    kprintf("[copy] lower=%s upper=%s prior=%s\n", l, u, r);
    close(base);
    close(top);
    KASSERT(unlink("/overlay/test") && path_lookup("/upper/.wh.test") &&
            !path_lookup("/upper/test") && !path_lookup("/overlay/test") &&
            path_lookup("/lower/test"), "whiteout");
    reader->offset = 0;
    isize old = read(reader, r, 1);
    File* fresh = open("/overlay/test", O_RDWR | O_CREAT);
    KASSERT(fresh && !path_lookup("/upper/.wh.test") && write(fresh, "Q", 1) == 1,
            "recreate");
    reader->offset = 0;
    KASSERT(read(reader, r, 1) == 1, "reopen by path");
    r[1] = 0;
    kprintf("[whiteout] prior_after_delete=%ld prior_after_recreate=%s\n", old, r);
    close(fresh);
    close(reader);
}
