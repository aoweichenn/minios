extern "C" void book_storage() {
    using namespace fs;
    namespace disk = drivers::virtio_blk;
    init();
    static u8 buf[4096];
    KASSERT(disk::read_block(1023, buf), "control");
    u8 mode = buf[0];
    if (mode == 1 || mode == 2) {
        File* f = open("/mnt/note", O_CREAT | O_RDWR);
        KASSERT(f && f->inode->ino == 2, "file");
        if (mode == 1) {
            f->offset = 12 * 4096 - 2;
            KASSERT(write(f, "ABCD", 4) == 4 && fsync(f), "write");
        } else {
            KASSERT(write(f, "DATA", 4) == 4, "buffered");
            disk::set_crash_after_writes(10);
            KASSERT(!fsync(f), "payload write should fail");
        }
        kprintf("[layout] size=%lu dirty=%lu\n", f->inode->size, page_cache::stats().dirty_pages);
        close(f);
    } else {
        File* f = open("/mnt/note", O_RDONLY);
        KASSERT(f && f->inode->ino == 2, "reopen");
        if (mode == 3) {
            f->offset = 12 * 4096 - 3;
            KASSERT(read(f, buf, 6) == 5 && buf[0] == 0, "short");
            buf[5] = 0;
            kprintf("[read] prefix=0 data=%s offset=%lu\n", buf+1, f->offset);
        } else {
            KASSERT(mode == 4 && read(f, buf, 4) == 4, "read allocated");
            for (int i = 0; i < 4; ++i) KASSERT(buf[i] == 0, "zero");
            kprintf("[read] size=%lu zeros=4\n", f->inode->size);
        }
        close(f);
    }
}
