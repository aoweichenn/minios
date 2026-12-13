namespace scale {
using namespace fs;
void inspect() {
    auto& g = g_gdt[1];
    kprintf("[scale] start flags=%u zero=%u\n", g.flags, g.itable_zeroed_blks);
    KASSERT(mkdir("/mnt/sub"), "mkdir");
    kprintf("[scale] mkdir flags=%u zero=%u blocks=%u inodes=%u\n",
            g.flags, g.itable_zeroed_blks, g.free_blocks_cnt, g.free_inodes_cnt);
    for (u32 i = 0; i < 65; ++i) {
        char path[] = "/mnt/sub/f00";
        path[10] = char('0' + i / 10);
        path[11] = char('0' + i % 10);
        File* f = open(path, O_RDWR | O_CREAT);
        KASSERT(f && f->inode->ino == 8194 + i, "ino");
        if (i == 0 || i == 30 || i == 31 || i == 62 || i == 63 || i == 64)
            kprintf("[scale] i=%u ino=%lu flags=%u zero=%u dirblocks=%u\n", i, f->inode->ino,
                    g.flags, g.itable_zeroed_blks, g.data_blocks_cnt - g.free_blocks_cnt);
        close(f);
    }
    KASSERT(unlink("/mnt/sub/f12"), "unlink");
    auto* file = open("/mnt/sub/reuse", O_RDWR | O_CREAT);
    KASSERT(file && file->inode->ino == 8206, "reuse");
    KASSERT(write(file, "ok", 2) == 2 && fsync(file), "write");
    close(file);
    kprintf("[scale] reuse free=%u/%u\n", g.free_blocks_cnt, g.free_inodes_cnt);
}
}  // namespace scale
