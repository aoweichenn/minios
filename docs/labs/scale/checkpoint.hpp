namespace scale {
using namespace fs;
alignas(8) char data[PAGE_SIZE];
void inspect() {
    auto* f = open("/mnt/once", O_RDONLY);
    if (f) {
        auto n = read(f, data, PAGE_SIZE);
        KASSERT(n == 0 || n == PAGE_SIZE, "read");
        for (char c : data) KASSERT(c == data[0], "uniform");
        kprintf("[scale] reboot size=%ld value=%u\n", n, unsigned(data[0]));
        close(f);
        return;
    }
    f = open("/mnt/once", O_CREAT | O_RDWR);
    KASSERT(f, "new");
    memset(data, 0x55, PAGE_SIZE);
    KASSERT(write(f, data, PAGE_SIZE) == PAGE_SIZE, "page");
    auto fail = drivers::virtio_blk::book_cutoff();
    drivers::virtio_blk::set_crash_after_writes(fail);
    bool ok = fsync(f);
    kprintf("[scale] stop=%u fsync=%u\n", fail, unsigned(ok));
    // Stop here. No later flush or in-guest replay before QEMU shuts down.
}
}  // namespace scale
