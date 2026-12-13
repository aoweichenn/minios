#include <sync/mpmc_ring.hpp>
static sync::MpmcRing<u64, 4> r;
extern "C" void book_probe() {
    r.init();
    u64 n = 77;
    r.dump();
    for (u64 i = 1; i <= 4; ++i)
        KASSERT(r.try_push(i), "push");
    KASSERT(!r.try_push(5), "full");
    r.dump();
    KASSERT(r.try_pop(n) && n == 1, "pop");
    r.dump();
    KASSERT(r.try_push(5), "reuse");
    r.dump();
    for (u64 i = 2; i <= 5; ++i)
        KASSERT(r.try_pop(n) && n == i, "fifo");
    KASSERT(!r.try_pop(n) && n == 5, "empty");
    r.dump();
    kprintf("[con] bytes=%lu/%lu\n", sizeof(r),
            sizeof(sync::MpmcRing<u64, 64>));
}
