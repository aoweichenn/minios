#include <sync/mpmc_ring.hpp>
using R = sync::MpmcRing<u64, 4>;
extern "C" __attribute__((noinline)) bool book_push(R *q, u64 v) {
    return q->try_push(v);
}
extern "C" __attribute__((noinline)) bool book_pop(R *q, u64 *v) {
    return q->try_pop(*v);
}
extern "C" void book_probe() {
    R q;
    q.init();
    u64 n = 0;
    KASSERT(book_push(&q, 19) && book_pop(&q, &n) && n == 19, "round trip");
}
