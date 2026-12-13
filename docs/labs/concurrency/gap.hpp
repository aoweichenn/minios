#include <sync/mpmc_ring.hpp>
namespace arch::smp {
static sync::MpmcRing<u64, 2> q;
static Atomic<u64> stage{0};
static u64 first = 99, second = 99;
static bool done, blocked;
extern "C" void book_gap() {
    stage.store(1, O::Release);
    until(stage, 2);
}
static void split(u64 cpu) {
    if (role(cpu) == 0) {
        if (consumer)
            KASSERT(q.try_pop(first), "first pop");
        else
            KASSERT(q.try_push(10), "first push");
    } else if (role(cpu) == 1) {
        until(stage, 1);
        if (consumer) {
            done = q.try_pop(second);
            blocked = !q.try_push(30);
        } else {
            done = q.try_push(20);
            blocked = !q.try_pop(second) && !q.try_push(30);
        }
        stage.store(2, O::Release);
    }
}
extern "C" void book_probe() {
    q.init();
    if (consumer)
        KASSERT(q.try_push(10) && q.try_push(20), "full");
    four(split);
    if (!consumer)
        KASSERT(second == 99 && q.try_pop(first) && q.try_pop(second), "drain");
    u64 end = 0;
    KASSERT(q.try_push(30) && q.try_pop(end), "again");
    kprintf("[con] consumer=%d done=%d blocked=%d values=%lu/%lu/%lu\n",
            consumer, done, blocked, first, second, end);
}
} // namespace arch::smp
