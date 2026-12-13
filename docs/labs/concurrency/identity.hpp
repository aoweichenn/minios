#include <sync/mpmc_ring.hpp>
namespace arch::smp {
constexpr u64 repeats = 4096, total = 4 * repeats;
static u16 hist[4][total];
static Atomic<u64> ready{0};
template <usize N> static sync::MpmcRing<u64, N> ring;
static void count(u64 who, u64 n) {
    KASSERT(n < total, "book: payload");
    ++hist[who][n];
}
template <usize N> static void traffic(u64 cpu) {
    u64 i = role(cpu), n = 0;
    ready.fetch_add(1, O::AcqRel);
    until(ready, 4);
    for (u64 j = 0; j < repeats; ++j) {
        while (!ring<N>.try_push(i * repeats + j)) {
            if (ring<N>.try_pop(n))
                count(i, n);
        }
        if (j % 3 == 0 && ring<N>.try_pop(n))
            count(i, n);
    }
}
template <usize N> static void test_ids() {
    ring<N>.init();
    ready.store(0, O::Relaxed);
    four(traffic<N>);
    u64 n = 0, left = 0, bad = 0;
    while (ring<N>.try_pop(n)) {
        count(0, n);
        ++left;
    }
    for (u64 j = 0; j < total; ++j) {
        u64 sum = 0;
        for (u64 i = 0; i < 4; ++i) {
            sum += hist[i][j];
            hist[i][j] = 0;
        }
        if (sum != 1)
            ++bad;
    }
    kprintf("[con] cap=%lu ids=%lu bad=%lu drained=%lu\n", N, total, bad, left);
}
extern "C" void book_probe() {
    test_ids<2>();
    test_ids<64>();
}
} // namespace arch::smp
