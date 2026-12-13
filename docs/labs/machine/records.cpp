// Compile as a separate translation unit with the lesson-00 build flags.
#include "lib/types.hpp"
#include "lib/kprintf.hpp"

struct Slot {
    u8 kind;
    u32 count;
    u64 bytes;
};
static_assert(sizeof(Slot) == 16 && offsetof(Slot, count) == 4 && offsetof(Slot, bytes) == 8);

extern "C" __attribute__((noinline)) u64 charge(Slot* slots, u64 i, u64 n) {
    Slot& s = slots[i];
    if (s.kind != 1) return 0;
    ++s.count;
    s.bytes += n;
    return s.bytes;
}

extern "C" __attribute__((noinline))
u64 sum9(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h, u64 i) {
    return a+b+c+d+e+f+g+h+i;
}

extern "C" __attribute__((noinline)) u64 bill(Slot* slots, u64 i, u64 n) {
    u64 value = charge(slots, i, n);
    return sum9(1, 2, 3, 4, 5, 6, 7, 8, value) + n;
}

extern "C" volatile u64 zero_probe;
extern "C" void run_records() {
    alignas(64) Slot slots[4]{};
    slots[3] = {1, 0xffffffffU, 1000};
    u64 value = bill(slots, 3, 24);
    u64 rejected = charge(slots, 0, 24);
    kprintf("[slots] base=%lx field=%lx count=%u bytes=%lu bill=%lu reject=%lu\n",
            reinterpret_cast<u64>(slots), reinterpret_cast<u64>(&slots[3].bytes),
            slots[3].count, slots[3].bytes, value, rejected);
    kprintf("[boot] zero_probe=%lx\n", u64(zero_probe));
}
volatile u64 zero_probe;
