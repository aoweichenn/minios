#pragma once
// Single-hart lesson-01, with exactly one deliberate breakpoint.
#include "arch/trap.hpp"
#include "lib/kprintf.hpp"
#include "lib/panic.hpp"

namespace split {
struct Slot {
    u8 kind;
    u32 count;
    u64 bytes;
};
static_assert(offsetof(Slot, count) == 4 && offsetof(Slot, bytes) == 8);
inline constexpr bool skip_store = false;

inline void run() {
    Slot slot{1, 0xffffffffU, 1000};
    asm volatile(
        "mv a1, %0\n"
        "lw a3, 4(a1)\n"
        "ld a0, 8(a1)\n"
        "addi a0, a0, 24\n"
        "addi a3, a3, 1\n"
        "c.sw a3, 4(a1)\n"
        "c.ebreak\n"
        "c.sd a0, 8(a1)\n"
        :: "r"(&slot) : "a0", "a1", "a3", "memory");
    kprintf("[split-return] skip=%u count=%u bytes=%lu\n",
            unsigned(skip_store), slot.count, slot.bytes);
    KASSERT(slot.count == 0 && slot.bytes == (skip_store ? 1000 : 1024),
            "unexpected observation after split store");
}

inline void inspect(arch::trap::TrapFrame *tf, u64 len) {
    const auto *slot = reinterpret_cast<const Slot*>(tf->regs[11]);
    const u64 pc = tf->sepc;
    const auto *code = reinterpret_cast<const volatile u16*>(pc);
    kprintf("[split] pc=%lx insn=%x next=%x count=%u bytes=%lu a0=%lu a3=%lu\n",
            pc, unsigned(code[0]), unsigned(code[1]), slot->count, slot->bytes,
            tf->regs[10], tf->regs[13]);
    KASSERT(len == 2 && code[0] == 0x9002 && code[1] == 0xe588, "unexpected code");
    // Replace the lesson handler increment. Skip a known 2-byte c.sd only
    // in the negative control, in this disposable guest.
    tf->sepc += len + (skip_store ? 2 : 0);
}
}  // namespace split
