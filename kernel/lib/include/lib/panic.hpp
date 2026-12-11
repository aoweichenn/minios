#pragma once

#include "lib/types.hpp"

namespace lib {

// Walk the current hart's RISC-V frame-pointer chain and print return addresses.
// Analogous to Linux dump_stack() / arch/riscv/kernel/stacktrace.c.
void dump_stack(usize max_frames = 16);

// Print panic message, dump stack trace, and halt/shutdown cleanly.
[[noreturn]] void panic(const char* file, int line, const char* fmt, ...)
    __attribute__((format(printf, 3, 4)));

}  // namespace lib

#define KASSERT(cond, msg)                                                      \
    do {                                                                        \
        if (!(cond)) {                                                          \
            ::lib::panic(__FILE__, __LINE__, "Assertion failed: %s (%s)",       \
                         #cond, (msg));                                         \
        }                                                                       \
    } while (0)

#define KPANIC(fmt, ...) ::lib::panic(__FILE__, __LINE__, fmt, ##__VA_ARGS__)
