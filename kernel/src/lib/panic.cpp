#include <stdarg.h>

#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/sbi.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>

namespace lib {
namespace {
constexpr usize MINIOS_LIB_TRACE_RETURN_OFFSET = sizeof(u64);
constexpr usize MINIOS_LIB_TRACE_FRAME_BYTES = 2 * sizeof(u64);

// 验证完整的 ra 和前一个 fp 都位于当前活动栈内。
bool valid_frame(u64 fp, u64 low, u64 high) {
    if (fp < low + MINIOS_LIB_TRACE_FRAME_BYTES || fp > high) {
        return false;
    }
    return fp % alignof(u64) == 0;
}
}  // namespace

void dump_stack(usize max_frames) {
    lib::kprintf("[backtrace] Call trace (most recent call first):\n");

    const auto& cpu = arch::current_cpu();
    const auto stack_high = cpu.kernel_sp ? cpu.kernel_sp : cpu.boot_stack_top;
    const auto stack_low = stack_high - cpu.stack_bytes;
    u64 fp = arch::read_fp();

    for (usize depth = 0; depth < max_frames; ++depth) {
        // Validate frame pointer alignment and stack bounds before
        // dereferencing
        if (!valid_frame(fp, stack_low, stack_high)) {
            break;
        }

        const u64 ra = *reinterpret_cast<const u64*>(fp - MINIOS_LIB_TRACE_RETURN_OFFSET);
        const u64 prev_fp = *reinterpret_cast<const u64*>(fp - MINIOS_LIB_TRACE_FRAME_BYTES);

        lib::kprintf("  #%lu: ra=0x%016lx fp=0x%016lx\n", static_cast<u64>(depth), ra, fp);

        // Stack grows downward, so caller's frame pointer must strictly
        // increase
        if (prev_fp == 0 || prev_fp <= fp) {
            break;
        }
        fp = prev_fp;
    }
}

[[noreturn]] void panic(const char* file, i32 line, const char* fmt, ...) {
    arch::disable_irq();

    lib::kprintf("\n============================================================\n");
    lib::kprintf("[KERNEL PANIC] %s:%d: ", file, line);

    va_list args;
    va_start(args, fmt);
    for (const char* p = fmt; *p != '\0'; ++p) {
        if (*p != '%') {
            lib::kprintf("%c", *p);
            continue;
        }
        ++p;
        if (*p == '\0') {
            break;
        }
        bool is_long = false;
        while (*p >= '0' && *p <= '9') {
            ++p;
        }
        while (*p == 'l') {
            is_long = true;
            ++p;
        }
        switch (*p) {
            case 's': {
                lib::kprintf("%s", va_arg(args, const char*));
                break;
            }
            case 'd': {
                lib::kprintf("%ld", is_long ? va_arg(args, i64) : static_cast<i64>(va_arg(args, i32)));
                break;
            }
            case 'u': {
                lib::kprintf("%lu", is_long ? va_arg(args, u64) : static_cast<u64>(va_arg(args, u32)));
                break;
            }
            case 'x': {
                lib::kprintf("0x%lx", is_long ? va_arg(args, u64) : static_cast<u64>(va_arg(args, u32)));
                break;
            }
            case 'p': {
                lib::kprintf("%p", va_arg(args, void*));
                break;
            }
            default: {
                lib::kprintf("%%%c", *p);
                break;
            }
        }
    }
    va_end(args);

    lib::kprintf("\n============================================================\n");
    dump_stack();
    sbi::shutdown(/*system_failure=*/true);
}

}  // namespace lib
