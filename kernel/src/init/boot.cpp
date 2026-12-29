#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/sbi.hpp>
#include <drivers/uart.hpp>
#include <init/boot.hpp>
#include <lib/kprintf.hpp>
#include <lib/types.hpp>
#include <lib/units.hpp>
#include <mm/page.hpp>

// 链接脚本定义的段边界是半开区间，启动栈计入整个内核映像。
extern "C" {
extern char __kernel_start[];
extern char __text_start[];
extern char __text_end[];
extern char __rodata_start[];
extern char __rodata_end[];
extern char __data_start[];
extern char __data_end[];
extern char __bss_start[];
extern char __bss_end[];
extern char __boot_stack_bottom[];
extern char __boot_stack_top[];
extern char __kernel_end[];

using InitFn = void (*)();
extern InitFn __init_array_start[];
extern InitFn __init_array_end[];
}

namespace {

constexpr u64 MINIOS_INIT_BOOT_CPU_INDEX = 0;
constexpr u64 MINIOS_INIT_SBI_VERSION_SHIFT_BITS = 24;
constexpr u64 MINIOS_INIT_SBI_VERSION_MAJOR_MASK = 0x7F;
constexpr u64 MINIOS_INIT_SBI_VERSION_MINOR_MASK = (1ULL << MINIOS_INIT_SBI_VERSION_SHIFT_BITS) - 1;
constexpr char MINIOS_INIT_LOG_BANNER_RULE[] = "============================================================\n";

struct GlobalCtorProbe {
    static constexpr u64 MINIOS_INIT_TEST_EXPECTED_MAGIC = 0xC0FFEE20ULL;
    u64 magic;
    u64 boot_time_tick;

    __attribute__((noinline)) GlobalCtorProbe()
            : magic(MINIOS_INIT_TEST_EXPECTED_MAGIC), boot_time_tick(arch::read_time()) {}
};

GlobalCtorProbe g_ctor_probe;

void run_global_constructors() {
    for (InitFn* fn = __init_array_start; fn < __init_array_end; ++fn) {
        if (*fn != nullptr) {
            (*fn)();
        }
    }
}

void print_memory_layout() {
    lib::kprintf("\n[minios] Kernel ELF memory layout (%lu KiB page-aligned):\n",
                 mm::MINIOS_MM_PAGE_SIZE_BYTES / lib::MINIOS_LIB_SIZE_KIB_BYTES);
    lib::kprintf("  .text   : %p .. %p (%lu bytes)\n", __text_start, __text_end,
                 static_cast<u64>(__text_end - __text_start));
    lib::kprintf("  .rodata : %p .. %p (%lu bytes)\n", __rodata_start, __rodata_end,
                 static_cast<u64>(__rodata_end - __rodata_start));
    lib::kprintf("  .data   : %p .. %p (%lu bytes)\n", __data_start, __data_end,
                 static_cast<u64>(__data_end - __data_start));
    lib::kprintf("  .bss    : %p .. %p (%lu bytes)\n", __bss_start, __bss_end,
                 static_cast<u64>(__bss_end - __bss_start));
    lib::kprintf("  stacks  : %p .. %p (%lu bytes, %lu harts x %lu KiB)\n", __boot_stack_bottom, __boot_stack_top,
                 static_cast<u64>(__boot_stack_top - __boot_stack_bottom),
                 static_cast<u64>(arch::MINIOS_ARCH_SMP_CPU_LIMIT),
                 static_cast<u64>(__boot_stack_top - __boot_stack_bottom) / arch::MINIOS_ARCH_SMP_CPU_LIMIT /
                     lib::MINIOS_LIB_SIZE_KIB_BYTES);
    lib::kprintf("  total   : %p .. %p (%lu KiB)\n", __kernel_start, __kernel_end,
                 static_cast<u64>(__kernel_end - __kernel_start) / lib::MINIOS_LIB_SIZE_KIB_BYTES);
}

const char* extension_status(u64 extension) {
    return sbi::probe_extension(extension) ? "yes" : "no";
}

void print_sbi_info() {
    const auto spec = sbi::get_spec_version();
    const auto major = (spec >> MINIOS_INIT_SBI_VERSION_SHIFT_BITS) & MINIOS_INIT_SBI_VERSION_MAJOR_MASK;
    const auto minor = spec & MINIOS_INIT_SBI_VERSION_MINOR_MASK;
    const auto impl_id = sbi::get_impl_id();

    lib::kprintf("[minios] OpenSBI spec version: %lu.%lu (impl=%s)\n", major, minor, sbi::impl_name(impl_id));
    lib::kprintf("[minios] SBI extensions: TIME=%s IPI=%s RFNC=%s HSM=%s SRST=%s\n",
                 extension_status(sbi::MINIOS_ARCH_SBI_TIME_EID), extension_status(sbi::MINIOS_ARCH_SBI_IPI_EID),
                 extension_status(sbi::MINIOS_ARCH_SBI_RFNC_EID), extension_status(sbi::MINIOS_ARCH_SBI_HSM_EID),
                 extension_status(sbi::MINIOS_ARCH_SBI_SRST_EID));
}

void print_runtime_status() {
    if (g_ctor_probe.magic == GlobalCtorProbe::MINIOS_INIT_TEST_EXPECTED_MAGIC) {
        lib::kprintf("[minios] C++ global constructors: OK (init_array=%lu, tick=%lu)\n",
                     static_cast<u64>(__init_array_end - __init_array_start), g_ctor_probe.boot_time_tick);
    } else {
        lib::kprintf("[minios] C++ global constructors: FAILED!\n");
    }

    const arch::PerCpu& cpu = arch::current_cpu();
    lib::kprintf("[minios] PerCpu bound via tp: hartid=%lu, cpu_index=%lu, stack_top=0x%016lx\n", cpu.hartid,
                 cpu.cpu_index, cpu.boot_stack_top);
}
}  // namespace

namespace init {
void start_runtime(u64 hartid, u64 boot_stack_top) {
    drivers::uart::init();
    run_global_constructors();
    arch::init_percpu(hartid, MINIOS_INIT_BOOT_CPU_INDEX, boot_stack_top);
    lib::kprintf("%s", MINIOS_INIT_LOG_BANNER_RULE);
    lib::kprintf("[minios] booting on riscv64 (Freestanding C++20, Phase 1)\n");
    lib::kprintf("%s", MINIOS_INIT_LOG_BANNER_RULE);
    print_runtime_status();
    print_sbi_info();
    print_memory_layout();
}
}  // namespace init
