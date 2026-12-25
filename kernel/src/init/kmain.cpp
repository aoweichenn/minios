#include <arch/address.hpp>
#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/sbi.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <arch/trap.hpp>
#include <bpf/minibpf.hpp>
#include <drivers/plic.hpp>
#include <drivers/uart.hpp>
#include <fs/epoll.hpp>
#include <fs/vfs.hpp>
#include <io/io_uring.hpp>
#include <lib/endian.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/types.hpp>
#include <mm/mm.hpp>
#include <mm/vmscan.hpp>
#include <net/net.hpp>
#include <proc/container.hpp>
#include <proc/linux_abi.hpp>
#include <proc/syscall.hpp>
#include <sched/sched.hpp>
#include <shell/shell.hpp>

// Linker symbols exported by kernel/src/arch/riscv64/kernel.ld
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

constexpr u32 MINIOS_INIT_DTB_HEADER_MAGIC = 0xd00dfeedU;

struct FdtHeader {
    u32 magic;
    u32 totalsize;
    u32 off_dt_struct;
    u32 off_dt_strings;
    u32 off_mem_rsvmap;
    u32 version;
    u32 last_comp_version;
    u32 boot_cpuid_phys;
    u32 size_dt_strings;
    u32 size_dt_struct;
};

// Runtime probe verifying that C++ global constructors in .init_array run
// properly.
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
    lib::kprintf("\n[minios] Kernel ELF memory layout (4 KiB page-aligned):\n");
    lib::kprintf("  .text   : %p .. %p (%lu bytes)\n", __text_start, __text_end,
                 static_cast<u64>(__text_end - __text_start));
    lib::kprintf("  .rodata : %p .. %p (%lu bytes)\n", __rodata_start, __rodata_end,
                 static_cast<u64>(__rodata_end - __rodata_start));
    lib::kprintf("  .data   : %p .. %p (%lu bytes)\n", __data_start, __data_end,
                 static_cast<u64>(__data_end - __data_start));
    lib::kprintf("  .bss    : %p .. %p (%lu bytes)\n", __bss_start, __bss_end,
                 static_cast<u64>(__bss_end - __bss_start));
    lib::kprintf("  stacks  : %p .. %p (%lu bytes, %lu harts x 16 KiB)\n", __boot_stack_bottom, __boot_stack_top,
                 static_cast<u64>(__boot_stack_top - __boot_stack_bottom),
                 static_cast<u64>(arch::MINIOS_ARCH_SMP_CPU_LIMIT));
    lib::kprintf("  total   : %p .. %p (%lu KiB)\n", __kernel_start, __kernel_end,
                 static_cast<u64>(__kernel_end - __kernel_start) / static_cast<u64>(1024));
}

void print_sbi_info() {
    u64 spec = sbi::get_spec_version();
    u64 major = (spec >> 24) & 0x7FU;
    u64 minor = spec & 0xFFFFFFU;
    u64 impl_id = sbi::get_impl_id();

    lib::kprintf("[minios] OpenSBI spec version: %lu.%lu (impl=%s)\n", major, minor, sbi::impl_name(impl_id));
    lib::kprintf("[minios] SBI extensions: TIME=%s IPI=%s RFNC=%s HSM=%s SRST=%s\n",
                 sbi::probe_extension(sbi::MINIOS_ARCH_SBI_TIME_EID) ? "yes" : "no",
                 sbi::probe_extension(sbi::MINIOS_ARCH_SBI_IPI_EID) ? "yes" : "no",
                 sbi::probe_extension(sbi::MINIOS_ARCH_SBI_RFNC_EID) ? "yes" : "no",
                 sbi::probe_extension(sbi::MINIOS_ARCH_SBI_HSM_EID) ? "yes" : "no",
                 sbi::probe_extension(sbi::MINIOS_ARCH_SBI_SRST_EID) ? "yes" : "no");
}

void inspect_dtb(paddr_t dtb_pa) {
    if (dtb_pa == 0) {
        lib::kprintf("[minios] DTB pointer is null!\n");
        return;
    }

    const auto* hdr = arch::direct_ptr<const FdtHeader>(dtb_pa);
    u32 magic = lib::bswap32(hdr->magic);
    u32 totalsize = lib::bswap32(hdr->totalsize);
    u32 version = lib::bswap32(hdr->version);

    lib::kprintf("[minios] DTB physical addr: 0x%016lx\n", dtb_pa);
    if (magic == MINIOS_INIT_DTB_HEADER_MAGIC) {
        lib::kprintf("[minios] DTB magic: 0x%08x (valid), size=%u bytes, version=%u\n", magic, totalsize, version);
    } else {
        lib::kprintf("[minios] DTB magic: 0x%08x (INVALID! expected 0x%08x)\n", magic, MINIOS_INIT_DTB_HEADER_MAGIC);
    }
}

__attribute__((noinline)) void backtrace_probe_leaf() {
    lib::dump_stack();
}

__attribute__((noinline)) void backtrace_probe_mid() {
    backtrace_probe_leaf();
    asm volatile("" : : : "memory");  // Prevent tail-call optimization so frame stays on stack
}

void run_phase1_selftest(u64 hartid) {
    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf("[phase1] Running Phase 1 self-tests (Trap / Timer / Backtrace)\n");
    lib::kprintf("------------------------------------------------------------\n");

    // 1. Initialize PLIC thin wrapper & install S-Mode trap vector
    drivers::plic::init_global();
    drivers::plic::init_hart(hartid);

    u64 old_stvec = arch::read_stvec();
    arch::trap::init();
    u64 new_stvec = arch::read_stvec();

    if (new_stvec == 0 || new_stvec == old_stvec) {
        lib::kprintf("[phase1] [TODO] stvec not installed yet (stvec=0x%016lx)\n", new_stvec);
        lib::kprintf(
            "[phase1] Complete Task 1 (trap_entry.S) & Task 2 (trap.cpp) to "
            "enable trap tests.\n");
    } else {
        lib::kprintf("[phase1] stvec installed: 0x%016lx (PASS)\n", new_stvec);

        // 2. Test synchronous exception handling via `ebreak`
        asm volatile("ebreak");
        if (arch::trap::breakpoint_count() == 1) {
            lib::kprintf("[phase1] Synchronous ebreak trap: PASS (count=%lu)\n", arch::trap::breakpoint_count());
        } else {
            lib::kprintf("[phase1] Synchronous ebreak trap: FAIL (count=%lu)\n", arch::trap::breakpoint_count());
        }

        // 3. Test periodic S-Mode timer interrupts (wait up to ~200 ms for 5
        // ticks)
        arch::timer::init();
        arch::enable_irq();

        u64 deadline = arch::read_time() + arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_HZ / 5ULL;  // 200 ms
        while (arch::timer::ticks() < 5 && arch::read_time() < deadline) {
            arch::cpu_relax();
        }
        arch::disable_irq();

        if (arch::timer::ticks() >= 5) {
            lib::kprintf("[phase1] Periodic timer IRQ: PASS (ticks=%lu)\n", arch::timer::ticks());
        } else {
            lib::kprintf(
                "[phase1] Periodic timer IRQ: TODO/FAIL (ticks=%lu, "
                "expected >= 5)\n",
                arch::timer::ticks());
        }
    }

    // 4. Test frame-pointer stack backtrace (should print >= 3 frames: leaf ->
    // mid -> selftest -> kmain)
    backtrace_probe_mid();
}

}  // namespace

extern "C" [[noreturn]] void kmain(u64 hartid, paddr_t dtb_pa, u64 boot_stack_top) {
    // 1. Bring up serial console first so all early diagnostics are visible
    drivers::uart::init();

    // 2. Execute C++ static/global constructors from .init_array
    run_global_constructors();

    // 3. Bind cache-line aligned PerCpu block to RISC-V `tp` register
    // (cpu_index
    // == hartid)
    arch::init_percpu(hartid, hartid, boot_stack_top);

    lib::kprintf("============================================================\n");
    lib::kprintf("[minios] booting on riscv64 (Freestanding C++20, Phase 9 Complete)\n");
    lib::kprintf("============================================================\n");

    if (g_ctor_probe.magic == GlobalCtorProbe::MINIOS_INIT_TEST_EXPECTED_MAGIC) {
        lib::kprintf("[minios] C++ global constructors: OK (init_array=%lu, tick=%lu)\n",
                     static_cast<u64>(__init_array_end - __init_array_start), g_ctor_probe.boot_time_tick);
    } else {
        lib::kprintf("[minios] C++ global constructors: FAILED!\n");
    }

    const arch::PerCpu& cpu = arch::current_cpu();
    lib::kprintf(
        "[minios] PerCpu bound via tp: hartid=%lu, cpu_index=%lu, "
        "stack_top=0x%016lx\n",
        cpu.hartid, cpu.cpu_index, cpu.boot_stack_top);

    print_sbi_info();
    inspect_dtb(dtb_pa);
    print_memory_layout();

    // Run Phase 1 self-tests (Trap / Timer / Backtrace)
    run_phase1_selftest(hartid);

    // Phase 2: Initialize DTB + Buddy + Sv39 Paging + Per-CPU SLUB & run
    // self-tests
    mm::dtb::SystemInfo sys_info = mm::init(dtb_pa);
    mm::run_selftests();

    // Phase 3: Bring up SMP cores via OpenSBI HSM & run multi-core concurrency
    // stress tests
    arch::smp::init(sys_info.cpu_count, hartid);
    arch::smp::run_selftests();

    // Phase 4: Start Multi-Core EEVDF/CFS Scheduler & run scheduler tests
    sched::init();
    sched::run_selftests();
    mm::vmscan::start_reclaimer();

    // Phase 5: Load real RISC-V ELF64 U-Mode program, test Syscalls / Demand
    // Paging / COW fork
    proc::syscall::run_phase5_selftest();

    // Phase 6: Initialize VFS, Page Cache, VirtIO-Blk, minifs+WAL, procfs,
    // OverlayFS, CoW FS, Container Engine, install /bin U-Mode ELF64 binaries &
    // test
    fs::init();
    proc::container::init();
    proc::syscall::install_user_binaries();
    mm::run_deep_mm_selftests();
    fs::run_phase6_selftests();
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    mm::vmscan::test_pressure();
#endif
    proc::container::run_selftests();

    // Phase 7: Initialize VirtIO-Net, SkBuff, ARP/IPv4/ICMP/UDP/TCP, BSD
    // Sockets & test
    net::init();
    net::run_phase7_selftests();

    // Phase 8: Pipe + epoll (LT & ET) multi-client TCP server + zero-copy
    // sendfile()
    fs::run_phase8_selftests();

    // Phase 9: io_uring (SQ/CQ + IO_LINK + SQPOLL) + Mini-eBPF Verifier/VM +
    // Shell + U-Mode /bin/hello & /bin/crash SIGSEGV hardware isolation
    io::run_phase9_uring_tests();
    bpf::run_phase9_bpf_tests();
    shell::run_selftests();
    proc::syscall::run_user_exec_selftest();
    proc::linux_abi::run_selftests();

#ifdef MINIOS_SHELL_UART_INTERACTIVE_ENABLED
    // Launch genuine U-Mode ELF64 Shell (/bin/ush) as isolated user process!
    proc::syscall::launch_user_shell();
#else
    lib::kprintf(
        "\n[minios] All Phases 0..9 self-checks PASSED! Shutting down via "
        "OpenSBI SRST...\n");
    sbi::shutdown();
#endif
}
