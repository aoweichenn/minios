#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/sbi.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <arch/trap.hpp>
#include <drivers/plic.hpp>
#include <drivers/random.hpp>
#include <fs/vfs.hpp>
#include <init/boot.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/types.hpp>
#include <lib/units.hpp>
#include <mm/dtb.hpp>
#include <mm/mm.hpp>
#include <mm/vmscan.hpp>
#include <net/net.hpp>
#include <proc/container.hpp>
#include <proc/ipc.hpp>
#include <proc/syscall.hpp>
#include <sched/sched.hpp>
#include <tests/boot.hpp>
#include <tests/interrupts.hpp>
#include <tests/memory.hpp>

namespace {
void print_hardware(paddr_t dtb_pa, const mm::dtb::ParseResult& result) {
    const auto& header = result.header;
    const auto& ram = result.memory.ram;
    const auto bytes = ram.size_bytes();
    lib::kprintf("[minios] DTB physical addr: 0x%016lx\n", dtb_pa);
    lib::kprintf("[minios] DTB magic: 0x%08x (valid), size=%u bytes, version=%u\n", header.magic, header.size_bytes,
                 header.version);
    lib::kprintf("[mm] DTB parsed: RAM=[0x%016lx, +0x%lx (%lu MiB)], CPUs=%u\n", ram[0].start, bytes,
                 bytes / lib::MINIOS_LIB_SIZE_MIB_BYTES, result.cpu_count);
}

mm::dtb::ParseResult discover_hardware(paddr_t dtb_pa) {
    const auto limit = arch::MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT;
    if (dtb_pa == 0 || dtb_pa >= limit) {
        KPANIC("DTB address outside direct map: %lx", dtb_pa);
    }
    // 启动时固件保证 DTB 可读，窗口上界只能约束可寻址范围。
    const auto* data = arch::direct_ptr<const u8>(dtb_pa);
    const auto result = mm::dtb::parse({
        .data = data,
        .readable_bytes = limit - dtb_pa,
        .physical_base = dtb_pa,
    });
    if (result.error != mm::dtb::ParseError::MINIOS_MM_DTB_PARSE_SUCCESS) {
        KPANIC("DTB at %lx: %s", dtb_pa, mm::dtb::error_message(result.error));
    }

    print_hardware(dtb_pa, result);
    return result;
}
}  // namespace

extern "C" [[noreturn]] void kmain(u64 hartid, paddr_t dtb_pa, u64 boot_stack_top) {
    // boot.cpp 中的 arch::init_percpu 先绑定 tp，后续陷入处理才能访问当前核。
    init::start_runtime(hartid, boot_stack_top);

    drivers::plic::init_global();
    drivers::plic::init_hart(hartid);
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    const auto previous_vector = arch::read_stvec();
#endif
    arch::trap::init();
    arch::timer::init();
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    tests::check_interrupts(previous_vector);
#endif

    const auto hardware = discover_hardware(dtb_pa);
    mm::init(hardware.memory);
    if (!drivers::random::init()) {
        lib::kprintf("[rng] no trusted seed; random service disabled\n");
    }
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    tests::check_memory();
#endif

    arch::smp::init(hardware.cpu_count, hartid);
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    tests::check_smp();
#endif

    sched::init();
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    tests::check_scheduler();
#endif
    mm::vmscan::start_reclaimer();

#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    tests::check_process();
    KASSERT(arch::current_cpu().irq_depth == 0, "unbalanced IRQ depth");
#endif

    fs::init();
#ifdef MINIOS_FS_COLD_TEST_ENABLED
    tests::check_cold_mount();
#endif
    proc::container::init();
    proc::ipc::init();
#ifdef MINIOS_FS_SQLITE_FAULT_TEST_ENABLED
    tests::check_sqlite_fault_mount();
#elif defined(MINIOS_FS_SQLITE_STRESS_TEST_ENABLED)
    tests::check_sqlite_stress();
#endif
    proc::syscall::install_user_binaries();
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    tests::check_reclaim();
    tests::check_filesystems();
#endif
#if defined(MINIOS_MM_RECLAIM_TEST_ENABLED) && defined(MINIOS_INIT_BOOT_TESTS_ENABLED)
    tests::check_pressure();
#endif
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    tests::check_containers();
#endif

    net::init();
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    tests::check_network();
    tests::check_events();
    tests::check_io();
    tests::check_bpf();
    tests::check_shell();
    tests::check_user_exec();
    KASSERT(arch::current_cpu().irq_depth == 0, "unbalanced IRQ depth");
    tests::check_linux_abi();
    KASSERT(arch::current_cpu().irq_depth == 0, "unbalanced IRQ depth");
#endif

#ifdef MINIOS_SHELL_UART_INTERACTIVE_ENABLED
    proc::syscall::launch_user_shell();
#else
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    lib::kprintf(
        "\n[minios] All Phases 0..9 self-checks PASSED! Shutting down via "
        "OpenSBI SRST...\n");
#else
    lib::kprintf("\n[minios] Startup probes disabled. Shutting down via OpenSBI SRST...\n");
#endif
    sbi::shutdown();
#endif
}
