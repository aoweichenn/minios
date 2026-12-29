#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/sbi.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <arch/trap.hpp>
#include <bpf/minibpf.hpp>
#include <drivers/plic.hpp>
#include <fs/epoll.hpp>
#include <fs/vfs.hpp>
#include <init/boot.hpp>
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
#include <tests/interrupts.hpp>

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
}  // namespace

extern "C" [[noreturn]] void kmain(u64 hartid, paddr_t dtb_pa, u64 boot_stack_top) {
    init::start_runtime(hartid, boot_stack_top);
    inspect_dtb(dtb_pa);

    drivers::plic::init_global();
    drivers::plic::init_hart(hartid);
    const auto previous_vector = arch::read_stvec();
    arch::trap::init();
    arch::timer::init();
    tests::check_interrupts(previous_vector);

    mm::dtb::SystemInfo sys_info = mm::init(dtb_pa);
    mm::run_selftests();

    arch::smp::init(sys_info.cpu_count, hartid);
    arch::smp::run_selftests();

    sched::init();
    sched::run_selftests();
    mm::vmscan::start_reclaimer();

    proc::syscall::run_phase5_selftest();

    fs::init();
    proc::container::init();
    proc::syscall::install_user_binaries();
    mm::run_deep_mm_selftests();
    fs::run_phase6_selftests();
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    mm::vmscan::test_pressure();
#endif
    proc::container::run_selftests();

    net::init();
    net::run_phase7_selftests();

    fs::run_phase8_selftests();

    io::run_phase9_uring_tests();
    bpf::run_phase9_bpf_tests();
    shell::run_selftests();
    proc::syscall::run_user_exec_selftest();
    proc::linux_abi::run_selftests();

#ifdef MINIOS_SHELL_UART_INTERACTIVE_ENABLED
    proc::syscall::launch_user_shell();
#else
    lib::kprintf(
        "\n[minios] All Phases 0..9 self-checks PASSED! Shutting down via "
        "OpenSBI SRST...\n");
    sbi::shutdown();
#endif
}
