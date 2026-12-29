#include <arch/csr.hpp>
#include <arch/sbi.hpp>
#include <arch/timer.hpp>
#include <arch/trap.hpp>
#include <drivers/plic.hpp>
#include <init/boot.hpp>
#include <lib/endian.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/types.hpp>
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

    const auto* hdr = reinterpret_cast<const FdtHeader*>(dtb_pa);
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
    // boot.cpp 中的 arch::init_percpu 先绑定 tp，后续陷入处理才能访问当前核。
    init::start_runtime(hartid, boot_stack_top);
    inspect_dtb(dtb_pa);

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

#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    lib::kprintf("\n[minios] Self-checks complete. Shutting down via OpenSBI SRST...\n");
#else
    lib::kprintf("\n[minios] Startup probes disabled. Shutting down via OpenSBI SRST...\n");
#endif
    sbi::shutdown();
}
