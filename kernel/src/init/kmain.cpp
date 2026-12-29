#include <arch/csr.hpp>
#include <arch/sbi.hpp>
#include <arch/timer.hpp>
#include <arch/trap.hpp>
#include <drivers/plic.hpp>
#include <init/boot.hpp>
#include <init/dtb_probe.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/types.hpp>
#include <tests/interrupts.hpp>

namespace {
void inspect_dtb(paddr_t dtb_pa) {
    // OpenSBI 传入物理地址，没有单独传入映射长度。启动期信任固件提供可读的固定前缀。
    init::DtbSummary info{};
    const auto* bytes = reinterpret_cast<const void*>(dtb_pa);
    if (!init::read_dtb_prefix(bytes, init::MINIOS_INIT_DTB_PREFIX_BYTES, info)) {
        lib::kprintf("[minios] DTB pointer is null!\n");
        return;
    }
    lib::kprintf("[minios] DTB physical addr: 0x%016lx\n", dtb_pa);
    if (!info.valid_prefix()) {
        lib::kprintf("[minios] Invalid DTB prefix: magic=0x%08x size=%u\n", info.magic, info.size_bytes);
        return;
    }
    lib::kprintf("[minios] DTB magic: 0x%08x (valid), size=%u bytes, version=%u\n", info.magic, info.size_bytes,
                 info.version);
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
