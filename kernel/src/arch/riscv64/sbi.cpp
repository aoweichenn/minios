#include <arch/csr.hpp>
#include <arch/sbi.hpp>

namespace sbi {

Ret call(u64 eid, u64 fid, u64 arg0, u64 arg1, u64 arg2, u64 arg3, u64 arg4, u64 arg5) {
    register u64 a0 asm("a0") = arg0;
    register u64 a1 asm("a1") = arg1;
    register u64 a2 asm("a2") = arg2;
    register u64 a3 asm("a3") = arg3;
    register u64 a4 asm("a4") = arg4;
    register u64 a5 asm("a5") = arg5;
    register u64 a6 asm("a6") = fid;
    register u64 a7 asm("a7") = eid;

    asm volatile("ecall" : "+r"(a0), "+r"(a1) : "r"(a2), "r"(a3), "r"(a4), "r"(a5), "r"(a6), "r"(a7) : "memory");

    return Ret{static_cast<i64>(a0), static_cast<i64>(a1)};
}

u64 get_spec_version() {
    Ret ret = call(MINIOS_ARCH_SBI_BASE_EID, MINIOS_ARCH_SBI_GET_SPEC_VERSION_FID);
    return ret.error == MINIOS_ARCH_SBI_SUCCESS_CODE ? static_cast<u64>(ret.value) : 0;
}

u64 get_impl_id() {
    Ret ret = call(MINIOS_ARCH_SBI_BASE_EID, MINIOS_ARCH_SBI_GET_IMPL_ID_FID);
    return ret.error == MINIOS_ARCH_SBI_SUCCESS_CODE ? static_cast<u64>(ret.value) : ~0ULL;
}

const char* impl_name(u64 impl_id) {
    switch (impl_id) {
        case 0: {
            return "Berkeley Boot Loader (BBL)";
        }
        case 1: {
            return "OpenSBI";
        }
        case 2: {
            return "Xvisor";
        }
        case 3: {
            return "KVM";
        }
        case 4: {
            return "RustSBI";
        }
        case 5: {
            return "Diosix";
        }
        case 6: {
            return "Coffer";
        }
        default: {
            return "Unknown SBI";
        }
    }
}

bool probe_extension(u64 eid) {
    Ret ret = call(MINIOS_ARCH_SBI_BASE_EID, MINIOS_ARCH_SBI_PROBE_EXTENSION_FID, eid);
    return ret.error == MINIOS_ARCH_SBI_SUCCESS_CODE && ret.value != 0;
}

Ret set_timer(u64 stime_value) {
    return call(MINIOS_ARCH_SBI_TIME_EID, 0, stime_value);
}

Ret hart_start(u64 hartid, paddr_t start_addr, u64 opaque) {
    return call(MINIOS_ARCH_SBI_HSM_EID, 0, hartid, start_addr, opaque);
}

Ret send_ipi(u64 hart_mask, u64 hart_mask_base) {
    return call(MINIOS_ARCH_SBI_IPI_EID, 0, hart_mask, hart_mask_base);
}

Ret remote_sfence_vma(u64 hart_mask, u64 hart_mask_base, vaddr_t start_addr, u64 size) {
    return call(MINIOS_ARCH_SBI_RFNC_EID, 1, hart_mask, hart_mask_base, start_addr, size);
}

[[noreturn]] void shutdown(bool system_failure) {
    u64 reason = system_failure ? MINIOS_ARCH_SBI_SYSFAIL_REASON : MINIOS_ARCH_SBI_NONE_REASON;
    call(MINIOS_ARCH_SBI_SRST_EID, 0, MINIOS_ARCH_SBI_SHUTDOWN_TYPE, reason);

    // Fallback: legacy SBI shutdown (EID = 0x08) if SRST is unavailable
    call(0x08, 0);

    for (;;) {
        arch::wfi();
    }
}

[[noreturn]] void reboot() {
    call(MINIOS_ARCH_SBI_SRST_EID, 0, MINIOS_ARCH_SBI_COLD_REBOOT_TYPE, MINIOS_ARCH_SBI_NONE_REASON);
    for (;;) {
        arch::wfi();
    }
}

}  // namespace sbi
