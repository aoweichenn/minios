#include <arch/sbi.hpp>

#include <arch/csr.hpp>

namespace sbi {

Ret call(u64 eid, u64 fid, u64 arg0, u64 arg1, u64 arg2, u64 arg3, u64 arg4,
         u64 arg5) {
    register u64 a0 asm("a0") = arg0;
    register u64 a1 asm("a1") = arg1;
    register u64 a2 asm("a2") = arg2;
    register u64 a3 asm("a3") = arg3;
    register u64 a4 asm("a4") = arg4;
    register u64 a5 asm("a5") = arg5;
    register u64 a6 asm("a6") = fid;
    register u64 a7 asm("a7") = eid;

    asm volatile("ecall"
                 : "+r"(a0), "+r"(a1)
                 : "r"(a2), "r"(a3), "r"(a4), "r"(a5), "r"(a6), "r"(a7)
                 : "memory");

    return Ret{static_cast<i64>(a0), static_cast<i64>(a1)};
}

u64 get_spec_version() {
    Ret ret = call(EID_BASE, FID_BASE_GET_SPEC_VERSION);
    return ret.error == SUCCESS ? static_cast<u64>(ret.value) : 0;
}

u64 get_impl_id() {
    Ret ret = call(EID_BASE, FID_BASE_GET_IMPL_ID);
    return ret.error == SUCCESS ? static_cast<u64>(ret.value) : ~0ULL;
}

const char *impl_name(u64 impl_id) {
    switch (impl_id) {
    case 0:
        return "Berkeley Boot Loader (BBL)";
    case 1:
        return "OpenSBI";
    case 2:
        return "Xvisor";
    case 3:
        return "KVM";
    case 4:
        return "RustSBI";
    case 5:
        return "Diosix";
    case 6:
        return "Coffer";
    default:
        return "Unknown SBI";
    }
}

bool probe_extension(u64 eid) {
    Ret ret = call(EID_BASE, FID_BASE_PROBE_EXTENSION, eid);
    return ret.error == SUCCESS && ret.value != 0;
}

Ret set_timer(u64 stime_value) { return call(EID_TIME, 0, stime_value); }

Ret hart_start(u64 hartid, paddr_t start_addr, u64 opaque) {
    return call(EID_HSM, 0, hartid, start_addr, opaque);
}

Ret send_ipi(u64 hart_mask, u64 hart_mask_base) {
    return call(EID_IPI, 0, hart_mask, hart_mask_base);
}

Ret remote_sfence_vma(u64 hart_mask, u64 hart_mask_base, vaddr_t start_addr,
                      u64 size) {
    return call(EID_RFNC, 1, hart_mask, hart_mask_base, start_addr, size);
}

[[noreturn]] void shutdown(bool system_failure) {
    u64 reason = system_failure ? SRST_REASON_SYSFAIL : SRST_REASON_NONE;
    call(EID_SRST, 0, SRST_TYPE_SHUTDOWN, reason);

    // Fallback: legacy SBI shutdown (EID = 0x08) if SRST is unavailable
    call(0x08, 0);

    for (;;) {
        arch::wfi();
    }
}

[[noreturn]] void reboot() {
    call(EID_SRST, 0, SRST_TYPE_COLD_REBOOT, SRST_REASON_NONE);
    for (;;) {
        arch::wfi();
    }
}

} // namespace sbi
