#pragma once

#include "lib/types.hpp"

namespace sbi {

// Standard RISC-V SBI v0.2+ return pair (a0 = error, a1 = value)
struct Ret {
    i64 error;
    i64 value;
};

// SBI Error Codes
constexpr i64 SUCCESS               =  0;
constexpr i64 ERR_FAILED            = -1;
constexpr i64 ERR_NOT_SUPPORTED     = -2;
constexpr i64 ERR_INVALID_PARAM     = -3;
constexpr i64 ERR_DENIED            = -4;
constexpr i64 ERR_INVALID_ADDRESS   = -5;
constexpr i64 ERR_ALREADY_AVAILABLE = -6;
constexpr i64 ERR_ALREADY_STARTED   = -7;
constexpr i64 ERR_ALREADY_STOPPED   = -8;

// SBI Extension IDs (EID)
constexpr u64 EID_BASE = 0x10;
constexpr u64 EID_TIME = 0x54494D45;  // "TIME" (Phase 1: timer interrupts)
constexpr u64 EID_IPI  = 0x00735049;  // "sPI"  (Phase 3/4: inter-processor interrupts)
constexpr u64 EID_RFNC = 0x52464E43;  // "RFNC" (Phase 5: remote TLB shootdown)
constexpr u64 EID_HSM  = 0x0048534D;  // "HSM"  (Phase 3: SMP hart state management)
constexpr u64 EID_SRST = 0x53525354;  // "SRST" (System Reset)

// Base Extension Function IDs
constexpr u64 FID_BASE_GET_SPEC_VERSION = 0;
constexpr u64 FID_BASE_GET_IMPL_ID      = 1;
constexpr u64 FID_BASE_GET_IMPL_VERSION = 2;
constexpr u64 FID_BASE_PROBE_EXTENSION  = 3;

// SRST Extension Reset Types & Reasons
constexpr u64 SRST_TYPE_SHUTDOWN    = 0;
constexpr u64 SRST_TYPE_COLD_REBOOT = 1;
constexpr u64 SRST_TYPE_WARM_REBOOT = 2;
constexpr u64 SRST_REASON_NONE      = 0;
constexpr u64 SRST_REASON_SYSFAIL   = 1;

Ret call(u64 eid, u64 fid, u64 a0 = 0, u64 a1 = 0, u64 a2 = 0, u64 a3 = 0, u64 a4 = 0, u64 a5 = 0);

u64 get_spec_version();
u64 get_impl_id();
const char* impl_name(u64 impl_id);
bool probe_extension(u64 eid);

// Program the next S-Mode timer interrupt at absolute `time` counter value `stime_value`.
// Also clears any currently pending Supervisor Timer Interrupt (STIP).
Ret set_timer(u64 stime_value);

// HSM: Start a stopped hart in S-Mode at `start_addr` with `a1 = opaque`.
Ret hart_start(u64 hartid, paddr_t start_addr, u64 opaque);

// sPI: Send Supervisor Software Interrupt (IPI) to harts specified by `hart_mask`.
Ret send_ipi(u64 hart_mask, u64 hart_mask_base = 0);

// RFNC: Remote SFENCE.VMA (TLB shootdown) across target harts.
Ret remote_sfence_vma(u64 hart_mask, u64 hart_mask_base, vaddr_t start_addr, u64 size);

[[noreturn]] void shutdown(bool system_failure = false);
[[noreturn]] void reboot();

}  // namespace sbi
