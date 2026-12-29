#pragma once

#include <lib/types.hpp>

namespace arch {

// ---------------------------------------------------------------------------
// RISC-V S-Mode CSR bit definitions
// ---------------------------------------------------------------------------

// sstatus bits
constexpr u64 MINIOS_ARCH_SSTATUS_FS_INITIAL = 1ULL << 13;
constexpr u64 MINIOS_ARCH_SSTATUS_SIE_MASK = 1ULL << 1;   // Supervisor Interrupt Enable
constexpr u64 MINIOS_ARCH_SSTATUS_SPIE_MASK = 1ULL << 5;  // Supervisor Previous Interrupt Enable
constexpr u64 MINIOS_ARCH_SSTATUS_SPP_MASK = 1ULL << 8;   // Supervisor Previous Privilege (0=U, 1=S)
constexpr u64 MINIOS_ARCH_SSTATUS_SUM_MASK = 1ULL << 18;  // Permit Supervisor User Memory access

// sie / sip bits
constexpr u64 MINIOS_ARCH_SIP_SSIP_MASK = 1ULL << 1;  // 软件中断待处理位，与 sie 的使能位属于不同寄存器。
constexpr u64 MINIOS_ARCH_SIE_SSIE_MASK = 1ULL << 1;  // Supervisor Software Interrupt (IPI)
constexpr u64 MINIOS_ARCH_SIE_STIE_MASK = 1ULL << 5;  // Supervisor Timer Interrupt
constexpr u64 MINIOS_ARCH_SIE_SEIE_MASK = 1ULL << 9;  // Supervisor External Interrupt (PLIC)

// scause bits
constexpr u64 MINIOS_ARCH_SCAUSE_INTERRUPT_MASK = 1ULL << 63;
constexpr u64 MINIOS_ARCH_SCAUSE_CODE_MASK = ~MINIOS_ARCH_SCAUSE_INTERRUPT_MASK;

// Common S-Mode Interrupt codes (when scause & SCAUSE_INTERRUPT_MASK != 0)
constexpr u64 MINIOS_ARCH_IRQ_SOFTWARE_CODE = 1;
constexpr u64 MINIOS_ARCH_IRQ_TIMER_CODE = 5;
constexpr u64 MINIOS_ARCH_IRQ_EXTERNAL_CODE = 9;

// Common S-Mode Synchronous Exception codes (when scause &
// SCAUSE_INTERRUPT_MASK == 0)
constexpr u64 MINIOS_ARCH_EXC_INST_MISALIGNED_CODE = 0;
constexpr u64 MINIOS_ARCH_EXC_INST_ACCESS_CODE = 1;
constexpr u64 MINIOS_ARCH_EXC_ILLEGAL_INST_CODE = 2;
constexpr u64 MINIOS_ARCH_EXC_BREAKPOINT_CODE = 3;
constexpr u64 MINIOS_ARCH_EXC_LOAD_MISALIGNED_CODE = 4;
constexpr u64 MINIOS_ARCH_EXC_LOAD_ACCESS_CODE = 5;
constexpr u64 MINIOS_ARCH_EXC_STORE_MISALIGNED_CODE = 6;
constexpr u64 MINIOS_ARCH_EXC_STORE_ACCESS_CODE = 7;
constexpr u64 MINIOS_ARCH_EXC_ECALL_USER_CODE = 8;
constexpr u64 MINIOS_ARCH_EXC_ECALL_SUPERVISOR_CODE = 9;
constexpr u64 MINIOS_ARCH_EXC_INST_PAGE_FAULT_CODE = 12;
constexpr u64 MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE = 13;
constexpr u64 MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE = 15;

// ---------------------------------------------------------------------------
// RISC-V S-Mode CSR helpers
// ---------------------------------------------------------------------------

inline u64 read_sstatus() {
    u64 val;
    asm volatile("csrr %0, sstatus" : "=r"(val));
    return val;
}

inline void write_sstatus(u64 val) {
    asm volatile("csrw sstatus, %0" : : "r"(val));
}

inline u64 read_sie() {
    u64 val;
    asm volatile("csrr %0, sie" : "=r"(val));
    return val;
}

inline void write_sie(u64 val) {
    asm volatile("csrw sie, %0" : : "r"(val));
}

inline u64 read_stvec() {
    u64 val;
    asm volatile("csrr %0, stvec" : "=r"(val));
    return val;
}

inline void write_stvec(u64 val) {
    asm volatile("csrw stvec, %0" : : "r"(val));
}

inline u64 read_scause() {
    u64 val;
    asm volatile("csrr %0, scause" : "=r"(val));
    return val;
}

inline u64 read_sepc() {
    u64 val;
    asm volatile("csrr %0, sepc" : "=r"(val));
    return val;
}

inline u64 read_stval() {
    u64 val;
    asm volatile("csrr %0, stval" : "=r"(val));
    return val;
}

inline u64 read_satp() {
    u64 val;
    asm volatile("csrr %0, satp" : "=r"(val));
    return val;
}

inline void write_satp(u64 val) {
    asm volatile("csrw satp, %0" : : "r"(val) : "memory");
}

inline u64 read_time() {
    u64 val;
    asm volatile("rdtime %0" : "=r"(val));
    return val;
}

inline u64 read_tp() {
    u64 val;
    asm volatile("mv %0, tp" : "=r"(val));
    return val;
}

inline void write_tp(u64 val) {
    asm volatile("mv tp, %0" : : "r"(val));
}

inline u64 read_fp() {
    u64 val;
    asm volatile("mv %0, fp" : "=r"(val));
    return val;
}

inline void enable_irq() {
    asm volatile("csrs sstatus, %0" : : "r"(MINIOS_ARCH_SSTATUS_SIE_MASK) : "memory");
}

inline void disable_irq() {
    asm volatile("csrc sstatus, %0" : : "r"(MINIOS_ARCH_SSTATUS_SIE_MASK) : "memory");
}

inline bool irq_enabled() {
    return (read_sstatus() & MINIOS_ARCH_SSTATUS_SIE_MASK) != 0;
}

// RAII interrupt guard (analogous to Linux local_irq_save / local_irq_restore)
class [[nodiscard("bind the guard to a local variable")]] IrqGuard {
public:
    IrqGuard() : was_enabled_(irq_enabled()) { disable_irq(); }
    ~IrqGuard() {
        if (this->was_enabled_) {
            enable_irq();
        }
    }
    IrqGuard(const IrqGuard&) = delete;
    IrqGuard& operator=(const IrqGuard&) = delete;

private:
    bool was_enabled_;
};

// ---------------------------------------------------------------------------
// RISC-V Memory Barriers (RVWMO) & CPU hints
// ---------------------------------------------------------------------------

// Full memory barrier (equivalent to Linux mb() / smp_mb())
inline void fence_rw_rw() {
    asm volatile("fence rw, rw" : : : "memory");
}

// Acquire barrier (equivalent to Linux smp_rmb() / load-acquire ordering)
inline void fence_r_rw() {
    asm volatile("fence r, rw" : : : "memory");
}

// Release barrier (equivalent to Linux smp_wmb() / store-release ordering)
inline void fence_rw_w() {
    asm volatile("fence rw, w" : : : "memory");
}

// Full I/O + memory barrier for DMA / MMIO ordering
inline void fence_iorw_iorw() {
    asm volatile("fence iorw, iorw" : : : "memory");
}

// Flush local TLB entries
inline void sfence_vma() {
    asm volatile("sfence.vma zero, zero" : : : "memory");
}

inline void sfence_vma_addr(vaddr_t va) {
    asm volatile("sfence.vma %0, zero" : : "r"(va) : "memory");
}

inline void wfi() {
    asm volatile("wfi");
}

// Spin-loop relaxation hint (compiler barrier; Zihintpause 'pause' optional)
inline void cpu_relax() {
    asm volatile("" : : : "memory");
}

}  // namespace arch
