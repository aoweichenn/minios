#pragma once

#include "lib/types.hpp"

namespace arch {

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
