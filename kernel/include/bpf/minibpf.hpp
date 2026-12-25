#pragma once

#include <lib/types.hpp>

namespace bpf {

// Mini eBPF ISA (analogous to Linux eBPF VM + static verifier in kernel/src/bpf/)
enum Op : u8 {
    MOV_IMM = 0x01,  // R[dst] = imm
    MOV_REG = 0x02,  // R[dst] = R[src]
    ADD_IMM = 0x03,  // R[dst] += imm
    ADD_REG = 0x04,  // R[dst] += R[src]
    SUB_REG = 0x05,  // R[dst] -= R[src]
    RSH_IMM = 0x06,  // R[dst] >>= imm
    AND_IMM = 0x07,  // R[dst] &= imm
    MAP_INC = 0x10,  // bpf_map[R[dst] & 63]++
    JGT_IMM = 0x20,  // if (R[dst] > imm) pc += off (forward-only!)
    JMP = 0x21,      // pc += off (forward-only!)
    EXIT = 0xFF,     // return R[0]
};

struct Insn {
    u8 op;
    u8 dst;
    u8 src;
    i16 off;
    u64 imm;
};

constexpr usize kMaxInsns = 4096;
constexpr usize kNumRegs = 8;
constexpr usize kMapSize = 64;

struct VerifyResult {
    bool ok = false;
    const char* reason = "ok";
};

// Static safety verifier: guarantees DAG termination (no backward jumps), valid
// registers, no uninitialized register reads, and explicit EXIT!
VerifyResult verify(const Insn* prog, usize len);

// Execute a verified mini-eBPF program with context argument in R1, returning
// R0.
u64 exec(const Insn* prog, usize len, u64 ctx_arg);

// BPF Map introspection
void map_clear();
u64 map_get(usize key);

// Dynamic kernel Tracepoints (Topic D3)
enum class TracePoint : u8 {
    VfsRead = 0,
    SchedSwitch = 1,
    NetRx = 2,
    Count = 3,
};

bool attach_tracepoint(TracePoint tp, const Insn* prog, usize len);
void detach_tracepoint(TracePoint tp);
void trace_event(TracePoint tp, u64 ctx_value);
u64 tracepoint_hits(TracePoint tp);

// Phase 9 mini-eBPF Verifier + VM + Latency Histogram Map + Dynamic Tracepoint
// self-test
void run_phase9_bpf_tests();

}  // namespace bpf
