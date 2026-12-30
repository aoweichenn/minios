#pragma once

#include <lib/types.hpp>

namespace bpf {

// Mini eBPF ISA (analogous to Linux eBPF VM + static verifier in kernel/src/bpf/)
enum Op : u8 {
    MINIOS_BPF_VM_MOV_IMM_OPCODE = 0x01,  // R[dst] = imm
    MINIOS_BPF_VM_MOV_REG_OPCODE = 0x02,  // R[dst] = R[src]
    MINIOS_BPF_VM_ADD_IMM_OPCODE = 0x03,  // R[dst] += imm
    MINIOS_BPF_VM_ADD_REG_OPCODE = 0x04,  // R[dst] += R[src]
    MINIOS_BPF_VM_SUB_REG_OPCODE = 0x05,  // R[dst] -= R[src]
    MINIOS_BPF_VM_RSH_IMM_OPCODE = 0x06,  // R[dst] >>= imm
    MINIOS_BPF_VM_AND_IMM_OPCODE = 0x07,  // R[dst] &= imm
    MINIOS_BPF_VM_MAP_INC_OPCODE = 0x10,  // bpf_map[R[dst] & 63]++
    MINIOS_BPF_VM_JGT_IMM_OPCODE = 0x20,  // if (R[dst] > imm) pc += off (forward-only!)
    MINIOS_BPF_VM_JMP_OPCODE = 0x21,      // pc += off (forward-only!)
    MINIOS_BPF_VM_EXIT_OPCODE = 0xFF,     // return R[0]
};

struct Insn {
    u8 op;
    u8 dst;
    u8 src;
    i16 off;
    u64 imm;
};

constexpr usize MINIOS_BPF_PROGRAM_INSN_LIMIT = 4096;
constexpr usize MINIOS_BPF_VM_REGISTER_COUNT = 8;
constexpr usize MINIOS_BPF_MAP_ENTRY_LIMIT = 64;

struct VerifyResult {
    bool ok = false;
    const char* reason = "ok";
};

// Static safety verifier: guarantees DAG termination (no backward jumps), valid
// registers, no uninitialized register reads, and explicit EXIT!
VerifyResult verify(const Insn* prog, usize len);

// Callers keep the instruction buffer immutable for verify, exec and attach.
// exec verifies with one scratch byte per instruction, then returns R0 or
// zero on rejection. Attached trace events reuse verification without allocation.
u64 exec(const Insn* prog, usize len, u64 ctx_arg);

// BPF Map introspection
void map_clear();
u64 map_get(usize key);

// Dynamic kernel Tracepoints (Topic D3)
enum class TracePoint : u8 {
    MINIOS_BPF_TRACE_VFS_READ_ID = 0,
    MINIOS_BPF_TRACE_SCHED_SWITCH_ID = 1,
    MINIOS_BPF_TRACE_NET_RX_ID = 2,
    MINIOS_BPF_TRACE_POINT_COUNT = 3,
};

enum class TraceMode : u8 {
    MINIOS_BPF_TRACE_OFF_MODE = 0,
    MINIOS_BPF_TRACE_COUNT_MODE = 1,
    MINIOS_BPF_TRACE_FULL_MODE = 2,
};
constexpr usize MINIOS_BPF_TRACE_RECORD_LIMIT = 64;

bool attach_tracepoint(TracePoint tp, const Insn* prog, usize len);
void detach_tracepoint(TracePoint tp);
void trace_event(TracePoint tp, u64 ctx_value);
u64 tracepoint_hits(TracePoint tp);
// 关闭、只计数和完整跟踪三种模式。完整模式有界记录最近 64 个事件并累计丢失数。
bool set_trace_mode(TracePoint tp, TraceMode mode);
void reset_trace(TracePoint tp);
u64 trace_dropped(TracePoint tp);
usize trace_records(TracePoint tp, u64* out, usize capacity);

}  // namespace bpf
