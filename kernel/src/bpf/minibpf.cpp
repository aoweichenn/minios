#include <bpf/minibpf.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>

namespace bpf {

namespace {

lib::Atomic<u64> g_bpf_map[MINIOS_BPF_MAP_ENTRY_LIMIT];

bool valid_program(const Insn* prog, usize len) {
    if (!prog) {
        return false;
    }
    return len > 0 && len <= MINIOS_BPF_PROGRAM_INSN_LIMIT;
}

struct AttachedProg {
    lib::Atomic<bool> active{false};
    usize len = 0;
    Insn insns[MINIOS_BPF_PROGRAM_INSN_LIMIT]{};
    lib::Atomic<u64> hits{0};
};

AttachedProg g_tracepoints[static_cast<usize>(TracePoint::MINIOS_BPF_TRACE_POINT_COUNT)];

}  // namespace

VerifyResult verify(const Insn* prog, usize len) {
    if (!valid_program(prog, len)) {
        return {false, "invalid program length"};
    }
    if (prog[len - 1].op != Op::MINIOS_BPF_VM_EXIT_OPCODE) {
        return {false, "program must terminate with EXIT"};
    }

    // Track initialized registers (R1 = ctx_arg is initialized on entry)
    bool reg_init[MINIOS_BPF_VM_REGISTER_COUNT]{};
    reg_init[1] = true;

    for (usize pc = 0; pc < len; ++pc) {
        const Insn& in = prog[pc];
        if (in.op == Op::MINIOS_BPF_VM_EXIT_OPCODE) {
            if (!reg_init[0]) {
                return {false, "EXIT reads uninitialized R0"};
            }
            continue;
        }
        if (in.dst >= MINIOS_BPF_VM_REGISTER_COUNT || in.src >= MINIOS_BPF_VM_REGISTER_COUNT) {
            return {false, "register index out of range"};
        }

        switch (in.op) {
            case Op::MINIOS_BPF_VM_MOV_IMM_OPCODE: {
                reg_init[in.dst] = true;
                break;
            }
            case Op::MINIOS_BPF_VM_MOV_REG_OPCODE: {
                if (!reg_init[in.src]) {
                    return {false, "read of uninitialized src register"};
                }
                reg_init[in.dst] = true;
                break;
            }
            case Op::MINIOS_BPF_VM_ADD_IMM_OPCODE: {
                [[fallthrough]];
            }
            case Op::MINIOS_BPF_VM_RSH_IMM_OPCODE: {
                [[fallthrough]];
            }
            case Op::MINIOS_BPF_VM_AND_IMM_OPCODE: {
                if (!reg_init[in.dst]) {
                    return {false, "ALU on uninitialized dst register"};
                }
                break;
            }
            case Op::MINIOS_BPF_VM_ADD_REG_OPCODE: {
                [[fallthrough]];
            }
            case Op::MINIOS_BPF_VM_SUB_REG_OPCODE: {
                if (!reg_init[in.dst] || !reg_init[in.src]) {
                    return {false, "ALU on uninitialized register"};
                }
                break;
            }
            case Op::MINIOS_BPF_VM_MAP_INC_OPCODE: {
                if (!reg_init[in.dst]) {
                    return {false, "MAP_INC with uninitialized key register"};
                }
                break;
            }
            case Op::MINIOS_BPF_VM_JGT_IMM_OPCODE: {
                if (!reg_init[in.dst]) {
                    return {false, "JGT on uninitialized register"};
                }
                if (in.off <= 0) {
                    return {false, "backward jump/loop forbidden (must be DAG)"};
                }
                if (pc + 1 + static_cast<usize>(in.off) >= len) {
                    return {false, "jump target out of bounds"};
                }
                break;
            }
            case Op::MINIOS_BPF_VM_JMP_OPCODE: {
                if (in.off <= 0) {
                    return {false, "backward jump/loop forbidden (must be DAG)"};
                }
                if (pc + 1 + static_cast<usize>(in.off) >= len) {
                    return {false, "jump target out of bounds"};
                }
                break;
            }
            default: {
                return {false, "unknown opcode"};
            }
        }
    }

    return {true, "verified"};
}

u64 exec(const Insn* prog, usize len, u64 ctx_arg) {
    u64 regs[MINIOS_BPF_VM_REGISTER_COUNT]{};
    regs[1] = ctx_arg;

    for (usize pc = 0; pc < len; ++pc) {
        const Insn& in = prog[pc];
        switch (in.op) {
            case Op::MINIOS_BPF_VM_MOV_IMM_OPCODE: {
                regs[in.dst] = in.imm;
                break;
            }
            case Op::MINIOS_BPF_VM_MOV_REG_OPCODE: {
                regs[in.dst] = regs[in.src];
                break;
            }
            case Op::MINIOS_BPF_VM_ADD_IMM_OPCODE: {
                regs[in.dst] += in.imm;
                break;
            }
            case Op::MINIOS_BPF_VM_ADD_REG_OPCODE: {
                regs[in.dst] += regs[in.src];
                break;
            }
            case Op::MINIOS_BPF_VM_SUB_REG_OPCODE: {
                regs[in.dst] -= regs[in.src];
                break;
            }
            case Op::MINIOS_BPF_VM_RSH_IMM_OPCODE: {
                regs[in.dst] >>= (in.imm & 63U);
                break;
            }
            case Op::MINIOS_BPF_VM_AND_IMM_OPCODE: {
                regs[in.dst] &= in.imm;
                break;
            }
            case Op::MINIOS_BPF_VM_MAP_INC_OPCODE: {
                g_bpf_map[regs[in.dst] & (MINIOS_BPF_MAP_ENTRY_LIMIT - 1)].fetch_add(
                    1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
                break;
            }
            case Op::MINIOS_BPF_VM_JGT_IMM_OPCODE: {
                if (regs[in.dst] > in.imm) {
                    pc += static_cast<usize>(in.off);
                }
                break;
            }
            case Op::MINIOS_BPF_VM_JMP_OPCODE: {
                pc += static_cast<usize>(in.off);
                break;
            }
            case Op::MINIOS_BPF_VM_EXIT_OPCODE: {
                return regs[0];
            }
        }
    }
    return regs[0];
}

void map_clear() {
    for (usize i = 0; i < MINIOS_BPF_MAP_ENTRY_LIMIT; ++i) {
        g_bpf_map[i].store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

u64 map_get(usize key) {
    return key < MINIOS_BPF_MAP_ENTRY_LIMIT ? g_bpf_map[key].load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)
                                            : 0;
}

bool attach_tracepoint(TracePoint tp, const Insn* prog, usize len) {
    usize idx = static_cast<usize>(tp);
    if (idx >= static_cast<usize>(TracePoint::MINIOS_BPF_TRACE_POINT_COUNT)) {
        return false;
    }
    if (!verify(prog, len).ok) {
        return false;
    }
    AttachedProg& slot = g_tracepoints[idx];
    slot.active.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    memcpy(slot.insns, prog, len * sizeof(Insn));
    slot.len = len;
    slot.hits.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    slot.active.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return true;
}

void detach_tracepoint(TracePoint tp) {
    usize idx = static_cast<usize>(tp);
    if (idx < static_cast<usize>(TracePoint::MINIOS_BPF_TRACE_POINT_COUNT)) {
        g_tracepoints[idx].active.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }
}

void trace_event(TracePoint tp, u64 ctx_value) {
    usize idx = static_cast<usize>(tp);
    if (idx >= static_cast<usize>(TracePoint::MINIOS_BPF_TRACE_POINT_COUNT)) {
        return;
    }
    AttachedProg& slot = g_tracepoints[idx];
    if (!slot.active.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return;
    }
    slot.hits.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    exec(slot.insns, slot.len, ctx_value);
}

u64 tracepoint_hits(TracePoint tp) {
    usize idx = static_cast<usize>(tp);
    return idx < static_cast<usize>(TracePoint::MINIOS_BPF_TRACE_POINT_COUNT)
               ? g_tracepoints[idx].hits.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)
               : 0;
}

}  // namespace bpf
