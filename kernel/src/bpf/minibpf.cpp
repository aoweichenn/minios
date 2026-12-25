#include <bpf/minibpf.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>

namespace bpf {

namespace {

lib::Atomic<u64> g_bpf_map[MINIOS_BPF_MAP_ENTRY_LIMIT];

struct AttachedProg {
    lib::Atomic<bool> active{false};
    usize len = 0;
    Insn insns[MINIOS_BPF_PROGRAM_INSN_LIMIT]{};
    lib::Atomic<u64> hits{0};
};

AttachedProg g_tracepoints[static_cast<usize>(TracePoint::MINIOS_BPF_TRACE_POINT_COUNT)];

}  // namespace

VerifyResult verify(const Insn* prog, usize len) {
    if (!prog || len == 0 || len > MINIOS_BPF_PROGRAM_INSN_LIMIT) {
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
    if (idx >= static_cast<usize>(TracePoint::MINIOS_BPF_TRACE_POINT_COUNT) || !prog || len == 0 ||
        len > MINIOS_BPF_PROGRAM_INSN_LIMIT) {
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

static void test_program_length() {
    constexpr usize MINIOS_BPF_TEST_INSN_COUNT = 4096;
    auto* prog = new Insn[MINIOS_BPF_TEST_INSN_COUNT + 1]();
    KASSERT(prog, "分配测试指令失败");
    for (usize i = 0; i < MINIOS_BPF_TEST_INSN_COUNT - 1; ++i) {
        prog[i] = Insn{Op::MINIOS_BPF_VM_MOV_IMM_OPCODE, 0, 0, 0, i};
    }
    prog[MINIOS_BPF_TEST_INSN_COUNT - 1].op = Op::MINIOS_BPF_VM_EXIT_OPCODE;
    prog[MINIOS_BPF_TEST_INSN_COUNT].op = Op::MINIOS_BPF_VM_EXIT_OPCODE;
    KASSERT(verify(prog, MINIOS_BPF_TEST_INSN_COUNT).ok &&
                exec(prog, MINIOS_BPF_TEST_INSN_COUNT, 0) == MINIOS_BPF_TEST_INSN_COUNT - 2,
            "长程序执行失败");
    KASSERT(!verify(prog, MINIOS_BPF_TEST_INSN_COUNT + 1).ok, "未拒绝过长程序");
    delete[] prog;
    lib::kprintf("[limits] BPF 4096: PASS\n");
}

void run_phase9_bpf_tests() {
    test_program_length();
    // 1. Verifier MUST reject an infinite backward loop!
    const Insn bad_loop[] = {
        {Op::MINIOS_BPF_VM_MOV_IMM_OPCODE, 0, 0, 0, 0},
        {Op::MINIOS_BPF_VM_JMP_OPCODE, 0, 0, -1, 0},  // Backward jump!
        {Op::MINIOS_BPF_VM_EXIT_OPCODE, 0, 0, 0, 0},
    };
    VerifyResult r1 = verify(bad_loop, 3);
    KASSERT(!r1.ok, "BPF Verifier failed to reject backward loop!");

    // 2. Verifier MUST reject reading an uninitialized register!
    const Insn bad_uninit[] = {
        {Op::MINIOS_BPF_VM_MOV_REG_OPCODE, 0, 5, 0, 0},  // R5 never initialized!
        {Op::MINIOS_BPF_VM_EXIT_OPCODE, 0, 0, 0, 0},
    };
    VerifyResult r2 = verify(bad_uninit, 2);
    KASSERT(!r2.ok, "BPF Verifier failed to reject uninitialized register read!");

    // 3. Valid histogram eBPF program:
    //    bucket = (ctx_latency >> 4) & 3;  bpf_map[bucket]++;  return bucket;
    const Insn hist_prog[] = {
        {Op::MINIOS_BPF_VM_MOV_REG_OPCODE, 0, 1, 0, 0},  // R0 = R1 (latency_us)
        {Op::MINIOS_BPF_VM_RSH_IMM_OPCODE, 0, 0, 0, 4},  // R0 >>= 4 (divide by 16)
        {Op::MINIOS_BPF_VM_AND_IMM_OPCODE, 0, 0, 0, 3},  // R0 &= 3  (4 buckets: 0..3)
        {Op::MINIOS_BPF_VM_MAP_INC_OPCODE, 0, 0, 0, 0},  // bpf_map[R0]++
        {Op::MINIOS_BPF_VM_EXIT_OPCODE, 0, 0, 0, 0},     // return R0
    };
    VerifyResult r3 = verify(hist_prog, 5);
    KASSERT(r3.ok, "BPF Verifier rejected valid histogram program!");

    map_clear();
    // Feed 12 sample latencies: 4 in bucket 0, 3 in bucket 1, 5 in bucket 2
    const u64 samples[] = {5, 10, 12, 15, 16, 20, 31, 32, 35, 40, 44, 47};
    for (u64 s : samples) {
        exec(hist_prog, 5, s);
    }
    KASSERT(map_get(0) == 4 && map_get(1) == 3 && map_get(2) == 5 && map_get(3) == 0,
            "BPF Map histogram counts mismatch!");

    lib::kprintf(
        "[phase9] Mini-eBPF Verifier (loop/uninit rejected) & Histogram "
        "VM: PASS "
        "(b0=%lu, b1=%lu, b2=%lu)\n",
        map_get(0), map_get(1), map_get(2));

    // 4. Topic D3: Dynamic Kernel Tracepoint attachment on VFS read()
    const Insn tp_prog[] = {
        {Op::MINIOS_BPF_VM_MOV_IMM_OPCODE, 0, 0, 0, 10},  // R0 = bucket 10 (live VfsRead counter)
        {Op::MINIOS_BPF_VM_MAP_INC_OPCODE, 0, 0, 0, 0},   // bpf_map[10]++
        {Op::MINIOS_BPF_VM_EXIT_OPCODE, 0, 0, 0, 0},
    };
    KASSERT(attach_tracepoint(TracePoint::MINIOS_BPF_TRACE_VFS_READ_ID, tp_prog, 3),
            "Failed to attach eBPF tracepoint to VfsRead");
    fs::File* tf = fs::open("/proc/meminfo", fs::MINIOS_FS_OPEN_RDONLY_MODE);
    KASSERT(tf != nullptr, "tracepoint open /proc/meminfo failed");
    char tbuf[64];
    fs::read(tf, tbuf, sizeof(tbuf));
    fs::read(tf, tbuf, sizeof(tbuf));
    fs::close(tf);
    u64 tp_hits = tracepoint_hits(TracePoint::MINIOS_BPF_TRACE_VFS_READ_ID);
    u64 tp_map = map_get(10);
    detach_tracepoint(TracePoint::MINIOS_BPF_TRACE_VFS_READ_ID);
    KASSERT(tp_hits >= 2 && tp_map >= 2, "Dynamic eBPF VfsRead tracepoint did not fire!");
    lib::kprintf(
        "[topic-d] D3 Dynamic eBPF Tracepoint (vfs_read hits=%lu, "
        "map[10]=%lu): PASS\n",
        tp_hits, tp_map);
}

}  // namespace bpf
