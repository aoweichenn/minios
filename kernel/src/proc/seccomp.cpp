#include <lib/string.hpp>
#include <proc/seccomp.hpp>

namespace proc::seccomp {
namespace {
constexpr u16 MINIOS_PROC_SECCOMP_BPF_CLASS_MASK = 0x07;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_SOURCE_MASK = 0x08;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_LD_CLASS = 0x00;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_LDX_CLASS = 0x01;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ST_CLASS = 0x02;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_STX_CLASS = 0x03;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ALU_CLASS = 0x04;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_JMP_CLASS = 0x05;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_RET_CLASS = 0x06;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_MISC_CLASS = 0x07;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_LD_IMM = 0x00;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_LD_W_ABS = 0x20;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_LD_MEM = 0x60;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_LD_W_LEN = 0x80;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_LDX_IMM = 0x01;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_LDX_MEM = 0x61;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_LDX_W_LEN = 0x81;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ST = 0x02;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_STX = 0x03;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ALU_ADD = 0x00;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ALU_SUB = 0x10;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ALU_MUL = 0x20;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ALU_DIV = 0x30;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ALU_OR = 0x40;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ALU_AND = 0x50;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ALU_LSH = 0x60;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ALU_RSH = 0x70;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ALU_NEG = 0x80;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_ALU_XOR = 0xA0;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_JMP_JA = 0x00;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_JMP_JEQ = 0x10;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_JMP_JGT = 0x20;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_JMP_JGE = 0x30;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_JMP_JSET = 0x40;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_RET_K = 0x00;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_RET_A = 0x10;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_MISC_TAX = 0x00;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_MISC_TXA = 0x80;
constexpr u32 MINIOS_PROC_SECCOMP_BPF_MEM_WORDS = 16;
constexpr u16 MINIOS_PROC_SECCOMP_BPF_MEM_VALID_ALL = 0xFFFFU;
constexpr u32 MINIOS_PROC_SECCOMP_BPF_ALU_SHIFT_LIMIT = 32;

bool valid_alu_op(u16 op) {
    switch (op) {
        case MINIOS_PROC_SECCOMP_BPF_ALU_ADD:
        case MINIOS_PROC_SECCOMP_BPF_ALU_SUB:
        case MINIOS_PROC_SECCOMP_BPF_ALU_MUL:
        case MINIOS_PROC_SECCOMP_BPF_ALU_DIV:
        case MINIOS_PROC_SECCOMP_BPF_ALU_OR:
        case MINIOS_PROC_SECCOMP_BPF_ALU_AND:
        case MINIOS_PROC_SECCOMP_BPF_ALU_LSH:
        case MINIOS_PROC_SECCOMP_BPF_ALU_RSH:
        case MINIOS_PROC_SECCOMP_BPF_ALU_XOR: {
            return true;
        }
        default: {
            return false;
        }
    }
}

bool valid_jump_op(u16 op) {
    switch (op) {
        case MINIOS_PROC_SECCOMP_BPF_JMP_JEQ:
        case MINIOS_PROC_SECCOMP_BPF_JMP_JGT:
        case MINIOS_PROC_SECCOMP_BPF_JMP_JGE:
        case MINIOS_PROC_SECCOMP_BPF_JMP_JSET: {
            return true;
        }
        default: {
            return false;
        }
    }
}

bool valid_jump_target(usize pc, u32 offset, usize count) {
    const auto target = static_cast<u64>(pc) + 1 + offset;
    return target < count;
}

bool valid_insn(const SockFilter& insn, usize pc, usize count) {
    const auto cls = static_cast<u16>(insn.code & MINIOS_PROC_SECCOMP_BPF_CLASS_MASK);
    if (cls == MINIOS_PROC_SECCOMP_BPF_LD_CLASS) {
        if (insn.code == MINIOS_PROC_SECCOMP_BPF_LD_W_ABS) {
            if (insn.k >= MINIOS_PROC_SECCOMP_DATA_SIZE_BYTES) {
                return false;
            }
            return (insn.k & 3U) == 0;
        }
        if (insn.code == MINIOS_PROC_SECCOMP_BPF_LD_MEM) {
            return insn.k < MINIOS_PROC_SECCOMP_BPF_MEM_WORDS;
        }
        return insn.code == MINIOS_PROC_SECCOMP_BPF_LD_IMM || insn.code == MINIOS_PROC_SECCOMP_BPF_LD_W_LEN;
    }
    if (cls == MINIOS_PROC_SECCOMP_BPF_LDX_CLASS) {
        if (insn.code == MINIOS_PROC_SECCOMP_BPF_LDX_MEM) {
            return insn.k < MINIOS_PROC_SECCOMP_BPF_MEM_WORDS;
        }
        return insn.code == MINIOS_PROC_SECCOMP_BPF_LDX_IMM || insn.code == MINIOS_PROC_SECCOMP_BPF_LDX_W_LEN;
    }
    if (cls == MINIOS_PROC_SECCOMP_BPF_ST_CLASS) {
        return insn.code == MINIOS_PROC_SECCOMP_BPF_ST && insn.k < MINIOS_PROC_SECCOMP_BPF_MEM_WORDS;
    }
    if (cls == MINIOS_PROC_SECCOMP_BPF_STX_CLASS) {
        return insn.code == MINIOS_PROC_SECCOMP_BPF_STX && insn.k < MINIOS_PROC_SECCOMP_BPF_MEM_WORDS;
    }
    if (cls == MINIOS_PROC_SECCOMP_BPF_ALU_CLASS) {
        const auto op = static_cast<u16>(insn.code & 0xF0);
        const auto source = static_cast<u16>(insn.code & MINIOS_PROC_SECCOMP_BPF_SOURCE_MASK);
        if (insn.code != static_cast<u16>(MINIOS_PROC_SECCOMP_BPF_ALU_CLASS | op | source)) {
            return false;
        }
        if (op == MINIOS_PROC_SECCOMP_BPF_ALU_NEG) {
            return source == 0;
        }
        if (!valid_alu_op(op)) {
            return false;
        }
        if (op == MINIOS_PROC_SECCOMP_BPF_ALU_DIV && source == 0) {
            return insn.k != 0;
        }
        if (op == MINIOS_PROC_SECCOMP_BPF_ALU_LSH || op == MINIOS_PROC_SECCOMP_BPF_ALU_RSH) {
            if (source == 0 && insn.k >= MINIOS_PROC_SECCOMP_BPF_ALU_SHIFT_LIMIT) {
                return false;
            }
        }
        return true;
    }
    if (cls == MINIOS_PROC_SECCOMP_BPF_JMP_CLASS) {
        const auto op = static_cast<u16>(insn.code & 0xF0);
        if (op == MINIOS_PROC_SECCOMP_BPF_JMP_JA) {
            if (insn.code != (MINIOS_PROC_SECCOMP_BPF_JMP_CLASS | MINIOS_PROC_SECCOMP_BPF_JMP_JA)) {
                return false;
            }
            return valid_jump_target(pc, insn.k, count);
        }
        if (valid_jump_op(op)) {
            const auto source = static_cast<u16>(insn.code & MINIOS_PROC_SECCOMP_BPF_SOURCE_MASK);
            if (insn.code != static_cast<u16>(MINIOS_PROC_SECCOMP_BPF_JMP_CLASS | op | source)) {
                return false;
            }
            if (!valid_jump_target(pc, insn.jt, count)) {
                return false;
            }
            return valid_jump_target(pc, insn.jf, count);
        }
        return false;
    }
    if (cls == MINIOS_PROC_SECCOMP_BPF_RET_CLASS) {
        return insn.code == (MINIOS_PROC_SECCOMP_BPF_RET_CLASS | MINIOS_PROC_SECCOMP_BPF_RET_K) ||
               insn.code == (MINIOS_PROC_SECCOMP_BPF_RET_CLASS | MINIOS_PROC_SECCOMP_BPF_RET_A);
    }
    if (cls == MINIOS_PROC_SECCOMP_BPF_MISC_CLASS) {
        return insn.code == (MINIOS_PROC_SECCOMP_BPF_MISC_CLASS | MINIOS_PROC_SECCOMP_BPF_MISC_TAX) ||
               insn.code == (MINIOS_PROC_SECCOMP_BPF_MISC_CLASS | MINIOS_PROC_SECCOMP_BPF_MISC_TXA);
    }
    return false;
}

i64 validate_memory_accesses(const SockFilter* insns, usize count) {
    auto* const masks = new u16[count];
    if (!masks) {
        return MINIOS_PROC_SECCOMP_ENOMEM_CODE;
    }
    for (usize i = 0; i < count; ++i) {
        masks[i] = MINIOS_PROC_SECCOMP_BPF_MEM_VALID_ALL;
    }
    u16 memvalid = 0;
    i64 error = 0;
    for (usize pc = 0; pc < count; ++pc) {
        memvalid &= masks[pc];
        const auto& insn = insns[pc];
        const auto cls = static_cast<u16>(insn.code & MINIOS_PROC_SECCOMP_BPF_CLASS_MASK);
        if (cls == MINIOS_PROC_SECCOMP_BPF_ST_CLASS || cls == MINIOS_PROC_SECCOMP_BPF_STX_CLASS) {
            memvalid |= static_cast<u16>(1U << insn.k);
            continue;
        }
        if (insn.code == MINIOS_PROC_SECCOMP_BPF_LD_MEM || insn.code == MINIOS_PROC_SECCOMP_BPF_LDX_MEM) {
            if ((memvalid & static_cast<u16>(1U << insn.k)) == 0) {
                error = MINIOS_PROC_SECCOMP_EINVAL_CODE;
                break;
            }
            continue;
        }
        if (insn.code == (MINIOS_PROC_SECCOMP_BPF_JMP_CLASS | MINIOS_PROC_SECCOMP_BPF_JMP_JA)) {
            const auto target = static_cast<usize>(static_cast<u64>(pc) + 1 + insn.k);
            masks[target] &= memvalid;
            memvalid = MINIOS_PROC_SECCOMP_BPF_MEM_VALID_ALL;
            continue;
        }
        if (cls == MINIOS_PROC_SECCOMP_BPF_JMP_CLASS) {
            const auto jt_target = static_cast<usize>(static_cast<u64>(pc) + 1 + insn.jt);
            const auto jf_target = static_cast<usize>(static_cast<u64>(pc) + 1 + insn.jf);
            masks[jt_target] &= memvalid;
            masks[jf_target] &= memvalid;
            memvalid = MINIOS_PROC_SECCOMP_BPF_MEM_VALID_ALL;
        }
    }
    delete[] masks;
    return error;
}

u32 execute_filter(const Filter* filter, const SeccompData& data) {
    u32 a = 0;
    u32 x = 0;
    u32 memory[MINIOS_PROC_SECCOMP_BPF_MEM_WORDS]{};
    const auto* const bytes = reinterpret_cast<const u8*>(&data);
    usize pc = 0;
    for (usize step = 0; step < filter->count; ++step) {
        const auto& insn = filter->insns[pc];
        const auto cls = static_cast<u16>(insn.code & MINIOS_PROC_SECCOMP_BPF_CLASS_MASK);
        if (cls == MINIOS_PROC_SECCOMP_BPF_LD_CLASS) {
            if (insn.code == MINIOS_PROC_SECCOMP_BPF_LD_W_ABS) {
                memcpy(&a, bytes + insn.k, sizeof(a));
            } else if (insn.code == MINIOS_PROC_SECCOMP_BPF_LD_MEM) {
                a = memory[insn.k];
            } else if (insn.code == MINIOS_PROC_SECCOMP_BPF_LD_W_LEN) {
                a = static_cast<u32>(MINIOS_PROC_SECCOMP_DATA_SIZE_BYTES);
            } else {
                a = insn.k;
            }
            ++pc;
            continue;
        }
        if (cls == MINIOS_PROC_SECCOMP_BPF_LDX_CLASS) {
            if (insn.code == MINIOS_PROC_SECCOMP_BPF_LDX_MEM) {
                x = memory[insn.k];
            } else if (insn.code == MINIOS_PROC_SECCOMP_BPF_LDX_W_LEN) {
                x = static_cast<u32>(MINIOS_PROC_SECCOMP_DATA_SIZE_BYTES);
            } else {
                x = insn.k;
            }
            ++pc;
            continue;
        }
        if (cls == MINIOS_PROC_SECCOMP_BPF_ST_CLASS) {
            memory[insn.k] = a;
            ++pc;
            continue;
        }
        if (cls == MINIOS_PROC_SECCOMP_BPF_STX_CLASS) {
            memory[insn.k] = x;
            ++pc;
            continue;
        }
        if (cls == MINIOS_PROC_SECCOMP_BPF_ALU_CLASS) {
            const auto op = static_cast<u16>(insn.code & 0xF0);
            const auto rhs = (insn.code & MINIOS_PROC_SECCOMP_BPF_SOURCE_MASK) != 0 ? x : insn.k;
            if (op == MINIOS_PROC_SECCOMP_BPF_ALU_ADD) {
                a += rhs;
            } else if (op == MINIOS_PROC_SECCOMP_BPF_ALU_SUB) {
                a -= rhs;
            } else if (op == MINIOS_PROC_SECCOMP_BPF_ALU_MUL) {
                a *= rhs;
            } else if (op == MINIOS_PROC_SECCOMP_BPF_ALU_DIV) {
                a = rhs ? a / rhs : 0;
            } else if (op == MINIOS_PROC_SECCOMP_BPF_ALU_OR) {
                a |= rhs;
            } else if (op == MINIOS_PROC_SECCOMP_BPF_ALU_AND) {
                a &= rhs;
            } else if (op == MINIOS_PROC_SECCOMP_BPF_ALU_LSH) {
                a = rhs >= MINIOS_PROC_SECCOMP_BPF_ALU_SHIFT_LIMIT ? 0 : (a << rhs);
            } else if (op == MINIOS_PROC_SECCOMP_BPF_ALU_RSH) {
                a = rhs >= MINIOS_PROC_SECCOMP_BPF_ALU_SHIFT_LIMIT ? 0 : (a >> rhs);
            } else if (op == MINIOS_PROC_SECCOMP_BPF_ALU_NEG) {
                a = static_cast<u32>(0) - a;
            } else {
                a ^= rhs;
            }
            ++pc;
            continue;
        }
        if (cls == MINIOS_PROC_SECCOMP_BPF_JMP_CLASS) {
            const auto op = static_cast<u16>(insn.code & 0xF0);
            if (op == MINIOS_PROC_SECCOMP_BPF_JMP_JA) {
                pc = static_cast<usize>(static_cast<u64>(pc) + 1 + insn.k);
                continue;
            }
            const auto rhs = (insn.code & MINIOS_PROC_SECCOMP_BPF_SOURCE_MASK) != 0 ? x : insn.k;
            bool take = false;
            if (op == MINIOS_PROC_SECCOMP_BPF_JMP_JEQ) {
                take = a == rhs;
            } else if (op == MINIOS_PROC_SECCOMP_BPF_JMP_JGT) {
                take = a > rhs;
            } else if (op == MINIOS_PROC_SECCOMP_BPF_JMP_JGE) {
                take = a >= rhs;
            } else {
                take = (a & rhs) != 0;
            }
            pc = static_cast<usize>(static_cast<u64>(pc) + 1 + (take ? insn.jt : insn.jf));
            continue;
        }
        if (cls == MINIOS_PROC_SECCOMP_BPF_RET_CLASS) {
            return insn.code == (MINIOS_PROC_SECCOMP_BPF_RET_CLASS | MINIOS_PROC_SECCOMP_BPF_RET_A) ? a : insn.k;
        }
        if (cls == MINIOS_PROC_SECCOMP_BPF_MISC_CLASS) {
            if (insn.code == (MINIOS_PROC_SECCOMP_BPF_MISC_CLASS | MINIOS_PROC_SECCOMP_BPF_MISC_TAX)) {
                x = a;
            } else {
                a = x;
            }
            ++pc;
            continue;
        }
        return MINIOS_PROC_SECCOMP_RET_KILL_PROCESS;
    }
    return MINIOS_PROC_SECCOMP_RET_KILL_PROCESS;
}

Decision decide_action(u32 ret) {
    const auto action = ret & MINIOS_PROC_SECCOMP_RET_ACTION_MASK;
    if (action == MINIOS_PROC_SECCOMP_RET_ALLOW) {
        return {Action::MINIOS_PROC_SECCOMP_ACTION_ALLOW, 0};
    }
    if (action == MINIOS_PROC_SECCOMP_RET_ERRNO) {
        return {Action::MINIOS_PROC_SECCOMP_ACTION_ERRNO, ret & MINIOS_PROC_SECCOMP_RET_DATA_MASK};
    }
    if (action == MINIOS_PROC_SECCOMP_RET_TRAP) {
        return {Action::MINIOS_PROC_SECCOMP_ACTION_TRAP, ret & MINIOS_PROC_SECCOMP_RET_DATA_MASK};
    }
    if (action == MINIOS_PROC_SECCOMP_RET_TRACE || action == MINIOS_PROC_SECCOMP_RET_USER_NOTIF) {
        return {Action::MINIOS_PROC_SECCOMP_ACTION_TRACE, ret & MINIOS_PROC_SECCOMP_RET_DATA_MASK};
    }
    if (action == MINIOS_PROC_SECCOMP_RET_LOG) {
        return {Action::MINIOS_PROC_SECCOMP_ACTION_ALLOW, 0};
    }
    if (action == MINIOS_PROC_SECCOMP_RET_KILL_PROCESS) {
        return {Action::MINIOS_PROC_SECCOMP_ACTION_KILL_PROCESS, 0};
    }
    if (action == MINIOS_PROC_SECCOMP_RET_KILL_THREAD) {
        return {Action::MINIOS_PROC_SECCOMP_ACTION_KILL_THREAD, 0};
    }
    return {Action::MINIOS_PROC_SECCOMP_ACTION_KILL_PROCESS, 0};
}

bool strict_allows(u64 number) {
    if (number == MINIOS_PROC_SECCOMP_STRICT_READ_NUMBER) {
        return true;
    }
    if (number == MINIOS_PROC_SECCOMP_STRICT_WRITE_NUMBER) {
        return true;
    }
    if (number == MINIOS_PROC_SECCOMP_STRICT_EXIT_NUMBER) {
        return true;
    }
    return number == MINIOS_PROC_SECCOMP_STRICT_SIGRETURN_NUMBER;
}
}  // namespace

Filter* create(usize count, const SockFilter* insns, i64& error) {
    error = 0;
    if (!insns) {
        error = MINIOS_PROC_SECCOMP_EINVAL_CODE;
        return nullptr;
    }
    if (count == 0 || count > MINIOS_PROC_SECCOMP_MAX_INSNS) {
        error = MINIOS_PROC_SECCOMP_EINVAL_CODE;
        return nullptr;
    }
    for (usize i = 0; i < count; ++i) {
        if (!valid_insn(insns[i], i, count)) {
            error = MINIOS_PROC_SECCOMP_EINVAL_CODE;
            return nullptr;
        }
    }
    const auto last_class = static_cast<u16>(insns[count - 1].code & MINIOS_PROC_SECCOMP_BPF_CLASS_MASK);
    if (last_class != MINIOS_PROC_SECCOMP_BPF_RET_CLASS) {
        error = MINIOS_PROC_SECCOMP_EINVAL_CODE;
        return nullptr;
    }
    error = validate_memory_accesses(insns, count);
    if (error) {
        return nullptr;
    }
    auto* const filter = new Filter();
    if (!filter) {
        error = MINIOS_PROC_SECCOMP_ENOMEM_CODE;
        return nullptr;
    }
    filter->insns = new SockFilter[count];
    if (!filter->insns) {
        delete filter;
        error = MINIOS_PROC_SECCOMP_ENOMEM_CODE;
        return nullptr;
    }
    memcpy(filter->insns, insns, count * sizeof(SockFilter));
    filter->count = count;
    filter->next = nullptr;
    return filter;
}

void get(Filter* filter) {
    if (filter) {
        filter->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

void put(Filter* filter) {
    while (filter) {
        const auto previous = filter->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
        if (previous != 1) {
            return;
        }
        auto* const next = filter->next;
        delete[] filter->insns;
        delete filter;
        filter = next;
    }
}

Decision evaluate(u32 mode, const Filter* filter, const SeccompData& data) {
    if (mode == MINIOS_PROC_SECCOMP_MODE_DISABLED) {
        return {};
    }
    if (mode == MINIOS_PROC_SECCOMP_MODE_STRICT) {
        if (strict_allows(static_cast<u64>(data.nr))) {
            return {};
        }
        return {Action::MINIOS_PROC_SECCOMP_ACTION_STRICT_KILL, 0};
    }
    if (mode != MINIOS_PROC_SECCOMP_MODE_FILTER || !filter) {
        return {Action::MINIOS_PROC_SECCOMP_ACTION_KILL_PROCESS, 0};
    }
    u32 selected = MINIOS_PROC_SECCOMP_RET_ALLOW;
    for (const auto* cursor = filter; cursor; cursor = cursor->next) {
        const auto result = execute_filter(cursor, data);
        const auto candidate_action = static_cast<i32>(result & MINIOS_PROC_SECCOMP_RET_ACTION_MASK);
        const auto selected_action = static_cast<i32>(selected & MINIOS_PROC_SECCOMP_RET_ACTION_MASK);
        if (candidate_action < selected_action) {
            selected = result;
        }
    }
    return decide_action(selected);
}

}  // namespace proc::seccomp
