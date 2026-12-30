#pragma once

#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace proc::seccomp {

constexpr u32 MINIOS_PROC_SECCOMP_MODE_DISABLED = 0;
constexpr u32 MINIOS_PROC_SECCOMP_MODE_STRICT = 1;
constexpr u32 MINIOS_PROC_SECCOMP_MODE_FILTER = 2;
constexpr u32 MINIOS_PROC_SECCOMP_MAX_FILTERS = 8;
constexpr u32 MINIOS_PROC_SECCOMP_MAX_INSNS = 4096;
constexpr usize MINIOS_PROC_SECCOMP_DATA_SIZE_BYTES = 64;
constexpr u32 MINIOS_PROC_SECCOMP_AUDIT_ARCH_RISCV64 = 0xC00000F3U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_KILL_THREAD = 0x00000000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_KILL_PROCESS = 0x80000000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_TRAP = 0x00030000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_ERRNO = 0x00050000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_USER_NOTIF = 0x7FC00000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_TRACE = 0x7FF00000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_LOG = 0x7FFC0000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_ALLOW = 0x7FFF0000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_ACTION_MASK = 0xFFFF0000U;
constexpr u32 MINIOS_PROC_SECCOMP_RET_DATA_MASK = 0x0000FFFFU;
constexpr u64 MINIOS_PROC_SECCOMP_STRICT_READ_NUMBER = 63;
constexpr u64 MINIOS_PROC_SECCOMP_STRICT_WRITE_NUMBER = 64;
constexpr u64 MINIOS_PROC_SECCOMP_STRICT_EXIT_NUMBER = 93;
constexpr u64 MINIOS_PROC_SECCOMP_STRICT_SIGRETURN_NUMBER = 139;
constexpr i64 MINIOS_PROC_SECCOMP_ENOMEM_CODE = -12;
constexpr i64 MINIOS_PROC_SECCOMP_EINVAL_CODE = -22;

struct SeccompData {
    i32 nr = 0;
    u32 arch = 0;
    u64 instruction_pointer = 0;
    u64 args[6]{};
};
static_assert(sizeof(SeccompData) == MINIOS_PROC_SECCOMP_DATA_SIZE_BYTES);

struct SockFilter {
    u16 code = 0;
    u8 jt = 0;
    u8 jf = 0;
    u32 k = 0;
};
static_assert(sizeof(SockFilter) == 8);

struct Filter {
    lib::Atomic<u32> refs{1};
    usize count = 0;
    SockFilter* insns = nullptr;
    Filter* next = nullptr;
};

enum class Action : u8 {
    MINIOS_PROC_SECCOMP_ACTION_ALLOW,
    MINIOS_PROC_SECCOMP_ACTION_ERRNO,
    MINIOS_PROC_SECCOMP_ACTION_KILL_PROCESS,
    MINIOS_PROC_SECCOMP_ACTION_KILL_THREAD,
    MINIOS_PROC_SECCOMP_ACTION_STRICT_KILL,
    MINIOS_PROC_SECCOMP_ACTION_TRAP,
    MINIOS_PROC_SECCOMP_ACTION_TRACE
};

struct Decision {
    Action action = Action::MINIOS_PROC_SECCOMP_ACTION_ALLOW;
    u32 data = 0;
};

// 校验并复制程序。成功返回拥有一个引用的 Filter，失败返回空并写入负 errno。
Filter* create(usize count, const SockFilter* insns, i64& error);
void get(Filter* filter);
void put(Filter* filter);
// 评估当前线程的严格模式或过滤链。过滤链从最新到最旧依次执行，取约束最严的动作。
Decision evaluate(u32 mode, const Filter* filter, const SeccompData& data);

}  // namespace proc::seccomp
