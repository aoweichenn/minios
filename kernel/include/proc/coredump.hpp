#pragma once

#include <arch/trap.hpp>
#include <lib/types.hpp>

namespace sched {
struct Task;
}

namespace proc::coredump {

constexpr usize MINIOS_PROC_COREDUMP_PATTERN_BYTES = 128;

// Linux 默认按信号导致 core 的集合；同步 SIGSEGV 与默认 SIGABRT/SIGQUIT 等均在此列。
[[nodiscard]] bool signal_dumps_core(u32 number);

// 仅在崩溃任务自身上下文调用，且允许开中断。printable 输出由 task.name、cmdline 和
// 当前 UTS 命名空间组成；任何分配或写入失败都不影响任务随后按原信号退出。
// 实现：产生 ELF64 ET_CORE 流，含 Linux 标准进程 notes（PRSTATUS/PRPSINFO/FPREGSET/SIGINFO/
// AUXV/NT_FILE）与按 coredump_filter 截断的 PT_LOAD（最多段数、最大文件字节数由模块常量限定）；
// 采样前终止同进程其他线程并执行有界等待（100 ticks），缺失的用户页以零填充；core_pattern 支持
// 普通路径、`|` 静态/动态 ELF 管道 helper，以及 `@`/`@@` AF_UNIX SOCK_STREAM 套接字 helper
// （`@@` 实现 Linux coredump_req/coredump_ack 协议与 REQACK/错误 mark，支持 KERNEL/USERSPACE/
// REJECT/WAIT/MEMORY_TYPES）；Linux 进程 core 没有独立 VM/VMA note 类型，VMA 元数据由 PT_LOAD、
// NT_FILE 与 NT_AUXV 表示。
// Ordinary files also obey the soft RLIMIT_CORE sampled for %c. Pipe and
// socket streams use the kernel budget; limit 1 suppresses pipe recursion.
void dump(sched::Task& task, u32 signal, const arch::trap::TrapFrame* frame);

// /proc/sys/kernel/core_pattern 与 core_uses_pid 的进程级配置。写入需调用者自行检查
// 初始用户命名空间的 CAP_SYS_ADMIN；文本可带一个末尾换行。成功返回 0，否则返回负 errno。
i64 set_core_pattern(const char* text, usize length);
usize format_core_pattern(char* out, usize capacity);
i64 set_core_uses_pid(const char* text, usize length);
usize format_core_uses_pid(char* out, usize capacity);

}  // namespace proc::coredump
