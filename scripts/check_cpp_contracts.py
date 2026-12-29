"""用内核的真实目标和编译选项，验证合法用法可编译，错误用法会被拒绝。"""
import shlex
import subprocess
import sys

MINIOS_TEST_CPP_SOURCE_HEADER = """
#include <lib/atomic.hpp>
#include <lib/owner.hpp>
#include <sync/spinlock.hpp>
"""

# 每个反例配一个只改变相关用法的正例。所有代码只编译，不执行。
MINIOS_TEST_CPP_CONTRACT_CASES = (
    ("独占引用不可复制", "deleted", "void use(lib::ScopedOwner<u64>& p) { auto* q = p.get(); (void)q; }",
     "void use(lib::ScopedOwner<u64>& p) { auto q = p; (void)q; }"),
    ("原子计数器", "constraints", "lib::Atomic<u64> counter;", "lib::Atomic<float> counter;"),
    ("布尔标志", "constraints", "void use(lib::Atomic<bool>& f) { f.store(true); }",
     "void use(lib::Atomic<bool>& f) { f.fetch_add(true); }"),
    ("指针交换", "constraints", "void use(lib::Atomic<u8*>& p) { p.exchange(nullptr); }",
     "void use(lib::Atomic<u8*>& p) { p.fetch_add(nullptr); }"),
    ("锁的生命周期", "nodiscard", "void use(sync::TicketSpinLock& lock) { sync::SpinLockGuard guard{lock}; }",
     "void use(sync::TicketSpinLock& lock) { sync::SpinLockGuard{lock}; }"),
    ("启动期静态初始化", "constant initializer", "constinit u64 hart = 0;", "u64 read_hart(); constinit u64 hart = read_hart();"),
)


def compile_case(command, source):
    return subprocess.run(
        command, input=MINIOS_TEST_CPP_SOURCE_HEADER + source,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )


def main():
    compiler, flags = sys.argv[1:]
    args = [flag for flag in shlex.split(flags) if flag not in {"-MMD", "-MP"}]
    # [[nodiscard]] 违规通常只产生警告。这里只对诊断实验启用 -Werror。
    command = [compiler, *args, "-Werror", "-fsyntax-only", "-x", "c++", "-"]
    for label, diagnostic, valid, invalid in MINIOS_TEST_CPP_CONTRACT_CASES:
        control = compile_case(command, valid)
        if control.returncode:
            sys.exit(f"[FAIL] {label} 正例编译失败\n{control.stdout}")
        rejected = compile_case(command, invalid)
        if rejected.returncode != 1 or diagnostic not in rejected.stdout:
            sys.exit(f"[FAIL] {label} 反例应触发 {diagnostic}，退出码 {rejected.returncode}\n{rejected.stdout}")
    print(f"[OK] {len(MINIOS_TEST_CPP_CONTRACT_CASES)} 组 C++20 正反例通过")


if __name__ == "__main__":
    main()
