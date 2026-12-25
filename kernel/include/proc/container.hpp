#pragma once

#include <lib/atomic.hpp>
#include <lib/types.hpp>
#include <sync/spinlock.hpp>

namespace proc {

// PID Namespace (analogous to Linux kernel/pid_namespace.c)
struct PidNamespace {
    char name[32]{};
    PidNamespace* parent = nullptr;
    lib::Atomic<u32> next_pid{1};  // First task inside namespace gets PID 1!
    lib::Atomic<u32> task_count{0};
};

// Mount Namespace (analogous to Linux fs/namespace.c)
struct MountNamespace {
    char name[32]{};
    char root_path[64]{};  // Isolated root view (e.g., "/overlay")
};

// Mini Cgroup v2 resource control group (analogous to Linux kernel/cgroup/)
struct Cgroup {
    char name[32]{};
    sync::IrqSpinLock lock{};
    u64 memory_max_pages = 0;  // 0 = unlimited
    u64 memory_current_pages = 0;
    u64 memory_oom_rejects = 0;
    u64 cpu_quota_ticks = 0;  // 0 = unlimited
    u64 cpu_period_ticks = 100;
    u64 cpu_used_ticks = 0;
    u64 cpu_throttles = 0;
    u32 nr_tasks = 0;

    bool try_charge_memory(u64 pages);
    void uncharge_memory(u64 pages);
    bool account_cpu(u64 ticks);
};

namespace container {

// Initialize root PID/Mount namespaces and root Cgroup v2
void init();

PidNamespace* create_pid_ns(const char* name);
MountNamespace* create_mnt_ns(const char* name, const char* root_path);
// 资源不足或组表已满时返回空指针。调用者在所有任务退出且不再引用该组后销毁。
Cgroup* create_cgroup(const char* name, u64 mem_max_pages, u64 cpu_quota_ticks);
void destroy_cgroup(Cgroup* group);

// Format active Cgroups & Namespaces for /proc/cgroups
usize format_proc_cgroups(char* buf, usize cap);

// Run an isolated mini-container (PID NS=1 + Mount NS /overlay + Cgroup v2
// memory/CPU limits); callable from both boot selftests and Shell
// `run_container`!
bool run_container_demo(const char* name = "box0", u64 mem_limit_pages = 16, u64 cpu_quota_ticks = 20,
                        bool verbose = true);

// Topic C3 comprehensive container verification test
void run_selftests();

}  // namespace container
}  // namespace proc
