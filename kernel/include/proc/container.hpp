#pragma once

#include <lib/atomic.hpp>
#include <lib/types.hpp>
#include <sync/spinlock.hpp>

namespace fs {
struct Dentry;
struct Superblock;
}  // namespace fs
namespace sched {
struct Task;
}
namespace proc {

// 本课程为每个 PID 命名空间配一个仅含回环接口的网络。端口游标由套接字表锁保护。
struct NetworkNamespace {
    u16 next_port = 0;
    lib::Atomic<u64> packets{0};
    lib::Atomic<u64> bytes{0};
    lib::Atomic<u64> rto_retrans{0};
    lib::Atomic<u64> fast_retrans{0};
    lib::Atomic<u64> ooo_reassembled{0};
    lib::Atomic<u64> bad_checksum{0};
};

// PID Namespace (analogous to Linux kernel/pid_namespace.c)
struct PidNamespace {
    NetworkNamespace network;
    lib::Atomic<u32> refs{1};
    char name[32]{};
    PidNamespace* parent = nullptr;
    lib::Atomic<u32> next_pid{1};  // First task inside namespace gets PID 1!
    lib::Atomic<u32> task_count{0};
};

// Mount Namespace (analogous to Linux fs/namespace.c)
struct MountNamespace {
    lib::Atomic<u32> refs{1};
    char name[32]{};
    fs::Dentry* root = nullptr;
    fs::Superblock* upper = nullptr;
    char root_path[64]{};
};

// Mini Cgroup v2 resource control group (analogous to Linux kernel/cgroup/)
struct Cgroup {
    lib::Atomic<u32> refs{1};
    char name[32]{};
    sync::IrqSpinLock lock{};
    u64 memory_max_pages = 0;  // 0 = unlimited
    u64 memory_current_pages = 0;
    u64 memory_oom_rejects = 0;
    u64 cpu_quota_ticks = 0;  // 0 = unlimited
    u64 cpu_period_ticks = 100;
    u64 period_start = 0;
    u64 cpu_used_ticks = 0;
    u64 cpu_throttles = 0;
    u32 nr_tasks = 0;

    bool try_charge_memory(u64 pages);
    void uncharge_memory(u64 pages);
    bool account_cpu(u64 ticks);
    // 在定时中断中按当前时间结算一个用户 tick。返回节流至下一周期所需的 tick 数。
    u64 charge_tick(u64 now);
};

namespace container {

// Initialize root PID/Mount namespaces and root Cgroup v2
void init();

PidNamespace* create_pid_ns(const char* name);
// 借用宿主镜像，创建独立 OverlayFS 和 tmpfs 上层。失败返回空。
// 子任务继承同一个视图。最后一次 put 前须关闭所有句柄，退出清理与缓存和文件数成正比。
MountNamespace* create_mnt_ns(const char* name, const char* root_path);
// 资源不足或组表已满时返回空指针。调用者在所有任务退出且不再引用该组后销毁。
Cgroup* create_cgroup(const char* name, u64 mem_max_pages, u64 cpu_quota_ticks);
// 各释放一个持有引用。最后一个引用撤销注册并释放对象。
void destroy_cgroup(Cgroup* group);
void put_pid_ns(PidNamespace* ns);
void put_mnt_ns(MountNamespace* ns);
// 在发布任务前绑定，或由容器首任务在执行其他操作前绑定。每个任务独立持有三份引用。
// 同步更新所属组，回收僵尸任务时成对释放。常数时间，无分配。
void attach(sched::Task& task, PidNamespace& pid, MountNamespace& mount, Cgroup& group);
void inherit(sched::Task& child, const sched::Task* parent);
void detach(sched::Task& task);

// Format active Cgroups & Namespaces for /proc/cgroups
usize format_proc_cgroups(char* buf, usize cap);

// 同步教学实验，调用者必须允许阻塞。创建临时命名空间和资源组，等待测试任务退出后释放。
// 探针先申请 8 页并消耗 5 tick。零配额验证无限制，有限配额还需验证超限拒绝。
// 返回值同时覆盖 PID、路径和配额实验。不同演示的写入保留在各自的上层。
bool run_container_demo(const char* name = "box0", u64 mem_limit_pages = 16, u64 cpu_quota_ticks = 20,
                        bool verbose = true);

// 对加锁后的注册表取快照，包含根组。常数时间，无分配。
usize group_count();

}  // namespace container
}  // namespace proc
