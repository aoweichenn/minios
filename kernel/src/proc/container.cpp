#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <proc/container.hpp>
#include <sched/sched.hpp>

namespace proc {

bool Cgroup::try_charge_memory(u64 pages) {
    sync::IrqLockGuard g(this->lock);
    if (this->memory_max_pages > 0 && this->memory_current_pages + pages > this->memory_max_pages) {
        ++this->memory_oom_rejects;
        return false;
    }
    this->memory_current_pages += pages;
    return true;
}

void Cgroup::uncharge_memory(u64 pages) {
    sync::IrqLockGuard g(this->lock);
    if (this->memory_current_pages >= pages) {
        this->memory_current_pages -= pages;
    } else {
        this->memory_current_pages = 0;
    }
}

bool Cgroup::account_cpu(u64 ticks) {
    sync::IrqLockGuard g(this->lock);
    this->cpu_used_ticks += ticks;
    if (this->cpu_quota_ticks > 0 && this->cpu_used_ticks >= this->cpu_quota_ticks) {
        ++this->cpu_throttles;
        return false;  // Throttled!
    }
    return true;
}

namespace container {

namespace {

constexpr usize MINIOS_PROC_CONTAINER_CGROUP_LIMIT = 1024;

sync::IrqSpinLock g_ct_lock;
PidNamespace g_root_pid_ns{};
MountNamespace g_root_mnt_ns{};
Cgroup g_root_cgroup{};
Cgroup* g_cgroups[MINIOS_PROC_CONTAINER_CGROUP_LIMIT]{};
usize g_num_cgroups = 0;

struct ContainerArg {
    PidNamespace* pid_ns;
    MountNamespace* mnt_ns;
    Cgroup* cg;
    bool verbose;
    lib::Atomic<bool> passed{false};
    u32 observed_ns_pid{0};
    u32 observed_global_pid{0};
    bool cgroup_enforced{false};
    bool rootfs_isolated{false};
};

void container_init_entry(void* raw) {
    auto* arg = static_cast<ContainerArg*>(raw);
    sched::Task* self = sched::current();

    // Attach task to isolated PID Namespace, Mount Namespace, and Cgroup v2!
    self->pid_ns = arg->pid_ns;
    self->ns_pid = arg->pid_ns->next_pid.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    arg->pid_ns->task_count.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    self->mnt_ns = arg->mnt_ns;
    self->cgroup = arg->cg;
    {
        sync::IrqLockGuard g(arg->cg->lock);
        ++arg->cg->nr_tasks;
    }

    arg->observed_ns_pid = self->ns_pid;
    arg->observed_global_pid = self->pid;

    // 1. Verify PID Namespace isolation: container init sees itself as PID 1!
    bool pid_ok = (self->ns_pid == 1 && self->pid > 1);

    // 2. Verify Cgroup v2 memory.max & cpu.max enforcement:
    bool mem_ok_small = arg->cg->try_charge_memory(8);
    bool mem_rejected_over = !arg->cg->try_charge_memory(arg->cg->memory_max_pages + 4);  // Must be rejected!
    arg->cg->uncharge_memory(8);
    bool cpu_ok1 = arg->cg->account_cpu(5);
    bool cpu_throttled = !arg->cg->account_cpu(arg->cg->cpu_quota_ticks);
    arg->cgroup_enforced = mem_ok_small && mem_rejected_over && cpu_ok1 && cpu_throttled;

    // 3. Verify Mount Namespace + OverlayFS isolated rootfs write (writes into
    // /overlay without mutating host /lower!)
    char cfile[96];
    lib::ksnprintf(cfile, sizeof(cfile), "%s/container_%s.txt", arg->mnt_ns->root_path, arg->pid_ns->name);
    fs::File* cf = fs::open(cfile, fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                       fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
    bool fs_ok = false;
    if (cf) {
        const char* payload = "isolated-container-rootfs";
        fs::write(cf, payload, strlen(payload));
        fs::close(cf);

        // Confirm host /lower does NOT have this file
        char lower_check[96];
        lib::ksnprintf(lower_check, sizeof(lower_check), "/lower/container_%s.txt", arg->pid_ns->name);
        fs_ok = (fs::open(lower_check, fs::MINIOS_FS_OPEN_RDONLY_MODE) == nullptr);
        fs::unlink(cfile);
    }
    arg->rootfs_isolated = fs_ok;

    if (arg->verbose) {
        lib::kprintf(
            "[container:%s] ns_pid=%u (host_pid=%u), rootfs=%s (isolated=%s), "
            "cgroup(mem_max=%lu pg, rejects=%lu, cpu_quota=%lu, "
            "throttles=%lu)\n",
            arg->pid_ns->name, self->ns_pid, self->pid, arg->mnt_ns->root_path, fs_ok ? "yes" : "no",
            arg->cg->memory_max_pages, arg->cg->memory_oom_rejects, arg->cg->cpu_quota_ticks, arg->cg->cpu_throttles);
    }

    arg->passed.store(pid_ok && arg->cgroup_enforced && arg->rootfs_isolated,
                      lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    {
        sync::IrqLockGuard g(arg->cg->lock);
        if (arg->cg->nr_tasks > 0) {
            --arg->cg->nr_tasks;
        }
    }
    arg->pid_ns->task_count.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    sched::exit_current(0);
}

}  // namespace

void init() {
    strncpy(g_root_pid_ns.name, "root", sizeof(g_root_pid_ns.name) - 1);
    g_root_pid_ns.parent = nullptr;
    strncpy(g_root_mnt_ns.name, "root", sizeof(g_root_mnt_ns.name) - 1);
    strncpy(g_root_mnt_ns.root_path, "/", sizeof(g_root_mnt_ns.root_path) - 1);
    strncpy(g_root_cgroup.name, "/", sizeof(g_root_cgroup.name) - 1);
    g_root_cgroup.memory_max_pages = 0;
    g_root_cgroup.cpu_quota_ticks = 0;

    sync::IrqLockGuard g(g_ct_lock);
    g_cgroups[0] = &g_root_cgroup;
    g_num_cgroups = 1;
}

PidNamespace* create_pid_ns(const char* name) {
    auto* ns = new PidNamespace();
    strncpy(ns->name, name ? name : "ns", sizeof(ns->name) - 1);
    ns->parent = &g_root_pid_ns;
    ns->next_pid.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    ns->task_count.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return ns;
}

MountNamespace* create_mnt_ns(const char* name, const char* root_path) {
    auto* ns = new MountNamespace();
    strncpy(ns->name, name ? name : "mnt", sizeof(ns->name) - 1);
    strncpy(ns->root_path, root_path ? root_path : "/overlay", sizeof(ns->root_path) - 1);
    return ns;
}

Cgroup* create_cgroup(const char* name, u64 mem_max_pages, u64 cpu_quota_ticks) {
    auto* cg = new Cgroup();
    if (!cg) {
        return nullptr;
    }
    strncpy(cg->name, name ? name : "cg", sizeof(cg->name) - 1);
    cg->memory_max_pages = mem_max_pages;
    cg->cpu_quota_ticks = cpu_quota_ticks;

    sync::IrqLockGuard g(g_ct_lock);
    if (g_num_cgroups == MINIOS_PROC_CONTAINER_CGROUP_LIMIT) {
        delete cg;
        return nullptr;
    }
    g_cgroups[g_num_cgroups++] = cg;
    return cg;
}

void destroy_cgroup(Cgroup* group) {
    sync::IrqLockGuard guard(g_ct_lock);
    // 第 0 项是永久存在的根组，其他组在最后一个任务回收后释放。
    for (usize i = 1; i < g_num_cgroups; ++i) {
        if (g_cgroups[i] == group) {
            g_cgroups[i] = g_cgroups[--g_num_cgroups];
            g_cgroups[g_num_cgroups] = nullptr;
            delete group;
            return;
        }
    }
}

usize format_proc_cgroups(char* buf, usize cap) {
    usize pos = 0;
    pos += lib::ksnprintf(buf + pos, cap - pos,
                          "#subsys_name  mem_cur/max(pg)  oom_rej  cpu_used/quota  "
                          "throttles  tasks\n");
    sync::IrqLockGuard g(g_ct_lock);
    for (usize i = 0; i < g_num_cgroups && pos < cap; ++i) {
        Cgroup* cg = g_cgroups[i];
        pos += lib::ksnprintf(buf + pos, cap - pos, "%-12s  %4lu / %-8lu  %7lu  %6lu / %-6lu  %9lu  %5u\n", cg->name,
                              cg->memory_current_pages, cg->memory_max_pages, cg->memory_oom_rejects,
                              cg->cpu_used_ticks, cg->cpu_quota_ticks, cg->cpu_throttles, cg->nr_tasks);
    }
    return pos;
}

bool run_container_demo(const char* name, u64 mem_limit_pages, u64 cpu_quota_ticks, bool verbose) {
    PidNamespace* pns = create_pid_ns(name);
    MountNamespace* mns = create_mnt_ns(name, "/overlay");
    Cgroup* cg = create_cgroup(name, mem_limit_pages, cpu_quota_ticks);

    if (!cg) {
        delete pns;
        delete mns;
        return false;
    }
    auto* arg = new ContainerArg();
    arg->pid_ns = pns;
    arg->mnt_ns = mns;
    arg->cg = cg;
    arg->verbose = verbose;

    sched::Task* t = sched::kthread_create(name, container_init_entry, arg);
    KASSERT(t != nullptr, "container: failed to spawn container init");
    i32 code = sched::wait_pid(t->pid);
    bool ok = (code == 0) && arg->passed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);

    delete arg;
    destroy_cgroup(cg);
    delete pns;
    delete mns;
    return ok;
}

void run_selftests() {
    bool ok = run_container_demo("ct-init", /*mem_limit_pages=*/16,
                                 /*cpu_quota_ticks=*/20, /*verbose=*/true);
    KASSERT(g_num_cgroups == 1, "容器退出后应仅保留根组");
    KASSERT(ok, "Topic C3 container isolation self-test failed!");
    lib::kprintf(
        "[topic-c] C3 Container (PID NS=1 + Mount NS /overlay + Cgroup v2 "
        "mem/cpu): PASS\n");
}

}  // namespace container
}  // namespace proc
