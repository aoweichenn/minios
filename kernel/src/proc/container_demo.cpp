#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <proc/container.hpp>
#include <sched/sched.hpp>

namespace proc::container {
namespace {
constexpr u64 MINIOS_PROC_CONTAINER_PROBE_PAGES = 8;
constexpr u64 MINIOS_PROC_CONTAINER_PROBE_TICKS = 5;
constexpr usize MINIOS_PROC_CONTAINER_PATH_BYTES = 128;
constexpr u32 MINIOS_PROC_CONTAINER_OPEN_FLAGS =
    fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_TRUNCATE_MASK;
constexpr char MINIOS_PROC_CONTAINER_PROBE_TEXT[] = "isolated-container-rootfs";

// 父线程等待子线程退出后才释放命名空间和组。子线程只借用这些对象。
struct ContainerArg {
    PidNamespace& pid;
    MountNamespace& mount;
    Cgroup& group;
    bool verbose;
    lib::Atomic<bool> passed{false};
};

bool check_limits(Cgroup& group) {
    const auto small = group.try_charge_memory(MINIOS_PROC_CONTAINER_PROBE_PAGES);
    if (!small) {
        return false;
    }
    const auto over = group.try_charge_memory(group.memory_max_pages);
    group.uncharge_memory(MINIOS_PROC_CONTAINER_PROBE_PAGES);
    if (over != (group.memory_max_pages == 0)) {
        return false;
    }
    const auto allowed = group.account_cpu(MINIOS_PROC_CONTAINER_PROBE_TICKS);
    if (!allowed) {
        return false;
    }
    const auto within_budget = group.account_cpu(group.cpu_quota_ticks);
    return within_budget == (group.cpu_quota_ticks == 0);
}

bool write_probe(const char* path) {
    lib::ScopedOwner<fs::File, fs::close> file(fs::open(path, MINIOS_PROC_CONTAINER_OPEN_FLAGS));
    if (!file) {
        return false;
    }
    const auto size = strlen(MINIOS_PROC_CONTAINER_PROBE_TEXT);
    const auto written = fs::write(file.get(), MINIOS_PROC_CONTAINER_PROBE_TEXT, size);
    return written == static_cast<isize>(size);
}

bool check_mount(const ContainerArg& arg) {
    char path[MINIOS_PROC_CONTAINER_PATH_BYTES];
    char lower[MINIOS_PROC_CONTAINER_PATH_BYTES];
    lib::ksnprintf(path, sizeof(path), "%s/container_%s.txt", arg.mount.root_path, arg.pid.name);
    lib::ksnprintf(lower, sizeof(lower), "/lower/container_%s.txt", arg.pid.name);
    const auto written = write_probe(path);
    const auto removed = fs::unlink(path);
    if (!written || !removed) {
        return false;
    }
    lib::ScopedOwner<fs::File, fs::close> host(fs::open(lower, fs::MINIOS_FS_OPEN_RDONLY_MODE));
    return !host;
}

void container_init_entry(void* raw) {
    auto& arg = *static_cast<ContainerArg*>(raw);
    auto* self = sched::current();
    self->pid_ns = &arg.pid;
    self->ns_pid = arg.pid.next_pid.fetch_add(1);
    arg.pid.task_count.fetch_add(1);
    self->mnt_ns = &arg.mount;
    self->cgroup = &arg.group;
    {
        sync::IrqLockGuard guard(arg.group.lock);
        ++arg.group.nr_tasks;
    }
    const auto pid_ok = self->ns_pid == 1 && self->pid > 1;
    const auto limits_ok = check_limits(arg.group);
    const auto fs_ok = check_mount(arg);
    if (arg.verbose) {
        lib::kprintf(
            "[container:%s] ns_pid=%u (host_pid=%u), rootfs=%s (isolated=%s), "
            "cgroup(mem_max=%lu pg, rejects=%lu, cpu_quota=%lu, throttles=%lu)\n",
            arg.pid.name, self->ns_pid, self->pid, arg.mount.root_path, fs_ok ? "yes" : "no",
            arg.group.memory_max_pages, arg.group.memory_oom_rejects, arg.group.cpu_quota_ticks,
            arg.group.cpu_throttles);
    }
    const auto isolated = pid_ok && fs_ok;
    arg.passed.store(isolated && limits_ok, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    {
        sync::IrqLockGuard guard(arg.group.lock);
        --arg.group.nr_tasks;
    }
    arg.pid.task_count.fetch_sub(1);
    sched::exit_current(0);
}
}  // namespace

bool run_container_demo(const char* name, u64 mem_limit_pages, u64 cpu_quota_ticks, bool verbose) {
    lib::ScopedOwner<PidNamespace> pid(create_pid_ns(name));
    if (!pid) {
        return false;
    }
    lib::ScopedOwner<MountNamespace> mount(create_mnt_ns(name, "/overlay"));
    if (!mount) {
        return false;
    }
    lib::ScopedOwner<Cgroup, destroy_cgroup> group(create_cgroup(name, mem_limit_pages, cpu_quota_ticks));
    if (!group) {
        return false;
    }
    ContainerArg arg{*pid, *mount, *group, verbose};
    auto* task = sched::kthread_create(name, container_init_entry, &arg);
    if (!task) {
        return false;
    }
    const auto code = sched::wait_pid(task->pid);
    return code == 0 && arg.passed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}
}  // namespace proc::container
