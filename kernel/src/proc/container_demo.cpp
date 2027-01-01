#include <fs/output.hpp>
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
    fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_EXCLUSIVE_MASK;
constexpr char MINIOS_PROC_CONTAINER_PROBE_TEXT[] = "isolated-container-rootfs";

// 仅在启动时借用参数，任务绑定后独立持有命名空间和资源组。
struct ContainerArg {
    PidNamespace& pid;
    MountNamespace& mount;
    Cgroup& group;
    u32 ns_pid = 0;
    bool fs_ok = false;
    lib::Atomic<bool> passed{false};
};

bool check_limits(Cgroup& group) {
    const auto small = group.try_charge_memory(MINIOS_PROC_CONTAINER_PROBE_PAGES);
    if (!small) {
        return false;
    }
    const auto unlimited = group.memory_max_pages == UINT64_MAX;
    const auto over = group.try_charge_memory(unlimited ? 1 : group.memory_max_pages);
    if (over) {
        group.uncharge_memory(unlimited ? 1 : group.memory_max_pages);
    }
    group.uncharge_memory(MINIOS_PROC_CONTAINER_PROBE_PAGES);
    if (over != unlimited) {
        return false;
    }
    const auto allowed = group.account_cpu(MINIOS_PROC_CONTAINER_PROBE_TICKS);
    if (!allowed) {
        return false;
    }
    const auto within_budget = group.account_cpu(group.cpu_quota_ticks);
    return within_budget == (group.cpu_quota_ticks == 0);
}

bool check_mount(const ContainerArg& arg) {
    const auto parent = fs::path_lookup("/..");
    if (parent != arg.mount.root) {
        return false;
    }
    const auto outside = fs::path_lookup("/../proc/meminfo");
    if (outside) {
        return false;
    }
    char path[MINIOS_PROC_CONTAINER_PATH_BYTES];
    lib::ksnprintf(path, sizeof(path), "/container_%s.txt", arg.pid.name);
    lib::ScopedOwner<fs::File, fs::close> file(fs::open(path, MINIOS_PROC_CONTAINER_OPEN_FLAGS));
    if (!file) {
        return false;
    }
    const auto size = strlen(MINIOS_PROC_CONTAINER_PROBE_TEXT);
    const auto written = fs::write(file.get(), MINIOS_PROC_CONTAINER_PROBE_TEXT, size);
    const auto removed = fs::unlink(path);
    return removed && written == static_cast<isize>(size);
}

void container_init_entry(void* raw) {
    auto& arg = *static_cast<ContainerArg*>(raw);
    auto* self = sched::current();
    attach(*self, arg.pid, arg.mount, arg.group);
    const auto pid_ok = self->ns_pid == 1 && self->pid > 1;
    const auto limits_ok = check_limits(arg.group);
    const auto fs_ok = check_mount(arg);
    arg.ns_pid = self->ns_pid;
    arg.fs_ok = fs_ok;
    const auto isolated = pid_ok && fs_ok;
    arg.passed.store(isolated && limits_ok, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    sched::exit_current(0);
}
}  // namespace

bool run_container_demo(const char* name, u64 mem_limit_pages, u64 cpu_quota_ticks, bool verbose) {
    if (name) {
        for (const auto* c = name; *c; ++c) {
            if (*c == '/') {
                return false;
            }
        }
    }
    if (sched::current()->pid_ns) {
        return false;
    }
    lib::ScopedOwner<PidNamespace, put_pid_ns> pid(create_pid_ns(name));
    if (!pid) {
        return false;
    }
    lib::ScopedOwner<MountNamespace, put_mnt_ns> mount(create_mnt_ns(name, "/overlay"));
    if (!mount) {
        return false;
    }
    lib::ScopedOwner<Cgroup, destroy_cgroup> group(create_cgroup(name, mem_limit_pages, cpu_quota_ticks));
    if (!group) {
        return false;
    }
    ContainerArg arg{*pid, *mount, *group};
    auto* task = sched::kthread_create(name, container_init_entry, &arg);
    if (!task) {
        return false;
    }
    const auto host_pid = task->pid;
    const auto code = sched::wait_pid(host_pid);
    if (verbose && code == 0) {
        fs::output::print(
            "[container:%s] ns_pid=%u (host_pid=%u), rootfs=%s (isolated=%s), "
            "cgroup(mem_max=%lu pg, rejects=%lu, cpu_quota=%lu, throttles=%lu)\n",
            arg.pid.name, arg.ns_pid, host_pid, arg.mount.root_path, arg.fs_ok ? "yes" : "no", mem_limit_pages,
            arg.group.memory_oom_rejects, arg.group.cpu_quota_ticks, arg.group.cpu_throttles);
    }

    return code == 0 && arg.passed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}
}  // namespace proc::container
