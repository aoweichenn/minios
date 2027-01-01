#include <fs/vfs.hpp>
#include <lib/owner.hpp>
#include <proc/container.hpp>
#include <proc/detail/linux_namespace.hpp>
#include <proc/ipc.hpp>
#include <proc/syscall.hpp>
#include <proc/userns.hpp>
#include <sched/sched.hpp>

namespace proc::linux_abi::detail {
namespace {
constexpr u64 MINIOS_PROC_NSFS_GET_USERNS = 0xb701;
constexpr u64 MINIOS_PROC_NSFS_GET_PARENT = 0xb702;
constexpr u64 MINIOS_PROC_NSFS_GET_NSTYPE = 0xb703;
constexpr u64 MINIOS_PROC_NSFS_GET_OWNER_UID = 0xb704;
constexpr i64 MINIOS_PROC_NSFS_EPERM_CODE = -1;
constexpr i64 MINIOS_PROC_NSFS_EBADF_CODE = -9;
constexpr i64 MINIOS_PROC_NSFS_ENOMEM_CODE = -12;
constexpr i64 MINIOS_PROC_NSFS_EFAULT_CODE = -14;
constexpr i64 MINIOS_PROC_NSFS_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_NSFS_ENOTTY_CODE = -25;

i64 install_related(fs::FdTable& table, fs::File* file) {
    lib::ScopedOwner<fs::File, fs::file_put> owned(file);
    if (!owned) {
        return MINIOS_PROC_NSFS_ENOMEM_CODE;
    }
    const auto fd = table.alloc_fd_from(file, 0, true);
    if (fd >= 0) {
        (void)owned.release();
    }
    return fd;
}

userns::UserNamespace* namespace_owner(const container::CloneNamespaces& ns) {
    if (ns.user_ns) {
        return ns.user_ns->parent;
    }
    if (ns.pid_ns) {
        return ns.pid_ns->user_ns;
    }
    if (ns.mnt_ns) {
        return ns.mnt_ns->user_ns;
    }
    if (ns.uts_ns) {
        return ns.uts_ns->user_ns;
    }
    if (ns.ipc_ns) {
        return ns.ipc_ns->user_ns;
    }
    if (ns.net_ns) {
        return ns.net_ns->user_ns;
    }
    if (ns.time_ns) {
        return ns.time_ns->user_ns;
    }
    return ns.cgroup_ns ? ns.cgroup_ns->user_ns : nullptr;
}

i64 open_owner(const sched::Task& caller, const container::CloneNamespaces& ns, u64 type) {
    // Null denotes the initial user namespace. It is a valid owner, but
    // does not itself have a parent.
    if (type == MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG && !ns.user_ns) {
        return MINIOS_PROC_NSFS_EPERM_CODE;
    }
    auto* const owner = namespace_owner(ns);
    if (!userns::in_userns(caller.credentials.user_ns, owner)) {
        return MINIOS_PROC_NSFS_EPERM_CODE;
    }
    return install_related(*caller.fd_table, fs::create_user_namespace_file(owner));
}

i64 open_pid_parent(const sched::Task& caller, const PidNamespace& ns) {
    const auto* const active = caller.pid_ns ? caller.pid_ns : container::root_pid_namespace();
    if (!ns.parent || !container::pid_namespace_descendant_of(ns.parent, active)) {
        return MINIOS_PROC_NSFS_EPERM_CODE;
    }
    return install_related(*caller.fd_table, fs::create_pid_namespace_file(ns.parent));
}
}  // namespace

u64 borrow_namespace(fs::File& file, container::CloneNamespaces& ns) {
    if (fs::proc_user_namespace_from_file(file, ns.user_ns)) {
        return MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG;
    }
    if (fs::proc_pid_namespace_from_file(file, ns.pid_ns)) {
        return MINIOS_PROC_LINUX_CLONE_NEWPID_FLAG;
    }
    if (fs::proc_mnt_namespace_from_file(file, ns.mnt_ns)) {
        return MINIOS_PROC_LINUX_CLONE_NEWNS_FLAG;
    }
    if (fs::proc_uts_namespace_from_file(file, ns.uts_ns)) {
        return MINIOS_PROC_LINUX_CLONE_NEWUTS_FLAG;
    }
    if (fs::proc_ipc_namespace_from_file(file, ns.ipc_ns)) {
        return MINIOS_PROC_LINUX_CLONE_NEWIPC_FLAG;
    }
    if (fs::proc_net_namespace_from_file(file, ns.net_ns)) {
        return MINIOS_PROC_LINUX_CLONE_NEWNET_FLAG;
    }
    if (fs::proc_time_namespace_from_file(file, ns.time_ns)) {
        return MINIOS_PROC_LINUX_CLONE_NEWTIME_FLAG;
    }
    if (fs::proc_cgroup_namespace_from_file(file, ns.cgroup_ns)) {
        return MINIOS_PROC_LINUX_CLONE_NEWCGROUP_FLAG;
    }
    return 0;
}

i64 namespace_ioctl(fs::File* file, u64 request, u64 argument) {
    const auto* const caller = sched::current();
    if (!caller || !caller->fd_table) {
        return MINIOS_PROC_NSFS_EBADF_CODE;
    }
    container::CloneNamespaces ns{};
    const auto type = borrow_namespace(*file, ns);
    if (!type) {
        return MINIOS_PROC_NSFS_ENOTTY_CODE;
    }
    const auto user = type == MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG;
    switch (request) {
        case MINIOS_PROC_NSFS_GET_NSTYPE: {
            return static_cast<i64>(type);
        }
        case MINIOS_PROC_NSFS_GET_USERNS: {
            return open_owner(*caller, ns, type);
        }
        case MINIOS_PROC_NSFS_GET_PARENT: {
            if (ns.pid_ns) {
                return open_pid_parent(*caller, *ns.pid_ns);
            }
            return user ? open_owner(*caller, ns, type) : MINIOS_PROC_NSFS_EINVAL_CODE;
        }
        case MINIOS_PROC_NSFS_GET_OWNER_UID: {
            if (!user) {
                return MINIOS_PROC_NSFS_EINVAL_CODE;
            }
            const auto owner = ns.user_ns ? ns.user_ns->owner_uid : 0;
            const auto uid = userns::from_kernel_or_overflow(caller->credentials.user_ns, owner,
                                                             userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND);
            return syscall::copy_to_user(argument, &uid, sizeof(uid)) ? 0 : MINIOS_PROC_NSFS_EFAULT_CODE;
        }
        default: {
            return MINIOS_PROC_NSFS_ENOTTY_CODE;
        }
    }
}
}  // namespace proc::linux_abi::detail
