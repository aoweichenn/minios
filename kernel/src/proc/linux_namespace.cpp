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
constexpr u64 MINIOS_PROC_NSFS_GET_MNTNS_ID = 0x8008b705;
constexpr u64 MINIOS_PROC_NSFS_PID_FROM_PIDNS = 0x8004b706;
constexpr u64 MINIOS_PROC_NSFS_TGID_FROM_PIDNS = 0x8004b707;
constexpr u64 MINIOS_PROC_NSFS_PID_IN_PIDNS = 0x8004b708;
constexpr u64 MINIOS_PROC_NSFS_TGID_IN_PIDNS = 0x8004b709;
constexpr u64 MINIOS_PROC_NSFS_MOUNT_INFO_COMMAND = 0x8000b70a;
constexpr u64 MINIOS_PROC_NSFS_MOUNT_NEXT_COMMAND = 0x8000b70b;
constexpr u64 MINIOS_PROC_NSFS_MOUNT_PREV_COMMAND = 0x8000b70c;
constexpr u64 MINIOS_PROC_NSFS_IOCTL_SIZE_MASK = 0x3fff0000;
constexpr u32 MINIOS_PROC_NSFS_IOCTL_SIZE_SHIFT = 16;
constexpr u32 MINIOS_PROC_NSFS_MOUNT_INFO_BYTES = 16;
constexpr i64 MINIOS_PROC_NSFS_EPERM_CODE = -1;
constexpr i64 MINIOS_PROC_NSFS_ENOENT_CODE = -2;
constexpr i64 MINIOS_PROC_NSFS_ESRCH_CODE = -3;
constexpr i64 MINIOS_PROC_NSFS_EBADF_CODE = -9;
constexpr i64 MINIOS_PROC_NSFS_ENOMEM_CODE = -12;
constexpr i64 MINIOS_PROC_NSFS_EFAULT_CODE = -14;
constexpr i64 MINIOS_PROC_NSFS_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_NSFS_ENOTTY_CODE = -25;

struct MountInfo {
    u32 size;
    u32 mounts;
    u64 id;
};
static_assert(sizeof(MountInfo) == MINIOS_PROC_NSFS_MOUNT_INFO_BYTES);

bool copy_mount_info(const MountNamespace& ns, vaddr_t address) {
    const MountInfo info{sizeof(MountInfo), fs::namespace_mount_count(ns), ns.id};
    return syscall::copy_to_user(address, &info, sizeof(info));
}

i64 mount_command(const sched::Task& caller, MountNamespace* ns, u64 request, vaddr_t address) {
    const auto command = request & ~MINIOS_PROC_NSFS_IOCTL_SIZE_MASK;
    const auto previous = command == MINIOS_PROC_NSFS_MOUNT_PREV_COMMAND;
    const auto neighbor = previous || command == MINIOS_PROC_NSFS_MOUNT_NEXT_COMMAND;
    if (!neighbor && command != MINIOS_PROC_NSFS_MOUNT_INFO_COMMAND) {
        return MINIOS_PROC_NSFS_ENOTTY_CODE;
    }
    const auto bytes = (request & MINIOS_PROC_NSFS_IOCTL_SIZE_MASK) >> MINIOS_PROC_NSFS_IOCTL_SIZE_SHIFT;
    if (!ns || bytes < sizeof(MountInfo)) {
        return MINIOS_PROC_NSFS_EINVAL_CODE;
    }
    if (!neighbor) {
        if (!address) {
            return MINIOS_PROC_NSFS_EINVAL_CODE;
        }
        return copy_mount_info(*ns, address) ? 0 : MINIOS_PROC_NSFS_EFAULT_CODE;
    }
    const lib::ScopedOwner<MountNamespace, container::put_mnt_ns> selected(
        container::adjacent_mnt_ns(*ns, caller.credentials, previous));
    if (!selected) {
        return MINIOS_PROC_NSFS_ENOENT_CODE;
    }
    lib::ScopedOwner<fs::File, fs::file_put> file(fs::create_mount_namespace_file(*selected));
    if (!file) {
        return MINIOS_PROC_NSFS_ENOMEM_CODE;
    }
    auto& table = *caller.fd_table;
    const auto slot = table.reserve_fd();
    if (slot < 0) {
        return slot;
    }
    // The optional output may fault. Only publish the descriptor after
    // the copy succeeds, with neither namespace nor table lock held.
    if (address && !copy_mount_info(*selected, address)) {
        table.finish_fd(slot, nullptr, false);
        return MINIOS_PROC_NSFS_EFAULT_CODE;
    }
    table.finish_fd(slot, file.release(), true);
    return slot;
}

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

i64 translate_pid(const sched::Task& caller, const PidNamespace* ns, u64 request, u32 number) {
    if (!ns) {
        return MINIOS_PROC_NSFS_EINVAL_CODE;
    }
    if (!number) {
        return MINIOS_PROC_NSFS_ESRCH_CODE;
    }
    const auto from = request == MINIOS_PROC_NSFS_PID_FROM_PIDNS || request == MINIOS_PROC_NSFS_TGID_FROM_PIDNS;
    const auto group = request == MINIOS_PROC_NSFS_TGID_FROM_PIDNS || request == MINIOS_PROC_NSFS_TGID_IN_PIDNS;
    struct Translation {
        const PidNamespace* source;
        const PidNamespace* destination;
        u32 number;
        bool group;
        u32 translated = 0;
    } query{from ? ns : caller.pid_ns, from ? caller.pid_ns : ns, number, group};
    sched::for_each_task(
        [](sched::Task* task, void* raw) {
            auto& result = *static_cast<Translation*>(raw);
            if (result.translated || container::pid_in_namespace(*task, result.source) != result.number) {
                return;
            }
            const auto& selected = result.group ? task->group_leader() : *task;
            result.translated = container::pid_in_namespace(selected, result.destination);
        },
        &query);
    return query.translated ? static_cast<i64>(query.translated) : MINIOS_PROC_NSFS_ESRCH_CODE;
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
        case MINIOS_PROC_NSFS_GET_MNTNS_ID: {
            if (!ns.mnt_ns) {
                return MINIOS_PROC_NSFS_EINVAL_CODE;
            }
            const auto id = ns.mnt_ns->id;
            return syscall::copy_to_user(argument, &id, sizeof(id)) ? 0 : MINIOS_PROC_NSFS_EFAULT_CODE;
        }
        case MINIOS_PROC_NSFS_PID_FROM_PIDNS:
        case MINIOS_PROC_NSFS_TGID_FROM_PIDNS:
        case MINIOS_PROC_NSFS_PID_IN_PIDNS:
        case MINIOS_PROC_NSFS_TGID_IN_PIDNS: {
            // Despite _IOR encoding, Linux takes the number by value.
            return translate_pid(*caller, ns.pid_ns, request, static_cast<u32>(argument));
        }
        default: {
            return mount_command(*caller, ns.mnt_ns, request, argument);
        }
    }
}
}  // namespace proc::linux_abi::detail
