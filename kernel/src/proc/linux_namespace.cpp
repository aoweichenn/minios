#include <abi/limits.hpp>
#include <fs/vfs.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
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
constexpr i64 MINIOS_PROC_NSFS_E2BIG_CODE = -7;
constexpr i64 MINIOS_PROC_NSFS_EOVERFLOW_CODE = -75;

constexpr usize MINIOS_PROC_MOUNT_REQUEST_V0_BYTES = 24;
constexpr usize MINIOS_PROC_MOUNT_REQUEST_V1_BYTES = 32;
struct MountRequest {
    u32 size;
    u32 spare;
    u64 mount;
    u64 parameter;
    u64 namespace_id;
};
static_assert(sizeof(MountRequest) == MINIOS_PROC_MOUNT_REQUEST_V1_BYTES);
static_assert(offsetof(MountRequest, namespace_id) == MINIOS_PROC_MOUNT_REQUEST_V0_BYTES);

i64 load_mount_request(vaddr_t address, MountRequest& request) {
    u32 size = 0;
    if (!syscall::copy_from_user(&size, address, sizeof(size))) {
        return MINIOS_PROC_NSFS_EFAULT_CODE;
    }
    if (size > mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        return MINIOS_PROC_NSFS_E2BIG_CODE;
    }
    if (size < MINIOS_PROC_MOUNT_REQUEST_V0_BYTES) {
        return MINIOS_PROC_NSFS_EINVAL_CODE;
    }
    request = {};
    const auto used = size < sizeof(request) ? size : sizeof(request);
    if (!syscall::copy_from_user(&request, address, used)) {
        return MINIOS_PROC_NSFS_EFAULT_CODE;
    }
    // Accept newer zero-extended layouts without allocating a user-sized buffer.
    constexpr usize MINIOS_PROC_MOUNT_REQUEST_CHUNK_BYTES = 64;
    u8 bytes[MINIOS_PROC_MOUNT_REQUEST_CHUNK_BYTES]{};
    for (auto offset = used; offset < size;) {
        const auto chunk = size - offset < sizeof(bytes) ? size - offset : sizeof(bytes);
        if (!syscall::copy_from_user(bytes, address + offset, chunk)) {
            return MINIOS_PROC_NSFS_EFAULT_CODE;
        }
        for (usize i = 0; i < chunk; ++i) {
            if (bytes[i]) {
                return MINIOS_PROC_NSFS_E2BIG_CODE;
            }
        }
        offset += chunk;
    }
    if (request.spare || request.mount <= fs::MINIOS_FS_MOUNT_UNIQUE_BASE) {
        return MINIOS_PROC_NSFS_EINVAL_CODE;
    }
    return 0;
}

using MountOwner = lib::ScopedOwner<MountNamespace, container::put_mnt_ns>;

constexpr u64 MINIOS_PROC_STATMOUNT_SUPER_MASK = 0x01;
constexpr u64 MINIOS_PROC_STATMOUNT_MOUNT_MASK = 0x02;
constexpr u64 MINIOS_PROC_STATMOUNT_PROPAGATE_MASK = 0x04;
constexpr u64 MINIOS_PROC_STATMOUNT_ROOT_MASK = 0x08;
constexpr u64 MINIOS_PROC_STATMOUNT_POINT_MASK = 0x10;
constexpr u64 MINIOS_PROC_STATMOUNT_TYPE_MASK = 0x20;
constexpr u64 MINIOS_PROC_STATMOUNT_NAMESPACE_MASK = 0x40;
constexpr u64 MINIOS_PROC_STATMOUNT_OPTIONS_MASK = 0x80;
constexpr u64 MINIOS_PROC_STATMOUNT_STRINGS_MASK = MINIOS_PROC_STATMOUNT_TYPE_MASK | MINIOS_PROC_STATMOUNT_ROOT_MASK |
                                                   MINIOS_PROC_STATMOUNT_POINT_MASK |
                                                   MINIOS_PROC_STATMOUNT_OPTIONS_MASK;
constexpr u64 MINIOS_PROC_STATMOUNT_SUPPORTED_MASK =
    MINIOS_PROC_STATMOUNT_SUPER_MASK | MINIOS_PROC_STATMOUNT_MOUNT_MASK | MINIOS_PROC_STATMOUNT_PROPAGATE_MASK |
    MINIOS_PROC_STATMOUNT_NAMESPACE_MASK | MINIOS_PROC_STATMOUNT_STRINGS_MASK;
constexpr usize MINIOS_PROC_STATMOUNT_HEADER_BYTES = 512;
constexpr usize MINIOS_PROC_STATMOUNT_RESERVED_WORDS = 49;
constexpr usize MINIOS_PROC_STATMOUNT_NAMESPACE_OFFSET = 112;

struct Statmount {
    u32 size;
    u32 options;
    u64 mask;
    u32 device_major;
    u32 device_minor;
    u64 magic;
    u32 super_flags;
    u32 type;
    u64 id;
    u64 parent;
    u32 legacy;
    u32 legacy_parent;
    u64 attributes;
    u64 propagation;
    u64 peers;
    u64 master;
    u64 from;
    u32 root;
    u32 point;
    u64 ns;
    u64 reserved[MINIOS_PROC_STATMOUNT_RESERVED_WORDS];
};
static_assert(sizeof(Statmount) == MINIOS_PROC_STATMOUNT_HEADER_BYTES);
static_assert(offsetof(Statmount, ns) == MINIOS_PROC_STATMOUNT_NAMESPACE_OFFSET);

u64 mount_attributes(u64 flags) {
    constexpr u64 MINIOS_PROC_STATMOUNT_DIRECT_ATTRS = fs::MINIOS_FS_MOUNT_READONLY_FLAG |
                                                       fs::MINIOS_FS_MOUNT_NOSUID_FLAG |
                                                       fs::MINIOS_FS_MOUNT_NODEV_FLAG | fs::MINIOS_FS_MOUNT_NOEXEC_FLAG;
    constexpr u64 MINIOS_PROC_STATMOUNT_NOATIME_ATTR = 0x10;
    constexpr u64 MINIOS_PROC_STATMOUNT_STRICTATIME_ATTR = 0x20;
    constexpr u64 MINIOS_PROC_STATMOUNT_NODIRATIME_ATTR = 0x80;
    constexpr u64 MINIOS_PROC_STATMOUNT_NOSYMFOLLOW_ATTR = 0x200000;
    auto result = flags & MINIOS_PROC_STATMOUNT_DIRECT_ATTRS;
    if (flags & fs::MINIOS_FS_MOUNT_NOATIME_FLAG) {
        result |= MINIOS_PROC_STATMOUNT_NOATIME_ATTR;
    } else if (flags & fs::MINIOS_FS_MOUNT_STRICTATIME_FLAG) {
        result |= MINIOS_PROC_STATMOUNT_STRICTATIME_ATTR;
    }
    if (flags & fs::MINIOS_FS_MOUNT_NODIRATIME_FLAG) {
        result |= MINIOS_PROC_STATMOUNT_NODIRATIME_ATTR;
    }
    if (flags & fs::MINIOS_FS_MOUNT_NOSYMFOLLOW_FLAG) {
        result |= MINIOS_PROC_STATMOUNT_NOSYMFOLLOW_ATTR;
    }
    return result;
}

void fill_statmount(Statmount& info, const fs::MountDetails& mount, u64 namespace_id) {
    if (info.mask & MINIOS_PROC_STATMOUNT_SUPER_MASK) {
        constexpr u64 MINIOS_PROC_STATMOUNT_SUPER_FLAGS =
            fs::MINIOS_FS_MOUNT_READONLY_FLAG | fs::MINIOS_FS_MOUNT_SYNCHRONOUS_FLAG;
        info.device_minor = mount.device_minor;
        info.magic = mount.magic;
        info.super_flags = static_cast<u32>(mount.flags & MINIOS_PROC_STATMOUNT_SUPER_FLAGS);
    }
    if (info.mask & MINIOS_PROC_STATMOUNT_MOUNT_MASK) {
        info.id = fs::MINIOS_FS_MOUNT_UNIQUE_BASE + mount.id;
        info.parent = fs::MINIOS_FS_MOUNT_UNIQUE_BASE + mount.parent_id;
        info.legacy = mount.id;
        info.legacy_parent = mount.parent_id;
        info.attributes = mount_attributes(mount.flags);
        info.propagation = mount.propagation;
        info.peers = mount.peer_group;
        info.master = mount.master_group;
    }
    if (info.mask & MINIOS_PROC_STATMOUNT_PROPAGATE_MASK) {
        info.from = mount.propagate_from;
    }
    if (info.mask & MINIOS_PROC_STATMOUNT_NAMESPACE_MASK) {
        info.ns = namespace_id;
    }
}

i64 copy_mount_text(Statmount& info, const fs::MountText& text, vaddr_t destination, usize bytes) {
    struct Field {
        u64 mask;
        const char* data;
        u32* offset;
        usize length = 0;
    };
    Field fields[] = {{MINIOS_PROC_STATMOUNT_TYPE_MASK, text.type, &info.type},
                      {MINIOS_PROC_STATMOUNT_ROOT_MASK, text.root, &info.root},
                      {MINIOS_PROC_STATMOUNT_POINT_MASK, text.point, &info.point},
                      {MINIOS_PROC_STATMOUNT_OPTIONS_MASK, text.options, &info.options}};
    // Validate the complete variable-length result before any user store.
    usize total = sizeof(info);
    for (auto& field : fields) {
        if (info.mask & field.mask) {
            field.length = strlen(field.data) + 1;
            *field.offset = static_cast<u32>(total - sizeof(info));
            total += field.length;
        }
    }
    if (total > bytes) {
        return MINIOS_PROC_NSFS_EOVERFLOW_CODE;
    }
    for (const auto& field : fields) {
        const auto address = destination + sizeof(info) + *field.offset;
        if (field.length && !syscall::copy_to_user(address, field.data, field.length)) {
            return MINIOS_PROC_NSFS_EFAULT_CODE;
        }
    }
    info.size = static_cast<u32>(total);
    return 0;
}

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

i64 statmount(vaddr_t request, vaddr_t destination, usize bytes, u32 flags) {
    if (flags) {
        return MINIOS_PROC_NSFS_EINVAL_CODE;
    }
    MountRequest query{};
    const auto error = load_mount_request(request, query);
    if (error) {
        return error;
    }
    MountOwner ns(container::lookup_mnt_ns(*sched::current(), query.namespace_id));
    if (!ns) {
        return MINIOS_PROC_NSFS_ENOENT_CODE;
    }
    if (bytes > abi::MINIOS_ABI_USER_SPACE_END || destination > abi::MINIOS_ABI_USER_SPACE_END - bytes) {
        return MINIOS_PROC_NSFS_EFAULT_CODE;
    }
    Statmount info{};
    info.mask = query.parameter & MINIOS_PROC_STATMOUNT_SUPPORTED_MASK;
    const auto strings = (info.mask & MINIOS_PROC_STATMOUNT_STRINGS_MASK) != 0;
    if (strings && bytes == sizeof(info)) {
        return MINIOS_PROC_NSFS_EOVERFLOW_CODE;
    }
    lib::ScopedOwner<fs::MountText> text(strings ? new fs::MountText() : nullptr);
    if (strings && !text) {
        return MINIOS_PROC_NSFS_ENOMEM_CODE;
    }
    fs::MountDetails mount{};
    if (!fs::mount_details(*ns, query.mount, mount, text.get())) {
        return MINIOS_PROC_NSFS_ENOENT_CODE;
    }
    fill_statmount(info, mount, ns->id);
    const auto fixed = bytes < sizeof(info) ? bytes : sizeof(info);
    info.size = static_cast<u32>(fixed);
    if (text) {
        const auto copied = copy_mount_text(info, *text, destination, bytes);
        if (copied) {
            return copied;
        }
    }
    if (fixed && !syscall::copy_to_user(destination, &info, fixed)) {
        return MINIOS_PROC_NSFS_EFAULT_CODE;
    }
    return 0;
}

i64 listmount(vaddr_t request, vaddr_t destination, usize capacity, u32 flags) {
    constexpr u32 MINIOS_PROC_LISTMOUNT_REVERSE_FLAG = 1;
    constexpr usize MINIOS_PROC_LISTMOUNT_MAX_IDS = 1'000'000;
    if (flags & ~MINIOS_PROC_LISTMOUNT_REVERSE_FLAG) {
        return MINIOS_PROC_NSFS_EINVAL_CODE;
    }
    if (capacity > MINIOS_PROC_LISTMOUNT_MAX_IDS) {
        return MINIOS_PROC_NSFS_EOVERFLOW_CODE;
    }
    if (destination > abi::MINIOS_ABI_USER_SPACE_END - capacity * sizeof(u64)) {
        return MINIOS_PROC_NSFS_EFAULT_CODE;
    }
    MountRequest query{};
    const auto error = load_mount_request(request, query);
    if (error) {
        return error;
    }
    if (query.parameter && query.parameter <= fs::MINIOS_FS_MOUNT_UNIQUE_BASE) {
        return MINIOS_PROC_NSFS_EINVAL_CODE;
    }
    MountOwner ns(container::lookup_mnt_ns(*sched::current(), query.namespace_id));
    if (!ns) {
        return MINIOS_PROC_NSFS_ENOENT_CODE;
    }
    fs::MountIdList list{};
    if (!fs::list_mount_ids(*ns, query.mount, query.parameter, flags != 0, list)) {
        return MINIOS_PROC_NSFS_ENOENT_CODE;
    }
    const auto count = capacity < list.count ? capacity : list.count;
    if (count && !syscall::copy_to_user(destination, list.ids, count * sizeof(u64))) {
        return MINIOS_PROC_NSFS_EFAULT_CODE;
    }
    return static_cast<i64>(count);
}

u64 borrow_namespace(fs::File& file, container::CloneNamespaces& ns) {
    const auto* const selected = fs::namespace_from_file(file);
    if (!selected) {
        return 0;
    }
    ns = *selected;
    if (ns.pid_ns) {
        return MINIOS_PROC_LINUX_CLONE_NEWPID_FLAG;
    }
    if (ns.mnt_ns) {
        return MINIOS_PROC_LINUX_CLONE_NEWNS_FLAG;
    }
    if (ns.uts_ns) {
        return MINIOS_PROC_LINUX_CLONE_NEWUTS_FLAG;
    }
    if (ns.ipc_ns) {
        return MINIOS_PROC_LINUX_CLONE_NEWIPC_FLAG;
    }
    if (ns.net_ns) {
        return MINIOS_PROC_LINUX_CLONE_NEWNET_FLAG;
    }
    if (ns.time_ns) {
        return MINIOS_PROC_LINUX_CLONE_NEWTIME_FLAG;
    }
    if (ns.cgroup_ns) {
        return MINIOS_PROC_LINUX_CLONE_NEWCGROUP_FLAG;
    }
    return MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG;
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
