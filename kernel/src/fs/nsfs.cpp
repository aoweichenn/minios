#include <fs/detail/nsfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <proc/container.hpp>
#include <proc/detail/linux_namespace.hpp>
#include <proc/ipc.hpp>
#include <proc/pidfd.hpp>
#include <proc/ptrace.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace fs {
namespace {
constexpr u32 MINIOS_FS_NSFS_DEVICE_MINOR = 2;
constexpr u32 MINIOS_FS_NSFS_SUPER_MAGIC = 0x6e736673;
constexpr u32 MINIOS_FS_NSFS_FILE_MODE = 0444;
constexpr i64 MINIOS_FS_NSFS_ESRCH_CODE = -3;
constexpr usize MINIOS_FS_NSFS_LINK_BYTES = 32;
constexpr char MINIOS_FS_NSFS_LINK_FORMAT[] = "%s:[%lu]";
constexpr char MINIOS_FS_NSFS_LABEL_USER[] = "user";
constexpr char MINIOS_FS_NSFS_LABEL_PID[] = "pid";
constexpr char MINIOS_FS_NSFS_LABEL_MOUNT[] = "mnt";
constexpr char MINIOS_FS_NSFS_LABEL_UTS[] = "uts";
constexpr char MINIOS_FS_NSFS_LABEL_IPC[] = "ipc";
constexpr char MINIOS_FS_NSFS_LABEL_NETWORK[] = "net";
constexpr char MINIOS_FS_NSFS_LABEL_TIME[] = "time";
constexpr char MINIOS_FS_NSFS_LABEL_CGROUP[] = "cgroup";
constinit Superblock g_nsfs{.fs_type = "nsfs",
                            .magic = MINIOS_FS_NSFS_SUPER_MAGIC,
                            .device_minor = MINIOS_FS_NSFS_DEVICE_MINOR,
                            .mount_flags = lib::Atomic<u64>{MINIOS_FS_MOUNT_READONLY_FLAG}};

// One inode owns one selection, including when a descriptor is reopened
// through /proc/<pid>/fd. No task pointer survives the registry walk.
struct NamespaceInode final : Inode {
    proc::container::CloneNamespaces selected{};
    const char* label = nullptr;

    ~NamespaceInode() { proc::container::release_clone_namespaces(this->selected); }

    void identify(const char* name, u64 id) {
        this->label = name;
        this->ino = id;
    }
};

void destroy_namespace(Inode* inode) {
    delete static_cast<NamespaceInode*>(inode);
}

const InodeOps MINIOS_FS_NSFS_INODE_OPS{.destroy = destroy_namespace};
const FileOps MINIOS_FS_NSFS_FILE_OPS{.ioctl = proc::linux_abi::detail::namespace_ioctl};

using PendingInode = lib::ScopedOwner<NamespaceInode>;

Inode* publish(PendingInode& pending) {
    pending->anonymous = true;
    pending->mode = MINIOS_FS_NSFS_FILE_MODE;
    pending->sb = &g_nsfs;
    pending->iops = &MINIOS_FS_NSFS_INODE_OPS;
    pending->fops = &MINIOS_FS_NSFS_FILE_OPS;
    superblock_retain_user(pending->sb);
    return pending.release();
}

File* take_file(Inode* inode) {
    lib::ScopedOwner<Inode, inode_put_ref> owned(inode);
    auto* const file = new File();
    if (!file) {
        return nullptr;
    }
    file->inode = owned.release();
    file->mount.id = MINIOS_FS_MOUNT_NSFS_ID;
    file->flags = MINIOS_FS_OPEN_RDONLY_MODE;
    file->fops = inode->fops;
    file->refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return file;
}

void pin_user(NamespaceInode& inode, proc::userns::UserNamespace* ns) {
    proc::userns::get(ns);
    inode.selected.user_ns = ns;
    inode.identify(MINIOS_FS_NSFS_LABEL_USER, proc::userns::id(ns));
}

void pin_pid(NamespaceInode& inode, proc::PidNamespace& ns) {
    proc::container::get_pid_ns(&ns);
    inode.selected.pid_ns = &ns;
    inode.identify(MINIOS_FS_NSFS_LABEL_PID, ns.id);
}

void pin_mount(NamespaceInode& inode, proc::MountNamespace& ns) {
    proc::container::get_mnt_ns(&ns);
    inode.selected.mnt_ns = &ns;
    inode.identify(MINIOS_FS_NSFS_LABEL_MOUNT, ns.id);
}

i64 pin_task_namespace(NamespaceInode& inode, NamespaceFileKind kind, const sched::Task& task) {
    using enum NamespaceFileKind;
    auto& selected = inode.selected;
    switch (kind) {
        case MINIOS_FS_NAMESPACE_USER_KIND: {
            sync::IrqLockGuard guard(task.credential_lock);
            pin_user(inode, task.credentials.user_ns);
            break;
        }
        case MINIOS_FS_NAMESPACE_PID_KIND:
        case MINIOS_FS_NAMESPACE_PID_FOR_CHILDREN_KIND: {
            auto* ns = task.pid_ns ? task.pid_ns : proc::container::root_pid_namespace();
            if (kind == MINIOS_FS_NAMESPACE_PID_FOR_CHILDREN_KIND && task.process->child_pid_ns) {
                ns = task.process->child_pid_ns;
                if (ns->next_pid == sched::MINIOS_SCHED_JOB_INIT_PID || ns->closed) {
                    return static_cast<i64>(FileError::MINIOS_FS_ERROR_MISSING_CODE);
                }
            }
            pin_pid(inode, *ns);
            break;
        }
        case MINIOS_FS_NAMESPACE_MNT_KIND: {
            pin_mount(inode, task.mnt_ns ? *task.mnt_ns : *proc::container::root_mnt_namespace());
            break;
        }
        case MINIOS_FS_NAMESPACE_UTS_KIND: {
            selected.uts_ns = task.uts_ns ? task.uts_ns : proc::container::root_uts_namespace();
            proc::container::get_uts_ns(selected.uts_ns);
            inode.identify(MINIOS_FS_NSFS_LABEL_UTS, selected.uts_ns->id);
            break;
        }
        case MINIOS_FS_NAMESPACE_IPC_KIND: {
            selected.ipc_ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
            proc::ipc::get(selected.ipc_ns);
            inode.identify(MINIOS_FS_NSFS_LABEL_IPC, proc::ipc::namespace_id(selected.ipc_ns));
            break;
        }
        case MINIOS_FS_NAMESPACE_NET_KIND: {
            selected.net_ns = task.net_ns ? task.net_ns : proc::container::root_net_namespace();
            proc::container::get_net_ns(selected.net_ns);
            inode.identify(MINIOS_FS_NSFS_LABEL_NETWORK, proc::container::net_namespace_id(selected.net_ns));
            break;
        }
        case MINIOS_FS_NAMESPACE_TIME_KIND:
        case MINIOS_FS_NAMESPACE_TIME_FOR_CHILDREN_KIND: {
            selected.time_ns = kind == MINIOS_FS_NAMESPACE_TIME_KIND
                                   ? proc::container::task_time_namespace(&task)
                                   : proc::container::task_time_for_children_namespace(&task);
            proc::container::get_time_ns(selected.time_ns);
            inode.identify(MINIOS_FS_NSFS_LABEL_TIME, proc::container::time_namespace_id(selected.time_ns));
            break;
        }
        case MINIOS_FS_NAMESPACE_CGROUP_KIND: {
            selected.cgroup_ns = proc::container::task_cgroup_namespace(&task);
            proc::container::get_cgroup_namespace(selected.cgroup_ns);
            inode.identify(MINIOS_FS_NSFS_LABEL_CGROUP, proc::container::cgroup_namespace_id(selected.cgroup_ns));
            break;
        }
        default: {
            return static_cast<i64>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
        }
    }
    return 0;
}

Inode* resolve_target(u32 pid, const sched::PidIdentity* identity, NamespaceFileKind kind, i64& error) {
    const auto* const caller = sched::current();
    error = identity ? MINIOS_FS_NSFS_ESRCH_CODE : static_cast<i64>(FileError::MINIOS_FS_ERROR_MISSING_CODE);
    if (!caller) {
        return nullptr;
    }
    PendingInode pending(new NamespaceInode());
    if (!pending) {
        error = static_cast<i64>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
        return nullptr;
    }
    struct Query {
        const sched::Task& caller;
        const sched::PidIdentity* identity;
        u32 pid;
        NamespaceFileKind kind;
        NamespaceInode& inode;
        i64& error;
    } query{*caller, identity, pid, kind, *pending, error};
    sched::for_each_task(
        [](sched::Task* task, void* raw) {
            auto& request = *static_cast<Query*>(raw);
            if (!request.error || !task->process) {
                return;
            }
            const auto visible = proc::container::pid_in_namespace(*task, request.caller.pid_ns);
            if (request.identity) {
                if (task->pid_identity != request.identity || !visible) {
                    return;
                }
                if (task->reap_ready) {
                    return;
                }
            } else if (request.pid ? visible != request.pid : task != &request.caller) {
                return;
            }
            if (!proc::ptrace::ptrace_may_access(request.caller, *task, false, true)) {
                request.error = static_cast<i64>(FileError::MINIOS_FS_ERROR_ACCESS_CODE);
                return;
            }
            request.error = pin_task_namespace(request.inode, request.kind, *task);
        },
        &query);
    return error ? nullptr : publish(pending);
}
}  // namespace

Inode* nsfs::resolve(u32 pid, NamespaceFileKind kind, i64& error) {
    return resolve_target(pid, nullptr, kind, error);
}

usize nsfs::readlink(const Inode& inode, char* out, usize capacity) {
    const auto& target = static_cast<const NamespaceInode&>(inode);
    char text[MINIOS_FS_NSFS_LINK_BYTES]{};
    const auto length = lib::ksnprintf(text, sizeof(text), MINIOS_FS_NSFS_LINK_FORMAT, target.label, target.ino);
    const auto copied = length < capacity ? length : capacity;
    memcpy(out, text, copied);
    return copied;
}

const proc::container::CloneNamespaces* namespace_from_file(const File& file) {
    if (!file.inode || file.inode->iops != &MINIOS_FS_NSFS_INODE_OPS) {
        return nullptr;
    }
    return &static_cast<const NamespaceInode*>(file.inode)->selected;
}

File* create_user_namespace_file(proc::userns::UserNamespace* ns) {
    PendingInode pending(new NamespaceInode());
    if (!pending) {
        return nullptr;
    }
    pin_user(*pending, ns);
    return take_file(publish(pending));
}

File* create_pid_namespace_file(proc::PidNamespace* ns) {
    PendingInode pending(new NamespaceInode());
    if (!pending || !ns) {
        return nullptr;
    }
    pin_pid(*pending, *ns);
    return take_file(publish(pending));
}

File* create_mount_namespace_file(proc::MountNamespace& ns) {
    PendingInode pending(new NamespaceInode());
    if (!pending) {
        return nullptr;
    }
    pin_mount(*pending, ns);
    return take_file(publish(pending));
}

File* create_pidfd_namespace_file(const File& pidfd, NamespaceFileKind kind, i64& error) {
    const auto* const identity = proc::pidfd::identity(pidfd);
    if (!identity) {
        error = static_cast<i64>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
        return nullptr;
    }
    auto* const inode = resolve_target(0, identity, kind, error);
    if (!inode) {
        return nullptr;
    }
    auto* const file = take_file(inode);
    if (!file) {
        error = static_cast<i64>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
    }
    return file;
}
}  // namespace fs
