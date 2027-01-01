#include <arch/timer.hpp>
#include <lib/new.hpp>
#include <lib/string.hpp>
#include <proc/detail/linux_ipc.hpp>
#include <proc/ipc.hpp>
#include <proc/syscall.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace proc::linux_abi::detail {
namespace {

constexpr i64 MINIOS_PROC_LINUX_IPC_EPERM_CODE = -1;
constexpr i64 MINIOS_PROC_LINUX_IPC_EEXIST_CODE = -17;
constexpr i64 MINIOS_PROC_LINUX_IPC_ENOENT_CODE = -2;
constexpr i64 MINIOS_PROC_LINUX_IPC_EINTR_CODE = -4;
constexpr i64 MINIOS_PROC_LINUX_IPC_EAGAIN_CODE = -11;
constexpr i64 MINIOS_PROC_LINUX_IPC_EACCES_CODE = -13;
constexpr i64 MINIOS_PROC_LINUX_IPC_EFAULT_CODE = -14;
constexpr i64 MINIOS_PROC_LINUX_IPC_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_LINUX_IPC_E2BIG_CODE = -7;
constexpr i64 MINIOS_PROC_LINUX_IPC_ENOMSG_CODE = -42;
constexpr i64 MINIOS_PROC_LINUX_IPC_EIDRM_CODE = -43;
constexpr i64 MINIOS_PROC_LINUX_IPC_ENOSPC_CODE = -28;
constexpr i32 MINIOS_PROC_LINUX_IPC_CREATE_FLAG = 01000;
constexpr i32 MINIOS_PROC_LINUX_IPC_EXCL_FLAG = 02000;
constexpr i32 MINIOS_PROC_LINUX_IPC_NOWAIT_FLAG = 04000;
constexpr i32 MINIOS_PROC_LINUX_IPC_NOERROR_FLAG = 010000;
constexpr i32 MINIOS_PROC_LINUX_IPC_EXCEPT_FLAG = 020000;
constexpr i32 MINIOS_PROC_LINUX_IPC_COPY_FLAG = 040000;
constexpr i32 MINIOS_PROC_LINUX_IPC_RMID_COMMAND = 0;
constexpr i32 MINIOS_PROC_LINUX_IPC_SET_COMMAND = 1;
constexpr i32 MINIOS_PROC_LINUX_IPC_STAT_COMMAND = 2;
constexpr i32 MINIOS_PROC_LINUX_IPC_INFO_COMMAND = 3;
constexpr i32 MINIOS_PROC_LINUX_IPC_MSG_STAT_COMMAND = 11;
constexpr i32 MINIOS_PROC_LINUX_IPC_MSG_INFO_COMMAND = 12;
constexpr i32 MINIOS_PROC_LINUX_IPC_MSG_STAT_ANY_COMMAND = 13;
constexpr i32 MINIOS_PROC_LINUX_IPC_64_FLAG = 0x100;
constexpr u32 MINIOS_PROC_LINUX_IPC_MSG_SSIZE = 16;
constexpr u16 MINIOS_PROC_LINUX_IPC_MSG_SEG = 0xFFFF;
constexpr u32 MINIOS_PROC_LINUX_IPC_MODE_MASK = 0777;
constexpr u32 MINIOS_PROC_LINUX_IPC_READ_PERMISSION = 4;
constexpr u32 MINIOS_PROC_LINUX_IPC_WRITE_PERMISSION = 2;
constexpr u64 MINIOS_PROC_LINUX_IPC_TIMER_HZ = 100;
constexpr usize MINIOS_PROC_LINUX_IPC_MESSAGE_HEADER_BYTES = sizeof(i64);

struct LinuxMsgQueueDs {
    LinuxIpcPerm msg_perm{};
    i64 msg_stime = 0;
    i64 msg_rtime = 0;
    i64 msg_ctime = 0;
    u64 msg_cbytes = 0;
    u64 msg_qnum = 0;
    u64 msg_qbytes = 0;
    i32 msg_lspid = 0;
    i32 msg_lrpid = 0;
    u64 unused[2]{};
};
static_assert(sizeof(LinuxMsgQueueDs) == 120);

struct LinuxMsgInfo {
    i32 msgpool = 0;
    i32 msgmap = 0;
    i32 msgmax = 0;
    i32 msgmnb = 0;
    i32 msgmni = 0;
    i32 msgssz = 0;
    i32 msgtql = 0;
    u16 msgseg = 0;
    u16 msgseg_pad = 0;
};
static_assert(sizeof(LinuxMsgInfo) == 32);

u64 ipc_seconds() {
    return arch::timer::ticks() / MINIOS_PROC_LINUX_IPC_TIMER_HZ;
}

IpcMessageQueue* queue_at_locked(IpcNamespace& ns, usize index) {
    if (index >= MINIOS_PROC_IPC_MSG_QUEUE_LIMIT) {
        return nullptr;
    }
    auto& queue = ns.queues[index];
    return queue.used ? &queue : nullptr;
}

i64 highest_queue_index_locked(const IpcNamespace& ns) {
    i64 highest = 0;
    for (usize i = 0; i < MINIOS_PROC_IPC_MSG_QUEUE_LIMIT; ++i) {
        if (ns.queues[i].used) {
            highest = static_cast<i64>(i);
        }
    }
    return highest;
}

void fill_queue_info(const IpcNamespace& ns, LinuxMsgInfo& info, bool active_counts) {
    constexpr usize MINIOS_PROC_LINUX_IPC_POOL_KIB_BYTES = 1024;
    constexpr auto MINIOS_PROC_LINUX_IPC_POOL_CAPACITY_KIB =
        MINIOS_PROC_IPC_MSG_QUEUE_LIMIT * MINIOS_PROC_IPC_MSG_QUEUE_BYTES / MINIOS_PROC_LINUX_IPC_POOL_KIB_BYTES;
    constexpr auto MINIOS_PROC_LINUX_IPC_HEADER_CAPACITY =
        MINIOS_PROC_IPC_MSG_QUEUE_LIMIT * MINIOS_PROC_IPC_MSG_COUNT_LIMIT;
    i32 active = 0;
    i32 messages = 0;
    i32 bytes = 0;
    for (const auto& queue : ns.queues) {
        if (!queue.used) {
            continue;
        }
        ++active;
        messages += static_cast<i32>(queue.count);
        bytes += static_cast<i32>(queue.cbytes);
    }
    info.msgpool = active_counts ? active : static_cast<i32>(MINIOS_PROC_LINUX_IPC_POOL_CAPACITY_KIB);
    info.msgmap = active_counts ? messages : static_cast<i32>(MINIOS_PROC_LINUX_IPC_HEADER_CAPACITY);
    info.msgmax = static_cast<i32>(MINIOS_PROC_IPC_MSG_TEXT_BYTES);
    info.msgmnb = static_cast<i32>(MINIOS_PROC_IPC_MSG_QUEUE_BYTES);
    info.msgmni = static_cast<i32>(MINIOS_PROC_IPC_MSG_QUEUE_LIMIT);
    info.msgssz = static_cast<i32>(MINIOS_PROC_LINUX_IPC_MSG_SSIZE);
    info.msgtql = active_counts ? bytes : static_cast<i32>(MINIOS_PROC_LINUX_IPC_HEADER_CAPACITY);
    info.msgseg = MINIOS_PROC_LINUX_IPC_MSG_SEG;
}

IpcMessageQueue* find_queue_locked(IpcNamespace& ns, i32 msqid) {
    if (msqid < 0) {
        return nullptr;
    }
    const auto wanted = static_cast<u32>(msqid);
    for (auto& queue : ns.queues) {
        if (queue.used && queue.id == wanted) {
            return &queue;
        }
    }
    return nullptr;
}

IpcMessageQueue* find_key_locked(IpcNamespace& ns, i32 key) {
    for (auto& queue : ns.queues) {
        if (queue.used && queue.key == key) {
            return &queue;
        }
    }
    return nullptr;
}

bool group_contains(const sched::Process& process, u32 gid) {
    if (process.egid == gid) {
        return true;
    }
    for (u32 i = 0; i < process.group_count; ++i) {
        if (process.groups[i] == gid) {
            return true;
        }
    }
    return false;
}

bool ipc_allowed(const IpcNamespace& ns, const IpcMessageQueue& queue, const sched::Process& process, u32 need) {
    return ipc_access_allowed(process, ns.user_ns, {queue.uid, queue.cuid, queue.gid, queue.cgid, queue.mode}, need);
}

bool queue_has_space(const IpcMessageQueue& queue, usize length) {
    // qbytes also limits the number of queued zero-length messages. A
    // lowered bound may be below existing use; those messages stay readable.
    if (queue.count >= MINIOS_PROC_IPC_MSG_COUNT_LIMIT || queue.count >= queue.qbytes) {
        return false;
    }
    if (length > queue.qbytes) {
        return false;
    }
    return queue.cbytes <= queue.qbytes - length;
}

IpcMessageQueue* create_queue_locked(IpcNamespace& ns, i32 key, u32 mode, const sched::Process& process) {
    for (auto& queue : ns.queues) {
        if (queue.used) {
            continue;
        }
        new (&queue) IpcMessageQueue{};
        queue.used = true;
        queue.key = key;
        queue.id = ns.next_msg_id++;
        queue.uid = process.euid;
        queue.gid = process.egid;
        queue.cuid = process.euid;
        queue.cgid = process.egid;
        queue.mode = mode & MINIOS_PROC_LINUX_IPC_MODE_MASK;
        queue.ctime = static_cast<i64>(ipc_seconds());
        queue.qbytes = MINIOS_PROC_IPC_MSG_QUEUE_BYTES;
        return &queue;
    }
    return nullptr;
}

bool selected_message(const IpcMessageQueue& queue, i64 type, i32 flags, usize& index) {
    if (flags & MINIOS_PROC_LINUX_IPC_COPY_FLAG) {
        if (type < 0 || static_cast<u64>(type) >= queue.count) {
            return false;
        }
        index = static_cast<usize>(type);
        return true;
    }
    bool found = false;
    i64 best_type = 0;
    // All message types are positive, so the magnitude of INT64_MIN
    // includes every possible type without negating the signed minimum.
    const auto ceiling = type == INT64_MIN ? INT64_MAX : -type;
    const auto except = (flags & MINIOS_PROC_LINUX_IPC_EXCEPT_FLAG) != 0;
    for (usize i = 0; i < queue.count; ++i) {
        const auto& message = queue.messages[i];
        if (type == 0) {
            index = i;
            return true;
        }
        if (type > 0) {
            const auto matches = except ? message.type != type : message.type == type;
            if (matches) {
                index = i;
                return true;
            }
            continue;
        }
        if (message.type > ceiling) {
            continue;
        }
        if (!found || message.type < best_type) {
            found = true;
            best_type = message.type;
            index = i;
        }
    }
    return found;
}

void consume_message_locked(IpcMessageQueue& queue, usize index, const sched::Task& receiver) {
    queue.cbytes -= queue.messages[index].length;
    for (auto i = index + 1; i < queue.count; ++i) {
        queue.messages[i - 1] = queue.messages[i];
    }
    --queue.count;
    queue.messages[queue.count] = {};
    queue.rtime = ipc_seconds();
    queue.lrpid.assign(receiver);
}

i64 snapshot_message_locked(const IpcMessage& selected, usize capacity, i32 flags, IpcMessage& received) {
    if (selected.length > capacity) {
        if (!(flags & MINIOS_PROC_LINUX_IPC_NOERROR_FLAG)) {
            return MINIOS_PROC_LINUX_IPC_E2BIG_CODE;
        }
        // Linux copy_msg requires room for the complete snapshot.
        if (flags & MINIOS_PROC_LINUX_IPC_COPY_FLAG) {
            return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
        }
    }
    received = selected;
    return static_cast<i64>(selected.length < capacity ? selected.length : capacity);
}

i64 deliver_message(vaddr_t destination, const IpcMessage& received, usize length) {
    if (!syscall::copy_to_user(destination, &received.type, MINIOS_PROC_LINUX_IPC_MESSAGE_HEADER_BYTES)) {
        return MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
    }
    const auto text = destination + MINIOS_PROC_LINUX_IPC_MESSAGE_HEADER_BYTES;
    if (length && !syscall::copy_to_user(text, received.text, length)) {
        return MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
    }
    return static_cast<i64>(length);
}

bool has_matching_message_locked(IpcNamespace& ns, i32 msqid, i64 type, i32 flags, i64& return_code) {
    auto* const queue = find_queue_locked(ns, msqid);
    if (!queue) {
        return_code = MINIOS_PROC_LINUX_IPC_EIDRM_CODE;
        return true;
    }
    usize index = 0;
    if (selected_message(*queue, type, flags, index)) {
        return true;
    }
    return false;
}

void fill_status(const IpcMessageQueue& queue, const sched::Task& viewer, LinuxMsgQueueDs& status) {
    const IpcAccess access{queue.uid, queue.cuid, queue.gid, queue.cgid, queue.mode};
    status.msg_perm = ipc_status_permissions(*viewer.process, queue.key, access);
    status.msg_stime = static_cast<i64>(queue.stime);
    status.msg_rtime = static_cast<i64>(queue.rtime);
    status.msg_ctime = static_cast<i64>(queue.ctime);
    status.msg_cbytes = queue.cbytes;
    status.msg_qnum = queue.count;
    status.msg_qbytes = queue.qbytes;
    status.msg_lspid = static_cast<i32>(queue.lspid.visible(viewer.pid_ns));
    status.msg_lrpid = static_cast<i32>(queue.lrpid.visible(viewer.pid_ns));
}

}  // namespace

bool LinuxIpcPerm::map_owner(const sched::Process& caller, u32& owner_uid, u32& owner_gid) const {
    using enum userns::MapKind;
    u32 mapped_uid = 0;
    u32 mapped_gid = 0;
    if (!userns::to_kernel(caller.user_ns, this->uid, MINIOS_PROC_USERNS_UID_MAP_KIND, mapped_uid) ||
        !userns::to_kernel(caller.user_ns, this->gid, MINIOS_PROC_USERNS_GID_MAP_KIND, mapped_gid)) {
        return false;
    }
    if (mapped_uid == UINT32_MAX || mapped_gid == UINT32_MAX) {
        return false;
    }
    owner_uid = mapped_uid;
    owner_gid = mapped_gid;
    return true;
}

LinuxIpcPerm ipc_status_permissions(const sched::Process& caller, i32 key, IpcAccess access) {
    using enum userns::MapKind;
    const auto* const ns = caller.user_ns;
    return {.key = key,
            .uid = userns::from_kernel_or_overflow(ns, access.uid, MINIOS_PROC_USERNS_UID_MAP_KIND),
            .gid = userns::from_kernel_or_overflow(ns, access.gid, MINIOS_PROC_USERNS_GID_MAP_KIND),
            .cuid = userns::from_kernel_or_overflow(ns, access.cuid, MINIOS_PROC_USERNS_UID_MAP_KIND),
            .cgid = userns::from_kernel_or_overflow(ns, access.cgid, MINIOS_PROC_USERNS_GID_MAP_KIND),
            .mode = access.mode};
}

bool ipc_access_allowed(const sched::Process& process, const userns::UserNamespace* owner, IpcAccess access,
                        u32 requested) {
    constexpr u32 MINIOS_PROC_IPC_ACCESS_OWNER_SHIFT = 6;
    constexpr u32 MINIOS_PROC_IPC_ACCESS_GROUP_SHIFT = 3;
    constexpr u32 MINIOS_PROC_IPC_ACCESS_CLASS_MASK = 7;
    const auto need = (requested | (requested >> MINIOS_PROC_IPC_ACCESS_OWNER_SHIFT) |
                       (requested >> MINIOS_PROC_IPC_ACCESS_GROUP_SHIFT)) &
                      MINIOS_PROC_IPC_ACCESS_CLASS_MASK;
    auto granted = access.mode;
    if (process.euid == access.uid || process.euid == access.cuid) {
        granted >>= MINIOS_PROC_IPC_ACCESS_OWNER_SHIFT;
    } else if (group_contains(process, access.gid) || group_contains(process, access.cgid)) {
        granted >>= MINIOS_PROC_IPC_ACCESS_GROUP_SHIFT;
    }
    if ((granted & need) == need) {
        return true;
    }
    return userns::capable(process, owner, userns::MINIOS_PROC_USERNS_CAP_IPC_OWNER);
}

i64 ipc_msgget(sched::Task& task, i32 key, i32 flags) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_IPC_EPERM_CODE;
    }
    auto& process = *task.process;
    auto* const ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
    const auto create = (flags & MINIOS_PROC_LINUX_IPC_CREATE_FLAG) != 0;
    const auto exclusive = (flags & MINIOS_PROC_LINUX_IPC_EXCL_FLAG) != 0;
    const auto mode = static_cast<u32>(flags) & MINIOS_PROC_LINUX_IPC_MODE_MASK;
    sync::IrqLockGuard guard(ns->lock);
    if (key != 0) {
        if (auto* const existing = find_key_locked(*ns, key)) {
            if (create && exclusive) {
                return MINIOS_PROC_LINUX_IPC_EEXIST_CODE;
            }
            if (!ipc_allowed(*ns, *existing, process, mode)) {
                return MINIOS_PROC_LINUX_IPC_EACCES_CODE;
            }
            return static_cast<i64>(existing->id);
        }
        if (!create) {
            return MINIOS_PROC_LINUX_IPC_ENOENT_CODE;
        }
    }
    auto* const created = create_queue_locked(*ns, key, mode, process);
    if (!created) {
        return MINIOS_PROC_LINUX_IPC_ENOSPC_CODE;
    }
    return static_cast<i64>(created->id);
}

i64 ipc_msgsnd(sched::Task& task, i32 msqid, vaddr_t message, usize size, i32 flags) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_IPC_EPERM_CODE;
    }
    if (size > MINIOS_PROC_IPC_MSG_TEXT_BYTES) {
        return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
    }
    if ((flags & ~MINIOS_PROC_LINUX_IPC_NOWAIT_FLAG) != 0) {
        return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
    }
    IpcMessage pending{};
    if (!syscall::copy_from_user(&pending.type, message, MINIOS_PROC_LINUX_IPC_MESSAGE_HEADER_BYTES)) {
        return MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
    }
    if (pending.type <= 0) {
        return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
    }
    if (size) {
        if (!syscall::copy_from_user(pending.text, message + MINIOS_PROC_LINUX_IPC_MESSAGE_HEADER_BYTES, size)) {
            return MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
        }
    }
    pending.length = size;
    auto* const ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
    auto& process = *task.process;
    bool waited = false;
    for (;;) {
        bool full = false;
        {
            sync::IrqLockGuard guard(ns->lock);
            auto* const queue = find_queue_locked(*ns, msqid);
            if (!queue) {
                return waited ? MINIOS_PROC_LINUX_IPC_EIDRM_CODE : MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
            }
            if (!ipc_allowed(*ns, *queue, process, MINIOS_PROC_LINUX_IPC_WRITE_PERMISSION)) {
                return MINIOS_PROC_LINUX_IPC_EACCES_CODE;
            }
            if (queue_has_space(*queue, size)) {
                queue->messages[queue->count++] = pending;
                queue->cbytes += size;
                queue->stime = ipc_seconds();
                queue->lspid.assign(task.group_leader());
                ns->waiters.wake_all();
                return 0;
            }
            full = true;
        }
        if (full && (flags & MINIOS_PROC_LINUX_IPC_NOWAIT_FLAG) != 0) {
            return MINIOS_PROC_LINUX_IPC_EAGAIN_CODE;
        }
        if (task.canceled()) {
            return MINIOS_PROC_LINUX_IPC_EINTR_CODE;
        }
        waited = true;
        sched::sleep_until(ns->waiters, [&] {
            if (task.canceled()) {
                return true;
            }
            sync::IrqLockGuard guard(ns->lock);
            auto* const queue = find_queue_locked(*ns, msqid);
            if (!queue) {
                return true;
            }
            if (!ipc_allowed(*ns, *queue, process, MINIOS_PROC_LINUX_IPC_WRITE_PERMISSION)) {
                return true;
            }
            return queue_has_space(*queue, size);
        });
    }
}

i64 ipc_msgrcv(sched::Task& task, i32 msqid, vaddr_t message, usize size, i64 type, i32 flags) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_IPC_EPERM_CODE;
    }
    constexpr i32 MINIOS_PROC_LINUX_IPC_RECV_FLAGS =
        MINIOS_PROC_LINUX_IPC_NOWAIT_FLAG | MINIOS_PROC_LINUX_IPC_NOERROR_FLAG | MINIOS_PROC_LINUX_IPC_EXCEPT_FLAG |
        MINIOS_PROC_LINUX_IPC_COPY_FLAG;
    if (msqid < 0 || size > static_cast<usize>(INT64_MAX)) {
        return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
    }
    if ((flags & ~MINIOS_PROC_LINUX_IPC_RECV_FLAGS) != 0) {
        return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
    }
    const auto copy = (flags & MINIOS_PROC_LINUX_IPC_COPY_FLAG) != 0;
    IpcMessage received{};
    if (copy) {
        if ((flags & MINIOS_PROC_LINUX_IPC_EXCEPT_FLAG) || !(flags & MINIOS_PROC_LINUX_IPC_NOWAIT_FLAG)) {
            return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
        }
        // Linux prepare_copy reads the destination before looking up the
        // queue. Reuse the snapshot buffer and cap the probe at MSGMAX.
        const auto probe = size < sizeof(received.text) ? size : sizeof(received.text);
        if (probe && !syscall::copy_from_user(received.text, message, probe)) {
            return MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
        }
    }
    auto* const ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
    auto& process = *task.process;
    bool waited = false;
    for (;;) {
        auto copy_length = MINIOS_PROC_LINUX_IPC_ENOMSG_CODE;
        {
            sync::IrqLockGuard guard(ns->lock);
            auto* const queue = find_queue_locked(*ns, msqid);
            if (!queue) {
                return waited ? MINIOS_PROC_LINUX_IPC_EIDRM_CODE : MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
            }
            if (!ipc_allowed(*ns, *queue, process, MINIOS_PROC_LINUX_IPC_READ_PERMISSION)) {
                return MINIOS_PROC_LINUX_IPC_EACCES_CODE;
            }
            usize index = 0;
            if (selected_message(*queue, type, flags, index)) {
                copy_length = snapshot_message_locked(queue->messages[index], size, flags, received);
                if (copy_length < 0) {
                    return copy_length;
                }
                if (!copy) {
                    consume_message_locked(*queue, index, task.group_leader());
                    ns->waiters.wake_all();
                }
            }
        }
        if (copy_length >= 0) {
            return deliver_message(message, received, static_cast<usize>(copy_length));
        }
        if ((flags & MINIOS_PROC_LINUX_IPC_NOWAIT_FLAG) != 0) {
            return MINIOS_PROC_LINUX_IPC_ENOMSG_CODE;
        }
        if (task.canceled()) {
            return MINIOS_PROC_LINUX_IPC_EINTR_CODE;
        }
        waited = true;
        i64 return_code = 0;
        sched::sleep_until(ns->waiters, [&] {
            if (task.canceled()) {
                return true;
            }
            sync::IrqLockGuard guard(ns->lock);
            return has_matching_message_locked(*ns, msqid, type, flags, return_code);
        });
        if (return_code != 0) {
            return return_code;
        }
    }
}

i64 ipc_msgctl(sched::Task& task, i32 msqid, i32 command, vaddr_t buffer) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_IPC_EPERM_CODE;
    }
    const auto normalized = command & ~MINIOS_PROC_LINUX_IPC_64_FLAG;
    auto* const ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
    auto& process = *task.process;
    if (normalized == MINIOS_PROC_LINUX_IPC_INFO_COMMAND || normalized == MINIOS_PROC_LINUX_IPC_MSG_INFO_COMMAND) {
        LinuxMsgInfo info{};
        i64 result = 0;
        {
            sync::IrqLockGuard guard(ns->lock);
            const auto active_counts = normalized == MINIOS_PROC_LINUX_IPC_MSG_INFO_COMMAND;
            fill_queue_info(*ns, info, active_counts);
            result = highest_queue_index_locked(*ns);
        }
        if (!buffer) {
            return MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
        }
        if (!syscall::copy_to_user(buffer, &info, sizeof(info))) {
            return MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
        }
        return result;
    }
    if (normalized == MINIOS_PROC_LINUX_IPC_MSG_STAT_COMMAND ||
        normalized == MINIOS_PROC_LINUX_IPC_MSG_STAT_ANY_COMMAND) {
        LinuxMsgQueueDs status{};
        i64 result = 0;
        {
            sync::IrqLockGuard guard(ns->lock);
            if (msqid < 0) {
                return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
            }
            auto* const queue = queue_at_locked(*ns, static_cast<usize>(msqid));
            const auto any = normalized == MINIOS_PROC_LINUX_IPC_MSG_STAT_ANY_COMMAND;
            if (!queue) {
                return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
            }
            if (!any && !ipc_allowed(*ns, *queue, process, MINIOS_PROC_LINUX_IPC_READ_PERMISSION)) {
                return MINIOS_PROC_LINUX_IPC_EACCES_CODE;
            }
            fill_status(*queue, task, status);
            result = static_cast<i64>(queue->id);
        }
        if (!buffer) {
            return MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
        }
        if (!syscall::copy_to_user(buffer, &status, sizeof(status))) {
            return MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
        }
        return result;
    }
    if (normalized == MINIOS_PROC_LINUX_IPC_STAT_COMMAND) {
        LinuxMsgQueueDs status{};
        {
            sync::IrqLockGuard guard(ns->lock);
            auto* const queue = find_queue_locked(*ns, msqid);
            if (!queue) {
                return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
            }
            if (!ipc_allowed(*ns, *queue, process, MINIOS_PROC_LINUX_IPC_READ_PERMISSION)) {
                return MINIOS_PROC_LINUX_IPC_EACCES_CODE;
            }
            fill_status(*queue, task, status);
        }
        if (!buffer) {
            return MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
        }
        return syscall::copy_to_user(buffer, &status, sizeof(status)) ? 0 : MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
    }
    if (normalized == MINIOS_PROC_LINUX_IPC_SET_COMMAND) {
        if (!buffer) {
            return MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
        }
        LinuxMsgQueueDs requested{};
        if (!syscall::copy_from_user(&requested, buffer, sizeof(requested))) {
            return MINIOS_PROC_LINUX_IPC_EFAULT_CODE;
        }
        if (requested.msg_qbytes > MINIOS_PROC_IPC_MSG_QUEUE_BYTES) {
            return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
        }
        sync::IrqLockGuard guard(ns->lock);
        auto* const queue = find_queue_locked(*ns, msqid);
        if (!queue) {
            return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
        }
        const auto owner = process.euid == queue->uid || process.euid == queue->cuid;
        const auto admin = proc::userns::capable(process, ns->user_ns, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
        if (!owner && !admin) {
            return MINIOS_PROC_LINUX_IPC_EPERM_CODE;
        }
        if (!requested.msg_perm.map_owner(process, queue->uid, queue->gid)) {
            return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
        }
        queue->mode = requested.msg_perm.mode & MINIOS_PROC_LINUX_IPC_MODE_MASK;
        queue->qbytes = requested.msg_qbytes;
        queue->ctime = static_cast<i64>(ipc_seconds());
        ns->waiters.wake_all();
        return 0;
    }
    if (normalized == MINIOS_PROC_LINUX_IPC_RMID_COMMAND) {
        sync::IrqLockGuard guard(ns->lock);
        auto* const queue = find_queue_locked(*ns, msqid);
        if (!queue) {
            return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
        }
        const auto owner = process.euid == queue->uid || process.euid == queue->cuid;
        const auto admin = proc::userns::capable(process, ns->user_ns, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
        if (!owner && !admin) {
            return MINIOS_PROC_LINUX_IPC_EPERM_CODE;
        }
        new (queue) IpcMessageQueue{};
        ns->waiters.wake_all();
        return 0;
    }
    return MINIOS_PROC_LINUX_IPC_EINVAL_CODE;
}

}  // namespace proc::linux_abi::detail
