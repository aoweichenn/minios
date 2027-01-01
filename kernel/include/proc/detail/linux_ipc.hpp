#pragma once

#include <lib/types.hpp>

namespace proc::userns {
struct UserNamespace;
}

namespace sched {
struct Task;
struct Credentials;
struct Process;
}  // namespace sched

namespace proc::linux_abi::detail {

struct IpcAccess {
    u32 uid;
    u32 cuid;
    u32 gid;
    u32 cgid;
    u32 mode;
};

// RV64 ipc64_perm. The three object kinds use the same credential mapping.
struct LinuxIpcPerm {
    i32 key = 0;
    u32 uid = 0;
    u32 gid = 0;
    u32 cuid = 0;
    u32 cgid = 0;
    u32 mode = 0;
    i32 seq = 0;
    i64 pad1 = 0;
    i64 pad2 = 0;

    // Caller holds the namespace lock and has authorized IPC_SET. Map both
    // IDs or leave both kernel IDs untouched. No allocation or blocking.
    [[nodiscard]] bool map_owner(const sched::Credentials& caller, u32& owner_uid, u32& owner_gid) const;
};
constexpr usize MINIOS_PROC_IPC_PERM_ABI_BYTES = 48;
static_assert(sizeof(LinuxIpcPerm) == MINIOS_PROC_IPC_PERM_ABI_BYTES);

// Project all four kernel IDs into the reader's user namespace. Unmapped
// values use the overflow ID. Borrowed inputs, bounded by the map extent limit.
[[nodiscard]] LinuxIpcPerm ipc_status_permissions(const sched::Credentials& caller, i32 key, IpcAccess access);

// The caller holds the IPC namespace lock and borrows the credentials
// and namespace for this call. Fold requested mode classes into one
// access mask. No allocation or blocking, bounded by the group list.
[[nodiscard]] bool ipc_access_allowed(const sched::Credentials& cred, const proc::userns::UserNamespace* owner,
                                      IpcAccess access, u32 requested);

[[nodiscard]] i64 ipc_msgget(sched::Task& task, i32 key, i32 flags);
[[nodiscard]] i64 ipc_msgsnd(sched::Task& task, i32 msqid, vaddr_t message, usize size, i32 flags);
// Ordinary receives may wait and consume the selected message before copying
// to userspace. MSG_COPY requires IPC_NOWAIT, addresses a zero-based ordinal
// and leaves the queue unchanged on success or error. Bounded stack snapshot;
// no user memory access under the namespace lock.
[[nodiscard]] i64 ipc_msgrcv(sched::Task& task, i32 msqid, vaddr_t message, usize size, i64 type, i32 flags);
[[nodiscard]] i64 ipc_msgctl(sched::Task& task, i32 msqid, i32 command, vaddr_t buffer);
[[nodiscard]] i64 ipc_semget(sched::Task& task, i32 key, i32 count, i32 flags);
[[nodiscard]] i64 ipc_semop(sched::Task& task, i32 semid, vaddr_t operations, usize count, vaddr_t timeout);
[[nodiscard]] i64 ipc_semctl(sched::Task& task, i32 semid, i32 member, i32 command, u64 argument);
[[nodiscard]] i64 ipc_shmget(sched::Task& task, i32 key, usize size, i32 flags);
[[nodiscard]] i64 ipc_shmat(sched::Task& task, i32 shmid, vaddr_t address, i32 flags);
[[nodiscard]] i64 ipc_shmdt(sched::Task& task, vaddr_t address);
[[nodiscard]] i64 ipc_shmctl(sched::Task& task, i32 shmid, i32 command, vaddr_t buffer);
// 在进程最后一个线程退出时应用 System V 信号量的 SEM_UNDO 调整。
void release_process_sysvipc(sched::Process* owner);
// unshare(CLONE_SYSVSEM)：分离当前进程的 undo 列表（若为最后持有者则应用调整）并换成空列表。
[[nodiscard]] i64 unshare_process_sysvipc(sched::Process* owner);

}  // namespace proc::linux_abi::detail
