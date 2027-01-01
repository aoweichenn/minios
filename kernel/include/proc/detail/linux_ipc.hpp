#pragma once

#include <lib/types.hpp>

namespace proc::userns {
struct UserNamespace;
}

namespace sched {
struct Task;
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

// The caller holds the IPC namespace lock and borrows the credentials
// and namespace for this call. Fold requested mode classes into one
// access mask. No allocation or blocking, bounded by the group list.
[[nodiscard]] bool ipc_access_allowed(const sched::Process& process, const proc::userns::UserNamespace* owner,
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
