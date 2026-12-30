#pragma once

#include <lib/types.hpp>

namespace sched {
struct Task;
}

namespace proc::linux_abi::detail {

[[nodiscard]] i64 ipc_msgget(sched::Task& task, i32 key, i32 flags);
[[nodiscard]] i64 ipc_msgsnd(sched::Task& task, i32 msqid, vaddr_t message, usize size, i32 flags);
[[nodiscard]] i64 ipc_msgrcv(sched::Task& task, i32 msqid, vaddr_t message, usize size, i64 type, i32 flags);
[[nodiscard]] i64 ipc_msgctl(sched::Task& task, i32 msqid, i32 command, vaddr_t buffer);

}  // namespace proc::linux_abi::detail
