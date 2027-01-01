#pragma once

#include <lib/types.hpp>

namespace fs {
struct File;
}
namespace sched {
struct PidIdentity;
}

namespace proc::pidfd {

// Allocate an unpublished pidfd for clone. Returns one file reference or
// null. Pass its identity to the scheduler before publishing the descriptor.
[[nodiscard]] fs::File* create(bool thread);
[[nodiscard]] bool is_pidfd(const fs::File& file);
// Borrow the immutable binding while holding a file reference. O(1),
// no locking or allocation. Other file types return null.
[[nodiscard]] sched::PidIdentity* identity(const fs::File& file);
// pid 按当前任务的 PID 命名空间解释。成功返回 fd，失败返回负 errno。
[[nodiscard]] i64 open_call(i32 pid, u64 flags);
[[nodiscard]] i64 send_signal_call(fs::File& file, i32 signal, vaddr_t info, u64 flags);
[[nodiscard]] i64 getfd_call(fs::File& file, i32 target_fd, u64 flags);
[[nodiscard]] i64 ioctl_call(fs::File& file, u64 request, u64 argument);

}  // namespace proc::pidfd
