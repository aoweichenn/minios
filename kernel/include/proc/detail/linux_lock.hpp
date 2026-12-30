#pragma once

#include <lib/types.hpp>

namespace fs {
struct File;
struct Inode;
}  // namespace fs
namespace sched {
struct Process;
}  // namespace sched

namespace proc::linux_abi::detail {
constexpr u64 MINIOS_PROC_LINUX_LOCK_GET_COMMAND = 5;
constexpr u64 MINIOS_PROC_LINUX_LOCK_SET_COMMAND = 6;
constexpr u64 MINIOS_PROC_LINUX_LOCK_SET_WAIT_COMMAND = 7;
constexpr i16 MINIOS_PROC_LINUX_LOCK_TYPE_READ = 0;
constexpr i16 MINIOS_PROC_LINUX_LOCK_TYPE_WRITE = 1;
constexpr i16 MINIOS_PROC_LINUX_LOCK_TYPE_UNLOCK = 2;
constexpr i16 MINIOS_PROC_LINUX_LOCK_WHENCE_SET = 0;
constexpr i16 MINIOS_PROC_LINUX_LOCK_WHENCE_CURRENT = 1;
constexpr i16 MINIOS_PROC_LINUX_LOCK_WHENCE_END = 2;
constexpr i64 MINIOS_PROC_LINUX_LOCK_EAGAIN_CODE = -11;
constexpr i64 MINIOS_PROC_LINUX_LOCK_EINTR_CODE = -4;
constexpr i64 MINIOS_PROC_LINUX_LOCK_ENOLCK_CODE = -37;
constexpr i64 MINIOS_PROC_LINUX_LOCK_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_LINUX_LOCK_EBADF_CODE = -9;

// RV64 Linux `struct flock` 布局：type/whence 各 2 字节，start/len 各 8 字节，pid 4 字节，余下补齐。
struct FileLockData {
    i16 type;
    i16 whence;
    i64 start;
    i64 length;
    i32 pid;
    i32 reserved;
};
static_assert(sizeof(FileLockData) == 32);

struct FileLockSnapshot {
    u64 inode_number = 0;
    u64 start = 0;
    u64 end = 0;
    i32 pid = 0;
    i16 type = MINIOS_PROC_LINUX_LOCK_TYPE_UNLOCK;
    bool infinite = false;
};

// 只由 Linux ABI 初始化一次，在第一次发行标准描述符表前完成等待队列初始化。
void init_file_locks();
// 成功返回 0 或负 errno；阻塞命令只在无冲突或信号/取消时返回。
[[nodiscard]] i64 file_lock_control(fs::File* file, sched::Process* owner, i32 owner_pid, u64 command,
                                    FileLockData& data);
// 关闭某个文件时释放该进程在该 inode 上的全部 POSIX 记录锁。
void release_file_locks(sched::Process* owner, fs::Inode* inode);
// 供 /proc/locks 使用的无分配锁快照，只复制可打印字段。返回总占用锁数。
usize snapshot_file_locks(FileLockSnapshot* out, usize capacity);
// 进程最后一个线程退出时释放其全部记录锁。
void release_process_locks(sched::Process* owner);
}  // namespace proc::linux_abi::detail
