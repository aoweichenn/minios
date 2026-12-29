#pragma once
#include <arch/trap.hpp>
#include <lib/types.hpp>
#include <proc/syscall.hpp>

namespace fs {
struct File;
}
namespace sched {
struct Task;
}

// 仅在当前任务的系统调用中使用。用户地址只经过 copy_* 接口解引用。
// 文件由任务描述符表持有，调用期间借用。错误返回 -1，读写允许短传输。
namespace proc::syscall::detail {
constexpr usize MINIOS_PROC_CALL_IO_LIMIT_BYTES = 65536;
constexpr usize bounded_io_size(usize requested) {
    return requested < MINIOS_PROC_CALL_IO_LIMIT_BYTES ? requested : MINIOS_PROC_CALL_IO_LIMIT_BYTES;
}

[[nodiscard]] fs::File* find_file(sched::Task& task, i32 fd);
// 非阻塞读取至多一页，持地址空间锁直到复制结束。不可写返回 -1，无输入返回 0。
[[nodiscard]] i64 try_read_console(vaddr_t dst, usize bytes);
[[nodiscard]] i64 read_file(sched::Task& task, i32 fd, vaddr_t dst, usize bytes);
[[nodiscard]] i64 write_file(sched::Task& task, i32 fd, vaddr_t src, usize bytes);
[[nodiscard]] i64 open_file(sched::Task& task, vaddr_t name, u32 flags);
[[nodiscard]] i64 seek_file(sched::Task& task, i32 fd, i64 offset, i32 whence);
[[nodiscard]] i64 stat_file(vaddr_t name, vaddr_t dst);
[[nodiscard]] i64 modify_path(vaddr_t name, bool (*action)(const char*));
[[nodiscard]] i64 read_entries(fs::File* file, vaddr_t dst, usize count);
[[nodiscard]] i64 read_directory(vaddr_t name, vaddr_t dst, usize count);

// Linux execve。复制两个以空指针结尾的向量。任一步失败都保留当前映像和描述符，返回负 errno。
[[nodiscard]] i64 exec_linux(sched::Task& task, arch::trap::TrapFrame& frame, vaddr_t name, vaddr_t argv, vaddr_t envp);
[[nodiscard]] bool replace_image(sched::Task& task, arch::trap::TrapFrame& frame, vaddr_t name, vaddr_t argv,
                                 usize count);
[[nodiscard]] i64 system_info(u64 operation, u64 first, u64 second, u64 third);
}  // namespace proc::syscall::detail
