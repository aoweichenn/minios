#pragma once

#include <fs/vfs.hpp>
#include <lib/receive_copy.hpp>

namespace fs {

// 默认容量为 16 页。单次不超过 4096 字节的写入在锁内整体提交。
// 成功后调用方分别 close 两端。两个输出必须不同，任一分配失败时返回 false 并保留两者原值。
constexpr usize MINIOS_FS_PIPE_ATOMIC_BYTES = 4096;
constexpr u32 MINIOS_FS_PIPE_NONBLOCK_MASK = 0x800;
bool create_pipe(File*& out_read, File*& out_write, bool nonblocking = false, bool notifications = false);

struct WatchQueue;
// A file reference pins the queue. Returns null for ordinary pipes and
// non-pipe files. O(1), no allocation or sleep.
[[nodiscard]] WatchQueue* pipe_watch_queue(const File& file);

// 调用者持有读端引用。等待时不持锁。锁内向回调借出连续前缀，回调不得阻塞、缺页或保留指针。
// 回调失败不消费数据。返回实际字节数或负 errno，O(len)，不分配。
using PipeSink = lib::ReceiveCopy;
[[nodiscard]] isize read_pipe(File& file, usize len, vaddr_t dst, PipeSink publish, bool nowait = false);
// Borrow a write end and kernel data. Preserves PIPE_BUF atomicity, never
// waits for space or changes status flags. O(len), no allocation; returns
// progress, -1 for a broken pipe or negative errno.
[[nodiscard]] isize write_pipe_nowait(File& file, const void* data, usize len);

#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
// 单次实验结束并回收子进程后调用，返回已完成管道中传输量最大的一根并清空样本。
// 时间从首次实际提交至最后一次读出。等待计数为首次就绪检查失败次数。
struct PipeSample {
    u64 bytes = 0;
    u64 writes = 0;
    u64 reads = 0;
    u64 blocked = 0;
    u64 wakeups = 0;
    u64 total_writes = 0;  // 所有管道合计，其余字段只取传输量最大的管道。
    u64 begin = 0;
    u64 end = 0;
    usize peak = 0;
};
[[nodiscard]] PipeSample take_pipe_sample();
#endif

}  // namespace fs
