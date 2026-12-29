#pragma once

#include <fs/vfs.hpp>

namespace fs {

// 默认容量为 16 页。单次不超过 4096 字节的写入在锁内整体提交。
// 成功后调用方分别 close 两端。两个输出必须不同，任一分配失败时返回 false 并保留两者原值。
constexpr usize MINIOS_FS_PIPE_ATOMIC_BYTES = 4096;
constexpr u32 MINIOS_FS_PIPE_NONBLOCK_MASK = 0x800;
bool create_pipe(File*& out_read, File*& out_write, bool nonblocking = false);

// 调用者持有读端引用并提供 len 字节暂存区。等待时不持锁，提交时锁内回调不得阻塞或缺页。
// 回调失败不消费数据。返回实际字节数或负 errno，O(len)，不分配。
using PipeSink = bool (*)(vaddr_t, const void*, usize);
[[nodiscard]] isize read_pipe(File* file, void* buf, usize len, vaddr_t dst, PipeSink publish);

}  // namespace fs
