#pragma once

#include <fs/vfs.hpp>

namespace fs {

// 默认容量为 16 页。单次不超过 4096 字节的写入在锁内整体提交。
// 成功后调用方分别 close 两端。没有足够的缓冲页时返回 false。
bool create_pipe(File*& out_read, File*& out_write);

}  // namespace fs
