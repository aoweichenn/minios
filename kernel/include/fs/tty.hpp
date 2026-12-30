#pragma once

namespace fs {
struct File;
struct Superblock;

// 虚拟终端设备文件系统：/dev/null、/dev/zero、/dev/tty、/dev/console、
// /dev/ptmx 与动态 /dev/pts/N。固定槽位限制并发 PTY 数量。
[[nodiscard]] Superblock* create_devfs();
// 会话首进程打开奴隶端且未指定 O_NOCTTY 时建立控制终端关联。
void tty_auto_acquire(File& file);
}  // namespace fs
