#pragma once

namespace fs {
struct Dentry;
struct Inode;

namespace detail {
// Only for the exclusive rename callback. The caller pins the marker on a
// tmpfs upper, checks its type and owns the path write section throughout.
// Unlink and update the dcache without allocating or resolving a path.
void discard_rename_marker(Dentry& marker);
}  // namespace detail

namespace tmpfs {
[[nodiscard]] bool supports_whiteouts(Inode& directory);
// 仅供 OverlayFS 在 .wh. 前缀超长时使用。借用上层目录引用和 VFS 已校验的单个名字。
// 按原名精确匹配，持目录锁线性查找。只有新增记录需要分配，失败保留原状态。
// 查询失败不等于未命中。删除不分配，可用于撤销一次尚未发布的遮挡。
[[nodiscard]] bool probe_whiteout(Inode& directory, const char* name, bool& hidden);
[[nodiscard]] bool add_whiteout(Inode& directory, const char* name);
[[nodiscard]] bool remove_whiteout(Inode& directory, const char* name);
}  // namespace tmpfs
}  // namespace fs
