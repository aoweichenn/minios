#pragma once
#include <lib/owner.hpp>
#include <lib/receive_copy.hpp>
#include <lib/types.hpp>

namespace fs {
class FdTable;
struct File;
void file_put(File* file);
}  // namespace fs

namespace proc::linux_abi {
constexpr i64 MINIOS_PROC_LINUX_EFAULT_CODE = -14;
constexpr i64 MINIOS_PROC_LINUX_EBADF_CODE = -9;
constexpr i64 MINIOS_PROC_LINUX_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_LINUX_ENOMEM_CODE = -12;
constexpr u64 MINIOS_PROC_LINUX_CLOEXEC_FLAG = 0x80000;
constexpr u64 MINIOS_PROC_LINUX_DUPFD_COMMAND = 0;
constexpr u64 MINIOS_PROC_LINUX_ACCESS_MASK = 3;

namespace detail {
constexpr usize MINIOS_PROC_LINUX_IOV_LIMIT = 1024;
constexpr u64 MINIOS_PROC_LINUX_EPOLL_CREATE_NUMBER = 20;
constexpr u64 MINIOS_PROC_LINUX_EPOLL_CTL_NUMBER = 21;
constexpr u64 MINIOS_PROC_LINUX_EPOLL_WAIT_NUMBER = 22;

// 当前任务持有文件引用，不跨等待持有表锁。仅创建和注册会分配，单次返回至多一批。
// pwait 临时切换信号掩码，失败返回负 errno。
[[nodiscard]] i64 epoll_create(u64 flags);
[[nodiscard]] i64 epoll_ctl(u64 epfd, i32 op, u64 target, vaddr_t event);
[[nodiscard]] i64 epoll_wait(u64 epfd, vaddr_t dst, i32 count, i32 timeout_ms, vaddr_t mask, usize bytes);

// Resolve the target prefix before taking a pipe or socket lock. The list
// is a kernel snapshot. Can fault and allocate pages; false means EFAULT.
[[nodiscard]] bool prepare_input(const lib::IoBuffers& buffers, usize bytes);

// 当前线程独占的一页 I/O 暂存区，第一次使用时分配，失败返回空。不可跨线程或递归使用。
[[nodiscard]] u8* io_buffer();
using FileRef = lib::ScopedOwner<fs::File, fs::file_put>;
// 只从当前任务表获取引用。查找为 O(1)，调用者持有到系统调用返回，再次阻塞也无需持有表锁。
[[nodiscard]] FileRef lookup(u64 number);
// 两端和描述符同时发布。分配失败或用户缓冲不可写时不发布任何一端，返回负 errno。
[[nodiscard]] i64 create_pipe(fs::FdTable& table, vaddr_t dst, u64 flags);
// FD 标志属于单个编号。复制时搜索空位，可能扩容，返回新编号或负 errno。
[[nodiscard]] i64 control_fd(fs::FdTable& table, i32 fd, u64 command, u64 value);
// 输入文件和可选控制台均由调用方持有。读写按字节数线性处理，管道可阻塞。
// 每线程首次向管道写入时分配一页，后续复用。已有进度返回短计数，否则返回负 errno。
[[nodiscard]] i64 file_read(fs::File* file, vaddr_t dst, usize count, fs::File* console);
[[nodiscard]] i64 output(i32 fd, vaddr_t source, usize count);
// Active Linux task, borrowed file. Capture up to IOV_MAX entries before
// transferring data. O(entries + bytes), allocates above the inline limit.
// A supplied offset is private to the call. Returns bytes or negative errno.
// The optional RV64 RWF flags apply only to this call. Unsupported nonblocking
// backends and atomic-write requests fail before any data is transferred.
[[nodiscard]] i64 vector_io(fs::File* file, vaddr_t list, usize count, bool write, const u64* offset = nullptr,
                            u32 flags = 0);
// 按显式文件偏移读写普通文件；偏移限制在函数内，不改变共享打开描述符的位置。
[[nodiscard]] i64 file_read_at(fs::File* file, vaddr_t dst, usize count, u64 offset);
[[nodiscard]] i64 file_write_at(fs::File* file, vaddr_t src, usize count, u64 offset);
}  // namespace detail
}  // namespace proc::linux_abi
