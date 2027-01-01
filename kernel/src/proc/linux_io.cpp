#include <arch/address.hpp>
#include <fs/output.hpp>
#include <fs/pipe.hpp>
#include <lib/kprintf.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <proc/detail/linux_io.hpp>
#include <proc/detail/linux_lock.hpp>
#include <proc/detail/linux_socket.hpp>
#include <proc/detail/linux_threads.hpp>
#include <proc/linux_abi.hpp>
#include <proc/syscall.hpp>
#include <sched/sched.hpp>

namespace proc::linux_abi {
namespace {
using detail::FileRef;
using syscall::copy_from_user;
using syscall::copy_to_user;

constexpr u64 MINIOS_PROC_LINUX_GETFD_COMMAND = 1;
constexpr u64 MINIOS_PROC_LINUX_SETFD_COMMAND = 2;
constexpr u64 MINIOS_PROC_LINUX_GETFL_COMMAND = 3;
constexpr u64 MINIOS_PROC_LINUX_SETFL_COMMAND = 4;
constexpr u64 MINIOS_PROC_LINUX_DUPFD_CLOEXEC_COMMAND = 1030;
constexpr i64 MINIOS_PROC_LINUX_EPIPE_CODE = -32;
constexpr i64 MINIOS_PROC_LINUX_ESPIPE_CODE = -29;
constexpr i64 MINIOS_PROC_LINUX_EIO_CODE = -5;
constexpr i32 MINIOS_PROC_LINUX_STDERR_FD = 2;
// RV64 的 MAX_RW_COUNT 为有符号 32 位最大值向下对齐到页边界。
constexpr usize MINIOS_PROC_LINUX_IO_BYTES = INT32_MAX & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1);
constexpr i64 MINIOS_PROC_LINUX_EISDIR_CODE = -21;
constexpr i32 MINIOS_PROC_LINUX_STDIN_FD = 0;
using detail::IoVec;
using detail::MINIOS_PROC_LINUX_IOV_LIMIT;
isize write_stdout(fs::File*, const void* buffer, usize bytes) {
    const auto sent = fs::output::write(static_cast<const char*>(buffer), bytes);
    return sent ? static_cast<isize>(bytes) : MINIOS_PROC_LINUX_EIO_CODE;
}
isize write_stderr(fs::File*, const void* buffer, usize bytes) {
    lib::console_write(static_cast<const char*>(buffer), bytes);
    return static_cast<isize>(bytes);
}
const fs::FileOps MINIOS_PROC_LINUX_STDIN_OPS{};
const fs::FileOps MINIOS_PROC_LINUX_STDOUT_OPS{.write = write_stdout};
const fs::FileOps MINIOS_PROC_LINUX_STDERR_OPS{.write = write_stderr};

#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
sync::IrqSpinLock g_usage_lock;
PipePageUsage g_usage;
#endif

// 跨 iovec 累积到一页后统一提交。不能在 16 KiB 内核栈中放置整页数组。
class PipeWrite {
public:
    PipeWrite(fs::File& file, u8* data) : file_(file), data_(data) {}
    bool append(IoVec part) {
        const auto room = MINIOS_PROC_LINUX_IO_BYTES - static_cast<usize>(this->done_) - this->used_;
        auto left = part.length < room ? part.length : room;
        while (left) {
            const auto free = fs::MINIOS_FS_PIPE_ATOMIC_BYTES - this->used_;
            const auto bytes = left < free ? left : free;
            const auto copied = copy_from_user(this->data_ + this->used_, part.base, bytes);
            if (!copied) {
                this->error_ = MINIOS_PROC_LINUX_EFAULT_CODE;
                return false;
            }
            this->used_ += bytes;
            left -= bytes;
            part.base += bytes;
            if (this->used_ == fs::MINIOS_FS_PIPE_ATOMIC_BYTES) {
                const auto sent = this->flush();
                if (!sent) {
                    return false;
                }
            }
        }
        return true;
    }
    bool flush() {
        if (!this->used_) {
            return true;
        }
        const auto n = fs::write(&this->file_, this->data_, this->used_);
        if (n < 0) {
            if (n == -1) {
                detail::broken_pipe();
            }
            this->error_ = n == -1 ? MINIOS_PROC_LINUX_EPIPE_CODE : n;
            return false;
        }
        this->done_ += n;
        const auto full = static_cast<usize>(n) == this->used_;
        this->used_ = 0;
        return full;
    }
    i64 result() const { return this->done_ ? this->done_ : this->error_; }

private:
    fs::File& file_;
    usize used_ = 0;
    i64 done_ = 0;
    i64 error_ = 0;
    u8* data_;
};

i64 pipe_output(fs::File& file, vaddr_t source, usize count, bool vectored) {
    if (vectored && count > MINIOS_PROC_LINUX_IOV_LIMIT) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!count) {
        return 0;
    }
    auto* const buffer = detail::io_buffer();
    if (!buffer) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    PipeWrite batch(file, buffer);
    const auto parts = vectored ? count : 1;
    for (usize i = 0; i < parts; ++i) {
        IoVec part{source, count};
        if (vectored) {
            const auto loaded = copy_from_user(&part, source + i * sizeof(part), sizeof(part));
            if (!loaded) {
                const auto progress = batch.result();
                return progress ? progress : MINIOS_PROC_LINUX_EFAULT_CODE;
            }
        }
        const auto appended = batch.append(part);
        if (!appended) {
            return batch.result();
        }
    }
    batch.flush();
    return batch.result();
}

i64 output_buffer(fs::FileWriter& writer, vaddr_t address, usize bytes, bool write_returns_errno) {
    if (bytes > MINIOS_PROC_LINUX_IO_BYTES) {
        bytes = MINIOS_PROC_LINUX_IO_BYTES;
    }
    char buf[512];
    usize written = 0;
    while (written < bytes) {
        const auto count = bytes - written < sizeof(buf) ? bytes - written : sizeof(buf);
        const auto copied = copy_from_user(buf, address + written, count);
        if (!copied) {
            return written ? static_cast<i64>(written) : MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        const auto sent = writer.write(buf, count);
        if (sent < 0) {
            const auto error = sent == -1 && !write_returns_errno ? MINIOS_PROC_LINUX_EIO_CODE : sent;
            return written ? static_cast<i64>(written) : error;
        }
        written += static_cast<usize>(sent);
        if (static_cast<usize>(sent) < count) {
            break;
        }
    }
    return static_cast<i64>(written);
}

i64 output_vec(fs::FileWriter& writer, vaddr_t list, usize count, bool write_returns_errno) {
    if (count > MINIOS_PROC_LINUX_IOV_LIMIT) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    i64 total = 0;
    for (usize i = 0; i < count; ++i) {
        const auto remaining = MINIOS_PROC_LINUX_IO_BYTES - static_cast<usize>(total);
        if (!remaining) {
            break;
        }
        IoVec vec{};
        const auto copied = copy_from_user(&vec, list + i * sizeof(vec), sizeof(vec));
        if (!copied) {
            return total ? total : MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        const auto request = vec.length < remaining ? vec.length : remaining;
        const auto amount = output_buffer(writer, vec.base, request, write_returns_errno);
        if (amount < 0) {
            return total ? total : amount;
        }
        total += amount;
        if (static_cast<u64>(amount) < request) {
            break;
        }
    }
    return total;
}

i64 pipe_input(fs::File& file, vaddr_t dst, usize count) {
    if (!count) {
        return 0;
    }
    const auto size = count < fs::MINIOS_FS_PIPE_ATOMIC_BYTES ? count : fs::MINIOS_FS_PIPE_ATOMIC_BYTES;
    const auto prepared = syscall::prepare_user_write(dst, size);
    if (!prepared) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return fs::read_pipe(file, size, dst, syscall::copy_to_present_user);
}

}  // namespace

void release_pipe_page() {
    auto& page = sched::current()->pipe_page;
    if (!page) {
        return;
    }
    mm::buddy::free_pages(page);
    page = 0;
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    sync::IrqLockGuard guard(g_usage_lock);
    --g_usage.active;
#endif
}

#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
PipePageUsage take_pipe_usage() {
    sync::IrqLockGuard guard(g_usage_lock);
    const auto result = g_usage;
    if (!g_usage.active) {
        g_usage = {};
    }
    return result;
}
#endif

fs::FdTable* standard_files() {
    detail::init_file_locks();
    lib::ScopedOwner<fs::FdTable> files(new fs::FdTable());
    if (!files) {
        return nullptr;
    }
    const fs::FileOps* const ops[]{&MINIOS_PROC_LINUX_STDIN_OPS, &MINIOS_PROC_LINUX_STDOUT_OPS,
                                   &MINIOS_PROC_LINUX_STDERR_OPS};
    for (i32 fd = MINIOS_PROC_LINUX_STDIN_FD; fd <= MINIOS_PROC_LINUX_STDERR_FD; ++fd) {
        FileRef file(fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE, ops[fd], nullptr));
        if (!file) {
            return nullptr;
        }
        file->flags =
            fd == MINIOS_PROC_LINUX_STDIN_FD ? fs::MINIOS_FS_OPEN_RDONLY_MODE : fs::MINIOS_FS_OPEN_WRONLY_MODE;
        const auto slot = files->alloc_fd(file.get());
        if (slot < 0) {
            return nullptr;
        }
        (void)file.release();
    }
    return files.release();
}

namespace detail {
// 数据只写入本次请求的有效范围。页归当前线程独占，不随 fork 或 clone 复制。
static_assert(fs::MINIOS_FS_PIPE_ATOMIC_BYTES == mm::MINIOS_MM_PAGE_SIZE_BYTES);
u8* io_buffer() {
    auto& page = sched::current()->pipe_page;
    if (!page) {
        page = mm::buddy::alloc_kernel_pages(0, false);
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
        if (page) {
            sync::IrqLockGuard guard(g_usage_lock);
            ++g_usage.allocations;
            ++g_usage.active;
            if (g_usage.active > g_usage.peak) {
                g_usage.peak = g_usage.active;
            }
        }
#endif
    }
    return page ? arch::direct_ptr<u8>(page) : nullptr;
}

FileRef lookup(u64 number) {
    auto* const table = sched::current()->fd_table;
    if (!table || number > INT32_MAX) {
        return FileRef(nullptr);
    }
    return FileRef(table->acquire(static_cast<i32>(number)));
}

i64 create_pipe(fs::FdTable& table, vaddr_t dst, u64 flags) {
    constexpr u64 MINIOS_PROC_LINUX_NOTIFICATION_PIPE_FLAG = fs::MINIOS_FS_OPEN_EXCLUSIVE_MASK;
    constexpr u64 MINIOS_PROC_LINUX_PIPE_ALLOWED_FLAGS =
        MINIOS_PROC_LINUX_CLOEXEC_FLAG | fs::MINIOS_FS_PIPE_NONBLOCK_MASK | MINIOS_PROC_LINUX_NOTIFICATION_PIPE_FLAG;
    if (flags & ~MINIOS_PROC_LINUX_PIPE_ALLOWED_FLAGS) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto prepared = syscall::prepare_user_write(dst, 2 * sizeof(i32));
    if (!prepared) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    fs::File* reader = nullptr;
    fs::File* writer = nullptr;
    const auto created = fs::create_pipe(reader, writer, flags & fs::MINIOS_FS_PIPE_NONBLOCK_MASK,
                                         flags & MINIOS_PROC_LINUX_NOTIFICATION_PIPE_FLAG);
    if (!created) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto result = table.install_pair(*reader, *writer, flags & MINIOS_PROC_LINUX_CLOEXEC_FLAG, dst,
                                           syscall::copy_to_present_user);
    if (result < 0) {
        fs::file_put(reader);
        fs::file_put(writer);
    }
    return result;
}

i64 control_fd(fs::FdTable& table, i32 fd, u64 command, u64 value) {
    if (command == MINIOS_PROC_LINUX_GETFD_COMMAND) {
        const auto result = table.get_close_exec(fd);
        return result < 0 ? MINIOS_PROC_LINUX_EBADF_CODE : result;
    }
    if (command == MINIOS_PROC_LINUX_SETFD_COMMAND) {
        const auto result = table.set_close_exec(fd, value & 1);
        return result < 0 ? MINIOS_PROC_LINUX_EBADF_CODE : result;
    }
    FileRef file(table.acquire(fd));
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (command == MINIOS_PROC_LINUX_GETFL_COMMAND) {
        auto mask = MINIOS_PROC_LINUX_ACCESS_MASK | fs::MINIOS_FS_OPEN_APPEND_MASK | fs::MINIOS_FS_PIPE_NONBLOCK_MASK;
        if (file->inode && file->inode->type == fs::InodeType::MINIOS_FS_INODE_PIDFD_TYPE) {
            mask |= fs::MINIOS_FS_OPEN_EXCLUSIVE_MASK;
        }
        return file->flags & mask;
    }
    if (command == MINIOS_PROC_LINUX_SETFL_COMMAND) {
        constexpr u32 MINIOS_PROC_LINUX_SETFL_SUPPORTED_MASK =
            fs::MINIOS_FS_PIPE_NONBLOCK_MASK | fs::MINIOS_FS_OPEN_APPEND_MASK;
        file->flags = (file->flags & ~MINIOS_PROC_LINUX_SETFL_SUPPORTED_MASK) |
                      (static_cast<u32>(value) & MINIOS_PROC_LINUX_SETFL_SUPPORTED_MASK);
        return 0;
    }
    if (command >= detail::MINIOS_PROC_LINUX_LOCK_GET_COMMAND &&
        command <= detail::MINIOS_PROC_LINUX_LOCK_SET_WAIT_COMMAND) {
        if (!value) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        detail::FileLockData data{};
        if (!syscall::copy_from_user(&data, static_cast<vaddr_t>(value), sizeof(data))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        auto* const task = sched::current();
        if (!task->process) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        const auto result =
            detail::file_lock_control(file.get(), task->process, static_cast<i32>(task->visible_pid()), command, data);
        if (result < 0) {
            return result;
        }
        const auto stored = syscall::copy_to_user(static_cast<vaddr_t>(value), &data, sizeof(data));
        return stored ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    const auto marked = command == MINIOS_PROC_LINUX_DUPFD_CLOEXEC_COMMAND;
    if (!marked && command != MINIOS_PROC_LINUX_DUPFD_COMMAND) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (value >= table.limit()) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto slot = table.alloc_fd_from(file.get(), static_cast<i32>(value), marked);
    if (slot < 0) {
        return slot;
    }
    (void)file.release();
    return slot;
}

i64 output(i32 fd, vaddr_t source, usize count, bool vectored) {
    const auto file = lookup(static_cast<u64>(fd));
    if (!file || !(file->flags & MINIOS_PROC_LINUX_ACCESS_MASK)) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE) {
        return pipe_output(*file, source, count, vectored);
    }
    if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE) {
        return socket_write(*file, source, count, vectored);
    }
    fs::FileWriter writer(*file);
    const auto write_returns_errno = file->fops && file->fops->write_returns_errno;
    if (vectored) {
        return output_vec(writer, source, count, write_returns_errno);
    }
    return output_buffer(writer, source, count, write_returns_errno);
}

i64 file_read(fs::File* file, vaddr_t dst, usize count, fs::File* console) {
    if (!file || (file->flags & fs::MINIOS_FS_OPEN_WRONLY_MODE)) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_PROC_LINUX_EISDIR_CODE;
    }
    if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE) {
        return socket_read(*file, dst, count);
    }
    if (!console && file->inode->type == fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE) {
        return pipe_input(*file, dst, count);
    }
    if (!console && file->fops == &MINIOS_PROC_LINUX_STDIN_OPS) {
        return 0;  // 非交互实验没有输入终端，初始 stdin 始终为 EOF。
    }
    if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE) {
        if (!file->fops || !file->fops->read) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!count) {
            return 0;
        }
        char buf[512];
        const auto limit = count < sizeof(buf) ? count : sizeof(buf);
        const auto n = fs::read(file, buf, limit);
        if (n < 0) {
            return n == -1 ? MINIOS_PROC_LINUX_EIO_CODE : n;
        }
        if (!n) {
            return 0;
        }
        const auto stored = copy_to_user(dst, buf, static_cast<usize>(n));
        return stored ? n : MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (file->inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    char buf[512];
    const auto limit = count < MINIOS_PROC_LINUX_IO_BYTES ? count : MINIOS_PROC_LINUX_IO_BYTES;
    usize received = 0;
    sync::IrqLockGuard position(file->position_lock);
    while (received < limit) {
        const auto left = limit - received;
        const auto length = left < sizeof(buf) ? left : sizeof(buf);
        const auto saved = file->offset;
        const auto amount = fs::read(file, buf, length);
        if (amount < 0) {
            const auto error = amount == -1 ? MINIOS_PROC_LINUX_EIO_CODE : amount;
            return received ? static_cast<i64>(received) : error;
        }
        if (!amount) {
            break;
        }
        const auto bytes = static_cast<usize>(amount);
        if (console) {
            const auto sent = fs::write(console, buf, bytes);
            if (sent < 0) {
                file->offset = saved;
                return received ? static_cast<i64>(received) : MINIOS_PROC_LINUX_EIO_CODE;
            }
        } else {
            const auto stored = copy_to_user(dst + received, buf, bytes);
            if (!stored) {
                file->offset = saved;
                return received ? static_cast<i64>(received) : MINIOS_PROC_LINUX_EFAULT_CODE;
            }
        }
        received += bytes;
        if (bytes < length) {
            break;
        }
    }
    return static_cast<i64>(received);
}

i64 file_read_at(fs::File* file, vaddr_t dst, usize count, u64 offset) {
    if (!file || (file->flags & fs::MINIOS_FS_OPEN_WRONLY_MODE)) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_PROC_LINUX_EISDIR_CODE;
    }
    if (file->inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_PROC_LINUX_ESPIPE_CODE;
    }
    if (!count) {
        return 0;
    }
    char buf[512];
    const auto limit = count < MINIOS_PROC_LINUX_IO_BYTES ? count : MINIOS_PROC_LINUX_IO_BYTES;
    usize received = 0;
    sync::IrqLockGuard position(file->position_lock);
    const auto saved = file->offset;
    file->offset = offset;
    while (received < limit) {
        const auto left = limit - received;
        const auto length = left < sizeof(buf) ? left : sizeof(buf);
        const auto amount = fs::read(file, buf, length);
        if (amount < 0) {
            file->offset = saved;
            const auto error = amount == -1 ? MINIOS_PROC_LINUX_EIO_CODE : amount;
            return received ? static_cast<i64>(received) : error;
        }
        if (!amount) {
            break;
        }
        const auto bytes = static_cast<usize>(amount);
        if (!copy_to_user(dst + received, buf, bytes)) {
            file->offset = saved;
            return received ? static_cast<i64>(received) : MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        received += bytes;
        if (bytes < length) {
            break;
        }
    }
    file->offset = saved;
    return static_cast<i64>(received);
}

i64 file_write_at(fs::File* file, vaddr_t src, usize count, u64 offset) {
    if (!file || !(file->flags & (fs::MINIOS_FS_OPEN_WRONLY_MODE | fs::MINIOS_FS_OPEN_RDWR_MODE))) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_PROC_LINUX_EISDIR_CODE;
    }
    if (file->inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_PROC_LINUX_ESPIPE_CODE;
    }
    if (!count) {
        return 0;
    }
    char buf[512];
    const auto limit = count < MINIOS_PROC_LINUX_IO_BYTES ? count : MINIOS_PROC_LINUX_IO_BYTES;
    usize sent = 0;
    sync::IrqLockGuard position(file->position_lock);
    const auto saved = file->offset;
    file->offset = offset;
    while (sent < limit) {
        const auto left = limit - sent;
        const auto length = left < sizeof(buf) ? left : sizeof(buf);
        if (!copy_from_user(buf, src + sent, length)) {
            file->offset = saved;
            return sent ? static_cast<i64>(sent) : MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        const auto amount = fs::write(file, buf, length);
        if (amount < 0) {
            file->offset = saved;
            const auto error = amount == -1 ? MINIOS_PROC_LINUX_EIO_CODE : amount;
            return sent ? static_cast<i64>(sent) : error;
        }
        const auto bytes = static_cast<usize>(amount);
        sent += bytes;
        if (bytes < length) {
            break;
        }
    }
    file->offset = saved;
    return static_cast<i64>(sent);
}

}  // namespace detail
}  // namespace proc::linux_abi
