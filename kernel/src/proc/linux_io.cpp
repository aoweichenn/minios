#include <arch/address.hpp>
#include <fs/output.hpp>
#include <fs/pipe.hpp>
#include <lib/kprintf.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/vma.hpp>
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
using detail::MINIOS_PROC_LINUX_IOV_LIMIT;
using lib::IoBuffers;
using lib::IoVec;
constexpr usize MINIOS_PROC_LINUX_IOV_INLINE_COUNT = 8;
constexpr usize MINIOS_PROC_LINUX_IOV_ABI_BYTES = 16;
constexpr usize MINIOS_PROC_LINUX_IO_CHUNK_BYTES = 512;
constexpr u32 MINIOS_PROC_LINUX_RWF_HIPRI_FLAG = 0x01;
constexpr u32 MINIOS_PROC_LINUX_RWF_DSYNC_FLAG = 0x02;
constexpr u32 MINIOS_PROC_LINUX_RWF_SYNC_FLAG = 0x04;
constexpr u32 MINIOS_PROC_LINUX_RWF_NOWAIT_FLAG = 0x08;
constexpr u32 MINIOS_PROC_LINUX_RWF_APPEND_FLAG = 0x10;
constexpr u32 MINIOS_PROC_LINUX_RWF_NOAPPEND_FLAG = 0x20;
constexpr u32 MINIOS_PROC_LINUX_RWF_FLUSH_MASK = MINIOS_PROC_LINUX_RWF_DSYNC_FLAG | MINIOS_PROC_LINUX_RWF_SYNC_FLAG;
constexpr u32 MINIOS_PROC_LINUX_RWF_PLACEMENT_MASK =
    MINIOS_PROC_LINUX_RWF_APPEND_FLAG | MINIOS_PROC_LINUX_RWF_NOAPPEND_FLAG;
constexpr u32 MINIOS_PROC_LINUX_RWF_ALLOWED_MASK = MINIOS_PROC_LINUX_RWF_HIPRI_FLAG | MINIOS_PROC_LINUX_RWF_FLUSH_MASK |
                                                   MINIOS_PROC_LINUX_RWF_NOWAIT_FLAG |
                                                   MINIOS_PROC_LINUX_RWF_PLACEMENT_MASK;
constexpr i64 MINIOS_PROC_LINUX_RWF_UNSUPPORTED_ERROR = -95;
static_assert(sizeof(IoVec) == MINIOS_PROC_LINUX_IOV_ABI_BYTES);

void release_vectors(IoVec* vectors) {
    delete[] vectors;
}

// Snapshot the entire list before any transfer. The read destinations may
// themselves overlap the user iovec table.
class VectorList {
public:
    [[nodiscard]] i64 load(vaddr_t list, usize count) {
        if (count > MINIOS_PROC_LINUX_IOV_LIMIT) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        auto* data = this->local_;
        if (count > MINIOS_PROC_LINUX_IOV_INLINE_COUNT) {
            this->storage_.reset(new IoVec[count]);
            data = this->storage_.get();
            if (!data) {
                return MINIOS_PROC_LINUX_ENOMEM_CODE;
            }
        }
        if (!copy_from_user(data, list, count * sizeof(IoVec))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        usize total = 0;
        for (usize i = 0; i < count; ++i) {
            auto& vec = data[i];
            if (vec.length > static_cast<usize>(INT64_MAX)) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            if (!vec.length) {
                continue;
            }
            const auto end = mm::MINIOS_MM_USER_SPACE_END;
            if (vec.base >= end || vec.length > end - vec.base) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
            const auto left = MINIOS_PROC_LINUX_IO_BYTES - total;
            if (vec.length > left) {
                vec.length = left;
            }
            total += vec.length;
        }
        this->buffers_ = {data, count, total};
        return 0;
    }
    [[nodiscard]] const IoBuffers& buffers() const { return this->buffers_; }

private:
    IoVec local_[MINIOS_PROC_LINUX_IOV_INLINE_COUNT];
    lib::ScopedOwner<IoVec, release_vectors> storage_{nullptr};
    IoBuffers buffers_{};
};

// Regular file position lock held until destruction. An explicit offset
// is local to this operation, including on a short transfer or error.
class FilePosition {
public:
    FilePosition(fs::File& file, const u64* offset) : file_(file), restore_(offset != nullptr) {
        if (offset) {
            this->saved_ = file.offset;
            file.offset = *offset;
        }
    }
    FilePosition(const FilePosition&) = delete;
    FilePosition& operator=(const FilePosition&) = delete;
    ~FilePosition() {
        if (this->restore_) {
            this->file_.offset = this->saved_;
        }
    }

private:
    fs::File& file_;
    bool restore_;
    u64 saved_ = 0;
};

template<typename Transfer>
i64 transfer_segments(const IoBuffers& buffers, Transfer transfer) {
    i64 total = 0;
    for (usize i = 0; i < buffers.count; ++i) {
        const auto& part = buffers.data[i];
        if (!part.length) {
            continue;
        }
        const auto amount = transfer(part);
        if (amount < 0) {
            return total ? total : amount;
        }
        total += amount;
        if (static_cast<usize>(amount) < part.length) {
            break;
        }
    }
    return total;
}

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
    PipeWrite(fs::File& file, u8* data, bool nowait) : file_(file), data_(data), nowait_(nowait) {}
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
        const auto n = this->nowait_ ? fs::write_pipe_nowait(this->file_, this->data_, this->used_)
                                     : fs::write(&this->file_, this->data_, this->used_);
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
    bool nowait_;
};

i64 pipe_output(fs::File& file, const IoBuffers& buffers, bool nowait) {
    if (!buffers.bytes) {
        return 0;
    }
    auto* const buffer = detail::io_buffer();
    if (!buffer) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    PipeWrite batch(file, buffer, nowait);
    for (usize i = 0; i < buffers.count; ++i) {
        const auto appended = batch.append(buffers.data[i]);
        if (!appended) {
            return batch.result();
        }
    }
    (void)batch.flush();
    return batch.result();
}

i64 output_buffer(fs::FileWriter& writer, vaddr_t address, usize bytes, bool write_returns_errno) {
    if (bytes > MINIOS_PROC_LINUX_IO_BYTES) {
        bytes = MINIOS_PROC_LINUX_IO_BYTES;
    }
    u8 buf[MINIOS_PROC_LINUX_IO_CHUNK_BYTES];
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

fs::WritePlacement write_placement(u32 flags) {
    using enum fs::WritePlacement;
    if (flags & MINIOS_PROC_LINUX_RWF_APPEND_FLAG) {
        return MINIOS_FS_WRITE_PLACEMENT_APPEND;
    }
    if (flags & MINIOS_PROC_LINUX_RWF_NOAPPEND_FLAG) {
        return MINIOS_FS_WRITE_PLACEMENT_OFFSET;
    }
    return MINIOS_FS_WRITE_PLACEMENT_DEFAULT;
}

i64 write_buffers(fs::File& file, const IoBuffers& buffers, const u64* offset, u32 flags = 0) {
    const auto nowait = (flags & MINIOS_PROC_LINUX_RWF_NOWAIT_FLAG) != 0;
    if (file.inode->type == fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE) {
        return pipe_output(file, buffers, nowait);
    }
    if (file.inode->type == fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE) {
        return detail::socket_write(file, buffers, nowait);
    }
    fs::FileWriter writer(file, write_placement(flags));
    FilePosition position(file, offset);
    const auto returns_errno = file.fops && file.fops->write_returns_errno;
    const auto prefix = file.fops ? file.fops->write_prefix_bytes : 0;
    return transfer_segments(buffers, [&](const IoVec& vec) {
        if (prefix && vec.length > prefix) {
            const auto amount = output_buffer(writer, vec.base, prefix, returns_errno);
            if (file.fops->write_reports_prefix) {
                return amount;
            }
            const auto bytes = vec.length < MINIOS_PROC_LINUX_IO_BYTES ? vec.length : MINIOS_PROC_LINUX_IO_BYTES;
            return amount == static_cast<i64>(prefix) ? static_cast<i64>(bytes) : amount;
        }
        return output_buffer(writer, vec.base, vec.length, returns_errno);
    });
}

i64 pipe_input(fs::File& file, const IoBuffers& buffers, bool nowait) {
    if (!buffers.bytes) {
        return 0;
    }
    const auto size = buffers.bytes < fs::MINIOS_FS_PIPE_ATOMIC_BYTES ? buffers.bytes : fs::MINIOS_FS_PIPE_ATOMIC_BYTES;
    if (!detail::prepare_input(buffers, size)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return fs::read_pipe(file, size, 0, {syscall::copy_to_present_user, buffers}, nowait);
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
        sync::IrqLockGuard guard(file->position_lock);
        auto mask = MINIOS_PROC_LINUX_ACCESS_MASK | fs::MINIOS_FS_OPEN_APPEND_MASK | fs::MINIOS_FS_PIPE_NONBLOCK_MASK;
        if (file->inode && file->inode->type == fs::InodeType::MINIOS_FS_INODE_PIDFD_TYPE) {
            mask |= fs::MINIOS_FS_OPEN_EXCLUSIVE_MASK;
        }
        return file->flags & mask;
    }
    if (command == MINIOS_PROC_LINUX_SETFL_COMMAND) {
        sync::IrqLockGuard guard(file->position_lock);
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

bool prepare_input(const IoBuffers& buffers, usize bytes) {
    for (usize i = 0; i < buffers.count && bytes; ++i) {
        const auto& part = buffers.data[i];
        const auto size = part.length < bytes ? part.length : bytes;
        if (!syscall::prepare_user_write(part.base, size)) {
            return false;
        }
        bytes -= size;
    }
    return !bytes;
}

i64 output(i32 fd, vaddr_t source, usize count) {
    const auto file = lookup(static_cast<u64>(fd));
    if (!file || !(file->flags & MINIOS_PROC_LINUX_ACCESS_MASK)) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    const IoVec part{source, count};
    return write_buffers(*file, {&part, 1, count}, nullptr);
}

namespace {
i64 read_segment(fs::File* file, vaddr_t dst, usize count, fs::File* console) {
    u8 buf[MINIOS_PROC_LINUX_IO_CHUNK_BYTES];
    const auto limit = count < MINIOS_PROC_LINUX_IO_BYTES ? count : MINIOS_PROC_LINUX_IO_BYTES;
    usize received = 0;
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

i64 read_buffers(fs::File& file, const IoBuffers& buffers, const u64* offset, fs::File* console = nullptr,
                 bool nowait = false) {
    if (file.inode->type == fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE) {
        return socket_read(file, buffers, nowait);
    }
    if (!console && file.inode->type == fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE) {
        return pipe_input(file, buffers, nowait);
    }
    if (!console && file.fops == &MINIOS_PROC_LINUX_STDIN_OPS) {
        return 0;
    }
    if (file.inode->type == fs::InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE) {
        if (!file.fops || !file.fops->read) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!buffers.bytes) {
            return 0;
        }
        u8 buf[MINIOS_PROC_LINUX_IO_CHUNK_BYTES];
        const auto limit = buffers.bytes < sizeof(buf) ? buffers.bytes : sizeof(buf);
        const auto n = fs::read(&file, buf, limit);
        if (n <= 0) {
            return n == -1 ? MINIOS_PROC_LINUX_EIO_CODE : n;
        }
        const lib::ReceiveCopy publish(copy_to_user, buffers);
        return publish(0, buf, static_cast<usize>(n)) ? n : MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (file.inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    sync::IrqLockGuard guard(file.position_lock);
    FilePosition position(file, offset);
    return transfer_segments(buffers,
                             [&](const IoVec& part) { return read_segment(&file, part.base, part.length, console); });
}

i64 check_access(const fs::File* file, bool write, const u64* offset) {
    if (offset && *offset > static_cast<u64>(INT64_MAX)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    const auto access = file->flags & MINIOS_PROC_LINUX_ACCESS_MASK;
    if (write ? !access : (access & fs::MINIOS_FS_OPEN_WRONLY_MODE)) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_PROC_LINUX_EISDIR_CODE;
    }
    if (offset && file->inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_PROC_LINUX_ESPIPE_CODE;
    }
    return 0;
}
}  // namespace

i64 file_read(fs::File* file, vaddr_t dst, usize count, fs::File* console) {
    const auto error = check_access(file, false, nullptr);
    const IoVec part{dst, count};
    return error ? error : read_buffers(*file, {&part, 1, count}, nullptr, console);
}

i64 file_read_at(fs::File* file, vaddr_t dst, usize count, u64 offset) {
    const auto error = check_access(file, false, &offset);
    const IoVec part{dst, count};
    return error ? error : read_buffers(*file, {&part, 1, count}, &offset);
}

i64 file_write_at(fs::File* file, vaddr_t src, usize count, u64 offset) {
    const auto error = check_access(file, true, &offset);
    const IoVec part{src, count};
    return error ? error : write_buffers(*file, {&part, 1, count}, &offset);
}

i64 vector_io(fs::File* file, vaddr_t list, usize count, bool write, const u64* offset, u32 flags) {
    const auto error = check_access(file, write, offset);
    if (error || !count) {
        return error;
    }
    VectorList vectors;
    const auto loaded = vectors.load(list, count);
    if (loaded || !vectors.buffers().bytes) {
        return loaded;
    }
    if (flags & ~MINIOS_PROC_LINUX_RWF_ALLOWED_MASK) {
        return MINIOS_PROC_LINUX_RWF_UNSUPPORTED_ERROR;
    }
    if ((flags & MINIOS_PROC_LINUX_RWF_PLACEMENT_MASK) == MINIOS_PROC_LINUX_RWF_PLACEMENT_MASK) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto nowait = (flags & MINIOS_PROC_LINUX_RWF_NOWAIT_FLAG) != 0;
    const auto type = file->inode->type;
    const auto stream =
        type == fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE || type == fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE;
    if (nowait && !stream) {
        return MINIOS_PROC_LINUX_RWF_UNSUPPORTED_ERROR;
    }
    if (!write) {
        return read_buffers(*file, vectors.buffers(), offset, nullptr, nowait);
    }
    const auto written = write_buffers(*file, vectors.buffers(), offset, flags);
    // Writeback may block. Both the offset and inode mutation locks have
    // been released, and the caller still pins the original open file.
    const auto flush =
        type == fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE && (flags & MINIOS_PROC_LINUX_RWF_FLUSH_MASK);
    if (written > 0 && flush) {
        if (!fs::fsync(file)) {
            return MINIOS_PROC_LINUX_EIO_CODE;
        }
    }
    return written;
}

}  // namespace detail
}  // namespace proc::linux_abi
