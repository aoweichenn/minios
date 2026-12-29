#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/ecall.hpp>
#include <fs/output.hpp>
#include <fs/pipe.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/sv39.hpp>
#include <proc/detail/calls.hpp>
#include <proc/detail/linux_threads.hpp>
#include <proc/detail/user_path.hpp>
#include <proc/elf.hpp>
#include <proc/linux_abi.hpp>
#include <proc/syscall.hpp>
#include <sched/sched.hpp>

namespace proc::linux_abi {
namespace {
using syscall::copy_from_user;
using syscall::copy_to_user;

// RV64 系统调用号来自 Linux 6.12 的 asm-generic/unistd.h，独立于课程私有编号。
constexpr u64 MINIOS_PROC_LINUX_DUP_NUMBER = 23;
constexpr u64 MINIOS_PROC_LINUX_DUP3_NUMBER = 24;
constexpr u64 MINIOS_PROC_LINUX_PIPE2_NUMBER = 59;
constexpr u64 MINIOS_PROC_LINUX_CLOEXEC_FLAG = 0x80000;
constexpr u64 MINIOS_PROC_LINUX_DUPFD_COMMAND = 0;
constexpr u64 MINIOS_PROC_LINUX_GETFD_COMMAND = 1;
constexpr u64 MINIOS_PROC_LINUX_SETFD_COMMAND = 2;
constexpr u64 MINIOS_PROC_LINUX_GETFL_COMMAND = 3;
constexpr u64 MINIOS_PROC_LINUX_DUPFD_CLOEXEC_COMMAND = 1030;
constexpr i64 MINIOS_PROC_LINUX_EPIPE_CODE = -32;
constexpr i64 MINIOS_PROC_LINUX_ESPIPE_CODE = -29;
constexpr u64 MINIOS_PROC_LINUX_FCNTL_NUMBER = 25;
constexpr u64 MINIOS_PROC_LINUX_IOCTL_NUMBER = 29;
constexpr u64 MINIOS_PROC_LINUX_OPENAT_NUMBER = 56;
constexpr u64 MINIOS_PROC_LINUX_CLOSE_NUMBER = 57;
constexpr u64 MINIOS_PROC_LINUX_GETDENTS64_NUMBER = 61;
constexpr u64 MINIOS_PROC_LINUX_READ_NUMBER = 63;
constexpr u64 MINIOS_PROC_LINUX_WRITE_NUMBER = 64;
constexpr u64 MINIOS_PROC_LINUX_WRITEV_NUMBER = 66;
constexpr u64 MINIOS_PROC_LINUX_SENDFILE_NUMBER = 71;
constexpr u64 MINIOS_PROC_LINUX_NEWFSTATAT_NUMBER = 79;
constexpr u64 MINIOS_PROC_LINUX_FSTAT_NUMBER = 80;
constexpr u64 MINIOS_PROC_LINUX_EXIT_NUMBER = 93;
constexpr u64 MINIOS_PROC_LINUX_EXIT_GROUP_NUMBER = 94;
constexpr u64 MINIOS_PROC_LINUX_SET_TID_ADDRESS_NUMBER = 96;
constexpr u64 MINIOS_PROC_LINUX_FUTEX_NUMBER = 98;
constexpr u64 MINIOS_PROC_LINUX_YIELD_NUMBER = 124;
constexpr u64 MINIOS_PROC_LINUX_SIGMASK_NUMBER = 135;
constexpr u64 MINIOS_PROC_LINUX_GETTID_NUMBER = 178;
constexpr u64 MINIOS_PROC_LINUX_EXECVE_NUMBER = 221;
constexpr u64 MINIOS_PROC_LINUX_WAIT4_NUMBER = 260;
constexpr u64 MINIOS_PROC_LINUX_FORK_FLAGS = 17;
constexpr u64 MINIOS_PROC_LINUX_WAIT_NOHANG = 1;
constexpr u64 MINIOS_PROC_LINUX_WAIT_UNTRACED = 2;
constexpr i64 MINIOS_PROC_LINUX_ECHILD_CODE = -10;
constexpr i64 MINIOS_PROC_LINUX_EAGAIN_CODE = -11;
constexpr u64 MINIOS_PROC_LINUX_CLONE_NUMBER = 220;
constexpr u64 MINIOS_PROC_LINUX_MPROTECT_NUMBER = 226;
constexpr u64 MINIOS_PROC_LINUX_STACK_FLAG = 0x20000;
constexpr u64 MINIOS_PROC_LINUX_GETPID_NUMBER = 172;
constexpr u64 MINIOS_PROC_LINUX_GETPPID_NUMBER = 173;
constexpr u64 MINIOS_PROC_LINUX_GETUID_NUMBER = 174;
constexpr u64 MINIOS_PROC_LINUX_GETEUID_NUMBER = 175;
constexpr u64 MINIOS_PROC_LINUX_GETGID_NUMBER = 176;
constexpr u64 MINIOS_PROC_LINUX_GETEGID_NUMBER = 177;
constexpr u64 MINIOS_PROC_LINUX_BRK_NUMBER = 214;
constexpr u64 MINIOS_PROC_LINUX_MUNMAP_NUMBER = 215;
constexpr u64 MINIOS_PROC_LINUX_MMAP_NUMBER = 222;
constexpr u64 MINIOS_PROC_LINUX_PRLIMIT64_NUMBER = 261;

constexpr i64 MINIOS_PROC_LINUX_ESRCH_CODE = -3;
constexpr i64 MINIOS_PROC_LINUX_EIO_CODE = -5;
constexpr i64 MINIOS_PROC_LINUX_EMFILE_CODE = -24;
constexpr i64 MINIOS_PROC_LINUX_ENOTTY_CODE = -25;
constexpr i64 MINIOS_PROC_LINUX_EFAULT_CODE = -14;
constexpr i64 MINIOS_PROC_LINUX_EBADF_CODE = -9;
constexpr i64 MINIOS_PROC_LINUX_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_LINUX_ENOSYS_CODE = -38;
constexpr i64 MINIOS_PROC_LINUX_ENOMEM_CODE = -12;
constexpr i64 MINIOS_PROC_LINUX_ENOENT_CODE = -2;
constexpr u64 MINIOS_PROC_LINUX_PRIVATE_ANON_FLAGS = 0x22;
constexpr u64 MINIOS_PROC_LINUX_READ_WRITE_MASK = 3;
constexpr i32 MINIOS_PROC_LINUX_STDERR_FD = 2;
// RV64 的 MAX_RW_COUNT 为有符号 32 位最大值向下对齐到页边界。
constexpr usize MINIOS_PROC_LINUX_IO_BYTES = INT32_MAX & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1);
constexpr usize MINIOS_PROC_LINUX_IOV_LIMIT = 1024;
constexpr i64 MINIOS_PROC_LINUX_EISDIR_CODE = -21;
constexpr u64 MINIOS_PROC_LINUX_LSEEK_NUMBER = 62;

constexpr u64 MINIOS_PROC_LINUX_NOFILE_RESOURCE = 7;
constexpr i32 MINIOS_PROC_LINUX_STDIN_FD = 0;
constexpr u64 MINIOS_PROC_LINUX_ACCESS_MASK = 3;
constexpr u64 MINIOS_PROC_LINUX_OPEN_MASK = MINIOS_PROC_LINUX_ACCESS_MASK | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                            fs::MINIOS_FS_OPEN_EXCLUSIVE_MASK | fs::MINIOS_FS_OPEN_APPEND_MASK |
                                            fs::MINIOS_FS_OPEN_TRUNCATE_MASK | fs::MINIOS_FS_OPEN_DIRECTORY_MASK;
constexpr u64 MINIOS_PROC_LINUX_EXIT_MASK = 0xff;
constexpr u32 MINIOS_PROC_LINUX_PIPE_MODE = 0010600;
constexpr u32 MINIOS_PROC_LINUX_CHARACTER_MODE = 0020600;
constexpr u32 MINIOS_PROC_LINUX_DIRECTORY_MODE = 0040755;
constexpr u32 MINIOS_PROC_LINUX_REGULAR_MODE = 0100644;
constexpr u64 MINIOS_PROC_LINUX_STAT_BLOCK_BYTES = 512;
struct Limit {
    u64 soft;
    u64 hard;
};
static_assert(sizeof(Limit) == 2 * sizeof(u64));
struct IoVec {
    u64 base;
    u64 length;
};

// RV64 asm-generic/stat.h 的 128 字节布局。课程文件系统未提供的时间戳保持零。
struct Stat {
    u64 device;
    u64 ino;
    u32 mode;
    u32 links;
    u32 uid;
    u32 gid;
    u64 rdev;
    u64 padding;
    i64 size;
    i32 block_size;
    i32 reserved;
    i64 blocks;
    u64 times[6];
    u64 unused;
};
static_assert(sizeof(Stat) == 128 && offsetof(Stat, size) == 48);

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

using FileRef = lib::ScopedOwner<fs::File, fs::file_put>;
FileRef lookup(u64 number) {
    auto* const table = sched::current()->fd_table;
    if (!table || number > INT32_MAX) {
        return FileRef(nullptr);
    }
    return FileRef(table->acquire(static_cast<i32>(number)));
}

i64 create_pipe(fs::FdTable& table, vaddr_t dst, u64 flags) {
    if (flags & ~(MINIOS_PROC_LINUX_CLOEXEC_FLAG | fs::MINIOS_FS_PIPE_NONBLOCK_MASK)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto prepared = syscall::prepare_user_write(dst, 2 * sizeof(i32));
    if (!prepared) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    fs::File* reader = nullptr;
    fs::File* writer = nullptr;
    const auto created = fs::create_pipe(reader, writer, flags & fs::MINIOS_FS_PIPE_NONBLOCK_MASK);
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
        return file->flags &
               (MINIOS_PROC_LINUX_ACCESS_MASK | fs::MINIOS_FS_OPEN_APPEND_MASK | fs::MINIOS_FS_PIPE_NONBLOCK_MASK);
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
        return MINIOS_PROC_LINUX_EMFILE_CODE;
    }
    (void)file.release();
    return slot;
}

// 数据只写入本次请求的有效范围。页归当前线程独占，不随 fork 或 clone 复制。
static_assert(fs::MINIOS_FS_PIPE_ATOMIC_BYTES == mm::MINIOS_MM_PAGE_SIZE_BYTES);
u8* pipe_buffer() {
    auto& page = sched::current()->pipe_page;
    if (!page) {
        page = mm::buddy::alloc_kernel_pages(0, false);
    }
    return page ? arch::direct_ptr<u8>(page) : nullptr;
}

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
    auto* const buffer = pipe_buffer();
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

i64 output_buffer(fs::FileWriter& writer, vaddr_t address, usize bytes) {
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
            const auto error = sent == -1 ? MINIOS_PROC_LINUX_EIO_CODE : sent;
            return written ? static_cast<i64>(written) : error;
        }
        written += static_cast<usize>(sent);
        if (static_cast<usize>(sent) < count) {
            break;
        }
    }
    return static_cast<i64>(written);
}

i64 output_vec(fs::FileWriter& writer, vaddr_t list, usize count) {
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
        const auto amount = output_buffer(writer, vec.base, request);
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

i64 output(i32 fd, vaddr_t source, usize count, bool vectored) {
    const auto file = lookup(static_cast<u64>(fd));
    if (!file || !(file->flags & MINIOS_PROC_LINUX_ACCESS_MASK)) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE) {
        return pipe_output(*file, source, count, vectored);
    }
    fs::FileWriter writer(*file);
    if (vectored) {
        return output_vec(writer, source, count);
    }
    return output_buffer(writer, source, count);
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

i64 file_read(fs::File* file, vaddr_t dst, usize count, fs::File* console) {
    if (!file || (file->flags & fs::MINIOS_FS_OPEN_WRONLY_MODE)) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_PROC_LINUX_EISDIR_CODE;
    }
    if (!console && file->inode->type == fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE) {
        return pipe_input(*file, dst, count);
    }
    if (!console && file->fops == &MINIOS_PROC_LINUX_STDIN_OPS) {
        return 0;  // 非交互实验没有输入终端，初始 stdin 始终为 EOF。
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

u32 inode_mode(fs::InodeType type) {
    switch (type) {
        case fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE: {
            return MINIOS_PROC_LINUX_PIPE_MODE;
        }
        case fs::InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE: {
            return MINIOS_PROC_LINUX_CHARACTER_MODE;
        }
        case fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE: {
            return MINIOS_PROC_LINUX_DIRECTORY_MODE;
        }
        default: {
            return MINIOS_PROC_LINUX_REGULAR_MODE;
        }
    }
}

i64 describe(fs::Inode* inode, vaddr_t dst) {
    if (!inode) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    Stat data{};
    data.device = 1;
    data.ino = inode->ino;
    data.links = inode->nlink;
    data.mode = inode_mode(inode->type);
    data.size = static_cast<i64>(fs::file_size(*inode));
    data.block_size = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    data.blocks =
        data.size / MINIOS_PROC_LINUX_STAT_BLOCK_BYTES + (data.size % MINIOS_PROC_LINUX_STAT_BLOCK_BYTES != 0);
    return copy_to_user(dst, &data, sizeof(data)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
}

i64 by_path(fs::FdTable& table, vaddr_t source, u64 flags, vaddr_t stat_address, bool stat) {
    syscall::detail::UserPath path;
    if (!path.data()) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto loaded = path.load(source);
    if (!loaded) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (path.data()[0] != '/') {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    const auto mode = flags & MINIOS_PROC_LINUX_ACCESS_MASK;
    if (mode == MINIOS_PROC_LINUX_ACCESS_MASK) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!stat) {
        const auto requested = static_cast<u32>(flags & MINIOS_PROC_LINUX_OPEN_MASK);
        return table.open_fd(path.data(), requested, 0, fs::OpenPolicy::MINIOS_FS_OPEN_LINUX_POLICY,
                             flags & MINIOS_PROC_LINUX_CLOEXEC_FLAG);
    }
    fs::FileError error{};
    lib::ScopedOwner<fs::File, fs::close> file(fs::open_checked(path.data(), fs::MINIOS_FS_OPEN_RDONLY_MODE, error));
    if (!file) {
        return static_cast<i64>(error);
    }
    return describe(file->inode, stat_address);
}

i64 read_directory(fs::File* file, vaddr_t dst, usize capacity) {
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    sync::IrqLockGuard position(file->position_lock);
    const auto snapshot = fs::snapshot_directory(*file);
    if (snapshot != fs::FileError::MINIOS_FS_ERROR_NONE_CODE) {
        return static_cast<i64>(snapshot);
    }
    usize used = 0;
    i64 error = 0;
    // linux_dirent64 的名称从第 19 字节开始，记录长度按 8 字节对齐。
    while (file->offset < file->directory.count) {
        const auto& entry = file->directory.entries[file->offset];
        const auto next = file->offset + 1;
        const auto name_bytes = strlen(entry.name) + 1;
        const auto size = static_cast<u16>((19 + name_bytes + 7) & ~7ULL);
        if (size > capacity - used) {
            error = MINIOS_PROC_LINUX_EINVAL_CODE;
            break;
        }
        u8 record[280]{};
        memcpy(record, &entry.ino, 8);
        memcpy(record + 8, &next, 8);
        memcpy(record + 16, &size, 2);
        record[18] = entry.type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE ? 4 : 8;
        memcpy(record + 19, entry.name, name_bytes);
        const auto stored = copy_to_user(dst + used, record, size);
        if (!stored) {
            error = MINIOS_PROC_LINUX_EFAULT_CODE;
            break;
        }
        file->offset = next;
        used += size;
    }
    return used ? static_cast<i64>(used) : error;
}

i64 wait_process(i32 pid, vaddr_t dst, u64 options, vaddr_t usage) {
    if (usage || (options & ~(MINIOS_PROC_LINUX_WAIT_NOHANG | MINIOS_PROC_LINUX_WAIT_UNTRACED))) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!pid || pid < -1) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (dst) {
        const auto ready = syscall::prepare_user_write(dst, sizeof(i32));
        if (!ready) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    i32 status = 0;
    const auto result =
        sched::wait_child(pid == -1 ? 0 : static_cast<u32>(pid), options & MINIOS_PROC_LINUX_WAIT_NOHANG, status);
    if (result <= 0) {
        return result == -1 ? MINIOS_PROC_LINUX_ECHILD_CODE : result;
    }
    if (dst) {
        const auto encoded =
            status < 0 ? (-static_cast<i64>(status) & 127) : (status & MINIOS_PROC_LINUX_EXIT_MASK) << 8;
        const auto value = static_cast<i32>(encoded);
        const auto stored = copy_to_user(dst, &value, sizeof(value));
        if (!stored) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    return result;
}

// 本课只允许操作当前进程的 NOFILE 软上限，硬上限由内核固定。
// 新旧指针可以相同。先复制并校验请求，再复制旧值，最后提交，失败时保留原上限。
i64 update_limit(sched::Task& task, u64 pid, u64 resource, vaddr_t input, vaddr_t output) {
    if (pid != 0 && pid != task.visible_pid()) {
        return MINIOS_PROC_LINUX_ESRCH_CODE;
    }
    if (resource != MINIOS_PROC_LINUX_NOFILE_RESOURCE) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const Limit old{task.fd_table->limit(), fs::FdTable::MINIOS_FS_FD_HARD_LIMIT};
    Limit requested{};
    if (input) {
        const auto loaded = copy_from_user(&requested, input, sizeof(requested));
        if (!loaded) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (requested.hard != old.hard || requested.soft > requested.hard) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    if (output) {
        const auto stored = copy_to_user(output, &old, sizeof(old));
        if (!stored) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    if (input) {
        const auto updated = task.fd_table->set_limit(requested.soft);
        if (!updated) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    return 0;
}
}  // namespace

fs::FdTable* standard_files() {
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

i64 dispatch(arch::trap::TrapFrame& frame) {
    auto* const task = sched::current();
    const auto nr = frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER];
    const auto a = frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT];
    const auto b = frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT];
    const auto c = frame.regs[arch::MINIOS_ARCH_ECALL_THIRD_ARGUMENT];
    const auto d = frame.regs[arch::MINIOS_ARCH_ECALL_FOURTH_ARGUMENT];
    const auto fd = static_cast<i32>(a);
    switch (nr) {
        case MINIOS_PROC_LINUX_PIPE2_NUMBER: {
            return create_pipe(*task->fd_table, a, b);
        }
        case MINIOS_PROC_LINUX_DUP_NUMBER: {
            return control_fd(*task->fd_table, fd, MINIOS_PROC_LINUX_DUPFD_COMMAND, 0);
        }
        case MINIOS_PROC_LINUX_DUP3_NUMBER: {
            if (fd == static_cast<i32>(b) || (c & ~MINIOS_PROC_LINUX_CLOEXEC_FLAG)) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            const auto dest = task->fd_table->dup2(fd, static_cast<i32>(b), c & MINIOS_PROC_LINUX_CLOEXEC_FLAG);
            return dest < 0 ? MINIOS_PROC_LINUX_EBADF_CODE : dest;
        }
        case MINIOS_PROC_LINUX_FCNTL_NUMBER: {
            return control_fd(*task->fd_table, fd, b, c);
        }
        case MINIOS_PROC_LINUX_IOCTL_NUMBER: {
            return MINIOS_PROC_LINUX_ENOTTY_CODE;
        }
        case MINIOS_PROC_LINUX_OPENAT_NUMBER: {
            return by_path(*task->fd_table, b, c, 0, false);
        }
        case MINIOS_PROC_LINUX_CLOSE_NUMBER: {
            if (!task->fd_table) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            const auto closed = task->fd_table->close(fd);
            return closed ? 0 : MINIOS_PROC_LINUX_EBADF_CODE;
        }
        case MINIOS_PROC_LINUX_LSEEK_NUMBER: {
            const auto file = lookup(a);
            if (!file) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE) {
                return MINIOS_PROC_LINUX_ESPIPE_CODE;
            }
            const auto offset = fs::seek(file.get(), static_cast<i64>(b), static_cast<i32>(c));
            return offset < 0 ? MINIOS_PROC_LINUX_EINVAL_CODE : offset;
        }
        case MINIOS_PROC_LINUX_GETDENTS64_NUMBER: {
            return read_directory(lookup(a).get(), b, c);
        }
        case MINIOS_PROC_LINUX_READ_NUMBER: {
            return file_read(lookup(a).get(), b, c, nullptr);
        }
        case MINIOS_PROC_LINUX_WRITE_NUMBER: {
            return output(fd, b, c, false);
        }
        case MINIOS_PROC_LINUX_WRITEV_NUMBER: {
            return output(fd, b, c, true);
        }
        case MINIOS_PROC_LINUX_SENDFILE_NUMBER: {
            const auto sink = lookup(a);
            if (!sink) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            // 普通文件锁内不能等待管道。其他目的地让调用者退回 read/write。
            if (c || sink->inode->type != fs::InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            return file_read(lookup(b).get(), 0, d, sink.get());
        }
        case MINIOS_PROC_LINUX_NEWFSTATAT_NUMBER: {
            return by_path(*task->fd_table, b, 0, c, true);
        }
        case MINIOS_PROC_LINUX_FSTAT_NUMBER: {
            const auto file = lookup(a);
            return describe(file ? file->inode : nullptr, b);
        }
        case MINIOS_PROC_LINUX_EXIT_NUMBER: {
            sched::exit_current(static_cast<i32>(a & MINIOS_PROC_LINUX_EXIT_MASK));
        }
        case MINIOS_PROC_LINUX_EXIT_GROUP_NUMBER: {
            const auto status = static_cast<i32>(a & MINIOS_PROC_LINUX_EXIT_MASK);
            sched::terminate_group(status);
            sched::exit_current(status);
        }
        case MINIOS_PROC_LINUX_FUTEX_NUMBER: {
            return detail::futex(a, b, static_cast<u32>(c), d);
        }
        case MINIOS_PROC_LINUX_CLONE_NUMBER: {
            if (a == MINIOS_PROC_LINUX_FORK_FLAGS && !b) {
                if (task->leader || task->workers.load()) {
                    return MINIOS_PROC_LINUX_EAGAIN_CODE;
                }
                const auto* const child = sched::fork_current_task(&frame);
                if (!child) {
                    return MINIOS_PROC_LINUX_EAGAIN_CODE;
                }
                return child->visible_pid();
            }
            return detail::clone_thread(frame);
        }
        case MINIOS_PROC_LINUX_EXECVE_NUMBER: {
            return syscall::detail::exec_linux(*task, frame, a, b, c);
        }
        case MINIOS_PROC_LINUX_WAIT4_NUMBER: {
            return wait_process(static_cast<i32>(a), b, c, d);
        }
        case MINIOS_PROC_LINUX_SIGMASK_NUMBER: {
            return detail::signal_mask(a, b, c, d);
        }
        case MINIOS_PROC_LINUX_YIELD_NUMBER: {
            sched::yield();
            return 0;
        }
        case MINIOS_PROC_LINUX_GETTID_NUMBER: {
            return task->visible_pid();
        }
        case MINIOS_PROC_LINUX_SET_TID_ADDRESS_NUMBER: {
            task->clear_child_tid = a;
            return task->visible_pid();
        }
        case MINIOS_PROC_LINUX_GETPID_NUMBER: {
            return task->group_leader().visible_pid();
        }
        case MINIOS_PROC_LINUX_GETPPID_NUMBER: {
            return task->visible_ppid();
        }
        case MINIOS_PROC_LINUX_GETUID_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_GETEUID_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_GETGID_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_GETEGID_NUMBER: {
            return 0;
        }
        case MINIOS_PROC_LINUX_BRK_NUMBER: {
            return static_cast<i64>(mm::mm_brk(task->mm, a));
        }
        case MINIOS_PROC_LINUX_MUNMAP_NUMBER: {
            const auto unmapped = mm::mm_munmap(task->mm, a, b);
            return unmapped ? 0 : MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        case MINIOS_PROC_LINUX_MPROTECT_NUMBER: {
            if (!c || c > MINIOS_PROC_LINUX_READ_WRITE_MASK) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            const auto changed = mm::mm_mprotect(task->mm, a, b, static_cast<u32>(c));
            return changed ? 0 : MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        case MINIOS_PROC_LINUX_MMAP_NUMBER: {
            if ((d & ~MINIOS_PROC_LINUX_STACK_FLAG) != MINIOS_PROC_LINUX_PRIVATE_ANON_FLAGS) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            if (c > MINIOS_PROC_LINUX_READ_WRITE_MASK) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            const auto va = mm::mm_mmap_anon(task->mm, a, b, static_cast<u32>(c));
            return va ? static_cast<i64>(va) : MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        case MINIOS_PROC_LINUX_PRLIMIT64_NUMBER: {
            return update_limit(*task, a, b, c, d);
        }
        default: {
            return MINIOS_PROC_LINUX_ENOSYS_CODE;
        }
    }
}

}  // namespace proc::linux_abi
