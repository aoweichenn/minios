#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/ecall.hpp>
#include <fs/output.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/sv39.hpp>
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
constexpr i32 MINIOS_PROC_LINUX_STDOUT_FD = 1;
constexpr i32 MINIOS_PROC_LINUX_STDERR_FD = 2;
// RV64 的 MAX_RW_COUNT 为有符号 32 位最大值向下对齐到页边界。
constexpr usize MINIOS_PROC_LINUX_IO_BYTES = INT32_MAX & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1);
constexpr usize MINIOS_PROC_LINUX_IOV_LIMIT = 1024;
constexpr i64 MINIOS_PROC_LINUX_EISDIR_CODE = -21;
constexpr u64 MINIOS_PROC_LINUX_LSEEK_NUMBER = 62;

constexpr u64 MINIOS_PROC_LINUX_NOFILE_RESOURCE = 7;
constexpr i32 MINIOS_PROC_LINUX_FIRST_FILE_FD = 3;
constexpr u64 MINIOS_PROC_LINUX_ACCESS_MASK = 3;
constexpr u64 MINIOS_PROC_LINUX_OPEN_MASK = MINIOS_PROC_LINUX_ACCESS_MASK | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                            fs::MINIOS_FS_OPEN_EXCLUSIVE_MASK | fs::MINIOS_FS_OPEN_APPEND_MASK |
                                            fs::MINIOS_FS_OPEN_TRUNCATE_MASK | fs::MINIOS_FS_OPEN_DIRECTORY_MASK;
constexpr u64 MINIOS_PROC_LINUX_EXIT_MASK = 0xff;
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

bool send_console(i32 fd, const char* buffer, usize bytes) {
    if (fd == MINIOS_PROC_LINUX_STDOUT_FD) {
        return fs::output::write(buffer, bytes);
    }
    lib::console_write(buffer, bytes);
    return true;
}

using FileRef = lib::ScopedOwner<fs::File, fs::file_put>;
FileRef lookup(u64 number) {
    auto* const table = sched::current()->fd_table;
    if (!table || number > INT32_MAX) {
        return FileRef(nullptr);
    }
    return FileRef(table->acquire(static_cast<i32>(number)));
}

i64 output_buffer(i32 fd, fs::FileWriter* writer, vaddr_t address, usize bytes) {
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
        if (!writer) {
            const auto sent = send_console(fd, buf, count);
            if (!sent) {
                return written ? static_cast<i64>(written) : MINIOS_PROC_LINUX_EIO_CODE;
            }
            written += count;
            continue;
        }
        const auto sent = writer->write(buf, count);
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

i64 output_vec(i32 fd, fs::FileWriter* writer, vaddr_t list, usize count) {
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
        const auto amount = output_buffer(fd, writer, vec.base, request);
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
    auto transfer = [&](fs::FileWriter* writer) {
        if (vectored) {
            return output_vec(fd, writer, source, count);
        }
        return output_buffer(fd, writer, source, count);
    };
    if (fd == MINIOS_PROC_LINUX_STDOUT_FD || fd == MINIOS_PROC_LINUX_STDERR_FD) {
        return transfer(nullptr);
    }
    const auto file = lookup(static_cast<u64>(fd));
    if (!file || !(file->flags & MINIOS_PROC_LINUX_ACCESS_MASK)) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    fs::FileWriter writer(*file);
    return transfer(&writer);
}

i64 file_read(fs::File* file, vaddr_t dst, usize count, i32 output_fd) {
    if (!file || (file->flags & fs::MINIOS_FS_OPEN_WRONLY_MODE)) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_PROC_LINUX_EISDIR_CODE;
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
        if (output_fd) {
            const auto sent = send_console(output_fd, buf, bytes);
            if (!sent) {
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

i64 describe(fs::Inode* inode, vaddr_t dst) {
    if (!inode) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    Stat data{};
    data.device = 1;
    data.ino = inode->ino;
    data.links = inode->nlink;
    data.mode = inode->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE ? MINIOS_PROC_LINUX_DIRECTORY_MODE
                                                                             : MINIOS_PROC_LINUX_REGULAR_MODE;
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
    if (!path.load(source)) {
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
        return table.open_fd(path.data(), requested, MINIOS_PROC_LINUX_FIRST_FILE_FD,
                             fs::OpenPolicy::MINIOS_FS_OPEN_LINUX_POLICY);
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

bool ensure_files(sched::Task& task) {
    if (!task.fd_table) {
        task.fd_table = new fs::FdTable();
    }
    return task.fd_table != nullptr;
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
    const auto ready = ensure_files(task);
    if (!ready) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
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

i64 dispatch(const arch::trap::TrapFrame& frame) {
    auto* const task = sched::current();
    const auto nr = frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER];
    const auto a = frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT];
    const auto b = frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT];
    const auto c = frame.regs[arch::MINIOS_ARCH_ECALL_THIRD_ARGUMENT];
    const auto d = frame.regs[arch::MINIOS_ARCH_ECALL_FOURTH_ARGUMENT];
    const auto fd = static_cast<i32>(a);
    switch (nr) {
        case MINIOS_PROC_LINUX_FCNTL_NUMBER: {
            const auto file = lookup(a);
            if (!file) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            if (b != 0 || c >= task->fd_table->limit()) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            fs::file_get(file.get());
            const auto dest = task->fd_table->alloc_fd_from(file.get(), c < MINIOS_PROC_LINUX_FIRST_FILE_FD
                                                                            ? MINIOS_PROC_LINUX_FIRST_FILE_FD
                                                                            : static_cast<i32>(c));
            if (dest < 0) {
                fs::file_put(file.get());
                return MINIOS_PROC_LINUX_EMFILE_CODE;
            }
            return dest;
        }
        case MINIOS_PROC_LINUX_IOCTL_NUMBER: {
            return MINIOS_PROC_LINUX_ENOTTY_CODE;
        }
        case MINIOS_PROC_LINUX_OPENAT_NUMBER: {
            const auto ready = ensure_files(*task);
            if (!ready) {
                return MINIOS_PROC_LINUX_ENOMEM_CODE;
            }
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
            const auto offset = fs::seek(file.get(), static_cast<i64>(b), static_cast<i32>(c));
            return offset < 0 ? MINIOS_PROC_LINUX_EINVAL_CODE : offset;
        }
        case MINIOS_PROC_LINUX_GETDENTS64_NUMBER: {
            return read_directory(lookup(a).get(), b, c);
        }
        case MINIOS_PROC_LINUX_READ_NUMBER: {
            return file_read(lookup(a).get(), b, c, 0);
        }
        case MINIOS_PROC_LINUX_WRITE_NUMBER: {
            return output(fd, b, c, false);
        }
        case MINIOS_PROC_LINUX_WRITEV_NUMBER: {
            return output(fd, b, c, true);
        }
        case MINIOS_PROC_LINUX_SENDFILE_NUMBER: {
            if (fd != MINIOS_PROC_LINUX_STDOUT_FD && fd != MINIOS_PROC_LINUX_STDERR_FD) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            if (c) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            return file_read(lookup(b).get(), 0, d, fd);
        }
        case MINIOS_PROC_LINUX_NEWFSTATAT_NUMBER: {
            const auto ready = ensure_files(*task);
            if (!ready) {
                return MINIOS_PROC_LINUX_ENOMEM_CODE;
            }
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
            const auto ready = ensure_files(*task);
            if (!ready) {
                return MINIOS_PROC_LINUX_ENOMEM_CODE;
            }
            return detail::clone_thread(frame);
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
