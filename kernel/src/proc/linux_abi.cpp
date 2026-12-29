#include <arch/ecall.hpp>
#include <fs/vfs.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/vma.hpp>
#include <proc/detail/calls.hpp>
#include <proc/detail/linux_io.hpp>
#include <proc/detail/linux_socket.hpp>
#include <proc/detail/linux_threads.hpp>
#include <proc/detail/user_path.hpp>
#include <proc/linux_abi.hpp>
#include <proc/syscall.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace proc::linux_abi {
namespace {
using syscall::copy_from_user;
using syscall::copy_to_user;

// RV64 系统调用号来自 Linux 6.12 的 asm-generic/unistd.h，独立于课程私有编号。
constexpr u64 MINIOS_PROC_LINUX_RENAMEAT2_NUMBER = 276;
constexpr u64 MINIOS_PROC_LINUX_RENAME_NOREPLACE = 1;
constexpr u64 MINIOS_PROC_LINUX_DUP_NUMBER = 23;
constexpr u64 MINIOS_PROC_LINUX_DUP3_NUMBER = 24;
constexpr u64 MINIOS_PROC_LINUX_PIPE2_NUMBER = 59;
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
constexpr u64 MINIOS_PROC_LINUX_GETTID_NUMBER = 178;
constexpr u64 MINIOS_PROC_LINUX_EXECVE_NUMBER = 221;
constexpr u64 MINIOS_PROC_LINUX_WAIT4_NUMBER = 260;
constexpr u64 MINIOS_PROC_LINUX_FORK_FLAGS = 17;
constexpr u64 MINIOS_PROC_LINUX_WAIT_NOHANG = 1;
constexpr u64 MINIOS_PROC_LINUX_WAIT_UNTRACED = 2;
constexpr u64 MINIOS_PROC_LINUX_WAIT_CONTINUED = 8;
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
constexpr i64 MINIOS_PROC_LINUX_ENOTTY_CODE = -25;
constexpr i64 MINIOS_PROC_LINUX_ENOSYS_CODE = -38;
constexpr i64 MINIOS_PROC_LINUX_ENOENT_CODE = -2;
constexpr u64 MINIOS_PROC_LINUX_PRIVATE_ANON_FLAGS = 0x22;
constexpr u64 MINIOS_PROC_LINUX_READ_WRITE_MASK = 3;
constexpr u64 MINIOS_PROC_LINUX_LSEEK_NUMBER = 62;

constexpr u64 MINIOS_PROC_LINUX_NOFILE_RESOURCE = 7;
constexpr u64 MINIOS_PROC_LINUX_OPEN_MASK = MINIOS_PROC_LINUX_ACCESS_MASK | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                            fs::MINIOS_FS_OPEN_EXCLUSIVE_MASK | fs::MINIOS_FS_OPEN_APPEND_MASK |
                                            fs::MINIOS_FS_OPEN_TRUNCATE_MASK | fs::MINIOS_FS_OPEN_DIRECTORY_MASK;
constexpr u64 MINIOS_PROC_LINUX_EXIT_MASK = 0xff;
constexpr u32 MINIOS_PROC_LINUX_PIPE_MODE = 0010600;
constexpr u32 MINIOS_PROC_LINUX_CHARACTER_MODE = 0020600;
constexpr u32 MINIOS_PROC_LINUX_DIRECTORY_MODE = 0040755;
constexpr u32 MINIOS_PROC_LINUX_SOCKET_MODE = 0140777;
constexpr u32 MINIOS_PROC_LINUX_REGULAR_MODE = 0100644;
constexpr u64 MINIOS_PROC_LINUX_STAT_BLOCK_BYTES = 512;
struct Limit {
    u64 soft;
    u64 hard;
};
static_assert(sizeof(Limit) == 2 * sizeof(u64));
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

u32 inode_mode(fs::InodeType type) {
    switch (type) {
        case fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE: {
            return MINIOS_PROC_LINUX_PIPE_MODE;
        }
        case fs::InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE: {
            return MINIOS_PROC_LINUX_CHARACTER_MODE;
        }
        case fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE: {
            return MINIOS_PROC_LINUX_SOCKET_MODE;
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

i64 rename_paths(vaddr_t first, vaddr_t second, u64 flags) {
    if (flags & ~MINIOS_PROC_LINUX_RENAME_NOREPLACE) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    syscall::detail::UserPath source;
    syscall::detail::UserPath destination;
    if (!source.data() || !destination.data()) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto src = source.load(first);
    if (!src) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    const auto dst = destination.load(second);
    if (!dst) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return static_cast<i64>(fs::rename(source.data(), destination.data(), flags != 0));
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
    constexpr u64 MINIOS_PROC_LINUX_WAIT_FLAGS =
        MINIOS_PROC_LINUX_WAIT_NOHANG | MINIOS_PROC_LINUX_WAIT_UNTRACED | MINIOS_PROC_LINUX_WAIT_CONTINUED;
    if (usage || (options & ~MINIOS_PROC_LINUX_WAIT_FLAGS)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (dst) {
        const auto ready = syscall::prepare_user_write(dst, sizeof(i32));
        if (!ready) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    i32 status = 0;
    const sched::WaitOptions selection{pid, (options & MINIOS_PROC_LINUX_WAIT_NOHANG) != 0,
                                       (options & MINIOS_PROC_LINUX_WAIT_UNTRACED) != 0,
                                       (options & MINIOS_PROC_LINUX_WAIT_CONTINUED) != 0};
    const auto result = sched::wait_process(selection, status);
    if (result <= 0) {
        return result;
    }
    if (dst) {
        const auto stored = copy_to_user(dst, &status, sizeof(status));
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

bool can_restart(u64 nr) {
    switch (nr) {
        case MINIOS_PROC_LINUX_READ_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_WRITE_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_WRITEV_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_WAIT4_NUMBER: {
            return true;
        }
        default: {
            return detail::is_socket_call(nr);
        }
    }
}

i64 dispatch(arch::trap::TrapFrame& frame) {
    auto* const task = sched::current();
    const auto nr = frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER];
    const auto a = frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT];
    const auto b = frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT];
    const auto c = frame.regs[arch::MINIOS_ARCH_ECALL_THIRD_ARGUMENT];
    const auto d = frame.regs[arch::MINIOS_ARCH_ECALL_FOURTH_ARGUMENT];
    const auto fd = static_cast<i32>(a);
    if (nr >= detail::MINIOS_PROC_LINUX_KILL_NUMBER && nr <= detail::MINIOS_PROC_LINUX_SIGRETURN_NUMBER) {
        return detail::signal_call(frame);
    }
    if (nr >= sched::MINIOS_SCHED_JOB_SETPGID_NUMBER && nr <= sched::MINIOS_SCHED_JOB_SETSID_NUMBER) {
        return sched::group_operation(nr, static_cast<i32>(a), static_cast<i32>(b));
    }
    if (detail::is_socket_call(nr)) {
        return detail::socket_call(frame);
    }
    switch (nr) {
        case detail::MINIOS_PROC_LINUX_EPOLL_CREATE_NUMBER: {
            return detail::epoll_create(a);
        }
        case detail::MINIOS_PROC_LINUX_EPOLL_CTL_NUMBER: {
            return detail::epoll_ctl(a, static_cast<i32>(b), c, d);
        }
        case detail::MINIOS_PROC_LINUX_EPOLL_WAIT_NUMBER: {
            const auto mask = frame.regs[arch::MINIOS_ARCH_ECALL_FIFTH_ARGUMENT];
            const auto size = frame.regs[arch::MINIOS_ARCH_ECALL_SIXTH_ARGUMENT];
            return detail::epoll_wait(a, b, static_cast<i32>(c), static_cast<i32>(d), mask, size);
        }
        case MINIOS_PROC_LINUX_PIPE2_NUMBER: {
            return detail::create_pipe(*task->fd_table, a, b);
        }
        case MINIOS_PROC_LINUX_DUP_NUMBER: {
            return detail::control_fd(*task->fd_table, fd, MINIOS_PROC_LINUX_DUPFD_COMMAND, 0);
        }
        case MINIOS_PROC_LINUX_DUP3_NUMBER: {
            if (fd == static_cast<i32>(b) || (c & ~MINIOS_PROC_LINUX_CLOEXEC_FLAG)) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            const auto dest = task->fd_table->dup2(fd, static_cast<i32>(b), c & MINIOS_PROC_LINUX_CLOEXEC_FLAG);
            return dest == -1 ? MINIOS_PROC_LINUX_EBADF_CODE : dest;
        }
        case MINIOS_PROC_LINUX_FCNTL_NUMBER: {
            return detail::control_fd(*task->fd_table, fd, b, c);
        }
        case MINIOS_PROC_LINUX_IOCTL_NUMBER: {
            return MINIOS_PROC_LINUX_ENOTTY_CODE;
        }
        case MINIOS_PROC_LINUX_RENAMEAT2_NUMBER: {
            return rename_paths(b, d, frame.regs[arch::MINIOS_ARCH_ECALL_FIFTH_ARGUMENT]);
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
            const auto file = detail::lookup(a);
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
            return read_directory(detail::lookup(a).get(), b, c);
        }
        case MINIOS_PROC_LINUX_READ_NUMBER: {
            return detail::file_read(detail::lookup(a).get(), b, c, nullptr);
        }
        case MINIOS_PROC_LINUX_WRITE_NUMBER: {
            return detail::output(fd, b, c, false);
        }
        case MINIOS_PROC_LINUX_WRITEV_NUMBER: {
            return detail::output(fd, b, c, true);
        }
        case MINIOS_PROC_LINUX_SENDFILE_NUMBER: {
            const auto sink = detail::lookup(a);
            if (!sink) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            // 普通文件锁内不能等待管道。其他目的地让调用者退回 read/write。
            if (c || sink->inode->type != fs::InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            return detail::file_read(detail::lookup(b).get(), 0, d, sink.get());
        }
        case MINIOS_PROC_LINUX_NEWFSTATAT_NUMBER: {
            return by_path(*task->fd_table, b, 0, c, true);
        }
        case MINIOS_PROC_LINUX_FSTAT_NUMBER: {
            const auto file = detail::lookup(a);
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
                const auto child = sched::fork_current_task(&frame);
                return child ? static_cast<i64>(child) : MINIOS_PROC_LINUX_EAGAIN_CODE;
            }
            return detail::clone_thread(frame);
        }
        case MINIOS_PROC_LINUX_EXECVE_NUMBER: {
            return syscall::detail::exec_linux(*task, frame, a, b, c);
        }
        case MINIOS_PROC_LINUX_WAIT4_NUMBER: {
            return wait_process(static_cast<i32>(a), b, c, d);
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
            return sched::parent_id();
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
