#include <fs/vfs.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <proc/detail/calls.hpp>
#include <proc/detail/user_path.hpp>
#include <sched/sched.hpp>

namespace proc::syscall::detail {
namespace {
constexpr usize MINIOS_PROC_FILE_BUFFER_BYTES = 512;
constexpr usize MINIOS_PROC_FILE_DIRENT_LIMIT = 64;
constexpr i32 MINIOS_PROC_FILE_STDIN_FD = 0;
constexpr i32 MINIOS_PROC_FILE_FIRST_FD = 3;
constexpr u64 MINIOS_PROC_UART_RETRY_TICKS = 1;

i64 read_console(vaddr_t dst, usize bytes) {
    for (;;) {
        const auto count = try_read_console(dst, bytes);
        if (count != 0) {
            return count;
        }
        sched::sleep_ticks(MINIOS_PROC_UART_RETRY_TICKS);
    }
}
bool regular_file(const fs::File& file) {
    return file.inode && file.inode->type == fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
}

isize read_chunk(fs::File& file, vaddr_t dst, char* chunk, usize request) {
    if (regular_file(file)) {
        sync::IrqLockGuard guard(file.position_lock);
        const auto offset = file.offset;
        const auto count = fs::read(&file, chunk, request);
        if (count <= 0) {
            return count;
        }
        const auto copied = copy_to_user(dst, chunk, static_cast<usize>(count));
        if (!copied) {
            file.offset = offset;
            return -1;
        }
        return count;
    }
    // A stream cannot rewind, and a blocking read must not hold a spinlock.
    const auto prepared = prepare_user_write(dst, request);
    if (!prepared) {
        return -1;
    }
    const auto count = fs::read(&file, chunk, request);
    if (count <= 0) {
        return count;
    }
    const auto copied = copy_to_user(dst, chunk, static_cast<usize>(count));
    return copied ? count : -1;
}

isize write_chunk(fs::File& file, const char* chunk, usize request) {
    if (!regular_file(file)) {
        return fs::write(&file, chunk, request);
    }
    sync::IrqLockGuard guard(file.position_lock);
    return fs::write(&file, chunk, request);
}
}  // namespace

fs::File* find_file(sched::Task& task, i32 fd) {
    return task.fd_table ? task.fd_table->get(fd) : nullptr;
}

i64 read_file(sched::Task& task, i32 fd, vaddr_t dst, usize bytes) {
    if (bytes == 0) {
        return 0;
    }
    if (fd == MINIOS_PROC_FILE_STDIN_FD) {
        return read_console(dst, bytes);
    }
    auto* const file = find_file(task, fd);
    if (!file) {
        return -1;
    }
    char chunk[MINIOS_PROC_FILE_BUFFER_BYTES];
    usize received = 0;
    while (received < bytes) {
        const auto remaining = bytes - received;
        const auto request = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
        const auto count = read_chunk(*file, dst + received, chunk, request);
        if (count < 0) {
            return received ? static_cast<i64>(received) : -1;
        }
        if (!count) {
            break;
        }
        const auto actual = static_cast<usize>(count);
        received += actual;
        if (actual < request) {
            break;
        }
    }
    return static_cast<i64>(received);
}

i64 write_file(sched::Task& task, i32 fd, vaddr_t src, usize bytes) {
    auto* const file = find_file(task, fd);
    if (!file) {
        return -1;
    }
    char chunk[MINIOS_PROC_FILE_BUFFER_BYTES];
    usize written = 0;
    while (written < bytes) {
        const auto remaining = bytes - written;
        const auto request = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
        const auto copied = copy_from_user(chunk, src + written, request);
        if (!copied) {
            return written ? static_cast<i64>(written) : -1;
        }
        const auto count = write_chunk(*file, chunk, request);
        if (count < 0) {
            return written ? static_cast<i64>(written) : -1;
        }
        if (!count) {
            break;
        }
        written += static_cast<usize>(count);
    }
    return static_cast<i64>(written);
}

i64 open_file(sched::Task& task, vaddr_t name, u32 flags) {
    UserPath path;
    if (!path.load(name)) {
        return -1;
    }
    if (!task.fd_table) {
        task.fd_table = new fs::FdTable();
    }
    if (!task.fd_table) {
        return -1;
    }
    const auto fd = task.fd_table->open_fd(path.data(), flags, MINIOS_PROC_FILE_FIRST_FD);
    if (fd < 0) {
        return -1;
    }
    return fd;
}

i64 seek_file(sched::Task& task, i32 fd, i64 offset, i32 whence) {
    auto* const file = find_file(task, fd);
    const auto result = fs::seek(file, offset, whence);
    return result < 0 ? -1 : result;
}

i64 modify_path(vaddr_t name, bool (*action)(const char*)) {
    UserPath path;
    if (!path.load(name)) {
        return -1;
    }
    const auto changed = action(path.data());
    return changed ? 0 : -1;
}

i64 stat_file(vaddr_t name, vaddr_t dst) {
    UserPath path;
    if (!path.load(name)) {
        return -1;
    }
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> node(fs::lookup_inode(path.data()));
    if (!node) {
        return -1;
    }
    UserStat stat{};
    stat.ino = node->ino;
    stat.size = node->size;
    stat.nlink = node->nlink;
    stat.type = static_cast<u32>(node->type);
    const auto* const type = (node->sb && node->sb->fs_type[0]) ? node->sb->fs_type : "vfs";
    // 定长 ABI 字段需要为结尾零字节保留一格，结构已清零。
    strncpy(stat.fs_type, type, sizeof(stat.fs_type) - 1);
    const auto copied = copy_to_user(dst, &stat, sizeof(stat));
    return copied ? 0 : -1;
}

i64 read_entries(fs::File* file, vaddr_t dst, usize count) {
    if (!file) {
        return -1;
    }
    if (!count) {
        return 0;
    }
    sync::IrqLockGuard position(file->position_lock);
    const auto result = fs::snapshot_directory(*file);
    if (result != fs::FileError::MINIOS_FS_ERROR_NONE_CODE) {
        return -1;
    }
    const auto limit = count < MINIOS_PROC_FILE_DIRENT_LIMIT ? count : MINIOS_PROC_FILE_DIRENT_LIMIT;
    usize returned = 0;
    while (file->offset < file->directory.count && returned < limit) {
        const auto& entry = file->directory.entries[file->offset];
        UserDirEnt record{};
        record.ino = entry.ino;
        record.size = entry.size;
        record.type = static_cast<u32>(entry.type);
        // 目录记录已由后端检查边界，连同字符串终止符复制。
        memcpy(record.name, entry.name, strlen(entry.name) + 1);
        const auto copied = copy_to_user(dst + returned * sizeof(record), &record, sizeof(record));
        if (!copied) {
            return returned ? static_cast<i64>(returned) : -1;
        }
        ++file->offset;
        ++returned;
    }
    return static_cast<i64>(returned);
}

i64 read_directory(vaddr_t name, vaddr_t dst, usize count) {
    UserPath path;
    const auto loaded = path.load(name);
    if (!loaded) {
        return -1;
    }
    lib::ScopedOwner<fs::File, fs::close> file(fs::open(path.data()));
    return read_entries(file.get(), dst, count);
}

}  // namespace proc::syscall::detail
