#include <drivers/uart.hpp>
#include <fs/vfs.hpp>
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

i64 read_console(vaddr_t dst) {
    for (;;) {
        const auto ch = drivers::uart::getc();
        if (ch >= 0) {
            const auto byte = static_cast<char>(ch);
            const auto copied = copy_to_user(dst, &byte, sizeof(byte));
            return copied ? 1 : -1;
        }
        sched::sleep_ticks(MINIOS_PROC_UART_RETRY_TICKS);
    }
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
        return read_console(dst);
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
        const auto count = fs::read(file, chunk, request);
        if (count <= 0) {
            break;
        }
        const auto actual = static_cast<usize>(count);
        const auto copied = copy_to_user(dst + received, chunk, actual);
        if (!copied) {
            return -1;
        }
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
            return -1;
        }
        const auto count = fs::write(file, chunk, request);
        if (count <= 0) {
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
    auto* const file = fs::open(path.data(), flags);
    if (!file) {
        return -1;
    }
    if (!task.fd_table) {
        task.fd_table = new fs::FdTable();
    }
    if (!task.fd_table) {
        fs::close(file);
        return -1;
    }
    const auto fd = task.fd_table->alloc_fd_from(file, MINIOS_PROC_FILE_FIRST_FD);
    if (fd < 0) {
        fs::close(file);
        return -1;
    }
    return fd;
}

i64 seek_file(sched::Task& task, i32 fd, i64 offset, i32 whence) {
    auto* const file = find_file(task, fd);
    if (!file || !file->inode) {
        return -1;
    }
    i64 base = 0;
    if (whence == 1) {
        base = static_cast<i64>(file->offset);
    } else if (whence != 0) {
        base = static_cast<i64>(file->inode->size);
    }
    const auto next = base + offset;
    if (next < 0) {
        return -1;
    }
    file->offset = static_cast<u64>(next);
    return next;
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
    auto* const entry = fs::path_lookup(path.data(), false);
    if (!entry) {
        return -1;
    }
    const auto* const node = entry->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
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

i64 read_directory(vaddr_t name, vaddr_t dst, usize count) {
    UserPath path;
    if (!path.load(name)) {
        return -1;
    }
    if (!count) {
        return 0;
    }
    const auto limit = count < MINIOS_PROC_FILE_DIRENT_LIMIT ? count : MINIOS_PROC_FILE_DIRENT_LIMIT;
    auto* const entries = new fs::DirEntryInfo[limit];
    if (!entries) {
        return -1;
    }
    const auto size = fs::readdir(path.data(), entries, limit);
    i64 result = static_cast<i64>(size);
    for (usize i = 0; i < size; ++i) {
        const auto& entry = entries[i];
        UserDirEnt record{};
        record.ino = entry.ino;
        record.size = entry.size;
        record.type = static_cast<u32>(entry.type);
        // 定长文件名必须包含字符串终止符，最后一格保留为零。
        strncpy(record.name, entry.name, sizeof(record.name) - 1);
        const auto copied = copy_to_user(dst + i * sizeof(record), &record, sizeof(record));
        if (!copied) {
            result = -1;
            break;
        }
    }
    delete[] entries;
    return result;
}

}  // namespace proc::syscall::detail
