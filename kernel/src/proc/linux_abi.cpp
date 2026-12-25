#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <drivers/uart.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/sv39.hpp>
#include <proc/elf.hpp>
#include <proc/linux_abi.hpp>
#include <proc/syscall.hpp>
#include <sched/sched.hpp>

extern "C" {
extern const u8 _binary_linux_raw_start[];
extern const u8 _binary_linux_raw_end[];
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
extern const u8 _binary_linux_musl_start[];
extern const u8 _binary_linux_musl_end[];
extern const u8 _binary_linux_busybox_start[];
extern const u8 _binary_linux_busybox_end[];
#endif
}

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
constexpr i64 MINIOS_PROC_LINUX_ENOTDIR_CODE = -20;
constexpr i64 MINIOS_PROC_LINUX_EMFILE_CODE = -24;
constexpr i64 MINIOS_PROC_LINUX_ENOTTY_CODE = -25;
constexpr i64 MINIOS_PROC_LINUX_EOVERFLOW_CODE = -75;
constexpr i64 MINIOS_PROC_LINUX_EFAULT_CODE = -14;
constexpr i64 MINIOS_PROC_LINUX_EBADF_CODE = -9;
constexpr i64 MINIOS_PROC_LINUX_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_LINUX_ENOSYS_CODE = -38;
constexpr i64 MINIOS_PROC_LINUX_ENOMEM_CODE = -12;
constexpr i64 MINIOS_PROC_LINUX_ENOENT_CODE = -2;
constexpr usize MINIOS_PROC_LINUX_IO_BYTES = 65536;
constexpr usize MINIOS_PROC_LINUX_DIRENT_LIMIT = 64;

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

i64 output(i32 fd, vaddr_t address, usize bytes) {
    if (fd != 1 && fd != 2) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (bytes > MINIOS_PROC_LINUX_IO_BYTES) {
        bytes = MINIOS_PROC_LINUX_IO_BYTES;
    }
    char buf[256];
    usize written = 0;
    while (written < bytes) {
        const auto count = bytes - written < sizeof(buf) ? bytes - written : sizeof(buf);
        if (!copy_from_user(buf, address + written, count)) {
            return written ? static_cast<i64>(written) : MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        for (usize j = 0; j < count; ++j) {
            drivers::uart::putc(buf[j]);
        }
        written += count;
    }
    return static_cast<i64>(written);
}

i64 output_vec(i32 fd, vaddr_t list, usize count) {
    if (count > 1024) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    i64 total = 0;
    for (usize i = 0; i < count; ++i) {
        IoVec vec{};
        if (!copy_from_user(&vec, list + i * sizeof(vec), sizeof(vec))) {
            return total ? total : MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        const auto amount = output(fd, vec.base, vec.length);
        if (amount < 0) {
            return total ? total : amount;
        }
        total += amount;
        if (static_cast<u64>(amount) < vec.length) {
            break;
        }
    }
    return total;
}

i64 file_read(fs::File* file, vaddr_t dst, usize count, bool send) {
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    char buf[512];
    const auto length = count < sizeof(buf) ? count : sizeof(buf);
    const auto amount = fs::read(file, buf, length);
    if (amount <= 0) {
        return amount < 0 ? MINIOS_PROC_LINUX_EIO_CODE : 0;
    }
    if (send) {
        for (isize i = 0; i < amount; ++i) {
            drivers::uart::putc(buf[i]);
        }
    } else if (!copy_to_user(dst, buf, amount)) {
        file->offset -= static_cast<u64>(amount);
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return amount;
}

i64 describe(const fs::Inode* inode, vaddr_t dst) {
    if (!inode) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    Stat data{};
    data.device = 1;
    data.ino = inode->ino;
    data.links = inode->nlink;
    data.mode = inode->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE ? 0040755 : 0100644;
    data.size = static_cast<i64>(inode->size);
    data.block_size = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    data.blocks = (data.size + 511) / 512;
    return copy_to_user(dst, &data, sizeof(data)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
}

i64 by_path(fs::FdTable& table, vaddr_t source, u64 flags, vaddr_t stat_address, bool stat) {
    auto* const path = new char[abi::MINIOS_ABI_FILE_PATH_BYTES];
    if (!path) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto valid = syscall::copy_str_from_user(path, source, abi::MINIOS_ABI_FILE_PATH_BYTES);
    auto* const file = valid && path[0] == '/' ? fs::open(path) : nullptr;
    delete[] path;
    if (!valid) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!file) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    if (stat) {
        const auto result = describe(file->inode, stat_address);
        fs::close(file);
        return result;
    }
    if ((flags & 0x10000) && file->inode->type != fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        fs::close(file);
        return MINIOS_PROC_LINUX_ENOTDIR_CODE;
    }
    const auto fd = table.alloc_fd_from(file, 3);
    if (fd < 0) {
        fs::close(file);
        return MINIOS_PROC_LINUX_EMFILE_CODE;
    }
    return fd;
}

i64 read_directory(fs::File* file, vaddr_t dst, usize capacity) {
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    auto* const dir = file->inode;
    if (!dir->iops || !dir->iops->readdir) {
        return MINIOS_PROC_LINUX_ENOTDIR_CODE;
    }
    auto* const entries = new fs::DirEntryInfo[MINIOS_PROC_LINUX_DIRENT_LIMIT + 1];
    if (!entries) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto count = dir->iops->readdir(dir, entries, MINIOS_PROC_LINUX_DIRENT_LIMIT + 1);
    if (count > MINIOS_PROC_LINUX_DIRENT_LIMIT) {
        delete[] entries;
        return MINIOS_PROC_LINUX_EOVERFLOW_CODE;
    }
    usize used = 0;
    i64 error = 0;
    // linux_dirent64 的名称从第 19 字节开始，记录长度按 8 字节对齐。
    while (file->offset < count) {
        const auto& entry = entries[file->offset];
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
        if (!copy_to_user(dst + used, record, size)) {
            error = MINIOS_PROC_LINUX_EFAULT_CODE;
            break;
        }
        file->offset = next;
        used += size;
    }
    delete[] entries;
    return used ? static_cast<i64>(used) : error;
}

// 当前实验的参数和辅助向量均放在预映射的最顶页，构造过程不切换 satp。
vaddr_t make_stack(mm::MmStruct* space, const elf::LoadResult& image, const char* const* args, usize argc) {
    const auto bottom = mm::MINIOS_MM_USER_STACK_TOP - mm::MINIOS_MM_PAGE_SIZE_BYTES;
    paddr_t pa = 0;
    if (!image.phdr || !mm::sv39::translate(space->page_table, bottom, pa)) {
        return 0;
    }
    auto* const page = arch::direct_ptr<u8>(pa);
    u64 words[64]{};
    if (!argc || argc > 16) {
        return 0;
    }
    usize n = 0;
    words[n++] = argc;
    auto offset = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    for (usize i = 0; i < argc; ++i) {
        const auto len = strlen(args[i]) + 1;
        if (len > offset - sizeof(words)) {
            return 0;
        }
        offset -= len;
        memcpy(page + offset, args[i], len);
        words[n++] = bottom + offset;
    }
    n += 2;  // argv 和空 envp 各自的终止指针。
    const u64 aux[] = {3,  image.phdr,
                       4,  image.phent,
                       5,  image.phnum,
                       6,  mm::MINIOS_MM_PAGE_SIZE_BYTES,
                       9,  image.entry_pc,
                       11, 0,
                       12, 0,
                       13, 0,
                       14, 0,
                       31, words[1],
                       0,  0};
    memcpy(words + n, aux, sizeof(aux));
    const auto bytes = n * sizeof(u64) + sizeof(aux);
    offset = (offset - bytes) & ~15ULL;
    memcpy(page + offset, words, bytes);
    return bottom + offset;
}

template<usize Count>
void execute(const char* name, const u8* first, const u8* end, const char* const (&args)[Count], i32 expected) {
    auto* const space = mm::mm_create();
    KASSERT(space, "Linux address space");
    const auto image = elf::load(space, first, static_cast<usize>(end - first));
    KASSERT(image.ok, "static ELF load");
    const auto sp = make_stack(space, image, args, Count);
    KASSERT(sp, "Linux initial stack");
    space->linux_abi = true;
    lib::kprintf("[abi] begin %s\n", name);
    auto* const child = sched::spawn_user_task(name, space, image.entry_pc, sp);
    KASSERT(child, "Linux process");
    const auto code = sched::wait_pid(child->pid);
    lib::kprintf("[abi] exit %d\n", code);
    KASSERT(code == expected, "Linux process exit");
}
}  // namespace

i64 dispatch(const arch::trap::TrapFrame& frame) {
    auto* const task = sched::current();
    const auto nr = frame.regs[17];
    const auto a = frame.regs[10];
    const auto b = frame.regs[11];
    const auto c = frame.regs[12];
    const auto d = frame.regs[13];
    const auto fd = static_cast<i32>(a);
    const auto lookup = [&](u64 number) -> fs::File* {
        if (!task->fd_table || number > 0x7fffffff) {
            return nullptr;
        }
        return task->fd_table->get(static_cast<i32>(number));
    };
    switch (nr) {
        case MINIOS_PROC_LINUX_FCNTL_NUMBER: {
            auto* const file = lookup(a);
            if (!file) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            if (b != 0 || c >= task->fd_table->limit()) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            fs::file_get(file);
            const auto dest = task->fd_table->alloc_fd_from(file, c < 3 ? 3 : static_cast<i32>(c));
            if (dest < 0) {
                fs::file_put(file);
                return MINIOS_PROC_LINUX_EMFILE_CODE;
            }
            return dest;
        }
        case MINIOS_PROC_LINUX_IOCTL_NUMBER: {
            return MINIOS_PROC_LINUX_ENOTTY_CODE;
        }
        case MINIOS_PROC_LINUX_OPENAT_NUMBER: {
            if ((c & 3) != 0 || (c & 0x240) != 0) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            if (!task->fd_table) {
                task->fd_table = new fs::FdTable();
            }
            if (!task->fd_table) {
                return MINIOS_PROC_LINUX_ENOMEM_CODE;
            }
            return by_path(*task->fd_table, b, c, 0, false);
        }
        case MINIOS_PROC_LINUX_CLOSE_NUMBER: {
            return task->fd_table && task->fd_table->close(fd) ? 0 : MINIOS_PROC_LINUX_EBADF_CODE;
        }
        case MINIOS_PROC_LINUX_GETDENTS64_NUMBER: {
            return read_directory(lookup(a), b, c);
        }
        case MINIOS_PROC_LINUX_READ_NUMBER: {
            return file_read(lookup(a), b, c, false);
        }
        case MINIOS_PROC_LINUX_WRITE_NUMBER: {
            return output(fd, b, c);
        }
        case MINIOS_PROC_LINUX_WRITEV_NUMBER: {
            return output_vec(fd, b, c);
        }
        case MINIOS_PROC_LINUX_SENDFILE_NUMBER: {
            if ((fd != 1 && fd != 2) || c) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            return file_read(lookup(b), 0, d, true);
        }
        case MINIOS_PROC_LINUX_NEWFSTATAT_NUMBER: {
            if (!task->fd_table) {
                task->fd_table = new fs::FdTable();
            }
            if (!task->fd_table) {
                return MINIOS_PROC_LINUX_ENOMEM_CODE;
            }
            return by_path(*task->fd_table, b, 0, c, true);
        }
        case MINIOS_PROC_LINUX_FSTAT_NUMBER: {
            const auto* file = lookup(a);
            return describe(file ? file->inode : nullptr, b);
        }
        case MINIOS_PROC_LINUX_EXIT_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_EXIT_GROUP_NUMBER: {
            sched::exit_current(static_cast<i32>(a & 255));
        }
        case MINIOS_PROC_LINUX_SET_TID_ADDRESS_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_GETPID_NUMBER: {
            return task->pid;
        }
        case MINIOS_PROC_LINUX_GETPPID_NUMBER: {
            return task->ppid;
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
            return mm::mm_munmap(task->mm, a, b) ? 0 : MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        case MINIOS_PROC_LINUX_MMAP_NUMBER: {
            if (d != 0x22 || c > 3 || !c) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            const auto va = mm::mm_mmap_anon(task->mm, a, b, static_cast<u32>(c));
            return va ? static_cast<i64>(va) : MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        case MINIOS_PROC_LINUX_PRLIMIT64_NUMBER: {
            if (a != 0 && a != task->pid) {
                return MINIOS_PROC_LINUX_ESRCH_CODE;
            }
            if (b != 7) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            if (!task->fd_table) {
                task->fd_table = new fs::FdTable();
            }
            if (!task->fd_table) {
                return MINIOS_PROC_LINUX_ENOMEM_CODE;
            }
            struct Limit {
                u64 soft;
                u64 hard;
            };
            const Limit old{task->fd_table->limit(), fs::FdTable::MINIOS_FS_FD_HARD_LIMIT};
            Limit requested{};
            if (c) {
                if (!copy_from_user(&requested, c, sizeof(requested))) {
                    return MINIOS_PROC_LINUX_EFAULT_CODE;
                }
                if (requested.hard != old.hard || requested.soft > requested.hard) {
                    return MINIOS_PROC_LINUX_EINVAL_CODE;
                }
            }
            if (d && !copy_to_user(d, &old, sizeof(old))) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
            if (c && !task->fd_table->set_limit(requested.soft)) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            return 0;
        }
        default: {
            return MINIOS_PROC_LINUX_ENOSYS_CODE;
        }
    }
}

void run_selftests() {
    const char* const raw[] = {"/raw"};
    execute("raw", _binary_linux_raw_start, _binary_linux_raw_end, raw, 37);
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    auto* const sample = fs::open("/tmp/linux-sample", fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_RDWR_MODE);
    KASSERT(sample, "fd sample");
    fs::close(sample);
    const char* const musl[] = {"/musl"};
    execute("musl", _binary_linux_musl_start, _binary_linux_musl_end, musl, 0);
    KASSERT(fs::mkdir("/tmp/abi"), "ABI sample directory");
    auto* const file = fs::open("/tmp/abi/input", fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_RDWR_MODE);
    constexpr char MINIOS_PROC_LINUX_SAMPLE_TEXT[] = "busybox-cat\n";
    KASSERT(file && fs::write(file, MINIOS_PROC_LINUX_SAMPLE_TEXT, sizeof(MINIOS_PROC_LINUX_SAMPLE_TEXT) - 1) ==
                        sizeof(MINIOS_PROC_LINUX_SAMPLE_TEXT) - 1,
            "ABI sample data");
    fs::close(file);
    const char* const echo[] = {"/busybox", "echo", "busybox-echo"};
    const char* const cat[] = {"/busybox", "cat", "/tmp/abi/input"};
    const char* const ls[] = {"/busybox", "ls", "-1", "--color=never", "/tmp/abi"};
    const char* const sh[] = {"/busybox", "sh", "-c", "echo busybox-shell"};
    execute("echo", _binary_linux_busybox_start, _binary_linux_busybox_end, echo, 0);
    execute("cat", _binary_linux_busybox_start, _binary_linux_busybox_end, cat, 0);
    execute("ls", _binary_linux_busybox_start, _binary_linux_busybox_end, ls, 0);
    execute("sh", _binary_linux_busybox_start, _binary_linux_busybox_end, sh, 0);
#endif
}
}  // namespace proc::linux_abi
