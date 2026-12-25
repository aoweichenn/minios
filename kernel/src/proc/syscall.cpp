#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/sbi.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <bpf/minibpf.hpp>
#include <drivers/uart.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <net/net.hpp>
#include <proc/container.hpp>
#include <proc/elf.hpp>
#include <proc/linux_abi.hpp>
#include <proc/syscall.hpp>
#include <sched/sched.hpp>

extern "C" {
extern const u8 _binary_user_phase5_start[];
extern const u8 _binary_user_phase5_end[];
extern const u8 _binary_user_ush_start[];
extern const u8 _binary_user_ush_end[];
extern const u8 _binary_user_hello_start[];
extern const u8 _binary_user_hello_end[];
extern const u8 _binary_user_crash_start[];
extern const u8 _binary_user_crash_end[];
}

namespace proc::syscall {

namespace {

// RAII guard enabling RISC-V sstatus.SUM during controlled kernel accesses to
// U-Mode memory.
class UserAccessGuard {
public:
    UserAccessGuard() { asm volatile("csrs sstatus, %0" : : "r"(arch::MINIOS_ARCH_SSTATUS_SUM_MASK) : "memory"); }
    ~UserAccessGuard() { asm volatile("csrc sstatus, %0" : : "r"(arch::MINIOS_ARCH_SSTATUS_SUM_MASK) : "memory"); }
    UserAccessGuard(const UserAccessGuard&) = delete;
    UserAccessGuard& operator=(const UserAccessGuard&) = delete;
};

// 当前课程中每个地址空间只由一个用户任务运行。访问前逐页检查，
// 让合法的按需分配和 COW 在 SUM 关闭时完成，拒绝空洞、越界和只读目标。
bool user_range_valid(vaddr_t addr, usize len, bool write = false) {
    if (len == 0) {
        return true;
    }
    if (addr < mm::MINIOS_MM_USER_SPACE_START || addr >= mm::MINIOS_MM_USER_SPACE_END ||
        len > mm::MINIOS_MM_USER_SPACE_END - addr) {
        return false;
    }
    const auto* const task = sched::current();
    if (!task || !task->mm) {
        return false;
    }
    const auto required = mm::sv39::MINIOS_MM_PTE_USER_MASK |
                          (write ? mm::sv39::MINIOS_MM_PTE_WRITE_MASK : mm::sv39::MINIOS_MM_PTE_READ_MASK);
    const auto cause = write ? arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE : arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE;
    for (auto va = addr & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1); va < addr + len; va += mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        paddr_t pa = 0;
        u64 flags = 0;
        if (mm::sv39::translate(task->mm->page_table, va, pa, &flags) && (flags & required) == required) {
            continue;
        }
        if (!mm::do_page_fault(task->mm, va, cause) || !mm::sv39::translate(task->mm->page_table, va, pa, &flags) ||
            (flags & required) != required) {
            return false;
        }
    }
    return true;
}

// 每个调用独立持有一个路径页。包括提前退出在内的所有分支都会释放它。
class UserPath {
public:
    UserPath() = default;
    UserPath(const UserPath&) = delete;
    UserPath& operator=(const UserPath&) = delete;
    ~UserPath() { delete[] this->data_; }
    bool load(vaddr_t source) {
        return this->data_ && copy_str_from_user(this->data_, source, abi::MINIOS_ABI_FILE_PATH_BYTES);
    }
    const char* data() const { return this->data_; }

private:
    char* data_ = new char[abi::MINIOS_ABI_FILE_PATH_BYTES];
};

struct ExecArgs {
    char text[abi::MINIOS_ABI_EXEC_ARGUMENT_BYTES];
    const char* values[abi::MINIOS_ABI_EXEC_ARG_LIMIT];
};

bool copy_args(ExecArgs& args, vaddr_t argv, usize count) {
    usize used = 0;
    for (usize i = 0; i < count; ++i) {
        u64 source = 0;
        if (!copy_from_user(&source, argv + i * sizeof(u64), sizeof(source))) {
            return false;
        }
        if (!copy_str_from_user(args.text + used, source, sizeof(args.text) - used)) {
            return false;
        }
        args.values[i] = args.text + used;
        used += strlen(args.values[i]) + 1;
    }
    return true;
}

fs::FdTable* ensure_fd_table(sched::Task* cur) {
    if (!cur->fd_table) {
        cur->fd_table = new fs::FdTable();
    }
    return cur->fd_table;
}

const char* path_basename(const char* path) {
    const char* base = path;
    for (const char* p = path; *p != '\0'; ++p) {
        if (*p == '/' && p[1] != '\0') {
            base = p + 1;
        }
    }
    return base;
}

bool write_embedded_bin(const char* vfs_path, const u8* start, const u8* end) {
    usize sz = static_cast<usize>(end - start);
    fs::File* f = fs::open(vfs_path, fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                         fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
    if (!f) {
        return false;
    }
    usize written = 0;
    while (written < sz) {
        usize chunk = (sz - written < 4096) ? (sz - written) : 4096;
        isize n = fs::write(f, start + written, chunk);
        if (n <= 0) {
            fs::close(f);
            return false;
        }
        written += static_cast<usize>(n);
    }
    fs::fsync(f);
    fs::close(f);
    return true;
}

// Perform in-place Linux-style execve: replace current task's MmStruct with
// ELF64 from VFS
bool do_execve(sched::Task* cur, arch::trap::TrapFrame* tf, const char* kpath, const ExecArgs& args, usize kargc) {
    fs::File* ef = fs::open(kpath, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!ef) {
        return false;
    }
    usize elf_sz = static_cast<usize>(ef->inode ? ef->inode->size : 0);
    if (elf_sz == 0 || elf_sz > 512ULL * 1024ULL) {
        fs::close(ef);
        return false;
    }

    auto* elf_buf = new u8[elf_sz];
    usize got = 0;
    while (got < elf_sz) {
        isize n = fs::read(ef, elf_buf + got, elf_sz - got);
        if (n <= 0) {
            break;
        }
        got += static_cast<usize>(n);
    }
    fs::close(ef);

    if (got != elf_sz) {
        delete[] elf_buf;
        return false;
    }

    mm::MmStruct* new_mm = mm::mm_create();
    if (!new_mm) {
        delete[] elf_buf;
        return false;
    }

    elf::LoadResult loaded = elf::load(new_mm, elf_buf, elf_sz);
    delete[] elf_buf;
    if (!loaded.ok) {
        mm::mm_destroy(new_mm);
        return false;
    }

    // Atomically swap address space and activate new user Sv39 page table
    mm::MmStruct* old_mm = cur->mm;
    cur->mm = new_mm;
    new_mm->cpu_mask.add(arch::current_cpu().cpu_index);
    arch::write_satp(mm::sv39::make_satp(new_mm->page_table));
    arch::sfence_vma();
    if (old_mm) {
        mm::mm_destroy(old_mm);
    }

    // Update task name to basename of executable (visible in `ps`!)
    const char* bname = path_basename(kpath);
    memset(cur->name, 0, sizeof(cur->name));
    strncpy(cur->name, bname, sizeof(cur->name) - 1);

    // Push argv strings + argv[] pointer array onto top of new user stack (16B
    // aligned)
    vaddr_t sp = loaded.user_sp;
    // 参数文本、指针、结尾和 16 字节对齐必须全部落在预映射的两页中。
    static_assert(abi::MINIOS_ABI_EXEC_ARGUMENT_BYTES + (abi::MINIOS_ABI_EXEC_ARG_LIMIT + 1) * sizeof(u64) + 48 <=
                  2 * mm::MINIOS_MM_PAGE_SIZE_BYTES);
    u64 arg_vas[abi::MINIOS_ABI_EXEC_ARG_LIMIT]{};
    for (usize i = 0; i < kargc; ++i) {
        usize slen = strlen(args.values[i]) + 1;
        sp -= slen;
        if (!copy_to_user(sp, args.values[i], slen)) {
            return false;
        }
        arg_vas[i] = sp;
    }
    sp &= ~0xFULL;  // 16-byte align
    usize ptr_bytes = (kargc + 1) * sizeof(u64);
    sp -= ptr_bytes;
    sp &= ~0xFULL;
    vaddr_t argv_va = sp;
    for (usize i = 0; i < kargc; ++i) {
        copy_to_user(argv_va + i * sizeof(u64), &arg_vas[i], sizeof(u64));
    }
    u64 null_ptr = 0;
    copy_to_user(argv_va + kargc * sizeof(u64), &null_ptr, sizeof(u64));

    // Reset TrapFrame to drop directly into new ELF64 _start(argc, argv) on
    // sret!
    memset(tf->regs, 0, sizeof(tf->regs));
    tf->regs[2] = sp;        // sp
    tf->regs[10] = kargc;    // a0 = argc
    tf->regs[11] = argv_va;  // a1 = argv
    tf->sepc = loaded.entry_pc;
    tf->sstatus = arch::MINIOS_ARCH_SSTATUS_SPIE_MASK;  // SPP=0 (U-Mode), SPIE=1 (IRQs enabled on sret)
    return true;
}

}  // namespace

bool copy_from_user(void* dst_kernel, vaddr_t src_user, usize len) {
    if (!user_range_valid(src_user, len)) {
        return false;
    }
    UserAccessGuard sum;
    memcpy(dst_kernel, reinterpret_cast<const void*>(src_user), len);
    return true;
}

bool copy_to_user(vaddr_t dst_user, const void* src_kernel, usize len) {
    if (!user_range_valid(dst_user, len, true)) {
        return false;
    }
    UserAccessGuard sum;
    memcpy(reinterpret_cast<void*>(dst_user), src_kernel, len);
    return true;
}

bool copy_str_from_user(char* dst_kernel, vaddr_t src_user, usize max_len) {
    if (max_len == 0) {
        return false;
    }
    usize offset = 0;
    while (offset < max_len) {
        const auto va = src_user + offset;
        const auto remaining = mm::MINIOS_MM_PAGE_SIZE_BYTES - (va & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1));
        const auto chunk = remaining < max_len - offset ? remaining : max_len - offset;
        if (!user_range_valid(va, chunk)) {
            return false;
        }
        UserAccessGuard sum;
        const auto* const src = reinterpret_cast<const char*>(va);
        for (usize i = 0; i < chunk; ++i) {
            dst_kernel[offset + i] = src[i];
            if (src[i] == '\0') {
                return true;
            }
        }
        offset += chunk;
    }
    dst_kernel[max_len - 1] = '\0';
    return false;
}

void dispatch(arch::trap::TrapFrame* tf) {
    // Advance sepc past the 4-byte `ecall` instruction BEFORE potentially
    // forking or yielding
    tf->sepc += 4ULL;

    u64 nr = tf->regs[17];  // a7
    u64 a0 = tf->regs[10];
    u64 a1 = tf->regs[11];
    u64 a2 = tf->regs[12];
    u64 a3 = tf->regs[13];

    sched::Task* cur = sched::current();
    if (cur->mm && cur->mm->linux_abi) {
        tf->regs[10] = static_cast<u64>(linux_abi::dispatch(*tf));
        return;
    }
    i64 ret = -1;

    switch (nr) {
        case MINIOS_PROC_SYSCALL_WRITE_NUMBER: {
            i32 fd = static_cast<i32>(a0);
            vaddr_t ubuf = a1;
            usize len = static_cast<usize>(a2);
            if (len > 65536) {
                len = 65536;
            }

            if (fd == 1 || fd == 2) {
                char kbuf[256];
                usize remaining = len;
                vaddr_t cur_va = ubuf;
                usize written = 0;
                while (remaining > 0) {
                    usize chunk = remaining < sizeof(kbuf) ? remaining : sizeof(kbuf);
                    if (!copy_from_user(kbuf, cur_va, chunk)) {
                        ret = -1;
                        goto done;
                    }
                    for (usize i = 0; i < chunk; ++i) {
                        drivers::uart::putc(kbuf[i]);
                    }
                    cur_va += chunk;
                    remaining -= chunk;
                    written += chunk;
                }
                ret = static_cast<i64>(written);
            } else if (cur->fd_table) {
                fs::File* f = cur->fd_table->get(fd);
                if (!f) {
                    ret = -1;
                    break;
                }
                char kbuf[512];
                usize remaining = len;
                vaddr_t cur_va = ubuf;
                usize written = 0;
                while (remaining > 0) {
                    usize chunk = remaining < sizeof(kbuf) ? remaining : sizeof(kbuf);
                    if (!copy_from_user(kbuf, cur_va, chunk)) {
                        ret = -1;
                        goto done;
                    }
                    isize n = fs::write(f, kbuf, chunk);
                    if (n <= 0) {
                        break;
                    }
                    cur_va += static_cast<usize>(n);
                    remaining -= static_cast<usize>(n);
                    written += static_cast<usize>(n);
                }
                ret = static_cast<i64>(written);
            }
            break;
        }

        case MINIOS_PROC_SYSCALL_READ_NUMBER: {
            i32 fd = static_cast<i32>(a0);
            vaddr_t ubuf = a1;
            usize len = static_cast<usize>(a2);
            if (len == 0) {
                ret = 0;
                break;
            }
            if (len > 65536) {
                len = 65536;
            }

            if (fd == 0) {
                // Blocking read from interrupt-driven UART RX ring buffer
                i32 ch = -1;
                while ((ch = drivers::uart::getc()) < 0) {
                    sched::sleep_ticks(1);
                }
                char c = static_cast<char>(ch);
                ret = copy_to_user(ubuf, &c, 1) ? 1 : -1;
            } else if (cur->fd_table) {
                fs::File* f = cur->fd_table->get(fd);
                if (!f) {
                    ret = -1;
                    break;
                }
                char kbuf[512];
                usize remaining = len;
                vaddr_t cur_va = ubuf;
                usize total_read = 0;
                while (remaining > 0) {
                    usize chunk = remaining < sizeof(kbuf) ? remaining : sizeof(kbuf);
                    isize n = fs::read(f, kbuf, chunk);
                    if (n <= 0) {
                        break;
                    }
                    if (!copy_to_user(cur_va, kbuf, static_cast<usize>(n))) {
                        ret = -1;
                        goto done;
                    }
                    cur_va += static_cast<usize>(n);
                    remaining -= static_cast<usize>(n);
                    total_read += static_cast<usize>(n);
                    if (static_cast<usize>(n) < chunk) {
                        break;
                    }
                }
                ret = static_cast<i64>(total_read);
            }
            break;
        }

        case MINIOS_PROC_SYSCALL_GETC_NB_NUMBER: {
            ret = static_cast<i64>(drivers::uart::getc());
            break;
        }

        case MINIOS_PROC_SYSCALL_OPEN_NUMBER: {
            UserPath path;
            if (!path.load(a0)) {
                ret = -1;
                break;
            }
            fs::File* f = fs::open(path.data(), static_cast<u32>(a1));
            if (!f) {
                ret = -1;
                break;
            }
            fs::FdTable* fdt = ensure_fd_table(cur);
            i32 fd = fdt ? fdt->alloc_fd_from(f, 3) : -1;  // Reserve 0/1/2 for stdin/stdout/stderr
            if (fd < 0) {
                fs::close(f);
                ret = -1;
            } else {
                ret = fd;
            }
            break;
        }

        case MINIOS_PROC_SYSCALL_CLOSE_NUMBER: {
            i32 fd = static_cast<i32>(a0);
            if (cur->fd_table && cur->fd_table->close(fd)) {
                ret = 0;
            }
            break;
        }

        case MINIOS_PROC_SYSCALL_FSYNC_NUMBER: {
            i32 fd = static_cast<i32>(a0);
            fs::File* f = cur->fd_table ? cur->fd_table->get(fd) : nullptr;
            ret = (f && fs::fsync(f)) ? 0 : -1;
            break;
        }

        case MINIOS_PROC_SYSCALL_SEEK_NUMBER: {
            i32 fd = static_cast<i32>(a0);
            i64 off = static_cast<i64>(a1);
            i32 whence = static_cast<i32>(a2);
            fs::File* f = cur->fd_table ? cur->fd_table->get(fd) : nullptr;
            if (!f || !f->inode) {
                ret = -1;
                break;
            }
            i64 base = (whence == 0)   ? 0
                       : (whence == 1) ? static_cast<i64>(f->offset)
                                       : static_cast<i64>(f->inode->size);
            i64 next = base + off;
            if (next < 0) {
                ret = -1;
            } else {
                f->offset = static_cast<u64>(next);
                ret = next;
            }
            break;
        }

        case MINIOS_PROC_SYSCALL_STAT_NUMBER: {
            UserPath path;
            if (!path.load(a0)) {
                ret = -1;
                break;
            }
            fs::Dentry* d = fs::path_lookup(path.data(), false);
            if (!d) {
                ret = -1;
                break;
            }
            fs::Inode* ino = d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
            if (!ino) {
                ret = -1;
                break;
            }
            UserStat st{};
            st.ino = ino->ino;
            st.size = ino->size;
            st.nlink = ino->nlink;
            st.type = static_cast<u32>(ino->type);
            const char* fst = (ino->sb && ino->sb->fs_type[0]) ? ino->sb->fs_type : "vfs";
            strncpy(st.fs_type, fst, sizeof(st.fs_type) - 1);
            ret = copy_to_user(a1, &st, sizeof(st)) ? 0 : -1;
            break;
        }

        case MINIOS_PROC_SYSCALL_MKDIR_NUMBER: {
            UserPath path;
            if (!path.load(a0)) {
                ret = -1;
                break;
            }
            ret = fs::mkdir(path.data()) ? 0 : -1;
            break;
        }

        case MINIOS_PROC_SYSCALL_UNLINK_NUMBER: {
            UserPath path;
            if (!path.load(a0)) {
                ret = -1;
                break;
            }
            ret = fs::unlink(path.data()) ? 0 : -1;
            break;
        }

        case MINIOS_PROC_SYSCALL_READDIR_NUMBER: {
            UserPath path;
            if (!path.load(a0)) {
                ret = -1;
                break;
            }
            usize max_ents = static_cast<usize>(a2);
            if (max_ents > 64) {
                max_ents = 64;
            }
            if (max_ents == 0) {
                ret = 0;
                break;
            }
            auto* kents = new fs::DirEntryInfo[max_ents];
            usize n = fs::readdir(path.data(), kents, max_ents);
            bool ok = true;
            for (usize i = 0; i < n; ++i) {
                UserDirEnt ue{};
                ue.ino = kents[i].ino;
                ue.size = kents[i].size;
                ue.type = static_cast<u32>(kents[i].type);
                strncpy(ue.name, kents[i].name, sizeof(ue.name) - 1);
                if (!copy_to_user(a1 + i * sizeof(UserDirEnt), &ue, sizeof(ue))) {
                    ok = false;
                    break;
                }
            }
            delete[] kents;
            ret = ok ? static_cast<i64>(n) : -1;
            break;
        }

        case MINIOS_PROC_SYSCALL_EXECVE_NUMBER: {
            UserPath path;
            if (!path.load(a0)) {
                ret = -1;
                break;
            }
            const auto kargc = static_cast<usize>(a2);
            if (kargc > abi::MINIOS_ABI_EXEC_ARG_LIMIT) {
                ret = -1;
                break;
            }
            auto* const args = new ExecArgs();
            const bool copied = args && copy_args(*args, a1, kargc);
            const bool loaded = copied && do_execve(cur, tf, path.data(), *args, kargc);
            delete args;
            if (loaded) {
                return;
            }
            ret = -1;
            break;
        }

        case MINIOS_PROC_SYSCALL_SYSINFO_NUMBER: {
            switch (a0) {
                case MINIOS_PROC_SYSINFO_PS_OP: {
                    sched::dump_ps();
                    ret = 0;
                    break;
                }
                case MINIOS_PROC_SYSINFO_DF_OP: {
                    fs::MiniFsStats st{};
                    if (fs::get_minifs_stats(st) && copy_to_user(a1, &st, sizeof(st))) {
                        ret = 0;
                    }
                    break;
                }
                case MINIOS_PROC_SYSINFO_IFCONFIG_OP: {
                    net::dump_ifconfig();
                    ret = 0;
                    break;
                }
                case MINIOS_PROC_SYSINFO_ARP_OP: {
                    net::dump_arp();
                    ret = 0;
                    break;
                }
                case MINIOS_PROC_SYSINFO_NETSTAT_OP: {
                    net::dump_netstat();
                    ret = 0;
                    break;
                }
                case MINIOS_PROC_SYSINFO_PING_OP: {
                    ret = net::ping(static_cast<u32>(a1), static_cast<u16>(a2), a3 ? a3 : 100ULL);
                    break;
                }
                case MINIOS_PROC_SYSINFO_DNS_OP: {
                    char host[128];
                    u32 ip = 0;
                    if (copy_str_from_user(host, a1, sizeof(host)) && net::dns_resolve(host, ip, 300) &&
                        copy_to_user(a2, &ip, sizeof(ip))) {
                        ret = 0;
                    }
                    break;
                }
                case MINIOS_PROC_SYSINFO_HTTP_GET_OP: {
                    char url[256];
                    UserPath save;
                    const char* save_ptr = nullptr;
                    if (!copy_str_from_user(url, a1, sizeof(url))) {
                        ret = -1;
                        break;
                    }
                    if (a3 != 0) {
                        if (!save.load(a3)) {
                            ret = -1;
                            break;
                        }
                        save_ptr = save.data();
                    }
                    bool show_hdr = (a2 & 1U) != 0;
                    bool head_only = (a2 & 2U) != 0;
                    ret = net::http_get(url, show_hdr, head_only, save_ptr) ? 0 : -1;
                    break;
                }
                case MINIOS_PROC_SYSINFO_HTTPD_OP: {
                    ret = net::start_httpd(static_cast<u16>(a1 ? a1 : 8088)) ? 0 : -1;
                    break;
                }
                case MINIOS_PROC_SYSINFO_BPF_GET_OP: {
                    ret = static_cast<i64>(bpf::map_get(static_cast<u32>(a1)));
                    break;
                }
                case MINIOS_PROC_SYSINFO_UPTIME_OP: {
                    UserUptime ut{};
                    ut.ticks = arch::timer::ticks();
                    ut.cpus = arch::smp::online_cpus();
                    ut.tasks = sched::total_tasks();
                    ret = copy_to_user(a1, &ut, sizeof(ut)) ? 0 : -1;
                    break;
                }
                case MINIOS_PROC_SYSINFO_POWEROFF_OP: {
                    sbi::shutdown(false);
                }
                case MINIOS_PROC_SYSINFO_REBOOT_OP: {
                    sbi::reboot();
                }
                case MINIOS_PROC_SYSINFO_CONTAINER_OP: {
                    char cname[32] = "box0";
                    if (a1 != 0) {
                        copy_str_from_user(cname, a1, sizeof(cname));
                    }
                    u64 mem_pg = a2 ? a2 : 16ULL;
                    u64 cpu_q = a3 ? a3 : 20ULL;
                    ret = proc::container::run_container_demo(cname, mem_pg, cpu_q,
                                                              /*verbose=*/true)
                              ? 0
                              : -1;
                    break;
                }
                default: {
                    ret = -1;
                    break;
                }
            }
            break;
        }

        case MINIOS_PROC_SYSCALL_EXIT_NUMBER: {
            sched::exit_current(static_cast<i32>(a0));
            break;
        }
        case MINIOS_PROC_SYSCALL_YIELD_NUMBER: {
            sched::yield();
            ret = 0;
            break;
        }
        case MINIOS_PROC_SYSCALL_GETPID_NUMBER: {
            ret = static_cast<i64>(cur->pid);
            break;
        }
        case MINIOS_PROC_SYSCALL_FORK_NUMBER: {
            sched::Task* child = sched::fork_current_task(tf);
            ret = child ? static_cast<i64>(child->pid) : -1;
            break;
        }
        case MINIOS_PROC_SYSCALL_WAIT_NUMBER: {
            ret = static_cast<i64>(sched::wait_pid(static_cast<u32>(a0)));
            break;
        }
        case MINIOS_PROC_SYSCALL_MMAP_NUMBER: {
            vaddr_t hint = a0;
            usize len = static_cast<usize>(a1);
            u32 prot = static_cast<u32>(a2);
            vaddr_t mapped = mm::mm_mmap_anon(cur->mm, hint, len, prot);
            ret = mapped != 0 ? static_cast<i64>(mapped) : -1;
            break;
        }
        case MINIOS_PROC_SYSCALL_MUNMAP_NUMBER: {
            ret = mm::mm_munmap(cur->mm, a0, static_cast<usize>(a1)) ? 0 : -1;
            break;
        }
        case MINIOS_PROC_SYSCALL_MPROTECT_NUMBER: {
            ret = mm::mm_mprotect(cur->mm, a0, static_cast<usize>(a1), static_cast<u32>(a2)) ? 0 : -1;
            break;
        }
        case MINIOS_PROC_SYSCALL_BRK_NUMBER: {
            ret = static_cast<i64>(mm::mm_brk(cur->mm, a0));
            break;
        }
        case MINIOS_PROC_SYSCALL_MMAP_FILE_NUMBER: {
            // a0 = fd, a1 = offset, a2 = length, a3 = prot | (shared ? VM_SHARED :
            // 0)
            i32 fd = static_cast<i32>(a0);
            fs::File* f = cur->fd_table ? cur->fd_table->get(fd) : nullptr;
            if (!f) {
                ret = -1;
                break;
            }
            bool shared = (static_cast<u32>(a3) & mm::MINIOS_MM_VMA_SHARED_MASK) != 0;
            vaddr_t mapped = mm::mm_mmap_file(cur->mm, f, a1, static_cast<usize>(a2), static_cast<u32>(a3), shared);
            ret = mapped != 0 ? static_cast<i64>(mapped) : -1;
            break;
        }
        case MINIOS_PROC_SYSCALL_MMAP_HUGE_NUMBER: {
            // a0 = length, a1 = prot
            vaddr_t mapped = mm::mm_mmap_huge(cur->mm, static_cast<usize>(a0), static_cast<u32>(a1));
            ret = mapped != 0 ? static_cast<i64>(mapped) : -1;
            break;
        }
        case MINIOS_PROC_SYSCALL_SLEEP_NUMBER: {
            sched::sleep_ticks(a0);
            ret = 0;
            break;
        }
        default: {
            lib::kprintf("[syscall] Unknown syscall nr=%lu from pid=%u\n", nr, cur->pid);
            ret = -1;
            break;
        }
    }

done:
    tf->regs[10] = static_cast<u64>(ret);  // Return value in a0
}

#ifdef MINIOS_MM_VMA_BENCH_ENABLED
// 每个映射之间留一页，避免被合并。倒序插入，每轮查找同样数量的地址。
static void measure_vmas(usize count) {
    auto* const space = mm::mm_create();
    KASSERT(space, "benchmark address space");
    constexpr usize MINIOS_MM_VMA_PROBE_COUNT = 1024;
    constexpr auto MINIOS_MM_VMA_STRIDE_BYTES = 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto base = mm::MINIOS_MM_USER_MMAP_BASE;
    const auto begin = arch::read_time();
    for (usize i = count; i > 0; --i) {
        const auto address = base + (i - 1) * MINIOS_MM_VMA_STRIDE_BYTES;
        KASSERT(mm::mm_mmap_anon(space, address, mm::MINIOS_MM_PAGE_SIZE_BYTES, mm::MINIOS_MM_VMA_READ_MASK) == address,
                "VMA insert");
    }
    const auto lookup = arch::read_time();
    for (usize i = 0; i < MINIOS_MM_VMA_PROBE_COUNT; ++i) {
        const auto index = (i * 4051 + 17) % count;
        const auto va = base + index * MINIOS_MM_VMA_STRIDE_BYTES;
        auto* const area = mm::mm_find_vma(space, va);
        KASSERT(area && area->start == va, "VMA lookup");
    }
    const auto release = arch::read_time();
    KASSERT(mm::mm_munmap(space, base, count * MINIOS_MM_VMA_STRIDE_BYTES) && space->vmas.empty(), "VMA unmap");
    const auto end = arch::read_time();
    mm::mm_destroy(space);
    lib::kprintf("[vma-bench] n=%lu insert=%lu lookup1024=%lu release=%lu ticks\n", count, lookup - begin,
                 release - lookup, end - release);
}
#endif

void run_phase5_selftest() {
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
    measure_vmas(64);
    measure_vmas(1024);
    measure_vmas(16384);
#endif
    // 用未运行的独立页表观察稀疏映射。数据页和各级页表分开计数。
    constexpr usize MINIOS_PROC_TEST_SPARSE_BYTES = 4ULL << 30;
    constexpr u32 MINIOS_PROC_TEST_RW_MASK = mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK;
    auto* const space = mm::mm_create();
    KASSERT(space, "missing sparse test address space");
    const auto base = mm::mm_mmap_anon(space, 0, MINIOS_PROC_TEST_SPARSE_BYTES, MINIOS_PROC_TEST_RW_MASK);
    KASSERT(base == mm::MINIOS_MM_USER_MMAP_BASE && !mm::mm_mmap_anon(space, base, 1, MINIOS_PROC_TEST_RW_MASK),
            "VMA overlap");
    const auto end = base + MINIOS_PROC_TEST_SPARSE_BYTES;
    KASSERT(mm::sv39::next_populated(space->page_table, base, end) == end, "eager allocation");
    const vaddr_t probes[] = {base, base + MINIOS_PROC_TEST_SPARSE_BYTES / 2, end - mm::MINIOS_MM_PAGE_SIZE_BYTES};
    paddr_t pages[3]{};
    for (usize i = 0; i < 3; ++i) {
        KASSERT(mm::do_page_fault(space, probes[i], arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE), "sparse write");
        KASSERT(mm::sv39::translate(space->page_table, probes[i], pages[i]), "missing sparse page");
    }
    KASSERT(space->demand_faults == 3 && pages[0] != pages[1] && pages[1] != pages[2] && pages[0] != pages[2],
            "expected three independent data pages");
    KASSERT(mm::mm_munmap(space, probes[1], mm::MINIOS_MM_PAGE_SIZE_BYTES), "partial munmap");
    KASSERT(!mm::do_page_fault(space, probes[1], arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE), "hole repopulated");
    KASSERT(mm::mm_mmap_anon(space, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_PROC_TEST_RW_MASK) == probes[1],
            "gap not reused");
    KASSERT(space->vmas.next->next == &space->vmas, "adjacent mappings not merged");
    KASSERT(mm::mm_munmap(space, base, MINIOS_PROC_TEST_SPARSE_BYTES), "sparse unmap");
    KASSERT(space->vmas.empty() && mm::sv39::next_populated(space->page_table, base, end) == end, "remaining mapping");
    mm::mm_destroy(space);
    for (const auto page : pages) {
        KASSERT(mm::buddy::pa_to_page(page)->refcount.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == 0,
                "data page leaked");
    }
    lib::kprintf("[phase5] 3 data pages, hole, merge and release: PASS\n");

    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf(
        "[phase5] Loading real RISC-V ELF64 U-Mode program (VMA / COW / "
        "mmap)\n");
    lib::kprintf("------------------------------------------------------------\n");

    usize elf_size = static_cast<usize>(_binary_user_phase5_end - _binary_user_phase5_start);
    mm::MmStruct* mm = mm::mm_create();
    KASSERT(mm != nullptr, "mm_create failed");

    elf::LoadResult loaded = elf::load(mm, _binary_user_phase5_start, elf_size);
    KASSERT(loaded.ok, "ELF64 load failed");
    lib::kprintf("[phase5] ELF64 loaded (%lu bytes): entry=0x%016lx, user_sp=0x%016lx\n", static_cast<u64>(elf_size),
                 loaded.entry_pc, loaded.user_sp);

    sched::Task* user_task = sched::spawn_user_task("phase5_user", mm, loaded.entry_pc, loaded.user_sp);
    KASSERT(user_task != nullptr, "spawn_user_task failed");

    while (user_task->state != sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE ||
           user_task->on_cpu.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        sched::yield();
    }
    u64 parent_demand = user_task->mm->demand_faults;
    u64 parent_cow = user_task->mm->cow_faults;
    i32 exit_code = sched::wait_pid(user_task->pid);

#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    const auto scan = mm::vmscan::stats();
    KASSERT(scan.swap_ins > 0 && scan.swap_used_slots == 0, "automatic swap readback or cleanup");
    lib::kprintf("[reclaim] swap readback + release: PASS (in=%lu)\n", scan.swap_ins);
#endif
    KASSERT(exit_code == 0, "Phase 5 U-Mode test exited with non-zero status!");
    KASSERT(parent_demand >= 7, "Expected stack + three sparse + one reused + two anonymous pages");
    KASSERT(parent_cow >= 1, "Expected >= 1 COW page fault on parent write after fork!");

    lib::kprintf(
        "[phase5] U-Mode ELF64 + Demand Paging (faults=%lu) + COW fork "
        "(cow=%lu): PASS\n",
        parent_demand, parent_cow);
}

void install_user_binaries() {
    fs::mkdir("/bin");
    KASSERT(write_embedded_bin("/bin/ush", _binary_user_ush_start, _binary_user_ush_end), "Failed to install /bin/ush");
    KASSERT(write_embedded_bin("/bin/hello", _binary_user_hello_start, _binary_user_hello_end),
            "Failed to install /bin/hello");
    KASSERT(write_embedded_bin("/bin/crash", _binary_user_crash_start, _binary_user_crash_end),
            "Failed to install /bin/crash");
    lib::kprintf(
        "[init] Installed U-Mode ELF64 binaries into /bin: ush (%lu B), hello "
        "(%lu B), crash (%lu B)\n",
        static_cast<u64>(_binary_user_ush_end - _binary_user_ush_start),
        static_cast<u64>(_binary_user_hello_end - _binary_user_hello_start),
        static_cast<u64>(_binary_user_crash_end - _binary_user_crash_start));
}

void run_user_exec_selftest() {
    // 1. Verify /bin/hello runs cleanly in U-Mode and exits 0
    {
        mm::MmStruct* mm = mm::mm_create();
        usize sz = static_cast<usize>(_binary_user_hello_end - _binary_user_hello_start);
        elf::LoadResult loaded = elf::load(mm, _binary_user_hello_start, sz);
        KASSERT(loaded.ok, "load /bin/hello failed");
        sched::Task* t = sched::spawn_user_task("hello", mm, loaded.entry_pc, loaded.user_sp);
        KASSERT(sched::wait_pid(t->pid) == 0, "/bin/hello exited non-zero");
    }
    // 2. Verify /bin/crash triggers U-Mode SIGSEGV (-11) WITHOUT panicking
    // kernel!
    {
        mm::MmStruct* mm = mm::mm_create();
        usize sz = static_cast<usize>(_binary_user_crash_end - _binary_user_crash_start);
        elf::LoadResult loaded = elf::load(mm, _binary_user_crash_start, sz);
        KASSERT(loaded.ok, "load /bin/crash failed");
        sched::Task* t = sched::spawn_user_task("crash", mm, loaded.entry_pc, loaded.user_sp);
        i32 code = sched::wait_pid(t->pid);
        KASSERT(code == -11, "Expected /bin/crash to terminate with SIGSEGV (-11)!");
    }
    lib::kprintf(
        "[phase9] U-Mode /bin/hello + /bin/crash SIGSEGV hardware "
        "isolation: PASS\n");
}

[[noreturn]] void launch_user_shell() {
    drivers::uart::enable_rx_irq();

    for (;;) {
        usize sz = static_cast<usize>(_binary_user_ush_end - _binary_user_ush_start);
        mm::MmStruct* mm = mm::mm_create();
        KASSERT(mm != nullptr, "ush mm_create failed");
        elf::LoadResult loaded = elf::load(mm, _binary_user_ush_start, sz);
        KASSERT(loaded.ok, "Failed to load /bin/ush ELF64");

        sched::Task* ush = sched::spawn_user_task("ush", mm, loaded.entry_pc, loaded.user_sp);
        KASSERT(ush != nullptr, "Failed to spawn U-Mode ush");

        i32 code = sched::wait_pid(ush->pid);
        if (code == 0) {
            lib::kprintf(
                "\n[init] U-Mode shell exited cleanly. Shutting down via "
                "OpenSBI SRST...\n");
            sbi::shutdown(false);
        }
        lib::kprintf(
            "\n[init] U-Mode shell exited abnormally (code=%d); respawning "
            "/bin/ush...\n",
            code);
    }
}

}  // namespace proc::syscall
