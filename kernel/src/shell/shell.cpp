#include <arch/sbi.hpp>
#include <bpf/minibpf.hpp>
#include <drivers/uart.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <net/net.hpp>
#include <sched/sched.hpp>
#include <shell/shell.hpp>

namespace shell {

namespace {

i32 tokenize(char* line, char* argv[], i32 max_args) {
    i32 argc = 0;
    char* p = line;
    while (*p && argc < max_args) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        argv[argc++] = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
            ++p;
        }
        if (*p) {
            *p++ = '\0';
        }
    }
    return argc;
}

void cmd_ls(const char* path) {
    auto* ents = new fs::DirEntryInfo[32];
    usize n = fs::readdir(path, ents, 32);
    for (usize i = 0; i < n; ++i) {
        const char* kind = (ents[i].type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) ? "DIR " : "FILE";
        lib::kprintf("  %s  ino=%3lu  size=%6lu  %s\n", kind, ents[i].ino, ents[i].size, ents[i].name);
    }
    delete[] ents;
}

void cmd_cat(const char* path) {
    fs::File* f = fs::open(path, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!f) {
        lib::kprintf("cat: cannot open '%s'\n", path);
        return;
    }
    char buf[256];
    while (true) {
        isize n = fs::read(f, buf, sizeof(buf) - 1);
        if (n <= 0) {
            break;
        }
        buf[n] = '\0';
        lib::kprintf("%s", buf);
    }
    fs::close(f);
    lib::kprintf("\n");
}

}  // namespace

bool exec_line(const char* raw_line) {
    static char buf[abi::MINIOS_ABI_EXEC_ARGUMENT_BYTES];
    strncpy(buf, raw_line, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    char* argv[abi::MINIOS_ABI_EXEC_ARG_LIMIT];
    i32 argc = tokenize(buf, argv, abi::MINIOS_ABI_EXEC_ARG_LIMIT);
    if (argc == 0) {
        return true;
    }

    const char* cmd = argv[0];
    if (strcmp(cmd, "help") == 0) {
        lib::kprintf("minios built-in commands:\n");
        lib::kprintf("  help                  Show this help\n");
        lib::kprintf("  ls [path]             List directory entries (default /)\n");
        lib::kprintf("  cat <path>            Print file contents (try /proc/meminfo, /proc/stat)\n");
        lib::kprintf("  write <path> <text>   Write text to a file and fsync\n");
        lib::kprintf("  mkdir <path>          Create directory\n");
        lib::kprintf("  rm <path>             Unlink file\n");
        lib::kprintf("  ps                    List active tasks/threads\n");
        lib::kprintf("  free                  Show Buddy + SLUB + Page Cache stats (/proc/meminfo)\n");
        lib::kprintf("  df                    Show minifs v3-ext4 Block Groups, Inodes & Extent stats\n");
        lib::kprintf("  mounts                Show mounted VFS filesystems (/proc/mounts)\n");
        lib::kprintf("  ping [lo|gw]          Send ICMP Echo Request (127.0.0.1 or 10.0.2.2)\n");
        lib::kprintf("  bpf                   Show mini-eBPF map histogram buckets\n");
        lib::kprintf("  poweroff              Shut down cleanly via OpenSBI SRST\n");
    } else if (strcmp(cmd, "ls") == 0) {
        cmd_ls(argc >= 2 ? argv[1] : "/");
    } else if (strcmp(cmd, "cat") == 0) {
        if (argc < 2) {
            lib::kprintf("usage: cat <path>\n");
        } else {
            cmd_cat(argv[1]);
        }
    } else if (strcmp(cmd, "write") == 0) {
        if (argc < 3) {
            lib::kprintf("usage: write <path> <text>\n");
        } else {
            fs::File* f = fs::open(argv[1], fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                                fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
            if (!f) {
                lib::kprintf("write: failed to open '%s'\n", argv[1]);
            } else {
                fs::write(f, argv[2], strlen(argv[2]));
                fs::fsync(f);
                fs::close(f);
            }
        }
    } else if (strcmp(cmd, "mkdir") == 0) {
        if (argc < 2 || !fs::mkdir(argv[1])) {
            lib::kprintf("mkdir failed\n");
        }
    } else if (strcmp(cmd, "rm") == 0) {
        if (argc < 2 || !fs::unlink(argv[1])) {
            lib::kprintf("rm failed\n");
        }
    } else if (strcmp(cmd, "ps") == 0) {
        sched::dump_ps();
    } else if (strcmp(cmd, "free") == 0) {
        cmd_cat("/proc/meminfo");
    } else if (strcmp(cmd, "df") == 0) {
        fs::MiniFsStats st{};
        if (!fs::get_minifs_stats(st)) {
            lib::kprintf("df: minifs not mounted\n");
        } else {
            u64 tot_mib = ((st.total_blocks + 1ULL) * static_cast<u64>(4)) / static_cast<u64>(1024);
            u64 free_mib = (st.free_blocks * static_cast<u64>(4)) / static_cast<u64>(1024);
            lib::kprintf("Filesystem    Groups   Size(MiB)  Free(MiB)     Inodes  FreeInodes  ExtMerge  ExtSplit\n");
            lib::kprintf("minifs-v%u   %6u   %9lu  %9lu  %9lu  %10lu  %8lu  %8lu\n", st.version, st.num_groups, tot_mib,
                         free_mib, st.total_inodes, st.free_inodes, st.ext_coalesces, st.ext_tree_splits);
        }
    } else if (strcmp(cmd, "mounts") == 0) {
        cmd_cat("/proc/mounts");
    } else if (strcmp(cmd, "ping") == 0) {
        u32 target = (argc >= 2 && strcmp(argv[1], "gw") == 0) ? net::MINIOS_NET_IPV4_GATEWAY_ADDR
                                                               : net::MINIOS_NET_IPV4_LOOPBACK_ADDR;
        i64 rtt = net::ping(target, 1, 100);
        if (rtt >= 0) {
            lib::kprintf("64 bytes reply: rtt=%ld ticks\n", rtt);
        } else {
            lib::kprintf("ping: request timed out\n");
        }
    } else if (strcmp(cmd, "bpf") == 0) {
        lib::kprintf("Mini-eBPF Map buckets: b0=%lu b1=%lu b2=%lu b3=%lu\n", bpf::map_get(0), bpf::map_get(1),
                     bpf::map_get(2), bpf::map_get(3));
    } else if (strcmp(cmd, "poweroff") == 0 || strcmp(cmd, "exit") == 0) {
        return false;
    } else {
        lib::kprintf("Unknown command: '%s' (type 'help')\n", cmd);
    }
    return true;
}

void run_selftests() {
    lib::kprintf("\n[phase9] Running Shell command dispatch self-test:\n");
    KASSERT(exec_line("mounts"), "shell mounts failed");
    KASSERT(exec_line("free"), "shell free failed");
    KASSERT(exec_line("df"), "shell df failed");
    KASSERT(exec_line("ps"), "shell ps failed");
    KASSERT(exec_line("write /tmp/sh_test.txt minios-shell-ok"), "shell write failed");
    KASSERT(exec_line("cat /tmp/sh_test.txt"), "shell cat failed");
    KASSERT(exec_line("bpf"), "shell bpf failed");
    KASSERT(!exec_line("poweroff"), "shell poweroff should return false");
    lib::kprintf("[phase9] Shell commands (mounts/free/ps/write/cat/bpf/poweroff): PASS\n");
}

[[noreturn]] void run_interactive() {
    lib::kprintf("\n============================================================\n");
    lib::kprintf("Welcome to minios interactive shell! Type 'help' for commands.\n");
    lib::kprintf("============================================================\n");

    static char line[abi::MINIOS_ABI_EXEC_ARGUMENT_BYTES];
    for (;;) {
        lib::kprintf("minios> ");
        usize pos = 0;
        for (;;) {
            i32 ch = drivers::uart::getc();
            if (ch < 0) {
                sched::sleep_ticks(1);
                continue;
            }
            if (ch == '\r' || ch == '\n') {
                drivers::uart::putc('\n');
                line[pos] = '\0';
                break;
            }
            if ((ch == '\b' || ch == 127) && pos > 0) {
                --pos;
                drivers::uart::puts("\b \b");
                continue;
            }
            if (ch >= 32 && ch < 127 && pos + 1 < sizeof(line)) {
                line[pos++] = static_cast<char>(ch);
                drivers::uart::putc(static_cast<char>(ch));
            }
        }

        if (!exec_line(line)) {
            lib::kprintf("[minios] Powering off via OpenSBI SRST...\n");
            sbi::shutdown();
        }
    }
}

}  // namespace shell
