#pragma once
#include <abi/options.hpp>

namespace command {
enum class CopyMode : uint8_t { MINIOS_ABI_COPY_KEEP_SOURCE, MINIOS_ABI_COPY_REMOVE_SOURCE };

using Handler = void (*)(const ParsedCmd&);
struct Builtin {
    const char* name;
    const char* usage;
    const char* desc;
    int32_t min_arguments;
    Handler run;
    [[nodiscard]] constexpr bool ends_session() const { return this->run == nullptr; }
};

// 名称、最少参数数目（不含命令名）、帮助、补全和动作在同一行登记。
// 两端用各自的 Actions 绑定平台操作。别名共享处理函数，空动作表示结束会话。
// 表只读，查找不分配、不持锁。返回指针具有静态生命周期，未找到返回空。
template<class Actions>
struct Registry {
    static constexpr Builtin MINIOS_ABI_SHELL_BUILTIN_TABLE[] = {
        {"help", "help", "Show commands and keyboard shortcuts", 0, Actions::run_help},
        {"ls", "ls [-l] [path]", "List directory contents (colored)", 0, Actions::run_ls},
        {"ll", "ll [path]", "Long directory listing (alias for ls -l)", 0, Actions::run_ll},
        {"cd", "cd [path|-]", "Change current working directory", 0, Actions::run_cd},
        {"pwd", "pwd", "Print current working directory", 0, Actions::run_pwd},
        {"cat", "cat <path>", "Print file contents", 1, Actions::run_cat},
        {"head", "head [-n N] <path>", "Print first N lines of a file (default 10)", 1, Actions::run_head},
        {"wc", "wc <path>", "Count lines, words, and bytes", 1, Actions::run_wc},
        {"hexdump", "hexdump <path>", "Hex + ASCII dump of a file (first 256 B)", 1, Actions::run_hexdump},
        {"echo", "echo <text> [>|>> file]", "Print text or write/append to a file", 0, Actions::run_echo},
        {"write", "write <path> <text>", "Write text to a file and fsync", 2, Actions::run_write},
        {"fsync", "fsync <path>", "Retry sync without repeating a copy or append", 1, Actions::run_fsync},
        {"touch", "touch <path>", "Create empty file if not exists", 1, Actions::run_touch},
        {"mkdir", "mkdir <path>", "Create directory", 1, Actions::run_mkdir},
        {"rm", "rm <path>", "Remove file or empty directory", 1, Actions::run_rm},
        {"cp", "cp <src> <dst>", "Copy file", 2, Actions::run_cp},
        {"mv", "mv <src> <dst>", "Copy then remove source on successful sync", 2, Actions::run_mv},
        {"stat", "stat <path>", "Display file inode, type, size & links", 1, Actions::run_stat},
        {"df", "df", "Show minifs v3-ext4 Block Groups, Inodes & Extents", 0, Actions::run_df},
        {"free", "free", "Show Buddy, SLUB & Page Cache memory stats", 0, Actions::run_free},
        {"vmstat", "vmstat", "Show Deep MM stats (LRU, rmap, zswap, HugePages, KASAN)", 0, Actions::run_vmstat},
        {"ps", "ps", "List running / sleeping kernel & user tasks", 0, Actions::run_ps},
        {"mounts", "mounts", "Show mounted VFS filesystems", 0, Actions::run_mounts},
        {"uname", "uname [-a]", "Print kernel version & architecture", 0, Actions::run_uname},
        {"uptime", "uptime", "Show system uptime, ticks & CPU count", 0, Actions::run_uptime},
        {"history", "history", "Show command history", 0, Actions::run_history},
        {"clear", "clear", "Clear terminal screen (or Ctrl-L)", 0, Actions::run_clear},
        {"ping", "ping [lo|gw|a.b.c.d] [cnt]", "Send ICMP Echo Request (default gw)", 0, Actions::run_ping},
        {"ifconfig", "ifconfig", "Show network interfaces, MAC, NAPI & TCP stats", 0, Actions::run_ifconfig},
        {"arp", "arp", "Show ARP neighbor cache table", 0, Actions::run_arp},
        {"netstat", "netstat", "Show active TCP/UDP sockets, Cwnd & RTO", 0, Actions::run_netstat},
        {"dns", "dns <hostname>", "Resolve domain name via UDP DNS (10.0.2.3:53)", 1, Actions::run_dns},
        {"nslookup", "nslookup <hostname>", "Alias for dns", 1, Actions::run_dns},
        {"curl", "curl [-i|-I] [-o f] <url>", "Fetch HTTP/1.1 URL over reliable TCP", 1, Actions::run_curl},
        {"httpd", "httpd [port]", "Start built-in kernel HTTP status server", 0, Actions::run_httpd},
        {"bpf", "bpf", "Show mini-eBPF histogram map with bar chart", 0, Actions::run_bpf},
        {"run_container", "run_container [name] [mem_pg]",
         "Launch isolated container (PID NS=1 + OverlayFS + Cgroup v2)", 0, Actions::run_container},
        {"reboot", "reboot", "Cold reboot via OpenSBI SRST", 0, Actions::run_reboot},
        {"poweroff", "poweroff", "Clean shutdown via OpenSBI SRST", 0, nullptr},
        {"exit", "exit", "Exit the interactive shell", 0, nullptr},
    };
    static constexpr auto MINIOS_ABI_SHELL_BUILTIN_COUNT = sizeof(MINIOS_ABI_SHELL_BUILTIN_TABLE) / sizeof(Builtin);

    [[nodiscard]] static constexpr const Builtin* find(const char* name) {
        for (const auto& entry : MINIOS_ABI_SHELL_BUILTIN_TABLE) {
            if (same_word(name, entry.name)) {
                return &entry;
            }
        }
        return nullptr;
    }

    // 参数数目已经过分发器检查。读命令允许先读完再覆盖自己，例如 cat file > file。
    // 复制同时保护源和目标。所有操作数都要在第一次修改前核对，尤其是多参数 rm。
    template<class Check>
    [[nodiscard]] static bool check_redirect(const ParsedCmd& pc, Handler run, Check separate) {
        if (run == Actions::run_curl) {
            const auto options = download_options(pc);
            if (!options.output) {
                return true;
            }
            return separate(options.output);
        }
        const auto creates = run == Actions::run_touch || run == Actions::run_mkdir;
        const auto updates = run == Actions::run_write || run == Actions::run_fsync;
        int32_t count = 0;
        if (run == Actions::run_cp || run == Actions::run_mv) {
            count = 2;
        } else if (run == Actions::run_rm) {
            count = pc.argc - 1;
        } else if (creates || updates) {
            count = 1;
        }
        for (int32_t i = 1; i <= count; ++i) {
            const auto valid = separate(pc.argv[i]);
            if (!valid) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] static consteval bool unique_names() {
        for (const auto& entry : MINIOS_ABI_SHELL_BUILTIN_TABLE) {
            if (!*entry.name || find(entry.name) != &entry) {
                return false;
            }
        }
        return true;
    }
};
}  // namespace command
