#include <abi/path.hpp>
#include <arch/sbi.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <bpf/minibpf.hpp>
#include <drivers/uart.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <net/net.hpp>
#include <proc/container.hpp>
#include <sched/sched.hpp>
#include <shell/shell.hpp>

namespace shell {

namespace {

// ===========================================================================
// ANSI / VT100 Terminal Color Helpers
// ===========================================================================
constexpr const char* MINIOS_SHELL_ANSI_RESET_CODE = "\033[0m";
constexpr const char* MINIOS_SHELL_ANSI_BOLD_CODE = "\033[1m";
constexpr const char* MINIOS_SHELL_ANSI_DIM_CODE = "\033[2m";
constexpr const char* MINIOS_SHELL_ANSI_RED_CODE = "\033[1;31m";
constexpr const char* MINIOS_SHELL_ANSI_GREEN_CODE = "\033[1;32m";
constexpr const char* MINIOS_SHELL_ANSI_YELLOW_CODE = "\033[1;33m";
constexpr const char* MINIOS_SHELL_ANSI_BLUE_CODE = "\033[1;34m";
constexpr const char* MINIOS_SHELL_ANSI_CYAN_CODE = "\033[1;36m";

// ===========================================================================
// Shell State (static storage -> keeps every function stack frame tiny!)
// ===========================================================================
constexpr usize MINIOS_SHELL_INPUT_LINE_BYTES = abi::MINIOS_ABI_EXEC_ARGUMENT_BYTES;
constexpr usize MINIOS_SHELL_INPUT_PATH_BYTES = abi::MINIOS_ABI_FILE_PATH_BYTES;
constexpr usize MINIOS_SHELL_HISTORY_ENTRY_LIMIT = 32;
constexpr usize MINIOS_SHELL_INPUT_ARG_LIMIT = abi::MINIOS_ABI_EXEC_ARG_LIMIT;
constexpr usize MINIOS_SHELL_INPUT_COMPLETION_LIMIT = 64;

// 这里只有一个交互终端。编辑器、补全和内建命令串行复用静态缓冲，避免占用 16 KiB 内核栈。
char g_cwd[MINIOS_SHELL_INPUT_PATH_BYTES] = "/";
char g_prev_cwd[MINIOS_SHELL_INPUT_PATH_BYTES] = "/";

char g_history[MINIOS_SHELL_HISTORY_ENTRY_LIMIT][MINIOS_SHELL_INPUT_LINE_BYTES];
usize g_hist_count = 0;  // Total commands ever pushed
usize g_hist_len = 0;    // Stored entries (<= MAX_HISTORY)

char g_line[MINIOS_SHELL_INPUT_LINE_BYTES];
char g_saved_draft[MINIOS_SHELL_INPUT_LINE_BYTES];
usize g_len = 0;
usize g_cursor = 0;

struct CompleteItem {
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    bool is_dir;
};
CompleteItem g_comp_items[MINIOS_SHELL_INPUT_COMPLETION_LIMIT];

struct CmdMeta {
    const char* name;
    const char* usage;
    const char* desc;
};

constexpr CmdMeta MINIOS_SHELL_BUILTIN_COMMAND_TABLE[] = {
    {"help", "help", "Show available commands & keyboard shortcuts"},
    {"ls", "ls [-l] [path]", "List directory contents (colored)"},
    {"ll", "ll [path]", "Long directory listing (alias for ls -l)"},
    {"cd", "cd [path|-]", "Change current working directory"},
    {"pwd", "pwd", "Print current working directory"},
    {"cat", "cat <path>", "Print file contents"},
    {"head", "head [-n N] <path>", "Print first N lines of a file (default 10)"},
    {"wc", "wc <path>", "Count lines, words, and bytes"},
    {"hexdump", "hexdump <path>", "Hex + ASCII dump of a file (first 256 B)"},
    {"echo", "echo <text> [>|>> file]", "Print text or write/append to a file"},
    {"write", "write <path> <text>", "Write text to a file and fsync"},
    {"touch", "touch <path>", "Create empty file if not exists"},
    {"mkdir", "mkdir <path>", "Create directory"},
    {"rm", "rm <path>", "Remove file or empty directory"},
    {"cp", "cp <src> <dst>", "Copy file"},
    {"mv", "mv <src> <dst>", "Move / rename file"},
    {"stat", "stat <path>", "Display file inode, type, size & links"},
    {"df", "df", "Show minifs v3-ext4 Block Groups, Inodes & Extents"},
    {"free", "free", "Show Buddy, SLUB & Page Cache memory stats"},
    {"vmstat", "vmstat", "Show Deep MM stats (LRU, rmap, zswap, HugePages, KASAN)"},
    {"ps", "ps", "List running / sleeping kernel & user tasks"},
    {"mounts", "mounts", "Show mounted VFS filesystems"},
    {"uname", "uname [-a]", "Print kernel version & architecture"},
    {"uptime", "uptime", "Show system uptime, ticks & CPU count"},
    {"history", "history", "Show command history"},
    {"clear", "clear", "Clear terminal screen (or Ctrl-L)"},
    {"ping", "ping [lo|gw|a.b.c.d] [cnt]", "Send ICMP Echo Request (default gw)"},
    {"ifconfig", "ifconfig", "Show network interfaces, MAC, NAPI & TCP stats"},
    {"arp", "arp", "Show ARP neighbor cache table"},
    {"netstat", "netstat", "Show active TCP/UDP sockets, Cwnd & RTO"},
    {"dns", "dns <hostname>", "Resolve domain name via UDP DNS (10.0.2.3:53)"},
    {"nslookup", "nslookup <hostname>", "Alias for dns"},
    {"curl", "curl [-i|-I] [-o f] <url>", "Fetch HTTP/1.1 URL over reliable TCP"},
    {"httpd", "httpd [port]", "Start built-in kernel HTTP status server"},
    {"bpf", "bpf", "Show mini-eBPF histogram map with bar chart"},
    {"run_container", "run_container [name]", "Launch isolated container (PID NS=1 + OverlayFS + Cgroup v2)"},
    {"reboot", "reboot", "Cold reboot via OpenSBI SRST"},
    {"poweroff", "poweroff", "Clean shutdown via OpenSBI SRST"},
    {"exit", "exit", "Exit interactive shell & poweroff"},
};
constexpr usize MINIOS_SHELL_BUILTIN_COMMAND_COUNT =
    sizeof(MINIOS_SHELL_BUILTIN_COMMAND_TABLE) / sizeof(MINIOS_SHELL_BUILTIN_COMMAND_TABLE[0]);

// ===========================================================================
// Path Resolution & Normalization (supports ., .., relative & absolute paths)
// ===========================================================================

void resolve_path(const char* input, char* out, usize cap) {
    paths::normalize(g_cwd, input, out, cap);
}

// ===========================================================================
// Low-level ANSI Terminal Output & Line Editor Helpers
// ===========================================================================

void print_prompt() {
    lib::kprintf("%sroot@minios%s:%s%s%s# ", MINIOS_SHELL_ANSI_GREEN_CODE, MINIOS_SHELL_ANSI_RESET_CODE,
                 MINIOS_SHELL_ANSI_BLUE_CODE, g_cwd, MINIOS_SHELL_ANSI_RESET_CODE);
}

// Redraw the entire current input line cleanly and position cursor at
// `g_cursor`
void redraw_line() {
    drivers::uart::puts("\r\033[K");  // Carriage return + Clear to end of line
    print_prompt();
    for (usize i = 0; i < g_len; ++i) {
        drivers::uart::putc(g_line[i]);
    }
    if (g_cursor < g_len) {
        lib::kprintf("\033[%luD", g_len - g_cursor);
    }
}

void history_push(const char* cmd) {
    if (!cmd || cmd[0] == '\0') {
        return;
    }
    // Deduplicate consecutive identical commands (like bash
    // HISTCONTROL=ignoredups)
    if (g_hist_len > 0) {
        usize last = (g_hist_count - 1) % MINIOS_SHELL_HISTORY_ENTRY_LIMIT;
        if (strcmp(g_history[last], cmd) == 0) {
            return;
        }
    }
    usize slot = g_hist_count % MINIOS_SHELL_HISTORY_ENTRY_LIMIT;
    strncpy(g_history[slot], cmd, MINIOS_SHELL_INPUT_LINE_BYTES - 1);
    g_history[slot][MINIOS_SHELL_INPUT_LINE_BYTES - 1] = '\0';
    ++g_hist_count;
    if (g_hist_len < MINIOS_SHELL_HISTORY_ENTRY_LIMIT) {
        ++g_hist_len;
    }
}

const char* history_get(usize rev_idx) {
    // rev_idx = 0 is most recent, rev_idx = g_hist_len - 1 is oldest
    if (rev_idx >= g_hist_len) {
        return nullptr;
    }
    usize slot = (g_hist_count - 1 - rev_idx) % MINIOS_SHELL_HISTORY_ENTRY_LIMIT;
    return g_history[slot];
}

// Read a byte with short spin timeout (so multi-byte ESC sequences never tear!)
i32 read_byte_timeout(u32 spin_iters) {
    for (u32 i = 0; i < spin_iters; ++i) {
        i32 c = drivers::uart::getc();
        if (c >= 0) {
            return c;
        }
        arch::cpu_relax();
    }
    return -1;
}

bool starts_with(const char* str, const char* prefix) {
    while (*prefix != '\0') {
        if (*str++ != *prefix++) {
            return false;
        }
    }
    return true;
}

usize common_prefix_len(usize count) {
    if (count == 0) {
        return 0;
    }
    usize plen = strlen(g_comp_items[0].name);
    for (usize i = 1; i < count; ++i) {
        usize j = 0;
        while (j < plen && g_comp_items[0].name[j] == g_comp_items[i].name[j]) {
            ++j;
        }
        plen = j;
    }
    return plen;
}

void insert_str_at_cursor(const char* s, usize slen) {
    if (slen == 0 || g_len + slen >= MINIOS_SHELL_INPUT_LINE_BYTES - 1) {
        return;
    }
    // Shift tail right
    for (usize i = g_len; i > g_cursor; --i) {
        g_line[i + slen - 1] = g_line[i - 1];
    }
    for (usize i = 0; i < slen; ++i) {
        g_line[g_cursor + i] = s[i];
    }
    g_len += slen;
    g_cursor += slen;
    g_line[g_len] = '\0';
}

// ===========================================================================
// Smart Tab Completion (Commands + VFS Files/Directories!)
// ===========================================================================

void handle_tab_complete(bool show_all_on_tie) {
    // Identify the token immediately before g_cursor
    usize tok_start = g_cursor;
    while (tok_start > 0 && g_line[tok_start - 1] != ' ' && g_line[tok_start - 1] != '\t' &&
           g_line[tok_start - 1] != ';') {
        --tok_start;
    }

    // Check whether this token is in command position (first word after start
    // or
    // ';')
    bool is_cmd_pos = true;
    for (usize i = 0; i < tok_start; ++i) {
        if (g_line[i] == ';') {
            is_cmd_pos = true;
        } else if (g_line[i] != ' ' && g_line[i] != '\t') {
            is_cmd_pos = false;
        }
    }

    static char token[MINIOS_SHELL_INPUT_PATH_BYTES];
    usize tok_len = g_cursor - tok_start;
    if (tok_len >= sizeof(token)) {
        tok_len = sizeof(token) - 1;
    }
    memcpy(token, &g_line[tok_start], tok_len);
    token[tok_len] = '\0';

    // If token contains '/', always treat as path completion
    bool has_slash = false;
    usize last_slash = 0;
    for (usize i = 0; i < tok_len; ++i) {
        if (token[i] == '/') {
            has_slash = true;
            last_slash = i;
        }
    }

    usize matches = 0;
    const char* match_prefix = token;

    if (is_cmd_pos && !has_slash) {
        // --- 1. Built-in Command Completion ---
        for (usize i = 0; i < MINIOS_SHELL_BUILTIN_COMMAND_COUNT && matches < MINIOS_SHELL_INPUT_COMPLETION_LIMIT;
             ++i) {
            if (starts_with(MINIOS_SHELL_BUILTIN_COMMAND_TABLE[i].name, token)) {
                strncpy(g_comp_items[matches].name, MINIOS_SHELL_BUILTIN_COMMAND_TABLE[i].name,
                        abi::MINIOS_ABI_FILE_NAME_LIMIT);
                g_comp_items[matches].name[abi::MINIOS_ABI_FILE_NAME_LIMIT] = '\0';
                g_comp_items[matches].is_dir = false;
                ++matches;
            }
        }
    } else {
        // --- 2. VFS Path Completion (live directory scan!) ---
        static char dir_part[MINIOS_SHELL_INPUT_PATH_BYTES];
        const char* base_part = token;
        if (has_slash) {
            if (last_slash == 0) {
                strncpy(dir_part, "/", sizeof(dir_part) - 1);
                dir_part[sizeof(dir_part) - 1] = '\0';
            } else {
                memcpy(dir_part, token, last_slash);
                dir_part[last_slash] = '\0';
            }
            base_part = token + last_slash + 1;
        } else {
            strncpy(dir_part, g_cwd, sizeof(dir_part) - 1);
            dir_part[sizeof(dir_part) - 1] = '\0';
            base_part = token;
        }
        match_prefix = base_part;

        static char resolved_dir[MINIOS_SHELL_INPUT_PATH_BYTES];
        resolve_path(dir_part, resolved_dir, sizeof(resolved_dir));

        auto* ents = new fs::DirEntryInfo[64];
        usize n = fs::readdir(resolved_dir, ents, 64);
        for (usize i = 0; i < n && matches < MINIOS_SHELL_INPUT_COMPLETION_LIMIT; ++i) {
            if (starts_with(ents[i].name, base_part)) {
                strncpy(g_comp_items[matches].name, ents[i].name, abi::MINIOS_ABI_FILE_NAME_LIMIT);
                g_comp_items[matches].name[abi::MINIOS_ABI_FILE_NAME_LIMIT] = '\0';
                g_comp_items[matches].is_dir = (ents[i].type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
                ++matches;
            }
        }
        delete[] ents;
    }

    if (matches == 0) {
        drivers::uart::putc('\a');  // Terminal bell on no match
        return;
    }

    usize already = strlen(match_prefix);
    if (matches == 1) {
        const char* full = g_comp_items[0].name;
        usize flen = strlen(full);
        if (flen > already) {
            insert_str_at_cursor(full + already, flen - already);
        }
        if (g_comp_items[0].is_dir) {
            insert_str_at_cursor("/", 1);
        } else {
            insert_str_at_cursor(" ", 1);
        }
        redraw_line();
        return;
    }

    // Multiple matches: fill longest common prefix if strictly longer than
    // current input
    usize lcp = common_prefix_len(matches);
    if (lcp > already) {
        insert_str_at_cursor(g_comp_items[0].name + already, lcp - already);
        redraw_line();
        return;
    }

    // Print all candidate completions neatly in columns (just like bash/zsh!)
    if (show_all_on_tie) {
        drivers::uart::putc('\n');
        for (usize i = 0; i < matches; ++i) {
            if (g_comp_items[i].is_dir) {
                lib::kprintf("  %s%s/%s", MINIOS_SHELL_ANSI_BLUE_CODE, g_comp_items[i].name,
                             MINIOS_SHELL_ANSI_RESET_CODE);
            } else {
                lib::kprintf("  %s", g_comp_items[i].name);
            }
            if ((i + 1) % 5 == 0 || i + 1 == matches) {
                drivers::uart::putc('\n');
            }
        }
        redraw_line();
    }
}

// ===========================================================================
// Tokenizer (supports 'single quotes', "double quotes", >, >> redirection)
// ===========================================================================

struct ParsedCmd {
    char* argv[MINIOS_SHELL_INPUT_ARG_LIMIT];
    i32 argc = 0;
    const char* redir_path = nullptr;
    bool redir_append = false;
};

void parse_single_cmd(char* seg, ParsedCmd& out) {
    out.argc = 0;
    out.redir_path = nullptr;
    out.redir_append = false;

    char* p = seg;
    bool next_is_redir = false;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }

        // Check '>' or '>>' redirection operator
        if (*p == '>') {
            ++p;
            out.redir_append = (*p == '>');
            if (out.redir_append) {
                ++p;
            }
            next_is_redir = true;
            continue;
        }

        // Parse token (handling quotes in-place)
        char* start = p;
        char* dst = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != '>') {
            if (*p == '"' || *p == '\'') {
                char q = *p++;
                while (*p != '\0' && *p != q) {
                    *dst++ = *p++;
                }
                if (*p == q) {
                    ++p;
                }
            } else {
                *dst++ = *p++;
            }
        }
        bool hit_redir = (*p == '>');
        if (*p != '\0' && !hit_redir) {
            ++p;
        }
        *dst = '\0';

        if (next_is_redir) {
            out.redir_path = start;
            next_is_redir = false;
        } else if (out.argc < static_cast<i32>(MINIOS_SHELL_INPUT_ARG_LIMIT)) {
            out.argv[out.argc++] = start;
        }

        if (hit_redir) {
            // Re-process '>' on next iteration
            // Note: *dst may have overwritten '>' only if dst == p; handle
            // cleanly:
            if (dst == p) {
                ++p;
                out.redir_append = (*p == '>');
                if (out.redir_append) {
                    ++p;
                }
                next_is_redir = true;
            }
        }
    }
}

// ===========================================================================
// Built-in Linux-style Commands
// ===========================================================================

void cmd_ls(const char* raw_path, bool long_fmt) {
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_path, path, sizeof(path));

    auto* ents = new fs::DirEntryInfo[64];
    usize n = fs::readdir(path, ents, 64);
    if (n == 0) {
        fs::Dentry* d = fs::path_lookup(path, false);
        if (!d) {
            lib::kprintf("%sls: cannot access '%s': No such file or directory%s\n", MINIOS_SHELL_ANSI_RED_CODE,
                         raw_path ? raw_path : path, MINIOS_SHELL_ANSI_RESET_CODE);
            delete[] ents;
            return;
        }
    }

    if (long_fmt) {
        for (usize i = 0; i < n; ++i) {
            bool is_dir = (ents[i].type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
            const char* perms = is_dir ? "drwxr-xr-x" : "-rw-r--r--";
            if (is_dir) {
                lib::kprintf("  %s  ino=%5lu  %8lu B  %s%s/%s\n", perms, ents[i].ino, ents[i].size,
                             MINIOS_SHELL_ANSI_BLUE_CODE, ents[i].name, MINIOS_SHELL_ANSI_RESET_CODE);
            } else {
                lib::kprintf("  %s  ino=%5lu  %8lu B  %s\n", perms, ents[i].ino, ents[i].size, ents[i].name);
            }
        }
    } else {
        for (usize i = 0; i < n; ++i) {
            if (ents[i].type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
                lib::kprintf("%s%s/%s  ", MINIOS_SHELL_ANSI_BLUE_CODE, ents[i].name, MINIOS_SHELL_ANSI_RESET_CODE);
            } else {
                lib::kprintf("%s  ", ents[i].name);
            }
        }
        if (n > 0) {
            lib::kprintf("\n");
        }
    }
    delete[] ents;
}

void cmd_cd(const char* target) {
    static char next[MINIOS_SHELL_INPUT_PATH_BYTES];
    if (!target || target[0] == '\0' || strcmp(target, "~") == 0) {
        strncpy(next, "/", sizeof(next) - 1);
        next[sizeof(next) - 1] = '\0';
    } else if (strcmp(target, "-") == 0) {
        strncpy(next, g_prev_cwd, sizeof(next) - 1);
        next[sizeof(next) - 1] = '\0';
        lib::kprintf("%s\n", next);
    } else {
        resolve_path(target, next, sizeof(next));
    }

    fs::Dentry* d = fs::path_lookup(next, false);
    if (!d) {
        lib::kprintf("%scd: %s: No such file or directory%s\n", MINIOS_SHELL_ANSI_RED_CODE, next,
                     MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    fs::Inode* ino = d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!ino || ino->type != fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        lib::kprintf("%scd: %s: Not a directory%s\n", MINIOS_SHELL_ANSI_RED_CODE, next, MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }

    strncpy(g_prev_cwd, g_cwd, sizeof(g_prev_cwd) - 1);
    g_prev_cwd[sizeof(g_prev_cwd) - 1] = '\0';
    strncpy(g_cwd, next, sizeof(g_cwd) - 1);
    g_cwd[sizeof(g_cwd) - 1] = '\0';
}

void cmd_cat(const char* raw_path) {
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_path, path, sizeof(path));

    fs::File* f = fs::open(path, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!f) {
        lib::kprintf("%scat: %s: No such file or directory%s\n", MINIOS_SHELL_ANSI_RED_CODE, path,
                     MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    char buf[256];
    char last_ch = '\n';
    while (true) {
        isize n = fs::read(f, buf, sizeof(buf) - 1);
        if (n <= 0) {
            break;
        }
        buf[n] = '\0';
        lib::kprintf("%s", buf);
        last_ch = buf[n - 1];
    }
    fs::close(f);
    if (last_ch != '\n') {
        lib::kprintf("\n");
    }
}

void cmd_head(const char* raw_path, i32 max_lines) {
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_path, path, sizeof(path));
    fs::File* f = fs::open(path, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!f) {
        lib::kprintf("%shead: %s: No such file%s\n", MINIOS_SHELL_ANSI_RED_CODE, path, MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    char buf[256];
    i32 lines = 0;
    bool printed_nl = true;
    while (lines < max_lines) {
        isize n = fs::read(f, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        for (isize i = 0; i < n && lines < max_lines; ++i) {
            drivers::uart::putc(buf[i]);
            printed_nl = (buf[i] == '\n');
            if (buf[i] == '\n') {
                ++lines;
            }
        }
    }
    fs::close(f);
    if (!printed_nl) {
        lib::kprintf("\n");
    }
}

void cmd_wc(const char* raw_path) {
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_path, path, sizeof(path));
    fs::File* f = fs::open(path, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!f) {
        lib::kprintf("%swc: %s: No such file%s\n", MINIOS_SHELL_ANSI_RED_CODE, path, MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    char buf[256];
    u64 lines = 0, words = 0, bytes = 0;
    bool in_word = false;
    while (true) {
        isize n = fs::read(f, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        bytes += static_cast<u64>(n);
        for (isize i = 0; i < n; ++i) {
            char c = buf[i];
            if (c == '\n') {
                ++lines;
            }
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                in_word = false;
            } else if (!in_word) {
                in_word = true;
                ++words;
            }
        }
    }
    fs::close(f);
    lib::kprintf("  %6lu lines  %6lu words  %6lu bytes  %s\n", lines, words, bytes, path);
}

void cmd_hexdump(const char* raw_path) {
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_path, path, sizeof(path));
    fs::File* f = fs::open(path, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!f) {
        lib::kprintf("%shexdump: %s: No such file%s\n", MINIOS_SHELL_ANSI_RED_CODE, path, MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    u8 buf[256];
    isize n = fs::read(f, buf, sizeof(buf));
    fs::close(f);
    if (n <= 0) {
        lib::kprintf("(empty file)\n");
        return;
    }
    for (isize off = 0; off < n; off += 16) {
        lib::kprintf("%08lx  ", static_cast<u64>(off));
        for (isize j = 0; j < 16; ++j) {
            if (off + j < n) {
                lib::kprintf("%02x ", buf[off + j]);
            } else {
                lib::kprintf("   ");
            }
            if (j == 7) {
                lib::kprintf(" ");
            }
        }
        lib::kprintf(" |");
        for (isize j = 0; j < 16 && off + j < n; ++j) {
            u8 c = buf[off + j];
            drivers::uart::putc((c >= 32 && c < 127) ? static_cast<char>(c) : '.');
        }
        lib::kprintf("|\n");
    }
}

void cmd_stat(const char* raw_path) {
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_path, path, sizeof(path));
    fs::Dentry* d = fs::path_lookup(path, false);
    if (!d) {
        lib::kprintf("%sstat: cannot stat '%s': No such file or directory%s\n", MINIOS_SHELL_ANSI_RED_CODE, path,
                     MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    fs::Inode* ino = d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!ino) {
        return;
    }
    const char* tname = (ino->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) ? "directory"
                        : (ino->type == fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) ? "regular file"
                        : (ino->type == fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE)    ? "pipe"
                        : (ino->type == fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE)  ? "socket"
                                                                                     : "special";
    const char* fstype = (ino->sb && ino->sb->fs_type[0]) ? ino->sb->fs_type : "vfs";
    lib::kprintf("  File: %s\n", path);
    lib::kprintf("  Size: %-12lu  Type: %s\n", ino->size, tname);
    lib::kprintf(" Inode: %-12lu Links: %-4u  FS: %s\n", ino->ino, ino->nlink, fstype);
}

bool cmd_cp(const char* raw_src, const char* raw_dst) {
    static char src[MINIOS_SHELL_INPUT_PATH_BYTES], dst[MINIOS_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_src, src, sizeof(src));
    resolve_path(raw_dst, dst, sizeof(dst));
    if (strcmp(src, dst) == 0) {
        lib::kprintf("%scp/mv: '%s' and '%s' are the same file%s\n", MINIOS_SHELL_ANSI_RED_CODE, src, dst,
                     MINIOS_SHELL_ANSI_RESET_CODE);
        return false;
    }

    fs::File* in = fs::open(src, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!in) {
        lib::kprintf("%scp: cannot open '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, src, MINIOS_SHELL_ANSI_RESET_CODE);
        return false;
    }
    fs::File* out =
        fs::open(dst, fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
    if (!out) {
        fs::close(in);
        lib::kprintf("%scp: cannot create '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, dst, MINIOS_SHELL_ANSI_RESET_CODE);
        return false;
    }
    char buf[512];
    while (true) {
        isize n = fs::read(in, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        fs::write(out, buf, static_cast<usize>(n));
    }
    fs::fsync(out);
    fs::close(out);
    fs::close(in);
    return true;
}

bool parse_ipv4(const char* s, u32& out_ip) {
    u32 octets[4]{};
    usize idx = 0;
    u32 val = 0;
    bool has_digit = false;
    for (usize i = 0;; ++i) {
        char c = s[i];
        if (c >= '0' && c <= '9') {
            val = val * 10 + static_cast<u32>(c - '0');
            if (val > 255) {
                return false;
            }
            has_digit = true;
        } else if (c == '.' || c == '\0') {
            if (!has_digit || idx >= 4) {
                return false;
            }
            octets[idx++] = val;
            val = 0;
            has_digit = false;
            if (c == '\0') {
                break;
            }
        } else {
            return false;
        }
    }
    if (idx != 4) {
        return false;
    }
    out_ip = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    return true;
}

i32 parse_uint(const char* s, i32 fallback) {
    if (!s || !s[0]) {
        return fallback;
    }
    i32 v = 0;
    for (usize i = 0; s[i] != '\0'; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return fallback;
        }
        v = v * 10 + (s[i] - '0');
    }
    return v > 0 ? v : fallback;
}

void cmd_help() {
    lib::kprintf("%sminios Interactive Shell (Linux-style CLI)%s\n", MINIOS_SHELL_ANSI_CYAN_CODE,
                 MINIOS_SHELL_ANSI_RESET_CODE);
    lib::kprintf(
        "%sShortcuts:%s Tab=补全(命令/路径)  ↑/↓=历史  ←/→=光标  "
        "Ctrl-A/E=行首/尾  Ctrl-U/K/W=删词  Ctrl-L=清屏  Ctrl-C=取消\n\n",
        MINIOS_SHELL_ANSI_YELLOW_CODE, MINIOS_SHELL_ANSI_RESET_CODE);
    for (usize i = 0; i < MINIOS_SHELL_BUILTIN_COMMAND_COUNT; ++i) {
        lib::kprintf("  %s%-26s%s  %s\n", MINIOS_SHELL_ANSI_GREEN_CODE, MINIOS_SHELL_BUILTIN_COMMAND_TABLE[i].usage,
                     MINIOS_SHELL_ANSI_RESET_CODE, MINIOS_SHELL_BUILTIN_COMMAND_TABLE[i].desc);
    }
}

void cmd_df() {
    fs::MiniFsStats st{};
    if (!fs::get_minifs_stats(st)) {
        lib::kprintf("df: minifs not mounted\n");
        return;
    }
    u64 tot_mib = ((st.total_blocks + 1ULL) * static_cast<u64>(4)) / static_cast<u64>(1024);
    u64 free_mib = (st.free_blocks * static_cast<u64>(4)) / static_cast<u64>(1024);
    lib::kprintf(
        "%sFilesystem    Groups   Size(MiB)  Free(MiB)     Inodes  "
        "FreeInodes  ExtMerge  ExtSplit%s\n",
        MINIOS_SHELL_ANSI_CYAN_CODE, MINIOS_SHELL_ANSI_RESET_CODE);
    lib::kprintf("minifs-v%u   %6u   %9lu  %9lu  %9lu  %10lu  %8lu  %8lu\n", st.version, st.num_groups, tot_mib,
                 free_mib, st.total_inodes, st.free_inodes, st.ext_coalesces, st.ext_tree_splits);
}

void cmd_bpf() {
    u64 b[4] = {bpf::map_get(0), bpf::map_get(1), bpf::map_get(2), bpf::map_get(3)};
    lib::kprintf("Mini-eBPF Map buckets: b0=%lu b1=%lu b2=%lu b3=%lu\n", b[0], b[1], b[2], b[3]);
    for (u32 i = 0; i < 4; ++i) {
        lib::kprintf("  bucket[%u] (%3lu): ", i, b[i]);
        u64 bars = b[i] > 40 ? 40 : b[i];
        lib::kprintf("%s", MINIOS_SHELL_ANSI_GREEN_CODE);
        for (u64 k = 0; k < bars; ++k) {
            drivers::uart::putc('#');
        }
        lib::kprintf("%s\n", MINIOS_SHELL_ANSI_RESET_CODE);
    }
}

// Execute a single parsed command (returns false to exit / poweroff)
bool exec_single(ParsedCmd& pc) {
    if (pc.argc == 0) {
        return true;
    }
    const char* cmd = pc.argv[0];

    if (strcmp(cmd, "help") == 0) {
        cmd_help();
    } else if (strcmp(cmd, "ls") == 0) {
        bool long_fmt = false;
        const char* path = nullptr;
        for (i32 i = 1; i < pc.argc; ++i) {
            if (strcmp(pc.argv[i], "-l") == 0 || strcmp(pc.argv[i], "-la") == 0 || strcmp(pc.argv[i], "-al") == 0) {
                long_fmt = true;
            } else {
                path = pc.argv[i];
            }
        }
        cmd_ls(path, long_fmt);
    } else if (strcmp(cmd, "ll") == 0) {
        cmd_ls(pc.argc >= 2 ? pc.argv[1] : nullptr, true);
    } else if (strcmp(cmd, "cd") == 0) {
        cmd_cd(pc.argc >= 2 ? pc.argv[1] : "/");
    } else if (strcmp(cmd, "pwd") == 0) {
        lib::kprintf("%s\n", g_cwd);
    } else if (strcmp(cmd, "cat") == 0) {
        if (pc.argc < 2) {
            lib::kprintf("usage: cat <path>\n");
        } else {
            for (i32 i = 1; i < pc.argc; ++i) {
                cmd_cat(pc.argv[i]);
            }
        }
    } else if (strcmp(cmd, "head") == 0) {
        i32 lines = 10;
        const char* path = nullptr;
        for (i32 i = 1; i < pc.argc; ++i) {
            if (strcmp(pc.argv[i], "-n") == 0 && i + 1 < pc.argc) {
                lines = parse_uint(pc.argv[++i], 10);
            } else {
                path = pc.argv[i];
            }
        }
        if (!path) {
            lib::kprintf("usage: head [-n N] <path>\n");
        } else {
            cmd_head(path, lines);
        }
    } else if (strcmp(cmd, "wc") == 0) {
        if (pc.argc < 2) {
            lib::kprintf("usage: wc <path>\n");
        } else {
            cmd_wc(pc.argv[1]);
        }
    } else if (strcmp(cmd, "hexdump") == 0) {
        if (pc.argc < 2) {
            lib::kprintf("usage: hexdump <path>\n");
        } else {
            cmd_hexdump(pc.argv[1]);
        }
    } else if (strcmp(cmd, "echo") == 0) {
        static char text[MINIOS_SHELL_INPUT_LINE_BYTES];
        usize w = 0;
        for (i32 i = 1; i < pc.argc; ++i) {
            if (i > 1 && w + 1 < sizeof(text)) {
                text[w++] = ' ';
            }
            const char* s = pc.argv[i];
            while (*s != '\0' && w + 1 < sizeof(text)) {
                text[w++] = *s++;
            }
        }
        if (w + 1 < sizeof(text)) {
            text[w++] = '\n';
        }
        text[w] = '\0';

        if (pc.redir_path != nullptr) {
            static char dst[MINIOS_SHELL_INPUT_PATH_BYTES];
            resolve_path(pc.redir_path, dst, sizeof(dst));
            u32 flags = fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK |
                        (pc.redir_append ? fs::MINIOS_FS_OPEN_APPEND_MASK : fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
            fs::File* f = fs::open(dst, flags);
            if (!f) {
                lib::kprintf("%secho: cannot open '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, dst,
                             MINIOS_SHELL_ANSI_RESET_CODE);
            } else {
                fs::write(f, text, w);
                fs::fsync(f);
                fs::close(f);
            }
        } else {
            lib::kprintf("%s", text);
        }
    } else if (strcmp(cmd, "write") == 0) {
        if (pc.argc < 3) {
            lib::kprintf("usage: write <path> <text...>\n");
        } else {
            static char dst[MINIOS_SHELL_INPUT_PATH_BYTES];
            resolve_path(pc.argv[1], dst, sizeof(dst));
            fs::File* f = fs::open(dst, fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                            fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
            if (!f) {
                lib::kprintf("%swrite: failed to open '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, dst,
                             MINIOS_SHELL_ANSI_RESET_CODE);
            } else {
                for (i32 i = 2; i < pc.argc; ++i) {
                    if (i > 2) {
                        fs::write(f, " ", 1);
                    }
                    fs::write(f, pc.argv[i], strlen(pc.argv[i]));
                }
                fs::fsync(f);
                fs::close(f);
            }
        }
    } else if (strcmp(cmd, "touch") == 0) {
        if (pc.argc < 2) {
            lib::kprintf("usage: touch <path>\n");
        } else {
            static char dst[MINIOS_SHELL_INPUT_PATH_BYTES];
            resolve_path(pc.argv[1], dst, sizeof(dst));
            fs::File* f = fs::open(dst, fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK);
            if (!f) {
                lib::kprintf("%stouch: cannot create '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, dst,
                             MINIOS_SHELL_ANSI_RESET_CODE);
            } else {
                fs::fsync(f);
                fs::close(f);
            }
        }
    } else if (strcmp(cmd, "mkdir") == 0) {
        if (pc.argc < 2) {
            lib::kprintf("usage: mkdir <path>\n");
        } else {
            static char dst[MINIOS_SHELL_INPUT_PATH_BYTES];
            resolve_path(pc.argv[1], dst, sizeof(dst));
            if (!fs::mkdir(dst)) {
                lib::kprintf("%smkdir: cannot create directory '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, dst,
                             MINIOS_SHELL_ANSI_RESET_CODE);
            }
        }
    } else if (strcmp(cmd, "rm") == 0) {
        if (pc.argc < 2) {
            lib::kprintf("usage: rm <path>\n");
        } else {
            for (i32 i = 1; i < pc.argc; ++i) {
                static char dst[MINIOS_SHELL_INPUT_PATH_BYTES];
                resolve_path(pc.argv[i], dst, sizeof(dst));
                if (!fs::unlink(dst)) {
                    lib::kprintf("%srm: cannot remove '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, dst,
                                 MINIOS_SHELL_ANSI_RESET_CODE);
                }
            }
        }
    } else if (strcmp(cmd, "cp") == 0) {
        if (pc.argc < 3) {
            lib::kprintf("usage: cp <src> <dst>\n");
        } else {
            cmd_cp(pc.argv[1], pc.argv[2]);
        }
    } else if (strcmp(cmd, "mv") == 0) {
        if (pc.argc < 3) {
            lib::kprintf("usage: mv <src> <dst>\n");
        } else if (cmd_cp(pc.argv[1], pc.argv[2])) {
            static char src[MINIOS_SHELL_INPUT_PATH_BYTES];
            resolve_path(pc.argv[1], src, sizeof(src));
            fs::unlink(src);
        }
    } else if (strcmp(cmd, "stat") == 0) {
        if (pc.argc < 2) {
            lib::kprintf("usage: stat <path>\n");
        } else {
            cmd_stat(pc.argv[1]);
        }
    } else if (strcmp(cmd, "ps") == 0) {
        sched::dump_ps();
    } else if (strcmp(cmd, "free") == 0) {
        cmd_cat("/proc/meminfo");
    } else if (strcmp(cmd, "vmstat") == 0) {
        cmd_cat("/proc/vmstat");
    } else if (strcmp(cmd, "df") == 0) {
        cmd_df();
    } else if (strcmp(cmd, "mounts") == 0) {
        cmd_cat("/proc/mounts");
    } else if (strcmp(cmd, "uname") == 0) {
        if (pc.argc >= 2 && strcmp(pc.argv[1], "-a") == 0) {
            lib::kprintf(
                "minios 0.9.3-ext4 riscv64 rv64gc Sv39 SMP (%u CPUs) "
                "Freestanding C++20\n",
                arch::smp::online_cpus());
        } else {
            lib::kprintf("minios\n");
        }
    } else if (strcmp(cmd, "uptime") == 0) {
        u64 t = arch::timer::ticks();
        u64 secs = t / 100ULL;
        u64 mins = secs / 60ULL;
        u64 rem_s = secs % 60ULL;
        lib::kprintf(
            " up %lu min %lu sec (%lu ticks @ 100 Hz), %u CPUs online, %lu "
            "tasks\n",
            mins, rem_s, t, arch::smp::online_cpus(), sched::total_tasks());
    } else if (strcmp(cmd, "history") == 0) {
        for (usize i = 0; i < g_hist_len; ++i) {
            usize rev = g_hist_len - 1 - i;
            lib::kprintf("  %3lu  %s\n", g_hist_count - g_hist_len + i + 1, history_get(rev));
        }
    } else if (strcmp(cmd, "clear") == 0) {
        drivers::uart::puts("\033[2J\033[H");
    } else if (strcmp(cmd, "ping") == 0) {
        u32 target = net::MINIOS_NET_IPV4_GATEWAY_ADDR;
        const char* label = "10.0.2.2";
        i32 count = 3;
        if (pc.argc >= 2) {
            if (strcmp(pc.argv[1], "lo") == 0) {
                target = net::MINIOS_NET_IPV4_LOOPBACK_ADDR;
                label = "127.0.0.1";
            } else if (strcmp(pc.argv[1], "gw") == 0) {
                target = net::MINIOS_NET_IPV4_GATEWAY_ADDR;
                label = "10.0.2.2";
            } else if (parse_ipv4(pc.argv[1], target)) {
                label = pc.argv[1];
            } else {
                lib::kprintf("%sping: invalid host '%s' (use lo, gw, or IPv4)%s\n", MINIOS_SHELL_ANSI_RED_CODE,
                             pc.argv[1], MINIOS_SHELL_ANSI_RESET_CODE);
                return true;
            }
        }
        if (pc.argc >= 3) {
            count = parse_uint(pc.argv[2], 3);
        }
        if (count > 10) {
            count = 10;
        }

        lib::kprintf("PING %s: 64 data bytes\n", label);
        i32 ok = 0;
        for (i32 seq = 1; seq <= count; ++seq) {
            i64 rtt = net::ping(target, static_cast<u16>(seq), 100);
            if (rtt >= 0) {
                lib::kprintf("  64 bytes from %s: icmp_seq=%d rtt=%s%ld ticks%s\n", label, seq,
                             MINIOS_SHELL_ANSI_GREEN_CODE, rtt, MINIOS_SHELL_ANSI_RESET_CODE);
                ++ok;
            } else {
                lib::kprintf("  %sRequest timeout for icmp_seq=%d%s\n", MINIOS_SHELL_ANSI_RED_CODE, seq,
                             MINIOS_SHELL_ANSI_RESET_CODE);
            }
        }
        lib::kprintf("--- %s ping statistics: %d transmitted, %d received ---\n", label, count, ok);
    } else if (strcmp(cmd, "ifconfig") == 0) {
        net::dump_ifconfig();
    } else if (strcmp(cmd, "arp") == 0) {
        net::dump_arp();
    } else if (strcmp(cmd, "netstat") == 0) {
        net::dump_netstat();
    } else if (strcmp(cmd, "dns") == 0 || strcmp(cmd, "nslookup") == 0) {
        if (pc.argc < 2) {
            lib::kprintf("usage: %s <hostname>\n", cmd);
        } else {
            u32 ip = 0;
            if (net::dns_resolve(pc.argv[1], ip, 300)) {
                char ip_str[20];
                net::format_ipv4(ip, ip_str, sizeof(ip_str));
                lib::kprintf("Name:    %s\nAddress: %s%s%s\n", pc.argv[1], MINIOS_SHELL_ANSI_GREEN_CODE, ip_str,
                             MINIOS_SHELL_ANSI_RESET_CODE);
            } else {
                lib::kprintf("%s%s: failed to resolve '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, cmd, pc.argv[1],
                             MINIOS_SHELL_ANSI_RESET_CODE);
            }
        }
    } else if (strcmp(cmd, "curl") == 0) {
        bool show_hdr = false;
        bool head_only = false;
        const char* save_raw = nullptr;
        const char* url = nullptr;
        for (i32 i = 1; i < pc.argc; ++i) {
            if (strcmp(pc.argv[i], "-i") == 0) {
                show_hdr = true;
            } else if (strcmp(pc.argv[i], "-I") == 0) {
                head_only = true;
            } else if (strcmp(pc.argv[i], "-o") == 0 && i + 1 < pc.argc) {
                save_raw = pc.argv[++i];
            } else {
                url = pc.argv[i];
            }
        }
        if (!url) {
            lib::kprintf("usage: curl [-i|-I] [-o <file>] <http://host[:port]/path>\n");
        } else {
            static char save_resolved[MINIOS_SHELL_INPUT_PATH_BYTES];
            const char* save_ptr = nullptr;
            if (save_raw) {
                resolve_path(save_raw, save_resolved, sizeof(save_resolved));
                save_ptr = save_resolved;
            }
            net::http_get(url, show_hdr, head_only, save_ptr);
        }
    } else if (strcmp(cmd, "httpd") == 0) {
        i32 port = (pc.argc >= 2) ? parse_uint(pc.argv[1], 8088) : 8088;
        net::start_httpd(static_cast<u16>(port));
    } else if (strcmp(cmd, "bpf") == 0) {
        cmd_bpf();
    } else if (strcmp(cmd, "run_container") == 0) {
        const char* name = (pc.argc >= 2) ? pc.argv[1] : "box0";
        proc::container::run_container_demo(name, 16, 20, true);
    } else if (strcmp(cmd, "reboot") == 0) {
        lib::kprintf("%s[minios] Rebooting via OpenSBI SRST...%s\n", MINIOS_SHELL_ANSI_YELLOW_CODE,
                     MINIOS_SHELL_ANSI_RESET_CODE);
        sbi::reboot();
    } else if (strcmp(cmd, "poweroff") == 0 || strcmp(cmd, "exit") == 0) {
        return false;
    } else {
        lib::kprintf("%sminios: %s: command not found%s (type 'help' or press Tab)\n", MINIOS_SHELL_ANSI_RED_CODE, cmd,
                     MINIOS_SHELL_ANSI_RESET_CODE);
    }
    return true;
}

}  // namespace

// Supports `;` separated commands on a single line (e.g. `cd /mnt; ls -l; df`)
bool exec_line(const char* raw_line) {
    static char buf[MINIOS_SHELL_INPUT_LINE_BYTES];
    strncpy(buf, raw_line, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    char* p = buf;
    while (*p != '\0') {
        char* seg = p;
        bool in_sq = false, in_dq = false;
        while (*p != '\0') {
            if (*p == '\'' && !in_dq) {
                in_sq = !in_sq;
            } else if (*p == '"' && !in_sq) {
                in_dq = !in_dq;
            } else if (*p == ';' && !in_sq && !in_dq) {
                break;
            }
            ++p;
        }
        if (*p == ';') {
            *p++ = '\0';
        }

        ParsedCmd pc{};
        parse_single_cmd(seg, pc);
        if (!exec_single(pc)) {
            return false;
        }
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
    KASSERT(exec_line("cd /tmp; pwd; echo \"hello redirect\" > redir.txt; cat "
                      "redir.txt; rm redir.txt; cd /"),
            "shell cd/echo/redirect failed");
    KASSERT(exec_line("bpf"), "shell bpf failed");
    KASSERT(!exec_line("poweroff"), "shell poweroff should return false");
    lib::kprintf(
        "[phase9] Shell commands (mounts/free/ps/write/cat/bpf/poweroff): "
        "PASS\n");
}

[[noreturn]] void run_interactive() {
    // Enable interrupt-driven NS16550A RX via PLIC (1024 B ring buffer -> zero
    // paste drops!)
    drivers::uart::enable_rx_irq();

    lib::kprintf("\n%s============================================================%s\n", MINIOS_SHELL_ANSI_CYAN_CODE,
                 MINIOS_SHELL_ANSI_RESET_CODE);
    lib::kprintf("%s Welcome to minios 0.9.3-ext4 (riscv64, %u CPUs)%s\n", MINIOS_SHELL_ANSI_BOLD_CODE,
                 arch::smp::online_cpus(), MINIOS_SHELL_ANSI_RESET_CODE);
    lib::kprintf(
        " %sTip:%s Press %sTab%s to complete commands/paths, %s↑/↓%s for "
        "history, type '%shelp%s'\n",
        MINIOS_SHELL_ANSI_DIM_CODE, MINIOS_SHELL_ANSI_RESET_CODE, MINIOS_SHELL_ANSI_GREEN_CODE,
        MINIOS_SHELL_ANSI_RESET_CODE, MINIOS_SHELL_ANSI_GREEN_CODE, MINIOS_SHELL_ANSI_RESET_CODE,
        MINIOS_SHELL_ANSI_GREEN_CODE, MINIOS_SHELL_ANSI_RESET_CODE);
    lib::kprintf("%s============================================================%s\n", MINIOS_SHELL_ANSI_CYAN_CODE,
                 MINIOS_SHELL_ANSI_RESET_CODE);

    for (;;) {
        g_len = 0;
        g_cursor = 0;
        g_line[0] = '\0';
        g_saved_draft[0] = '\0';
        i64 hist_pos = -1;  // -1 means editing fresh draft
        bool last_was_tab = false;

        print_prompt();

        for (;;) {
            i32 ch = drivers::uart::getc();
            if (ch < 0) {
                sched::sleep_ticks(1);
                continue;
            }

            // Reset double-tab tracker on any non-Tab key
            if (ch != '\t') {
                last_was_tab = false;
            }

            // --- Enter (\r or \n) ---
            if (ch == '\r' || ch == '\n') {
                drivers::uart::putc('\n');
                g_line[g_len] = '\0';
                break;
            }

            // --- Tab Completion ---
            if (ch == '\t') {
                handle_tab_complete(/*show_all_on_tie=*/true);
                last_was_tab = !last_was_tab;
                continue;
            }

            // --- Ctrl-C (cancel line) ---
            if (ch == 0x03) {
                drivers::uart::puts("^C\n");
                g_len = 0;
                g_cursor = 0;
                g_line[0] = '\0';
                hist_pos = -1;
                print_prompt();
                continue;
            }

            // --- Ctrl-D (EOF on empty line, Delete forward otherwise) ---
            if (ch == 0x04) {
                if (g_len == 0) {
                    lib::kprintf(
                        "\n%s(Use 'poweroff' or 'exit' to shut down "
                        "minios)%s\n",
                        MINIOS_SHELL_ANSI_DIM_CODE, MINIOS_SHELL_ANSI_RESET_CODE);
                    print_prompt();
                } else if (g_cursor < g_len) {
                    for (usize i = g_cursor; i + 1 < g_len; ++i) {
                        g_line[i] = g_line[i + 1];
                    }
                    --g_len;
                    g_line[g_len] = '\0';
                    redraw_line();
                }
                continue;
            }

            // --- Ctrl-L (clear screen & redraw line) ---
            if (ch == 0x0C) {
                drivers::uart::puts("\033[2J\033[H");
                redraw_line();
                continue;
            }

            // --- Ctrl-A (Home) / Ctrl-E (End) ---
            if (ch == 0x01) {
                if (g_cursor > 0) {
                    lib::kprintf("\033[%luD", g_cursor);
                    g_cursor = 0;
                }
                continue;
            }
            if (ch == 0x05) {
                if (g_cursor < g_len) {
                    lib::kprintf("\033[%luC", g_len - g_cursor);
                    g_cursor = g_len;
                }
                continue;
            }

            // --- Ctrl-B (Left) / Ctrl-F (Right) ---
            if (ch == 0x02) {
                if (g_cursor > 0) {
                    --g_cursor;
                    drivers::uart::puts("\033[D");
                }
                continue;
            }
            if (ch == 0x06) {
                if (g_cursor < g_len) {
                    ++g_cursor;
                    drivers::uart::puts("\033[C");
                }
                continue;
            }

            // --- Ctrl-U (kill to start of line) / Ctrl-K (kill to end) /
            // Ctrl-W (kill prev word) ---
            if (ch == 0x15) {
                if (g_cursor > 0) {
                    usize rem = g_len - g_cursor;
                    for (usize i = 0; i < rem; ++i) {
                        g_line[i] = g_line[g_cursor + i];
                    }
                    g_len = rem;
                    g_cursor = 0;
                    g_line[g_len] = '\0';
                    redraw_line();
                }
                continue;
            }
            if (ch == 0x0B) {
                if (g_cursor < g_len) {
                    g_len = g_cursor;
                    g_line[g_len] = '\0';
                    drivers::uart::puts("\033[K");
                }
                continue;
            }
            if (ch == 0x17) {
                if (g_cursor > 0) {
                    usize old = g_cursor;
                    while (g_cursor > 0 && g_line[g_cursor - 1] == ' ') {
                        --g_cursor;
                    }
                    while (g_cursor > 0 && g_line[g_cursor - 1] != ' ') {
                        --g_cursor;
                    }
                    usize del = old - g_cursor;
                    for (usize i = g_cursor; i + del <= g_len; ++i) {
                        g_line[i] = g_line[i + del];
                    }
                    g_len -= del;
                    redraw_line();
                }
                continue;
            }

            // --- Ctrl-P (Up) / Ctrl-N (Down) history ---
            if (ch == 0x10 || ch == 0x0E) {
                bool up = (ch == 0x10);
                if (up) {
                    if (g_hist_len == 0) {
                        continue;
                    }
                    if (hist_pos == -1) {
                        strncpy(g_saved_draft, g_line, MINIOS_SHELL_INPUT_LINE_BYTES - 1);
                        g_saved_draft[MINIOS_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                    }
                    if (hist_pos + 1 < static_cast<i64>(g_hist_len)) {
                        ++hist_pos;
                        const char* h = history_get(static_cast<usize>(hist_pos));
                        strncpy(g_line, h, MINIOS_SHELL_INPUT_LINE_BYTES - 1);
                        g_line[MINIOS_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                        g_len = strlen(g_line);
                        g_cursor = g_len;
                        redraw_line();
                    }
                } else {
                    if (hist_pos > 0) {
                        --hist_pos;
                        const char* h = history_get(static_cast<usize>(hist_pos));
                        strncpy(g_line, h, MINIOS_SHELL_INPUT_LINE_BYTES - 1);
                        g_line[MINIOS_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                    } else if (hist_pos == 0) {
                        hist_pos = -1;
                        strncpy(g_line, g_saved_draft, MINIOS_SHELL_INPUT_LINE_BYTES - 1);
                        g_line[MINIOS_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                    } else {
                        continue;
                    }
                    g_len = strlen(g_line);
                    g_cursor = g_len;
                    redraw_line();
                }
                continue;
            }

            // --- Escape Sequences (Arrow keys, Home, End, Delete) ---
            if (ch == 0x1B) {
                i32 c1 = read_byte_timeout(20000);
                if (c1 == '[' || c1 == 'O') {
                    i32 c2 = read_byte_timeout(20000);
                    if (c2 == 'A') {  // Up arrow (older history)
                        if (g_hist_len == 0) {
                            continue;
                        }
                        if (hist_pos == -1) {
                            strncpy(g_saved_draft, g_line, MINIOS_SHELL_INPUT_LINE_BYTES - 1);
                            g_saved_draft[MINIOS_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                        }
                        if (hist_pos + 1 < static_cast<i64>(g_hist_len)) {
                            ++hist_pos;
                            const char* h = history_get(static_cast<usize>(hist_pos));
                            strncpy(g_line, h, MINIOS_SHELL_INPUT_LINE_BYTES - 1);
                            g_line[MINIOS_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                            g_len = strlen(g_line);
                            g_cursor = g_len;
                            redraw_line();
                        }
                    } else if (c2 == 'B') {  // Down arrow (newer history)
                        if (hist_pos > 0) {
                            --hist_pos;
                            const char* h = history_get(static_cast<usize>(hist_pos));
                            strncpy(g_line, h, MINIOS_SHELL_INPUT_LINE_BYTES - 1);
                            g_line[MINIOS_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                        } else if (hist_pos == 0) {
                            hist_pos = -1;
                            strncpy(g_line, g_saved_draft, MINIOS_SHELL_INPUT_LINE_BYTES - 1);
                            g_line[MINIOS_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                        } else {
                            continue;
                        }
                        g_len = strlen(g_line);
                        g_cursor = g_len;
                        redraw_line();
                    } else if (c2 == 'C') {  // Right arrow
                        if (g_cursor < g_len) {
                            ++g_cursor;
                            drivers::uart::puts("\033[C");
                        }
                    } else if (c2 == 'D') {  // Left arrow
                        if (g_cursor > 0) {
                            --g_cursor;
                            drivers::uart::puts("\033[D");
                        }
                    } else if (c2 == 'H') {  // Home
                        if (g_cursor > 0) {
                            lib::kprintf("\033[%luD", g_cursor);
                            g_cursor = 0;
                        }
                    } else if (c2 == 'F') {  // End
                        if (g_cursor < g_len) {
                            lib::kprintf("\033[%luC", g_len - g_cursor);
                            g_cursor = g_len;
                        }
                    } else if (c2 >= '1' && c2 <= '6') {
                        i32 c3 = read_byte_timeout(20000);
                        if (c3 == '~') {
                            if (c2 == '1') {  // Home
                                if (g_cursor > 0) {
                                    lib::kprintf("\033[%luD", g_cursor);
                                    g_cursor = 0;
                                }
                            } else if (c2 == '4') {  // End
                                if (g_cursor < g_len) {
                                    lib::kprintf("\033[%luC", g_len - g_cursor);
                                    g_cursor = g_len;
                                }
                            } else if (c2 == '3' && g_cursor < g_len) {  // Delete key
                                for (usize i = g_cursor; i + 1 < g_len; ++i) {
                                    g_line[i] = g_line[i + 1];
                                }
                                --g_len;
                                g_line[g_len] = '\0';
                                redraw_line();
                            }
                        }
                    }
                }
                continue;
            }

            // --- Backspace (0x08 / 0x7F) ---
            if (ch == '\b' || ch == 127) {
                if (g_cursor > 0) {
                    --g_cursor;
                    for (usize i = g_cursor; i + 1 < g_len; ++i) {
                        g_line[i] = g_line[i + 1];
                    }
                    --g_len;
                    g_line[g_len] = '\0';
                    if (g_cursor == g_len) {
                        drivers::uart::puts("\b \b");
                    } else {
                        redraw_line();
                    }
                }
                continue;
            }

            // --- Printable ASCII character (insert at cursor!) ---
            if (ch >= 32 && ch < 127 && g_len + 1 < MINIOS_SHELL_INPUT_LINE_BYTES) {
                char c = static_cast<char>(ch);
                if (g_cursor == g_len) {
                    g_line[g_len++] = c;
                    g_cursor = g_len;
                    g_line[g_len] = '\0';
                    drivers::uart::putc(c);
                } else {
                    insert_str_at_cursor(&c, 1);
                    redraw_line();
                }
            }
        }

        if (g_len > 0) {
            history_push(g_line);
        }
        if (!exec_line(g_line)) {
            lib::kprintf("%s[minios] Shutting down cleanly via OpenSBI SRST...%s\n", MINIOS_SHELL_ANSI_YELLOW_CODE,
                         MINIOS_SHELL_ANSI_RESET_CODE);
            sbi::shutdown(false);
        }
    }
}

}  // namespace shell
