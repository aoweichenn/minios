#include <abi/path.hpp>
#include <syscall_user.hpp>

// ===========================================================================
// ush — minios Standalone User-Mode ELF64 Shell (/bin/ush)
// ===========================================================================
// Runs 100% in RISC-V U-Mode (isolated Sv39 page table, all kernel interactions
// via `ecall` syscalls!). Supports ANSI line editing, Tab completion (commands,
// /bin executables, live VFS paths), command history, quotes, > / >> redirects,
// and real `fork()` + `execve()` + `wait()` for external ELF64 binaries!
// ===========================================================================

namespace {

using namespace user;

constexpr const char* MINIOS_USER_SHELL_ANSI_RESET_CODE = "\033[0m";
constexpr const char* MINIOS_USER_SHELL_ANSI_BOLD_CODE = "\033[1m";
constexpr const char* MINIOS_USER_SHELL_ANSI_DIM_CODE = "\033[2m";
constexpr const char* MINIOS_USER_SHELL_ANSI_RED_CODE = "\033[1;31m";
constexpr const char* MINIOS_USER_SHELL_ANSI_GREEN_CODE = "\033[1;32m";
constexpr const char* MINIOS_USER_SHELL_ANSI_YELLOW_CODE = "\033[1;33m";
constexpr const char* MINIOS_USER_SHELL_ANSI_BLUE_CODE = "\033[1;34m";
constexpr const char* MINIOS_USER_SHELL_ANSI_CYAN_CODE = "\033[1;36m";

constexpr size_t MINIOS_USER_SHELL_INPUT_LINE_BYTES = abi::MINIOS_ABI_EXEC_ARGUMENT_BYTES;
constexpr size_t MINIOS_USER_SHELL_INPUT_PATH_BYTES = abi::MINIOS_ABI_FILE_PATH_BYTES;
constexpr size_t MINIOS_USER_SHELL_HISTORY_ENTRY_LIMIT = 32;
constexpr size_t MINIOS_USER_SHELL_INPUT_ARG_LIMIT = abi::MINIOS_ABI_EXEC_ARG_LIMIT;
constexpr size_t MINIOS_USER_SHELL_INPUT_COMPLETION_LIMIT = 64;

char g_cwd[MINIOS_USER_SHELL_INPUT_PATH_BYTES] = "/";
char g_prev_cwd[MINIOS_USER_SHELL_INPUT_PATH_BYTES] = "/";

char g_history[MINIOS_USER_SHELL_HISTORY_ENTRY_LIMIT][MINIOS_USER_SHELL_INPUT_LINE_BYTES];
size_t g_hist_count = 0;
size_t g_hist_len = 0;

char g_line[MINIOS_USER_SHELL_INPUT_LINE_BYTES];
char g_saved_draft[MINIOS_USER_SHELL_INPUT_LINE_BYTES];
size_t g_len = 0;
size_t g_cursor = 0;

struct CompleteItem {
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    bool is_dir;
};
CompleteItem g_comp_items[MINIOS_USER_SHELL_INPUT_COMPLETION_LIMIT];
UserDirEnt g_dir_ents[64];

struct CmdMeta {
    const char* name;
    const char* usage;
    const char* desc;
};

constexpr CmdMeta MINIOS_USER_SHELL_BUILTIN_COMMAND_TABLE[] = {
    {"help", "help", "Show commands, /bin programs & shortcuts"},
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
    {"ps", "ps", "List running / sleeping kernel & U-Mode tasks"},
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
    {"run_container", "run_container [name] [mem_pg]", "Launch isolated container (PID NS=1 + OverlayFS + Cgroup v2)"},
    {"reboot", "reboot", "Cold reboot via OpenSBI SRST"},
    {"poweroff", "poweroff", "Clean shutdown via OpenSBI SRST"},
    {"exit", "exit", "Exit U-Mode shell"},
};
constexpr size_t MINIOS_USER_SHELL_BUILTIN_COMMAND_COUNT =
    sizeof(MINIOS_USER_SHELL_BUILTIN_COMMAND_TABLE) / sizeof(MINIOS_USER_SHELL_BUILTIN_COMMAND_TABLE[0]);

// ===========================================================================
// Path Normalization & Helpers
// ===========================================================================

void resolve_path(const char* input, char* out, size_t cap) {
    paths::normalize(g_cwd, input, out, cap);
}

bool starts_with(const char* str, const char* prefix) {
    while (*prefix != '\0') {
        if (*str++ != *prefix++) {
            return false;
        }
    }
    return true;
}

void print_prompt() {
    uprintf("%sroot@minios%s:%s%s%s# ", MINIOS_USER_SHELL_ANSI_GREEN_CODE, MINIOS_USER_SHELL_ANSI_RESET_CODE,
            MINIOS_USER_SHELL_ANSI_BLUE_CODE, g_cwd, MINIOS_USER_SHELL_ANSI_RESET_CODE);
}

void redraw_line() {
    uprintf("\r\033[K");
    print_prompt();
    if (g_len > 0) {
        write(1, g_line, g_len);
    }
    if (g_cursor < g_len) {
        uprintf("\033[%luD", static_cast<uint64_t>(g_len - g_cursor));
    }
}

void history_push(const char* cmd) {
    if (!cmd || cmd[0] == '\0') {
        return;
    }
    if (g_hist_len > 0) {
        size_t last = (g_hist_count - 1) % MINIOS_USER_SHELL_HISTORY_ENTRY_LIMIT;
        if (ustrcmp(g_history[last], cmd) == 0) {
            return;
        }
    }
    size_t slot = g_hist_count % MINIOS_USER_SHELL_HISTORY_ENTRY_LIMIT;
    ustrncpy(g_history[slot], cmd, MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1);
    g_history[slot][MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1] = '\0';
    ++g_hist_count;
    if (g_hist_len < MINIOS_USER_SHELL_HISTORY_ENTRY_LIMIT) {
        ++g_hist_len;
    }
}

const char* history_get(size_t rev_idx) {
    if (rev_idx >= g_hist_len) {
        return nullptr;
    }
    size_t slot = (g_hist_count - 1 - rev_idx) % MINIOS_USER_SHELL_HISTORY_ENTRY_LIMIT;
    return g_history[slot];
}

int32_t read_byte_timeout(uint32_t max_polls) {
    for (uint32_t i = 0; i < max_polls; ++i) {
        int32_t c = getc_nb();
        if (c >= 0) {
            return c;
        }
    }
    return -1;
}

void insert_str_at_cursor(const char* s, size_t slen) {
    if (slen == 0 || g_len + slen >= MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1) {
        return;
    }
    for (size_t i = g_len; i > g_cursor; --i) {
        g_line[i + slen - 1] = g_line[i - 1];
    }
    for (size_t i = 0; i < slen; ++i) {
        g_line[g_cursor + i] = s[i];
    }
    g_len += slen;
    g_cursor += slen;
    g_line[g_len] = '\0';
}

size_t common_prefix_len(size_t count) {
    if (count == 0) {
        return 0;
    }
    size_t plen = ustrlen(g_comp_items[0].name);
    for (size_t i = 1; i < count; ++i) {
        size_t j = 0;
        while (j < plen && g_comp_items[0].name[j] == g_comp_items[i].name[j]) {
            ++j;
        }
        plen = j;
    }
    return plen;
}

bool comp_has_name(size_t count, const char* name) {
    for (size_t i = 0; i < count; ++i) {
        if (ustrcmp(g_comp_items[i].name, name) == 0) {
            return true;
        }
    }
    return false;
}

// ===========================================================================
// Smart Tab Completion (Built-in Commands + /bin ELF Programs + VFS Paths!)
// ===========================================================================

void handle_tab_complete() {
    size_t tok_start = g_cursor;
    while (tok_start > 0 && g_line[tok_start - 1] != ' ' && g_line[tok_start - 1] != '\t' &&
           g_line[tok_start - 1] != ';') {
        --tok_start;
    }

    bool is_cmd_pos = true;
    for (size_t i = 0; i < tok_start; ++i) {
        if (g_line[i] == ';') {
            is_cmd_pos = true;
        } else if (g_line[i] != ' ' && g_line[i] != '\t') {
            is_cmd_pos = false;
        }
    }

    char token[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    size_t tok_len = g_cursor - tok_start;
    if (tok_len >= sizeof(token)) {
        tok_len = sizeof(token) - 1;
    }
    umemcpy(token, &g_line[tok_start], tok_len);
    token[tok_len] = '\0';

    bool has_slash = false;
    size_t last_slash = 0;
    for (size_t i = 0; i < tok_len; ++i) {
        if (token[i] == '/') {
            has_slash = true;
            last_slash = i;
        }
    }

    size_t matches = 0;
    const char* match_prefix = token;

    if (is_cmd_pos && !has_slash) {
        // 1. Built-in commands
        for (size_t i = 0;
             i < MINIOS_USER_SHELL_BUILTIN_COMMAND_COUNT && matches < MINIOS_USER_SHELL_INPUT_COMPLETION_LIMIT; ++i) {
            if (starts_with(MINIOS_USER_SHELL_BUILTIN_COMMAND_TABLE[i].name, token)) {
                ustrncpy(g_comp_items[matches].name, MINIOS_USER_SHELL_BUILTIN_COMMAND_TABLE[i].name,
                         abi::MINIOS_ABI_FILE_NAME_LIMIT);
                g_comp_items[matches].name[abi::MINIOS_ABI_FILE_NAME_LIMIT] = '\0';
                g_comp_items[matches].is_dir = false;
                ++matches;
            }
        }
        // 2. Standalone ELF64 executables in /bin!
        int64_t bn = readdir("/bin", g_dir_ents, 64);
        for (int64_t i = 0; i < bn && matches < MINIOS_USER_SHELL_INPUT_COMPLETION_LIMIT; ++i) {
            if (g_dir_ents[i].type == MINIOS_USER_INODE_REG_TYPE && starts_with(g_dir_ents[i].name, token) &&
                !comp_has_name(matches, g_dir_ents[i].name)) {
                ustrncpy(g_comp_items[matches].name, g_dir_ents[i].name, abi::MINIOS_ABI_FILE_NAME_LIMIT);
                g_comp_items[matches].name[abi::MINIOS_ABI_FILE_NAME_LIMIT] = '\0';
                g_comp_items[matches].is_dir = false;
                ++matches;
            }
        }
    } else {
        // 3. Live VFS path completion
        char dir_part[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
        const char* base_part = token;
        if (has_slash) {
            if (last_slash == 0) {
                ustrncpy(dir_part, "/", sizeof(dir_part) - 1);
                dir_part[sizeof(dir_part) - 1] = '\0';
            } else {
                umemcpy(dir_part, token, last_slash);
                dir_part[last_slash] = '\0';
            }
            base_part = token + last_slash + 1;
        } else {
            ustrncpy(dir_part, g_cwd, sizeof(dir_part) - 1);
            dir_part[sizeof(dir_part) - 1] = '\0';
            base_part = token;
        }
        match_prefix = base_part;

        char resolved_dir[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
        resolve_path(dir_part, resolved_dir, sizeof(resolved_dir));

        int64_t n = readdir(resolved_dir, g_dir_ents, 64);
        for (int64_t i = 0; i < n && matches < MINIOS_USER_SHELL_INPUT_COMPLETION_LIMIT; ++i) {
            if (starts_with(g_dir_ents[i].name, base_part)) {
                ustrncpy(g_comp_items[matches].name, g_dir_ents[i].name, abi::MINIOS_ABI_FILE_NAME_LIMIT);
                g_comp_items[matches].name[abi::MINIOS_ABI_FILE_NAME_LIMIT] = '\0';
                g_comp_items[matches].is_dir = (g_dir_ents[i].type == MINIOS_USER_INODE_DIR_TYPE);
                ++matches;
            }
        }
    }

    if (matches == 0) {
        putc('\a');
        return;
    }

    size_t already = ustrlen(match_prefix);
    if (matches == 1) {
        const char* full = g_comp_items[0].name;
        size_t flen = ustrlen(full);
        if (flen > already) {
            insert_str_at_cursor(full + already, flen - already);
        }
        insert_str_at_cursor(g_comp_items[0].is_dir ? "/" : " ", 1);
        redraw_line();
        return;
    }

    size_t lcp = common_prefix_len(matches);
    if (lcp > already) {
        insert_str_at_cursor(g_comp_items[0].name + already, lcp - already);
        redraw_line();
        return;
    }

    putc('\n');
    for (size_t i = 0; i < matches; ++i) {
        if (g_comp_items[i].is_dir) {
            uprintf("  %s%s/%s", MINIOS_USER_SHELL_ANSI_BLUE_CODE, g_comp_items[i].name,
                    MINIOS_USER_SHELL_ANSI_RESET_CODE);
        } else {
            uprintf("  %s", g_comp_items[i].name);
        }
        if ((i + 1) % 5 == 0 || i + 1 == matches) {
            putc('\n');
        }
    }
    redraw_line();
}

// ===========================================================================
// Command Parser (Quotes, >, >> Redirection)
// ===========================================================================

struct ParsedCmd {
    char* argv[MINIOS_USER_SHELL_INPUT_ARG_LIMIT];
    int32_t argc = 0;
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

        if (*p == '>') {
            ++p;
            out.redir_append = (*p == '>');
            if (out.redir_append) {
                ++p;
            }
            next_is_redir = true;
            continue;
        }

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
        } else if (out.argc < static_cast<int32_t>(MINIOS_USER_SHELL_INPUT_ARG_LIMIT)) {
            out.argv[out.argc++] = start;
        }

        if (hit_redir && dst == p) {
            ++p;
            out.redir_append = (*p == '>');
            if (out.redir_append) {
                ++p;
            }
            next_is_redir = true;
        }
    }
}

// ===========================================================================
// Built-in Commands (all via U-Mode ecall syscalls!)
// ===========================================================================

bool parse_ipv4(const char* s, uint32_t& out_ip) {
    uint32_t octs[4]{};
    size_t idx = 0;
    uint32_t val = 0;
    bool has_digit = false;
    for (size_t i = 0;; ++i) {
        char c = s[i];
        if (c >= '0' && c <= '9') {
            val = val * 10 + static_cast<uint32_t>(c - '0');
            if (val > 255) {
                return false;
            }
            has_digit = true;
        } else if (c == '.' || c == '\0') {
            if (!has_digit || idx >= 4) {
                return false;
            }
            octs[idx++] = val;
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
    out_ip = (octs[0] << 24) | (octs[1] << 16) | (octs[2] << 8) | octs[3];
    return true;
}

int32_t parse_uint(const char* s, int32_t fallback) {
    if (!s || !s[0]) {
        return fallback;
    }
    int32_t v = 0;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return fallback;
        }
        v = v * 10 + (s[i] - '0');
    }
    return v > 0 ? v : fallback;
}

void cmd_ls(const char* raw_path, bool long_fmt) {
    char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_path, path, sizeof(path));

    int64_t n = readdir(path, g_dir_ents, 64);
    if (n <= 0) {
        UserStat st{};
        if (stat(path, &st) != 0) {
            uprintf("%sls: cannot access '%s': No such file or directory%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE,
                    raw_path ? raw_path : path, MINIOS_USER_SHELL_ANSI_RESET_CODE);
            return;
        }
        return;
    }

    if (long_fmt) {
        for (int64_t i = 0; i < n; ++i) {
            bool is_dir = (g_dir_ents[i].type == MINIOS_USER_INODE_DIR_TYPE);
            const char* perms = is_dir ? "drwxr-xr-x" : "-rw-r--r--";
            if (is_dir) {
                uprintf("  %s  ino=%5lu  %8lu B  %s%s/%s\n", perms, g_dir_ents[i].ino, g_dir_ents[i].size,
                        MINIOS_USER_SHELL_ANSI_BLUE_CODE, g_dir_ents[i].name, MINIOS_USER_SHELL_ANSI_RESET_CODE);
            } else {
                uprintf("  %s  ino=%5lu  %8lu B  %s\n", perms, g_dir_ents[i].ino, g_dir_ents[i].size,
                        g_dir_ents[i].name);
            }
        }
    } else {
        for (int64_t i = 0; i < n; ++i) {
            if (g_dir_ents[i].type == MINIOS_USER_INODE_DIR_TYPE) {
                uprintf("%s%s/%s  ", MINIOS_USER_SHELL_ANSI_BLUE_CODE, g_dir_ents[i].name,
                        MINIOS_USER_SHELL_ANSI_RESET_CODE);
            } else {
                uprintf("%s  ", g_dir_ents[i].name);
            }
        }
        putc('\n');
    }
}

void cmd_cd(const char* target) {
    char next[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    if (!target || target[0] == '\0' || ustrcmp(target, "~") == 0) {
        ustrncpy(next, "/", sizeof(next) - 1);
        next[sizeof(next) - 1] = '\0';
    } else if (ustrcmp(target, "-") == 0) {
        ustrncpy(next, g_prev_cwd, sizeof(next) - 1);
        next[sizeof(next) - 1] = '\0';
        uprintf("%s\n", next);
    } else {
        resolve_path(target, next, sizeof(next));
    }

    UserStat st{};
    if (stat(next, &st) != 0) {
        uprintf("%scd: %s: No such file or directory%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, next,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    if (st.type != MINIOS_USER_INODE_DIR_TYPE) {
        uprintf("%scd: %s: Not a directory%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, next,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }

    ustrncpy(g_prev_cwd, g_cwd, sizeof(g_prev_cwd) - 1);
    g_prev_cwd[sizeof(g_prev_cwd) - 1] = '\0';
    ustrncpy(g_cwd, next, sizeof(g_cwd) - 1);
    g_cwd[sizeof(g_cwd) - 1] = '\0';
}

void cmd_cat(const char* raw_path) {
    char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_path, path, sizeof(path));
    int32_t fd = open(path, MINIOS_USER_OPEN_RDONLY_MODE);
    if (fd < 0) {
        uprintf("%scat: %s: No such file or directory%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, path,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    char buf[512];
    char last_ch = '\n';
    for (;;) {
        int64_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        write(1, buf, static_cast<size_t>(n));
        last_ch = buf[n - 1];
    }
    close(fd);
    if (last_ch != '\n') {
        putc('\n');
    }
}

void cmd_head(const char* raw_path, int32_t max_lines) {
    char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_path, path, sizeof(path));
    int32_t fd = open(path, MINIOS_USER_OPEN_RDONLY_MODE);
    if (fd < 0) {
        uprintf("%shead: %s: No such file%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, path,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    char buf[256]{};
    int32_t lines = 0;
    bool printed_nl = true;
    while (lines < max_lines) {
        int64_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        for (int64_t i = 0; i < n && lines < max_lines; ++i) {
            putc(buf[i]);
            printed_nl = (buf[i] == '\n');
            if (buf[i] == '\n') {
                ++lines;
            }
        }
    }
    close(fd);
    if (!printed_nl) {
        putc('\n');
    }
}

void cmd_wc(const char* raw_path) {
    char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_path, path, sizeof(path));
    int32_t fd = open(path, MINIOS_USER_OPEN_RDONLY_MODE);
    if (fd < 0) {
        uprintf("%swc: %s: No such file%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, path, MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    char buf[256]{};
    uint64_t lines = 0, words = 0, bytes = 0;
    bool in_word = false;
    for (;;) {
        int64_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        bytes += static_cast<uint64_t>(n);
        for (int64_t i = 0; i < n; ++i) {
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
    close(fd);
    uprintf("  %6lu lines  %6lu words  %6lu bytes  %s\n", lines, words, bytes, path);
}

void cmd_hexdump(const char* raw_path) {
    char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_path, path, sizeof(path));
    int32_t fd = open(path, MINIOS_USER_OPEN_RDONLY_MODE);
    if (fd < 0) {
        uprintf("%shexdump: %s: No such file%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, path,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    uint8_t buf[256]{};
    int64_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n <= 0) {
        uprintf("(empty file)\n");
        return;
    }
    for (int64_t off = 0; off < n; off += 16) {
        uprintf("%08lx  ", static_cast<uint64_t>(off));
        for (int64_t j = 0; j < 16; ++j) {
            if (off + j < n) {
                uprintf("%02x ", static_cast<uint32_t>(buf[off + j]));
            } else {
                puts("   ");
            }
            if (j == 7) {
                putc(' ');
            }
        }
        puts(" |");
        for (int64_t j = 0; j < 16 && off + j < n; ++j) {
            uint8_t c = buf[off + j];
            putc((c >= 32 && c < 127) ? static_cast<char>(c) : '.');
        }
        puts("|\n");
    }
}

void cmd_stat(const char* raw_path) {
    char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_path, path, sizeof(path));
    UserStat st{};
    if (stat(path, &st) != 0) {
        uprintf("%sstat: cannot stat '%s': No such file or directory%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, path,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    const char* tname = (st.type == MINIOS_USER_INODE_DIR_TYPE)      ? "directory"
                        : (st.type == MINIOS_USER_INODE_REG_TYPE)    ? "regular file"
                        : (st.type == MINIOS_USER_INODE_PIPE_TYPE)   ? "pipe"
                        : (st.type == MINIOS_USER_INODE_SOCKET_TYPE) ? "socket"
                                                                     : "special";
    uprintf("  File: %s\n", path);
    uprintf("  Size: %-12lu  Type: %s\n", st.size, tname);
    uprintf(" Inode: %-12lu Links: %-4u  FS: %s\n", st.ino, st.nlink, st.fs_type);
}

bool cmd_cp(const char* raw_src, const char* raw_dst) {
    char src[MINIOS_USER_SHELL_INPUT_PATH_BYTES], dst[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    resolve_path(raw_src, src, sizeof(src));
    resolve_path(raw_dst, dst, sizeof(dst));
    if (ustrcmp(src, dst) == 0) {
        uprintf("%scp/mv: '%s' and '%s' are the same file%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, src, dst,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return false;
    }
    int32_t in = open(src, MINIOS_USER_OPEN_RDONLY_MODE);
    if (in < 0) {
        uprintf("%scp: cannot open '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, src, MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return false;
    }
    int32_t out = open(dst, MINIOS_USER_OPEN_RDWR_MODE | MINIOS_USER_OPEN_CREATE_MASK | MINIOS_USER_OPEN_TRUNCATE_MASK);
    if (out < 0) {
        close(in);
        uprintf("%scp: cannot create '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, dst,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return false;
    }
    char buf[512];
    for (;;) {
        int64_t n = read(in, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        write(out, buf, static_cast<size_t>(n));
    }
    fsync(out);
    close(out);
    close(in);
    return true;
}

void cmd_help() {
    uprintf("%sminios User-Mode Shell (ush, U-Mode PID %ld)%s\n", MINIOS_USER_SHELL_ANSI_CYAN_CODE, getpid(),
            MINIOS_USER_SHELL_ANSI_RESET_CODE);
    uprintf(
        "%sShortcuts:%s Tab=补全(命令/路径)  ↑/↓=历史  ←/→=光标  "
        "Ctrl-A/E=行首/尾  Ctrl-U/K/W=删词  Ctrl-L=清屏  Ctrl-C=取消\n",
        MINIOS_USER_SHELL_ANSI_YELLOW_CODE, MINIOS_USER_SHELL_ANSI_RESET_CODE);
    uprintf(
        "%sU-Mode ELF64 Programs (/bin):%s hello [args...]  |  crash (演示 "
        "U-Mode SIGSEGV 硬件隔离)\n\n",
        MINIOS_USER_SHELL_ANSI_YELLOW_CODE, MINIOS_USER_SHELL_ANSI_RESET_CODE);
    for (size_t i = 0; i < MINIOS_USER_SHELL_BUILTIN_COMMAND_COUNT; ++i) {
        uprintf("  %s%-26s%s  %s\n", MINIOS_USER_SHELL_ANSI_GREEN_CODE,
                MINIOS_USER_SHELL_BUILTIN_COMMAND_TABLE[i].usage, MINIOS_USER_SHELL_ANSI_RESET_CODE,
                MINIOS_USER_SHELL_BUILTIN_COMMAND_TABLE[i].desc);
    }
}

void cmd_df() {
    UserMiniFsStats st{};
    if (sysinfo(MINIOS_USER_SYSINFO_DF_OP, reinterpret_cast<uint64_t>(&st)) != 0) {
        uprintf("df: minifs not mounted\n");
        return;
    }
    uint64_t tot_mib = ((st.total_blocks + 1ULL) * 4ULL) / 1024ULL;
    uint64_t free_mib = (st.free_blocks * 4ULL) / 1024ULL;
    uprintf(
        "%sFilesystem    Groups   Size(MiB)  Free(MiB)     Inodes  "
        "FreeInodes  ExtMerge  ExtSplit%s\n",
        MINIOS_USER_SHELL_ANSI_CYAN_CODE, MINIOS_USER_SHELL_ANSI_RESET_CODE);
    uprintf("minifs-v%u   %6u   %9lu  %9lu  %9lu  %10lu  %8lu  %8lu\n", st.version, st.num_groups, tot_mib, free_mib,
            st.total_inodes, st.free_inodes, st.ext_coalesces, st.ext_tree_splits);
}

void cmd_bpf() {
    uint64_t b[4];
    for (uint64_t i = 0; i < 4; ++i) {
        int64_t v = sysinfo(MINIOS_USER_SYSINFO_BPF_GET_OP, i);
        b[i] = v > 0 ? static_cast<uint64_t>(v) : 0;
    }
    uprintf("Mini-eBPF Map buckets: b0=%lu b1=%lu b2=%lu b3=%lu\n", b[0], b[1], b[2], b[3]);
    for (uint32_t i = 0; i < 4; ++i) {
        uprintf("  bucket[%u] (%3lu): %s", i, b[i], MINIOS_USER_SHELL_ANSI_GREEN_CODE);
        uint64_t bars = b[i] > 40 ? 40 : b[i];
        for (uint64_t k = 0; k < bars; ++k) {
            putc('#');
        }
        uprintf("%s\n", MINIOS_USER_SHELL_ANSI_RESET_CODE);
    }
}

// Launch external U-Mode ELF64 binary via real fork() + execve() + wait()!
bool try_exec_external(ParsedCmd& pc) {
    char cand[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    const char* cmd = pc.argv[0];
    bool has_slash = false;
    for (size_t i = 0; cmd[i] != '\0'; ++i) {
        if (cmd[i] == '/') {
            has_slash = true;
        }
    }

    if (has_slash) {
        resolve_path(cmd, cand, sizeof(cand));
    } else {
        if (!paths::normalize("/bin", cmd, cand, sizeof(cand))) {
            return false;
        }
    }

    UserStat st{};
    if (stat(cand, &st) != 0 || st.type != MINIOS_USER_INODE_REG_TYPE) {
        return false;
    }

    int64_t pid = fork();
    if (pid < 0) {
        uprintf("%sush: fork() failed%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return true;
    }
    if (pid == 0) {
        // Child process: replace address space with target ELF64 binary!
        execve(cand, pc.argv, static_cast<size_t>(pc.argc));
        uprintf("%sush: execve('%s') failed (not a valid RISC-V ELF64?)%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, cand,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
        exit(127);
    }

    // Parent U-Mode Shell waits for child process to finish
    int64_t code = wait(pid);
    if (code == -11) {
        uprintf(
            "%s[ush] Process pid=%ld terminated by SIGSEGV (-11) — kernel "
            "& shell unaffected!%s\n",
            MINIOS_USER_SHELL_ANSI_RED_CODE, pid, MINIOS_USER_SHELL_ANSI_RESET_CODE);
    } else if (code != 0) {
        uprintf("%s[ush] Process pid=%ld exited with status %ld%s\n", MINIOS_USER_SHELL_ANSI_YELLOW_CODE, pid, code,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
    }
    return true;
}

bool exec_single(ParsedCmd& pc) {
    if (pc.argc == 0) {
        return true;
    }
    const char* cmd = pc.argv[0];

    if (ustrcmp(cmd, "help") == 0) {
        cmd_help();
    } else if (ustrcmp(cmd, "ls") == 0) {
        bool long_fmt = false;
        const char* path = nullptr;
        for (int32_t i = 1; i < pc.argc; ++i) {
            if (ustrcmp(pc.argv[i], "-l") == 0 || ustrcmp(pc.argv[i], "-la") == 0 || ustrcmp(pc.argv[i], "-al") == 0) {
                long_fmt = true;
            } else {
                path = pc.argv[i];
            }
        }
        cmd_ls(path, long_fmt);
    } else if (ustrcmp(cmd, "ll") == 0) {
        cmd_ls(pc.argc >= 2 ? pc.argv[1] : nullptr, true);
    } else if (ustrcmp(cmd, "cd") == 0) {
        cmd_cd(pc.argc >= 2 ? pc.argv[1] : "/");
    } else if (ustrcmp(cmd, "pwd") == 0) {
        uprintf("%s\n", g_cwd);
    } else if (ustrcmp(cmd, "cat") == 0) {
        if (pc.argc < 2) {
            puts("usage: cat <path>\n");
        } else {
            for (int32_t i = 1; i < pc.argc; ++i) {
                cmd_cat(pc.argv[i]);
            }
        }
    } else if (ustrcmp(cmd, "head") == 0) {
        int32_t lines = 10;
        const char* path = nullptr;
        for (int32_t i = 1; i < pc.argc; ++i) {
            if (ustrcmp(pc.argv[i], "-n") == 0 && i + 1 < pc.argc) {
                lines = parse_uint(pc.argv[++i], 10);
            } else {
                path = pc.argv[i];
            }
        }
        if (!path) {
            puts("usage: head [-n N] <path>\n");
        } else {
            cmd_head(path, lines);
        }
    } else if (ustrcmp(cmd, "wc") == 0) {
        if (pc.argc < 2) {
            puts("usage: wc <path>\n");
        } else {
            cmd_wc(pc.argv[1]);
        }
    } else if (ustrcmp(cmd, "hexdump") == 0) {
        if (pc.argc < 2) {
            puts("usage: hexdump <path>\n");
        } else {
            cmd_hexdump(pc.argv[1]);
        }
    } else if (ustrcmp(cmd, "echo") == 0) {
        char text[MINIOS_USER_SHELL_INPUT_LINE_BYTES];
        size_t w = 0;
        for (int32_t i = 1; i < pc.argc; ++i) {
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
            char dst[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
            resolve_path(pc.redir_path, dst, sizeof(dst));
            uint32_t flags = MINIOS_USER_OPEN_RDWR_MODE | MINIOS_USER_OPEN_CREATE_MASK |
                             (pc.redir_append ? MINIOS_USER_OPEN_APPEND_MASK : MINIOS_USER_OPEN_TRUNCATE_MASK);
            int32_t fd = open(dst, flags);
            if (fd < 0) {
                uprintf("%secho: cannot open '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, dst,
                        MINIOS_USER_SHELL_ANSI_RESET_CODE);
            } else {
                write(fd, text, w);
                fsync(fd);
                close(fd);
            }
        } else {
            write(1, text, w);
        }
    } else if (ustrcmp(cmd, "write") == 0) {
        if (pc.argc < 3) {
            puts("usage: write <path> <text...>\n");
        } else {
            char dst[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
            resolve_path(pc.argv[1], dst, sizeof(dst));
            int32_t fd =
                open(dst, MINIOS_USER_OPEN_RDWR_MODE | MINIOS_USER_OPEN_CREATE_MASK | MINIOS_USER_OPEN_TRUNCATE_MASK);
            if (fd < 0) {
                uprintf("%swrite: failed to open '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, dst,
                        MINIOS_USER_SHELL_ANSI_RESET_CODE);
            } else {
                for (int32_t i = 2; i < pc.argc; ++i) {
                    if (i > 2) {
                        write(fd, " ", 1);
                    }
                    write(fd, pc.argv[i], ustrlen(pc.argv[i]));
                }
                fsync(fd);
                close(fd);
            }
        }
    } else if (ustrcmp(cmd, "touch") == 0) {
        if (pc.argc < 2) {
            puts("usage: touch <path>\n");
        } else {
            char dst[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
            resolve_path(pc.argv[1], dst, sizeof(dst));
            int32_t fd = open(dst, MINIOS_USER_OPEN_RDWR_MODE | MINIOS_USER_OPEN_CREATE_MASK);
            if (fd < 0) {
                uprintf("%stouch: cannot create '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, dst,
                        MINIOS_USER_SHELL_ANSI_RESET_CODE);
            } else {
                fsync(fd);
                close(fd);
            }
        }
    } else if (ustrcmp(cmd, "mkdir") == 0) {
        if (pc.argc < 2) {
            puts("usage: mkdir <path>\n");
        } else {
            char dst[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
            resolve_path(pc.argv[1], dst, sizeof(dst));
            if (mkdir(dst) != 0) {
                uprintf("%smkdir: cannot create directory '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, dst,
                        MINIOS_USER_SHELL_ANSI_RESET_CODE);
            }
        }
    } else if (ustrcmp(cmd, "rm") == 0) {
        if (pc.argc < 2) {
            puts("usage: rm <path>\n");
        } else {
            for (int32_t i = 1; i < pc.argc; ++i) {
                char dst[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
                resolve_path(pc.argv[i], dst, sizeof(dst));
                if (unlink(dst) != 0) {
                    uprintf("%srm: cannot remove '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, dst,
                            MINIOS_USER_SHELL_ANSI_RESET_CODE);
                }
            }
        }
    } else if (ustrcmp(cmd, "cp") == 0) {
        if (pc.argc < 3) {
            puts("usage: cp <src> <dst>\n");
        } else {
            cmd_cp(pc.argv[1], pc.argv[2]);
        }
    } else if (ustrcmp(cmd, "mv") == 0) {
        if (pc.argc < 3) {
            puts("usage: mv <src> <dst>\n");
        } else if (cmd_cp(pc.argv[1], pc.argv[2])) {
            char src[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
            resolve_path(pc.argv[1], src, sizeof(src));
            unlink(src);
        }
    } else if (ustrcmp(cmd, "stat") == 0) {
        if (pc.argc < 2) {
            puts("usage: stat <path>\n");
        } else {
            cmd_stat(pc.argv[1]);
        }
    } else if (ustrcmp(cmd, "ps") == 0) {
        sysinfo(MINIOS_USER_SYSINFO_PS_OP);
    } else if (ustrcmp(cmd, "free") == 0) {
        cmd_cat("/proc/meminfo");
    } else if (ustrcmp(cmd, "vmstat") == 0) {
        cmd_cat("/proc/vmstat");
    } else if (ustrcmp(cmd, "df") == 0) {
        cmd_df();
    } else if (ustrcmp(cmd, "mounts") == 0) {
        cmd_cat("/proc/mounts");
    } else if (ustrcmp(cmd, "uname") == 0) {
        UserUptime ut{};
        sysinfo(MINIOS_USER_SYSINFO_UPTIME_OP, reinterpret_cast<uint64_t>(&ut));
        if (pc.argc >= 2 && ustrcmp(pc.argv[1], "-a") == 0) {
            uprintf(
                "minios 1.0.0-umode riscv64 rv64gc Sv39 SMP (%u CPUs) "
                "U-Mode Shell\n",
                ut.cpus);
        } else {
            puts("minios\n");
        }
    } else if (ustrcmp(cmd, "uptime") == 0) {
        UserUptime ut{};
        sysinfo(MINIOS_USER_SYSINFO_UPTIME_OP, reinterpret_cast<uint64_t>(&ut));
        uint64_t secs = ut.ticks / 100ULL;
        uprintf(
            " up %lu min %lu sec (%lu ticks @ 100 Hz), %u CPUs online, %lu "
            "tasks\n",
            secs / 60ULL, secs % 60ULL, ut.ticks, ut.cpus, ut.tasks);
    } else if (ustrcmp(cmd, "history") == 0) {
        for (size_t i = 0; i < g_hist_len; ++i) {
            size_t rev = g_hist_len - 1 - i;
            uprintf("  %3lu  %s\n", static_cast<uint64_t>(g_hist_count - g_hist_len + i + 1), history_get(rev));
        }
    } else if (ustrcmp(cmd, "clear") == 0) {
        puts("\033[2J\033[H");
    } else if (ustrcmp(cmd, "ping") == 0) {
        uint32_t target = (10U << 24) | (0U << 16) | (2U << 8) | 2U;
        const char* label = "10.0.2.2";
        int32_t count = 3;
        if (pc.argc >= 2) {
            if (ustrcmp(pc.argv[1], "lo") == 0) {
                target = (127U << 24) | 1U;
                label = "127.0.0.1";
            } else if (ustrcmp(pc.argv[1], "gw") == 0) {
                target = (10U << 24) | (0U << 16) | (2U << 8) | 2U;
                label = "10.0.2.2";
            } else if (parse_ipv4(pc.argv[1], target)) {
                label = pc.argv[1];
            } else {
                uprintf("%sping: invalid host '%s' (use lo, gw, or IPv4)%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE,
                        pc.argv[1], MINIOS_USER_SHELL_ANSI_RESET_CODE);
                return true;
            }
        }
        if (pc.argc >= 3) {
            count = parse_uint(pc.argv[2], 3);
        }
        if (count > 10) {
            count = 10;
        }

        uprintf("PING %s: 64 data bytes\n", label);
        int32_t ok = 0;
        for (int32_t seq = 1; seq <= count; ++seq) {
            int64_t rtt = sysinfo(MINIOS_USER_SYSINFO_PING_OP, target, static_cast<uint64_t>(seq), 100);
            if (rtt >= 0) {
                uprintf("  64 bytes from %s: icmp_seq=%d rtt=%s%ld ticks%s\n", label, seq,
                        MINIOS_USER_SHELL_ANSI_GREEN_CODE, rtt, MINIOS_USER_SHELL_ANSI_RESET_CODE);
                ++ok;
            } else {
                uprintf("  %sRequest timeout for icmp_seq=%d%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, seq,
                        MINIOS_USER_SHELL_ANSI_RESET_CODE);
            }
        }
        uprintf("--- %s ping statistics: %d transmitted, %d received ---\n", label, count, ok);
    } else if (ustrcmp(cmd, "ifconfig") == 0) {
        sysinfo(MINIOS_USER_SYSINFO_IFCONFIG_OP);
    } else if (ustrcmp(cmd, "arp") == 0) {
        sysinfo(MINIOS_USER_SYSINFO_ARP_OP);
    } else if (ustrcmp(cmd, "netstat") == 0) {
        sysinfo(MINIOS_USER_SYSINFO_NETSTAT_OP);
    } else if (ustrcmp(cmd, "dns") == 0 || ustrcmp(cmd, "nslookup") == 0) {
        if (pc.argc < 2) {
            uprintf("usage: %s <hostname>\n", cmd);
        } else {
            uint32_t ip = 0;
            if (sysinfo(MINIOS_USER_SYSINFO_DNS_OP, reinterpret_cast<uint64_t>(pc.argv[1]),
                        reinterpret_cast<uint64_t>(&ip)) == 0) {
                uprintf("Name:    %s\nAddress: %s%u.%u.%u.%u%s\n", pc.argv[1], MINIOS_USER_SHELL_ANSI_GREEN_CODE,
                        (ip >> 24) & 0xFFU, (ip >> 16) & 0xFFU, (ip >> 8) & 0xFFU, ip & 0xFFU,
                        MINIOS_USER_SHELL_ANSI_RESET_CODE);
            } else {
                uprintf("%s%s: failed to resolve '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, cmd, pc.argv[1],
                        MINIOS_USER_SHELL_ANSI_RESET_CODE);
            }
        }
    } else if (ustrcmp(cmd, "curl") == 0) {
        uint64_t flags = 0;
        const char* save_raw = nullptr;
        const char* url = nullptr;
        for (int32_t i = 1; i < pc.argc; ++i) {
            if (ustrcmp(pc.argv[i], "-i") == 0) {
                flags |= 1U;
            } else if (ustrcmp(pc.argv[i], "-I") == 0) {
                flags |= 2U;
            } else if (ustrcmp(pc.argv[i], "-o") == 0 && i + 1 < pc.argc) {
                save_raw = pc.argv[++i];
            } else {
                url = pc.argv[i];
            }
        }
        if (!url) {
            puts("usage: curl [-i|-I] [-o <file>] <http://host[:port]/path>\n");
        } else {
            char save_resolved[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
            uint64_t save_arg = 0;
            if (save_raw) {
                resolve_path(save_raw, save_resolved, sizeof(save_resolved));
                save_arg = reinterpret_cast<uint64_t>(save_resolved);
            }
            sysinfo(MINIOS_USER_SYSINFO_HTTP_GET_OP, reinterpret_cast<uint64_t>(url), flags, save_arg);
        }
    } else if (ustrcmp(cmd, "httpd") == 0) {
        int32_t port = (pc.argc >= 2) ? parse_uint(pc.argv[1], 8088) : 8088;
        sysinfo(MINIOS_USER_SYSINFO_HTTPD_OP, static_cast<uint64_t>(port));
    } else if (ustrcmp(cmd, "bpf") == 0) {
        cmd_bpf();
    } else if (ustrcmp(cmd, "run_container") == 0) {
        const char* name = (pc.argc >= 2) ? pc.argv[1] : "box0";
        uint64_t mem_pg = (pc.argc >= 3) ? parse_uint(pc.argv[2], 16) : 16;
        int64_t r = sysinfo(MINIOS_USER_SYSINFO_CONTAINER_OP, reinterpret_cast<uint64_t>(name), mem_pg, 20);
        if (r == 0) {
            uprintf("%s[ush] Container '%s' completed cleanly.%s\n", MINIOS_USER_SHELL_ANSI_GREEN_CODE, name,
                    MINIOS_USER_SHELL_ANSI_RESET_CODE);
        } else {
            uprintf("%s[ush] Container '%s' failed!%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, name,
                    MINIOS_USER_SHELL_ANSI_RESET_CODE);
        }
    } else if (ustrcmp(cmd, "reboot") == 0) {
        uprintf("%s[ush] Rebooting via OpenSBI SRST...%s\n", MINIOS_USER_SHELL_ANSI_YELLOW_CODE,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
        sysinfo(MINIOS_USER_SYSINFO_REBOOT_OP);
    } else if (ustrcmp(cmd, "poweroff") == 0 || ustrcmp(cmd, "exit") == 0) {
        return false;
    } else if (!try_exec_external(pc)) {
        uprintf("%sush: %s: command not found%s (type 'help' or press Tab)\n", MINIOS_USER_SHELL_ANSI_RED_CODE, cmd,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
    }
    return true;
}

bool exec_line(const char* raw_line) {
    char buf[MINIOS_USER_SHELL_INPUT_LINE_BYTES];
    ustrncpy(buf, raw_line, sizeof(buf) - 1);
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

}  // namespace

extern "C" [[gnu::section(".text.entry")]] [[noreturn]] void _start() {
    UserUptime ut{};
    sysinfo(MINIOS_USER_SYSINFO_UPTIME_OP, reinterpret_cast<uint64_t>(&ut));

    uprintf("\n%s============================================================%s\n", MINIOS_USER_SHELL_ANSI_CYAN_CODE,
            MINIOS_USER_SHELL_ANSI_RESET_CODE);
    uprintf(
        "%s Welcome to minios 1.0 (riscv64, %u CPUs) — U-Mode Shell "
        "(pid=%ld)%s\n",
        MINIOS_USER_SHELL_ANSI_BOLD_CODE, ut.cpus, getpid(), MINIOS_USER_SHELL_ANSI_RESET_CODE);
    uprintf(
        " %sTip:%s Press %sTab%s to complete, try '%shello world%s' or "
        "'%scrash%s' (U-Mode SIGSEGV isolation!)\n",
        MINIOS_USER_SHELL_ANSI_DIM_CODE, MINIOS_USER_SHELL_ANSI_RESET_CODE, MINIOS_USER_SHELL_ANSI_GREEN_CODE,
        MINIOS_USER_SHELL_ANSI_RESET_CODE, MINIOS_USER_SHELL_ANSI_GREEN_CODE, MINIOS_USER_SHELL_ANSI_RESET_CODE,
        MINIOS_USER_SHELL_ANSI_RED_CODE, MINIOS_USER_SHELL_ANSI_RESET_CODE);
    uprintf("%s============================================================%s\n", MINIOS_USER_SHELL_ANSI_CYAN_CODE,
            MINIOS_USER_SHELL_ANSI_RESET_CODE);

    for (;;) {
        g_len = 0;
        g_cursor = 0;
        g_line[0] = '\0';
        g_saved_draft[0] = '\0';
        int64_t hist_pos = -1;

        print_prompt();

        for (;;) {
            int32_t ch = getc_nb();
            if (ch < 0) {
                sleep_ticks(1);
                continue;
            }

            if (ch == '\r' || ch == '\n') {
                putc('\n');
                g_line[g_len] = '\0';
                break;
            }

            if (ch == '\t') {
                handle_tab_complete();
                continue;
            }

            if (ch == 0x03) {  // Ctrl-C
                puts("^C\n");
                g_len = 0;
                g_cursor = 0;
                g_line[0] = '\0';
                hist_pos = -1;
                print_prompt();
                continue;
            }

            if (ch == 0x04) {  // Ctrl-D
                if (g_len == 0) {
                    uprintf(
                        "\n%s(Use 'poweroff' or 'exit' to shut down "
                        "minios)%s\n",
                        MINIOS_USER_SHELL_ANSI_DIM_CODE, MINIOS_USER_SHELL_ANSI_RESET_CODE);
                    print_prompt();
                } else if (g_cursor < g_len) {
                    for (size_t i = g_cursor; i + 1 < g_len; ++i) {
                        g_line[i] = g_line[i + 1];
                    }
                    --g_len;
                    g_line[g_len] = '\0';
                    redraw_line();
                }
                continue;
            }

            if (ch == 0x0C) {  // Ctrl-L
                puts("\033[2J\033[H");
                redraw_line();
                continue;
            }

            if (ch == 0x01) {  // Ctrl-A
                if (g_cursor > 0) {
                    uprintf("\033[%luD", static_cast<uint64_t>(g_cursor));
                    g_cursor = 0;
                }
                continue;
            }

            if (ch == 0x05) {  // Ctrl-E
                if (g_cursor < g_len) {
                    uprintf("\033[%luC", static_cast<uint64_t>(g_len - g_cursor));
                    g_cursor = g_len;
                }
                continue;
            }

            if (ch == 0x02) {  // Ctrl-B
                if (g_cursor > 0) {
                    --g_cursor;
                    puts("\033[D");
                }
                continue;
            }

            if (ch == 0x06) {  // Ctrl-F
                if (g_cursor < g_len) {
                    ++g_cursor;
                    puts("\033[C");
                }
                continue;
            }

            if (ch == 0x15) {  // Ctrl-U
                if (g_cursor > 0) {
                    size_t rem = g_len - g_cursor;
                    for (size_t i = 0; i < rem; ++i) {
                        g_line[i] = g_line[g_cursor + i];
                    }
                    g_len = rem;
                    g_cursor = 0;
                    g_line[g_len] = '\0';
                    redraw_line();
                }
                continue;
            }

            if (ch == 0x0B) {  // Ctrl-K
                if (g_cursor < g_len) {
                    g_len = g_cursor;
                    g_line[g_len] = '\0';
                    puts("\033[K");
                }
                continue;
            }

            if (ch == 0x17) {  // Ctrl-W
                if (g_cursor > 0) {
                    size_t old = g_cursor;
                    while (g_cursor > 0 && g_line[g_cursor - 1] == ' ') {
                        --g_cursor;
                    }
                    while (g_cursor > 0 && g_line[g_cursor - 1] != ' ') {
                        --g_cursor;
                    }
                    size_t del = old - g_cursor;
                    for (size_t i = g_cursor; i + del <= g_len; ++i) {
                        g_line[i] = g_line[i + del];
                    }
                    g_len -= del;
                    redraw_line();
                }
                continue;
            }

            if (ch == 0x10 || ch == 0x0E) {  // Ctrl-P / Ctrl-N
                bool up = (ch == 0x10);
                if (up) {
                    if (g_hist_len == 0) {
                        continue;
                    }
                    if (hist_pos == -1) {
                        ustrncpy(g_saved_draft, g_line, MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1);
                        g_saved_draft[MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                    }
                    if (hist_pos + 1 < static_cast<int64_t>(g_hist_len)) {
                        ++hist_pos;
                        ustrncpy(g_line, history_get(static_cast<size_t>(hist_pos)),
                                 MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1);
                        g_line[MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                        g_len = ustrlen(g_line);
                        g_cursor = g_len;
                        redraw_line();
                    }
                } else {
                    if (hist_pos > 0) {
                        --hist_pos;
                        ustrncpy(g_line, history_get(static_cast<size_t>(hist_pos)),
                                 MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1);
                        g_line[MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                    } else if (hist_pos == 0) {
                        hist_pos = -1;
                        ustrncpy(g_line, g_saved_draft, MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1);
                        g_line[MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                    } else {
                        continue;
                    }
                    g_len = ustrlen(g_line);
                    g_cursor = g_len;
                    redraw_line();
                }
                continue;
            }

            if (ch == 0x1B) {  // Escape sequence
                int32_t c1 = read_byte_timeout(500);
                if (c1 == '[' || c1 == 'O') {
                    int32_t c2 = read_byte_timeout(500);
                    if (c2 == 'A') {  // Up
                        if (g_hist_len == 0) {
                            continue;
                        }
                        if (hist_pos == -1) {
                            ustrncpy(g_saved_draft, g_line, MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1);
                            g_saved_draft[MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                        }
                        if (hist_pos + 1 < static_cast<int64_t>(g_hist_len)) {
                            ++hist_pos;
                            ustrncpy(g_line, history_get(static_cast<size_t>(hist_pos)),
                                     MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1);
                            g_line[MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                            g_len = ustrlen(g_line);
                            g_cursor = g_len;
                            redraw_line();
                        }
                    } else if (c2 == 'B') {  // Down
                        if (hist_pos > 0) {
                            --hist_pos;
                            ustrncpy(g_line, history_get(static_cast<size_t>(hist_pos)),
                                     MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1);
                            g_line[MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                        } else if (hist_pos == 0) {
                            hist_pos = -1;
                            ustrncpy(g_line, g_saved_draft, MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1);
                            g_line[MINIOS_USER_SHELL_INPUT_LINE_BYTES - 1] = '\0';
                        } else {
                            continue;
                        }
                        g_len = ustrlen(g_line);
                        g_cursor = g_len;
                        redraw_line();
                    } else if (c2 == 'C') {  // Right
                        if (g_cursor < g_len) {
                            ++g_cursor;
                            puts("\033[C");
                        }
                    } else if (c2 == 'D') {  // Left
                        if (g_cursor > 0) {
                            --g_cursor;
                            puts("\033[D");
                        }
                    } else if (c2 == 'H') {  // Home
                        if (g_cursor > 0) {
                            uprintf("\033[%luD", static_cast<uint64_t>(g_cursor));
                            g_cursor = 0;
                        }
                    } else if (c2 == 'F') {  // End
                        if (g_cursor < g_len) {
                            uprintf("\033[%luC", static_cast<uint64_t>(g_len - g_cursor));
                            g_cursor = g_len;
                        }
                    } else if (c2 >= '1' && c2 <= '6') {
                        int32_t c3 = read_byte_timeout(500);
                        if (c3 == '~') {
                            if (c2 == '1' && g_cursor > 0) {
                                uprintf("\033[%luD", static_cast<uint64_t>(g_cursor));
                                g_cursor = 0;
                            } else if (c2 == '4' && g_cursor < g_len) {
                                uprintf("\033[%luC", static_cast<uint64_t>(g_len - g_cursor));
                                g_cursor = g_len;
                            } else if (c2 == '3' && g_cursor < g_len) {
                                for (size_t i = g_cursor; i + 1 < g_len; ++i) {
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

            if (ch == '\b' || ch == 127) {
                if (g_cursor > 0) {
                    --g_cursor;
                    for (size_t i = g_cursor; i + 1 < g_len; ++i) {
                        g_line[i] = g_line[i + 1];
                    }
                    --g_len;
                    g_line[g_len] = '\0';
                    if (g_cursor == g_len) {
                        puts("\b \b");
                    } else {
                        redraw_line();
                    }
                }
                continue;
            }

            if (ch >= 32 && ch < 127 && g_len + 1 < MINIOS_USER_SHELL_INPUT_LINE_BYTES) {
                char c = static_cast<char>(ch);
                if (g_cursor == g_len) {
                    g_line[g_len++] = c;
                    g_cursor = g_len;
                    g_line[g_len] = '\0';
                    putc(c);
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
            exit(0);
        }
    }
}
