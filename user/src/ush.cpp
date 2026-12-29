#include <abi/builtins.hpp>
#include <abi/command.hpp>
#include <abi/number.hpp>
#include <abi/path.hpp>
#include <abi/shell_io.hpp>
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
bool g_redirected = false;
bool g_command_failed = false;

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
constexpr size_t MINIOS_USER_SHELL_DIRECTORY_ENTRIES = 64;
UserDirEnt g_dir_ents[MINIOS_USER_SHELL_DIRECTORY_ENTRIES];

// ===========================================================================
// Path Normalization & Helpers
// ===========================================================================

// 所有内建命令的失败出口。先撤销提交资格，再把诊断发到独立的错误流。
[[gnu::format(printf, 1, 2)]] void command_error(const char* fmt, ...) {
    g_command_failed = true;
    va_list args;
    va_start(args, fmt);
    constexpr int32_t MINIOS_USER_SHELL_STDERR_FD = 2;
    (void)vprint_fd(MINIOS_USER_SHELL_STDERR_FD, fmt, args);
    va_end(args);
}

[[nodiscard]] bool resolve_path(const char* input, char* out, size_t cap) {
    const auto resolved = paths::absolute(g_cwd, input, out, cap);
    if (resolved) {
        return true;
    }
    command_error("invalid or overlong path\n");
    return false;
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
// Command Parser (Quotes, >, >> Redirection)
// ===========================================================================

using command::ParsedCmd;

using numbers::parse_uint;

// ===========================================================================
// Built-in Commands (all via U-Mode ecall syscalls!)
// ===========================================================================

void print_directory_batch(int64_t n, bool long_fmt) {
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

void cmd_ls(const char* raw_path, bool long_fmt) {
    char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    const auto resolved = resolve_path(raw_path, path, sizeof(path));
    if (!resolved) {
        return;
    }
    UserStat st{};
    const auto found = stat(path, &st);
    if (found != 0) {
        command_error("%sls: cannot access '%s': No such file or directory%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE,
                      raw_path ? raw_path : path, MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    if (st.type != MINIOS_USER_INODE_DIR_TYPE) {
        if (long_fmt) {
            uprintf("  -rw-r--r--  ino=%5lu  %8lu B  %s\n", st.ino, st.size, path);
        } else {
            uprintf("%s\n", path);
        }
        return;
    }
    const auto fd = open(path);
    if (fd < 0) {
        command_error("ls: cannot open directory '%s'\n", path);
        return;
    }
    for (;;) {
        const auto count = getdents(fd, g_dir_ents, MINIOS_USER_SHELL_DIRECTORY_ENTRIES);
        if (count < 0) {
            command_error("ls: cannot read directory '%s'\n", path);
            break;
        }
        if (!count) {
            break;
        }
        print_directory_batch(count, long_fmt);
    }
    close(fd);
}

void cmd_cd(const char* target) {
    char next[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    if (command::is_home_path(target)) {
        ustrncpy(next, "/", sizeof(next) - 1);
        next[sizeof(next) - 1] = '\0';
    } else if (ustrcmp(target, "-") == 0) {
        ustrncpy(next, g_prev_cwd, sizeof(next) - 1);
        next[sizeof(next) - 1] = '\0';
        uprintf("%s\n", next);
    } else {
        if (!resolve_path(target, next, sizeof(next))) {
            return;
        }
    }

    UserStat st{};
    if (stat(next, &st) != 0) {
        command_error("%scd: %s: No such file or directory%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, next,
                      MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    if (st.type != MINIOS_USER_INODE_DIR_TYPE) {
        command_error("%scd: %s: Not a directory%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, next,
                      MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }

    ustrncpy(g_prev_cwd, g_cwd, sizeof(g_prev_cwd) - 1);
    g_prev_cwd[sizeof(g_prev_cwd) - 1] = '\0';
    // next 已通过 VFS 逐级检查，只有提示符和后续相对路径需要规范形式。
    const auto normalized = paths::normalize("/", next, g_cwd, sizeof(g_cwd));
    if (!normalized) {
        ustrncpy(g_cwd, g_prev_cwd, sizeof(g_cwd));
    }
}

void cmd_cat(const char* raw_path) {
    char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    if (!resolve_path(raw_path, path, sizeof(path))) {
        return;
    }
    int32_t fd = open(path, MINIOS_USER_OPEN_RDONLY_MODE);
    if (fd < 0) {
        command_error("%scat: %s: No such file or directory%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, path,
                      MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    char buf[512];
    char last_ch = '\n';
    for (;;) {
        int64_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            close(fd);
            command_error("cat: read failed for %s\n", path);
            return;
        }
        if (!n) {
            break;
        }
        const auto sent = write_stdout(buf, static_cast<size_t>(n));
        if (!sent) {
            close(fd);
            command_error("cat: write failed\n");
            return;
        }
        last_ch = buf[n - 1];
    }
    close(fd);
    if (!g_redirected && last_ch != '\n') {
        putc('\n');
    }
}

void cmd_head(const char* raw_path, int32_t max_lines) {
    char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    if (!resolve_path(raw_path, path, sizeof(path))) {
        return;
    }
    int32_t fd = open(path, MINIOS_USER_OPEN_RDONLY_MODE);
    if (fd < 0) {
        command_error("%shead: %s: No such file%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, path,
                      MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    char buf[256]{};
    int32_t lines = 0;
    bool printed_nl = true;
    while (lines < max_lines) {
        int64_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            close(fd);
            command_error("head: read failed for %s\n", path);
            return;
        }
        if (!n) {
            break;
        }
        for (int64_t i = 0; i < n && lines < max_lines; ++i) {
            const auto sent = putc(buf[i]);
            if (!sent) {
                close(fd);
                command_error("head: write failed\n");
                return;
            }
            printed_nl = (buf[i] == '\n');
            if (buf[i] == '\n') {
                ++lines;
            }
        }
    }
    close(fd);
    if (!g_redirected && !printed_nl) {
        putc('\n');
    }
}

void cmd_wc(const char* raw_path) {
    char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    if (!resolve_path(raw_path, path, sizeof(path))) {
        return;
    }
    int32_t fd = open(path, MINIOS_USER_OPEN_RDONLY_MODE);
    if (fd < 0) {
        command_error("%swc: %s: No such file%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, path,
                      MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    char buf[256]{};
    uint64_t lines = 0, words = 0, bytes = 0;
    bool in_word = false;
    for (;;) {
        int64_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            close(fd);
            command_error("wc: read failed for %s\n", path);
            return;
        }
        if (!n) {
            break;
        }
        bytes += static_cast<uint64_t>(n);
        for (int64_t i = 0; i < n; ++i) {
            char c = buf[i];
            if (c == '\n') {
                ++lines;
            }
            if (command::is_space(c)) {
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
    if (!resolve_path(raw_path, path, sizeof(path))) {
        return;
    }
    int32_t fd = open(path, MINIOS_USER_OPEN_RDONLY_MODE);
    if (fd < 0) {
        command_error("%shexdump: %s: No such file%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, path,
                      MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    uint8_t buf[256]{};
    int64_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n < 0) {
        command_error("hexdump: read failed for %s\n", path);
        return;
    }
    if (!n) {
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
    if (!resolve_path(raw_path, path, sizeof(path))) {
        return;
    }
    UserStat st{};
    if (stat(path, &st) != 0) {
        command_error("%sstat: cannot stat '%s': No such file or directory%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, path,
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

void cmd_copy(const char* raw_src, const char* raw_dst, command::CopyMode mode) {
    char src[MINIOS_USER_SHELL_INPUT_PATH_BYTES], dst[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    const auto src_resolved = resolve_path(raw_src, src, sizeof(src));
    if (!src_resolved) {
        return;
    }
    const auto dst_resolved = resolve_path(raw_dst, dst, sizeof(dst));
    if (!dst_resolved) {
        return;
    }
    if (ustrcmp(src, dst) == 0) {
        command_error("%scp/mv: '%s' and '%s' are the same file%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, src, dst,
                      MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    UserStat src_stat{};
    const auto src_result = stat(src, &src_stat);
    if (src_result != 0) {
        command_error("%scp: cannot stat '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, src,
                      MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    if (src_stat.type != MINIOS_USER_INODE_REG_TYPE) {
        command_error("%scp/mv: source '%s' is not a regular file%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, src,
                      MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    int32_t in = open(src, MINIOS_USER_OPEN_RDONLY_MODE);
    if (in < 0) {
        command_error("%scp: cannot open '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, src,
                      MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return;
    }
    UserStat dst_stat{};
    const auto dst_result = stat(dst, &dst_stat);
    if (dst_result == 0) {
        if (dst_stat.type == MINIOS_USER_INODE_DIR_TYPE) {
            close(in);
            command_error("%scp/mv: destination '%s' is a directory%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, dst,
                          MINIOS_USER_SHELL_ANSI_RESET_CODE);
            return;
        }
    }
    if (mode == command::CopyMode::MINIOS_ABI_COPY_REMOVE_SOURCE) {
        const auto moved = rename_matching(src, dst, in);
        if (moved != abi::RenameResult::MINIOS_ABI_RENAME_COPY_RESULT) {
            close(in);
            if (moved != abi::RenameResult::MINIOS_ABI_RENAME_COMPLETE_RESULT) {
                command_error("mv: rename failed\n");
            }
            return;
        }
    }
    const auto result = copy_to_path(in, dst);
    bool removed = true;
    if (result == abi::PublishResult::MINIOS_ABI_FILE_PUBLISH_COMPLETE) {
        if (mode == command::CopyMode::MINIOS_ABI_COPY_REMOVE_SOURCE) {
            removed = unlink_matching(src, in);
        }
    }
    close(in);
    if (result == abi::PublishResult::MINIOS_ABI_FILE_SYNC_PENDING) {
        command_error("%s", command::MINIOS_ABI_SHELL_COPY_PENDING_MESSAGE);
    } else if (result != abi::PublishResult::MINIOS_ABI_FILE_PUBLISH_COMPLETE) {
        command_error("cp: read, write or sync failed\n");
    } else if (!removed) {
        command_error("mv: could not remove source\n");
    }
}

void cmd_help();

void cmd_df() {
    UserMiniFsStats st{};
    if (sysinfo(MINIOS_USER_SYSINFO_DF_OP, reinterpret_cast<uint64_t>(&st)) != 0) {
        command_error("df: minifs not mounted\n");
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

bool start_redirect() {
    const auto started = begin_output();
    if (!started) {
        uprintf("ush: cannot prepare redirection\n");
    }
    return started;
}

void complete_redirect(const ParsedCmd& pc, const char* target, bool success) {
    const auto append = pc.redirect == command::Redirect::MINIOS_ABI_COMMAND_REDIRECT_APPEND;
    const auto saved = finish_output(success ? target : nullptr, append);
    if (saved == abi::PublishResult::MINIOS_ABI_FILE_SYNC_PENDING) {
        uprintf("%s", command::MINIOS_ABI_SHELL_REDIRECT_PENDING_MESSAGE);
    } else if (saved != abi::PublishResult::MINIOS_ABI_FILE_PUBLISH_COMPLETE) {
        uprintf("ush: redirection failed for %s\n", target);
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
        if (!resolve_path(cmd, cand, sizeof(cand))) {
            return true;
        }
    } else {
        const auto resolved = paths::absolute("/bin", cmd, cand, sizeof(cand));
        if (!resolved) {
            return false;
        }
    }

    UserStat st{};
    const auto result = stat(cand, &st);
    if (result != 0 || st.type != MINIOS_USER_INODE_REG_TYPE) {
        return false;
    }

    char target[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    if (pc.redir_path) {
        const auto resolved = resolve_path(pc.redir_path, target, sizeof(target));
        if (!resolved) {
            return true;
        }
        const auto ready = start_redirect();
        if (!ready) {
            return true;
        }
    }
    const auto pid = fork();
    if (pid < 0) {
        if (pc.redir_path) {
            complete_redirect(pc, target, false);
        }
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
    const auto code = wait(pid);
    if (pc.redir_path) {
        complete_redirect(pc, target, code == 0);
    }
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

// 输入命令行与工作区由当前 Shell 独占，参数拼接完成后才允许打开文件。
void write_arguments(const ParsedCmd& pc, int32_t first, bool newline, const char* name) {
    char text[MINIOS_USER_SHELL_INPUT_LINE_BYTES];
    uint64_t bytes = 0;
    if (!command::join_arguments(pc, first, newline, text, bytes)) {
        command_error("command text too long\n");
        return;
    }
    if (!name) {
        constexpr int32_t MINIOS_USER_SHELL_STDOUT_FD = 1;
        const auto sent = command::write_all(text, bytes, [](const char* data, uint64_t size) {
            return write(MINIOS_USER_SHELL_STDOUT_FD, data, size);
        });
        if (!sent) {
            command_error("echo: write failed\n");
        }
        return;
    }
    char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    if (!resolve_path(name, path, sizeof(path))) {
        return;
    }
    const auto mode = MINIOS_USER_OPEN_TRUNCATE_MASK;
    const auto flags = MINIOS_USER_OPEN_RDWR_MODE | MINIOS_USER_OPEN_CREATE_MASK | mode;
    auto file = open(path, flags);
    if (file < 0) {
        command_error("%s: cannot open '%s'\n", pc.argv[0], path);
        return;
    }
    const auto written =
        command::write_all(text, bytes, [&](const char* data, uint64_t count) { return write(file, data, count); });
    const auto synced = fsync(file) == 0;
    close(file);
    if (!written || !synced) {
        command_error("%s: write or sync failed\n", pc.argv[0]);
    }
}

struct ShellActions {
    static void run_help(const ParsedCmd&) { cmd_help(); }

    static void run_ls(const ParsedCmd& pc) {
        const auto options = command::listing_options(pc);
        cmd_ls(options.path, options.long_format);
    }

    static void run_ll(const ParsedCmd& pc) { cmd_ls(pc.argc >= 2 ? pc.argv[1] : nullptr, true); }

    static void run_cd(const ParsedCmd& pc) { cmd_cd(pc.argc >= 2 ? pc.argv[1] : "/"); }

    static void run_pwd(const ParsedCmd&) { uprintf("%s\n", g_cwd); }

    static void run_cat(const ParsedCmd& pc) {
        for (int32_t i = 1; i < pc.argc; ++i) {
            cmd_cat(pc.argv[i]);
        }
    }

    static void run_head(const ParsedCmd& pc) {
        const auto options = command::head_options(pc);
        if (!options.path) {
            command_error("usage: head [-n N] <path>\n");
            return;
        }
        cmd_head(options.path, options.lines);
    }

    static void run_wc(const ParsedCmd& pc) { cmd_wc(pc.argv[1]); }

    static void run_hexdump(const ParsedCmd& pc) { cmd_hexdump(pc.argv[1]); }

    static void run_echo(const ParsedCmd& pc) { write_arguments(pc, 1, true, nullptr); }

    static void run_write(const ParsedCmd& pc) { write_arguments(pc, 2, false, pc.argv[1]); }

    static void run_fsync(const ParsedCmd& pc) {
        char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
        const auto resolved = resolve_path(pc.argv[1], path, sizeof(path));
        if (!resolved) {
            return;
        }
        const auto file = open(path, MINIOS_USER_OPEN_RDONLY_MODE);
        if (file < 0) {
            command_error("fsync: cannot open '%s'\n", path);
            return;
        }
        const auto synced = fsync(file) == 0;
        close(file);
        if (!synced) {
            command_error("fsync: sync failed for '%s'\n", path);
        }
    }

    static void run_touch(const ParsedCmd& pc) {
        char dst[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
        if (!resolve_path(pc.argv[1], dst, sizeof(dst))) {
            return;
        }
        int32_t fd = open(dst, MINIOS_USER_OPEN_RDWR_MODE | MINIOS_USER_OPEN_CREATE_MASK);
        if (fd < 0) {
            command_error("%stouch: cannot create '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, dst,
                          MINIOS_USER_SHELL_ANSI_RESET_CODE);
        } else {
            const auto synced = fsync(fd);
            close(fd);
            if (synced != 0) {
                command_error("touch: sync failed for '%s'\n", dst);
            }
        }
    }

    static void run_mkdir(const ParsedCmd& pc) {
        char dst[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
        if (!resolve_path(pc.argv[1], dst, sizeof(dst))) {
            return;
        }
        const auto created = mkdir(dst);
        if (created != 0) {
            command_error("%smkdir: cannot create directory '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, dst,
                          MINIOS_USER_SHELL_ANSI_RESET_CODE);
        }
    }

    static void run_rm(const ParsedCmd& pc) {
        for (int32_t i = 1; i < pc.argc; ++i) {
            char dst[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
            const auto resolved = resolve_path(pc.argv[i], dst, sizeof(dst));
            if (!resolved) {
                return;
            }
            const auto removed = unlink(dst);
            if (removed != 0) {
                command_error("%srm: cannot remove '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, dst,
                              MINIOS_USER_SHELL_ANSI_RESET_CODE);
            }
        }
    }

    static void run_cp(const ParsedCmd& pc) {
        cmd_copy(pc.argv[1], pc.argv[2], command::CopyMode::MINIOS_ABI_COPY_KEEP_SOURCE);
    }

    static void run_mv(const ParsedCmd& pc) {
        cmd_copy(pc.argv[1], pc.argv[2], command::CopyMode::MINIOS_ABI_COPY_REMOVE_SOURCE);
    }

    static void run_stat(const ParsedCmd& pc) { cmd_stat(pc.argv[1]); }

    static void run_ps(const ParsedCmd&) { sysinfo(MINIOS_USER_SYSINFO_PS_OP); }

    static void run_free(const ParsedCmd&) { cmd_cat("/proc/meminfo"); }

    static void run_vmstat(const ParsedCmd&) { cmd_cat("/proc/vmstat"); }

    static void run_df(const ParsedCmd&) { cmd_df(); }

    static void run_mounts(const ParsedCmd&) { cmd_cat("/proc/mounts"); }

    static void run_uname(const ParsedCmd& pc) {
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
    }

    static void run_uptime(const ParsedCmd&) {
        UserUptime ut{};
        sysinfo(MINIOS_USER_SYSINFO_UPTIME_OP, reinterpret_cast<uint64_t>(&ut));
        uint64_t secs = ut.ticks / 100ULL;
        uprintf(
            " up %lu min %lu sec (%lu ticks @ 100 Hz), %u CPUs online, %lu "
            "tasks\n",
            secs / 60ULL, secs % 60ULL, ut.ticks, ut.cpus, ut.tasks);
    }

    static void run_history(const ParsedCmd&) {
        for (size_t i = 0; i < g_hist_len; ++i) {
            size_t rev = g_hist_len - 1 - i;
            uprintf("  %3lu  %s\n", static_cast<uint64_t>(g_hist_count - g_hist_len + i + 1), history_get(rev));
        }
    }

    static void run_clear(const ParsedCmd&) { puts("\033[2J\033[H"); }

    static void run_ping(const ParsedCmd& pc) {
        command::Ping ping{};
        if (!command::ping_options(pc, ping)) {
            command_error("ping: invalid host (use lo, gw, or IPv4)\n");
            return;
        }
        const auto [label, target, count] = ping;
        uprintf("PING %s: 64 data bytes\n", label);
        int32_t ok = 0;
        for (int32_t seq = 1; seq <= count; ++seq) {
            int64_t rtt = sysinfo(MINIOS_USER_SYSINFO_PING_OP, target, static_cast<uint64_t>(seq),
                                  command::MINIOS_ABI_SHELL_PING_TIMEOUT_TICKS);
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
    }

    static void run_ifconfig(const ParsedCmd&) { sysinfo(MINIOS_USER_SYSINFO_IFCONFIG_OP); }

    static void run_arp(const ParsedCmd&) { sysinfo(MINIOS_USER_SYSINFO_ARP_OP); }

    static void run_netstat(const ParsedCmd&) { sysinfo(MINIOS_USER_SYSINFO_NETSTAT_OP); }

    static void run_dns(const ParsedCmd& pc) {
        const auto* cmd = pc.argv[0];

        uint32_t ip = 0;
        if (sysinfo(MINIOS_USER_SYSINFO_DNS_OP, reinterpret_cast<uint64_t>(pc.argv[1]),
                    reinterpret_cast<uint64_t>(&ip)) == 0) {
            uprintf("Name:    %s\nAddress: %s%u.%u.%u.%u%s\n", pc.argv[1], MINIOS_USER_SHELL_ANSI_GREEN_CODE,
                    (ip >> 24) & 0xFFU, (ip >> 16) & 0xFFU, (ip >> 8) & 0xFFU, ip & 0xFFU,
                    MINIOS_USER_SHELL_ANSI_RESET_CODE);
        } else {
            command_error("%s%s: failed to resolve '%s'%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, cmd, pc.argv[1],
                          MINIOS_USER_SHELL_ANSI_RESET_CODE);
        }
    }

    static void run_curl(const ParsedCmd& pc) {
        const auto options = command::download_options(pc);
        if (!options.url) {
            command_error("usage: curl [-i|-I] [-o <file>] <url>\n");
            return;
        }
        char path[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
        const char* save = nullptr;
        if (options.output) {
            if (!resolve_path(options.output, path, sizeof(path))) {
                return;
            }
            save = path;
        }
        const auto result = sysinfo(MINIOS_USER_SYSINFO_HTTP_GET_OP, reinterpret_cast<uint64_t>(options.url),
                                    options.flags(), reinterpret_cast<uint64_t>(save));
        if (result != 0) {
            command_error("curl: request failed\n");
        }
    }

    static void run_httpd(const ParsedCmd& pc) {
        const auto port = pc.argc >= 2 ? numbers::parse_uint(pc.argv[1], 0) : command::MINIOS_ABI_HTTP_SERVER_PORT;
        if (port <= 0 || port > UINT16_MAX) {
            command_error("httpd: invalid port\n");
            return;
        }
        const auto started = sysinfo(MINIOS_USER_SYSINFO_HTTPD_OP, static_cast<uint64_t>(port));
        if (started != 0) {
            command_error("httpd: cannot start server\n");
        }
    }

    static void run_bpf(const ParsedCmd&) { cmd_bpf(); }

    static void run_container(const ParsedCmd& pc) {
        const auto* name = pc.argc >= 2 ? pc.argv[1] : "box0";
        const auto pages = pc.argc >= 3 ? numbers::parse_uint(pc.argv[2], command::MINIOS_ABI_SHELL_CONTAINER_PAGES)
                                        : command::MINIOS_ABI_SHELL_CONTAINER_PAGES;
        int64_t r = sysinfo(MINIOS_USER_SYSINFO_CONTAINER_OP, reinterpret_cast<uint64_t>(name), pages,
                            command::MINIOS_ABI_SHELL_CONTAINER_WEIGHT);
        if (r == 0) {
            uprintf("%s[ush] Container '%s' completed cleanly.%s\n", MINIOS_USER_SHELL_ANSI_GREEN_CODE, name,
                    MINIOS_USER_SHELL_ANSI_RESET_CODE);
        } else {
            command_error("%s[ush] Container '%s' failed!%s\n", MINIOS_USER_SHELL_ANSI_RED_CODE, name,
                          MINIOS_USER_SHELL_ANSI_RESET_CODE);
        }
    }

    static void run_reboot(const ParsedCmd&) {
        uprintf("%s[ush] Rebooting via OpenSBI SRST...%s\n", MINIOS_USER_SHELL_ANSI_YELLOW_CODE,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
        sysinfo(MINIOS_USER_SYSINFO_REBOOT_OP);
    }
};
using Builtins = command::Registry<ShellActions>;
static_assert(Builtins::unique_names());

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
    for (size_t i = 0; i < Builtins::MINIOS_ABI_SHELL_BUILTIN_COUNT; ++i) {
        uprintf("  %s%-26s%s  %s\n", MINIOS_USER_SHELL_ANSI_GREEN_CODE,
                Builtins::MINIOS_ABI_SHELL_BUILTIN_TABLE[i].usage, MINIOS_USER_SHELL_ANSI_RESET_CODE,
                Builtins::MINIOS_ABI_SHELL_BUILTIN_TABLE[i].desc);
    }
}

void handle_tab_complete() {
    size_t tok_start = g_cursor;
    while (tok_start > 0) {
        const auto previous = g_line[tok_start - 1];
        if (command::is_space(previous) || previous == ';') {
            break;
        }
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
             i < Builtins::MINIOS_ABI_SHELL_BUILTIN_COUNT && matches < MINIOS_USER_SHELL_INPUT_COMPLETION_LIMIT; ++i) {
            if (starts_with(Builtins::MINIOS_ABI_SHELL_BUILTIN_TABLE[i].name, token)) {
                ustrncpy(g_comp_items[matches].name, Builtins::MINIOS_ABI_SHELL_BUILTIN_TABLE[i].name,
                         abi::MINIOS_ABI_FILE_NAME_LIMIT);
                g_comp_items[matches].name[abi::MINIOS_ABI_FILE_NAME_LIMIT] = '\0';
                g_comp_items[matches].is_dir = false;
                ++matches;
            }
        }
        // 2. Standalone ELF64 executables in /bin!
        int64_t bn = readdir("/bin", g_dir_ents, MINIOS_USER_SHELL_DIRECTORY_ENTRIES);
        for (int64_t i = 0; i < bn && matches < MINIOS_USER_SHELL_INPUT_COMPLETION_LIMIT; ++i) {
            if (g_dir_ents[i].type != MINIOS_USER_INODE_REG_TYPE) {
                continue;
            }
            if (starts_with(g_dir_ents[i].name, token) && !comp_has_name(matches, g_dir_ents[i].name)) {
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
        if (!resolve_path(dir_part, resolved_dir, sizeof(resolved_dir))) {
            return;
        }

        int64_t n = readdir(resolved_dir, g_dir_ents, MINIOS_USER_SHELL_DIRECTORY_ENTRIES);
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

bool exec_single(ParsedCmd& pc) {
    if (!pc.argc) {
        return true;
    }
    const auto* cmd = pc.argv[0];
    const auto* entry = Builtins::find(cmd);
    if (!entry) {
        const auto handled = try_exec_external(pc);
        if (handled) {
            return true;
        }
        uprintf("%sush: %s: command not found%s (type 'help' or press Tab)\n", MINIOS_USER_SHELL_ANSI_RED_CODE, cmd,
                MINIOS_USER_SHELL_ANSI_RESET_CODE);
        return true;
    }
    if (entry->ends_session()) {
        return false;
    }
    if (pc.argc - 1 < entry->min_arguments) {
        uprintf("usage: %s\n", entry->usage);
        return true;
    }
    if (!pc.redir_path) {
        entry->run(pc);
        return true;
    }
    char target[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
    const auto resolved = resolve_path(pc.redir_path, target, sizeof(target));
    if (!resolved) {
        return true;
    }
    const auto safe = Builtins::check_redirect(pc, entry->run, [&](const char* name) {
        char operand[MINIOS_USER_SHELL_INPUT_PATH_BYTES];
        const auto resolved_operand = resolve_path(name, operand, sizeof(operand));
        if (!resolved_operand) {
            return false;
        }
        return distinct_targets(operand, target);
    });
    if (!safe) {
        command_error("ush: conflicting or invalid redirection for %s\n", target);
        return true;
    }
    const auto ready = start_redirect();
    if (!ready) {
        return true;
    }
    g_command_failed = false;
    g_redirected = true;
    entry->run(pc);
    g_redirected = false;
    complete_redirect(pc, target, !g_command_failed);
    return true;
}

bool exec_line(const char* raw_line) {
    char buf[MINIOS_USER_SHELL_INPUT_LINE_BYTES];
    const auto bytes = ustrlen(raw_line);
    if (bytes >= sizeof(buf)) {
        uprintf("shell: line too long\n");
        return true;
    }
    // 复制完整行及末尾零字节，分词时保留原行供历史记录使用。
    umemcpy(buf, raw_line, bytes + 1);
    command::Reader reader(buf);
    ParsedCmd pc;
    for (;;) {
        const auto status = reader.next(pc);
        if (status == command::ReadStatus::MINIOS_ABI_COMMAND_INPUT_END) {
            return true;
        }
        if (status == command::ReadStatus::MINIOS_ABI_COMMAND_INPUT_INVALID) {
            uprintf("shell: invalid command\n");
            return true;
        }
        const auto keep_running = exec_single(pc);
        if (!keep_running) {
            return false;
        }
    }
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

            if (command::is_printable(ch) && g_len + 1 < MINIOS_USER_SHELL_INPUT_LINE_BYTES) {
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
