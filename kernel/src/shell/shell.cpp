#include <abi/builtins.hpp>
#include <abi/command.hpp>
#include <abi/number.hpp>
#include <abi/path.hpp>
#include <abi/shell_io.hpp>
#include <arch/sbi.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <bpf/minibpf.hpp>
#include <drivers/uart.hpp>
#include <fs/output.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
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

// ===========================================================================
// Path Resolution & Normalization (supports ., .., relative & absolute paths)
// ===========================================================================

// 所有内建命令的失败出口。先撤销提交资格，再把诊断发到独立的错误流。
[[gnu::format(printf, 1, 2)]] void command_error(const char* fmt, ...) {
    fs::output::fail();
    va_list args;
    va_start(args, fmt);
    lib::vkprintf(fmt, args);
    va_end(args);
}

[[nodiscard]] bool resolve_path(const char* input, char* out, usize cap) {
    const auto resolved = paths::absolute(g_cwd, input, out, cap);
    if (resolved) {
        return true;
    }
    command_error("invalid or overlong path\n");
    return false;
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
// Tokenizer (supports 'single quotes', "double quotes", >, >> redirection)
// ===========================================================================

using command::ParsedCmd;

using numbers::parse_uint;

// ===========================================================================
// Built-in Linux-style Commands
// ===========================================================================

void cmd_ls(const char* raw_path, bool long_fmt) {
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    if (!resolve_path(raw_path, path, sizeof(path))) {
        return;
    }

    lib::ScopedOwner<fs::File, fs::close> file(fs::open(path));
    if (!file) {
        command_error("%sls: cannot access '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, raw_path ? raw_path : path,
                      MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    auto* const d = file->inode;
    if (d->type != fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        if (long_fmt) {
            fs::output::print("  -rw-r--r--  ino=%5lu  %8lu B  %s\n", d->ino, fs::file_size(*d), path);
        } else {
            fs::output::print("%s\n", path);
        }
        return;
    }
    const auto result = fs::snapshot_directory(*file);
    if (result != fs::FileError::MINIOS_FS_ERROR_NONE_CODE) {
        command_error("ls: cannot read directory '%s'\n", path);
        return;
    }
    const auto n = file->directory.count;
    const auto* const ents = file->directory.entries;
    if (long_fmt) {
        for (usize i = 0; i < n; ++i) {
            bool is_dir = (ents[i].type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
            const char* perms = is_dir ? "drwxr-xr-x" : "-rw-r--r--";
            if (is_dir) {
                fs::output::print("  %s  ino=%5lu  %8lu B  %s%s/%s\n", perms, ents[i].ino, ents[i].size,
                                  MINIOS_SHELL_ANSI_BLUE_CODE, ents[i].name, MINIOS_SHELL_ANSI_RESET_CODE);
            } else {
                fs::output::print("  %s  ino=%5lu  %8lu B  %s\n", perms, ents[i].ino, ents[i].size, ents[i].name);
            }
        }
    } else {
        for (usize i = 0; i < n; ++i) {
            if (ents[i].type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
                fs::output::print("%s%s/%s  ", MINIOS_SHELL_ANSI_BLUE_CODE, ents[i].name, MINIOS_SHELL_ANSI_RESET_CODE);
            } else {
                fs::output::print("%s  ", ents[i].name);
            }
        }
        if (n > 0) {
            fs::output::print("\n");
        }
    }
}

void cmd_cd(const char* target) {
    static char next[MINIOS_SHELL_INPUT_PATH_BYTES];
    if (command::is_home_path(target)) {
        strncpy(next, "/", sizeof(next) - 1);
        next[sizeof(next) - 1] = '\0';
    } else if (strcmp(target, "-") == 0) {
        strncpy(next, g_prev_cwd, sizeof(next) - 1);
        next[sizeof(next) - 1] = '\0';
        fs::output::print("%s\n", next);
    } else {
        if (!resolve_path(target, next, sizeof(next))) {
            return;
        }
    }

    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> ino(fs::lookup_inode(next));
    if (!ino) {
        command_error("%scd: %s: No such file or directory%s\n", MINIOS_SHELL_ANSI_RED_CODE, next,
                      MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    if (ino->type != fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        command_error("%scd: %s: Not a directory%s\n", MINIOS_SHELL_ANSI_RED_CODE, next, MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }

    strncpy(g_prev_cwd, g_cwd, sizeof(g_prev_cwd) - 1);
    g_prev_cwd[sizeof(g_prev_cwd) - 1] = '\0';
    // next 已通过 VFS 逐级检查，只有提示符和后续相对路径需要规范形式。
    const auto normalized = paths::normalize("/", next, g_cwd, sizeof(g_cwd));
    if (!normalized) {
        strncpy(g_cwd, g_prev_cwd, sizeof(g_cwd));
    }
}

void cmd_cat(const char* raw_path) {
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    if (!resolve_path(raw_path, path, sizeof(path))) {
        return;
    }

    fs::File* f = fs::open(path, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!f) {
        command_error("%scat: %s: No such file or directory%s\n", MINIOS_SHELL_ANSI_RED_CODE, path,
                      MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    char buf[256];
    char last_ch = '\n';
    while (true) {
        isize n = fs::read(f, buf, sizeof(buf));
        if (n < 0) {
            fs::close(f);
            command_error("cat: read failed for %s\n", path);
            return;
        }
        if (!n) {
            break;
        }
        const auto sent = fs::output::write(buf, static_cast<usize>(n));
        if (!sent) {
            fs::close(f);
            return;
        }
        last_ch = buf[n - 1];
    }
    fs::close(f);
    if (!fs::output::active() && last_ch != '\n') {
        fs::output::print("\n");
    }
}

void cmd_head(const char* raw_path, i32 max_lines) {
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    if (!resolve_path(raw_path, path, sizeof(path))) {
        return;
    }
    fs::File* f = fs::open(path, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!f) {
        command_error("%shead: %s: No such file%s\n", MINIOS_SHELL_ANSI_RED_CODE, path, MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    char buf[256];
    i32 lines = 0;
    bool printed_nl = true;
    while (lines < max_lines) {
        isize n = fs::read(f, buf, sizeof(buf));
        if (n < 0) {
            fs::close(f);
            command_error("head: read failed for %s\n", path);
            return;
        }
        if (!n) {
            break;
        }
        for (isize i = 0; i < n && lines < max_lines; ++i) {
            fs::output::print("%c", buf[i]);
            printed_nl = (buf[i] == '\n');
            if (buf[i] == '\n') {
                ++lines;
            }
        }
    }
    fs::close(f);
    if (!fs::output::active() && !printed_nl) {
        fs::output::print("\n");
    }
}

void cmd_wc(const char* raw_path) {
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    if (!resolve_path(raw_path, path, sizeof(path))) {
        return;
    }
    fs::File* f = fs::open(path, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!f) {
        command_error("%swc: %s: No such file%s\n", MINIOS_SHELL_ANSI_RED_CODE, path, MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    char buf[256];
    u64 lines = 0, words = 0, bytes = 0;
    bool in_word = false;
    while (true) {
        isize n = fs::read(f, buf, sizeof(buf));
        if (n < 0) {
            fs::close(f);
            command_error("wc: read failed for %s\n", path);
            return;
        }
        if (!n) {
            break;
        }
        bytes += static_cast<u64>(n);
        for (isize i = 0; i < n; ++i) {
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
    fs::close(f);
    fs::output::print("  %6lu lines  %6lu words  %6lu bytes  %s\n", lines, words, bytes, path);
}

void cmd_hexdump(const char* raw_path) {
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    if (!resolve_path(raw_path, path, sizeof(path))) {
        return;
    }
    fs::File* f = fs::open(path, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!f) {
        command_error("%shexdump: %s: No such file%s\n", MINIOS_SHELL_ANSI_RED_CODE, path,
                      MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    u8 buf[256];
    isize n = fs::read(f, buf, sizeof(buf));
    fs::close(f);
    if (n < 0) {
        command_error("hexdump: read failed for %s\n", path);
        return;
    }
    if (!n) {
        fs::output::print("(empty file)\n");
        return;
    }
    for (isize off = 0; off < n; off += 16) {
        fs::output::print("%08lx  ", static_cast<u64>(off));
        for (isize j = 0; j < 16; ++j) {
            if (off + j < n) {
                fs::output::print("%02x ", buf[off + j]);
            } else {
                fs::output::print("   ");
            }
            if (j == 7) {
                fs::output::print(" ");
            }
        }
        fs::output::print(" |");
        for (isize j = 0; j < 16 && off + j < n; ++j) {
            u8 c = buf[off + j];
            fs::output::print("%c", (c >= 32 && c < 127) ? static_cast<char>(c) : '.');
        }
        fs::output::print("|\n");
    }
}

void cmd_stat(const char* raw_path) {
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    if (!resolve_path(raw_path, path, sizeof(path))) {
        return;
    }
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> ino(fs::lookup_inode(path));
    if (!ino) {
        command_error("%sstat: cannot stat '%s': No such file or directory%s\n", MINIOS_SHELL_ANSI_RED_CODE, path,
                      MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    const char* tname = (ino->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) ? "directory"
                        : (ino->type == fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) ? "regular file"
                        : (ino->type == fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE)    ? "pipe"
                        : (ino->type == fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE)  ? "socket"
                                                                                     : "special";
    const char* fstype = (ino->sb && ino->sb->fs_type[0]) ? ino->sb->fs_type : "vfs";
    fs::output::print("  File: %s\n", path);
    fs::output::print("  Size: %-12lu  Type: %s\n", fs::file_size(*ino), tname);
    fs::output::print(" Inode: %-12lu Links: %-4u  FS: %s\n", ino->ino, ino->nlink, fstype);
}

void cmd_copy(const char* raw_src, const char* raw_dst, command::CopyMode mode) {
    static char src[MINIOS_SHELL_INPUT_PATH_BYTES], dst[MINIOS_SHELL_INPUT_PATH_BYTES];
    const auto src_resolved = resolve_path(raw_src, src, sizeof(src));
    if (!src_resolved) {
        return;
    }
    const auto dst_resolved = resolve_path(raw_dst, dst, sizeof(dst));
    if (!dst_resolved) {
        return;
    }
    if (strcmp(src, dst) == 0) {
        command_error("%scp/mv: '%s' and '%s' are the same file%s\n", MINIOS_SHELL_ANSI_RED_CODE, src, dst,
                      MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }

    fs::File* in = fs::open(src, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!in) {
        command_error("%scp: cannot open '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, src, MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    if (!in->inode || in->inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        fs::close(in);
        command_error("%scp/mv: source '%s' is not a regular file%s\n", MINIOS_SHELL_ANSI_RED_CODE, src,
                      MINIOS_SHELL_ANSI_RESET_CODE);
        return;
    }
    {
        lib::ScopedOwner<fs::Inode, fs::inode_put_ref> dst_ino(fs::lookup_inode(dst));
        if (dst_ino && dst_ino->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            fs::close(in);
            command_error("%scp/mv: destination '%s' is a directory%s\n", MINIOS_SHELL_ANSI_RED_CODE, dst,
                          MINIOS_SHELL_ANSI_RESET_CODE);
            return;
        }
    }
    if (mode == command::CopyMode::MINIOS_ABI_COPY_REMOVE_SOURCE) {
        const auto moved = fs::rename_matching(src, dst, *in->inode);
        if (moved != abi::RenameResult::MINIOS_ABI_RENAME_COPY_RESULT) {
            fs::close(in);
            if (moved != abi::RenameResult::MINIOS_ABI_RENAME_COMPLETE_RESULT) {
                command_error("mv: rename failed\n");
            }
            return;
        }
    }
    const auto result = fs::copy_to_path(in, dst);
    bool removed = true;
    if (result == abi::PublishResult::MINIOS_ABI_FILE_PUBLISH_COMPLETE) {
        if (mode == command::CopyMode::MINIOS_ABI_COPY_REMOVE_SOURCE) {
            removed = fs::unlink_matching(src, *in->inode);
        }
    }
    fs::close(in);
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
    fs::MiniFsStats st{};
    if (!fs::get_minifs_stats(st)) {
        command_error("df: minifs not mounted\n");
        return;
    }
    u64 tot_mib = ((st.total_blocks + 1ULL) * static_cast<u64>(4)) / static_cast<u64>(1024);
    u64 free_mib = (st.free_blocks * static_cast<u64>(4)) / static_cast<u64>(1024);
    fs::output::print(
        "%sFilesystem    Groups   Size(MiB)  Free(MiB)     Inodes  "
        "FreeInodes  ExtMerge  ExtSplit%s\n",
        MINIOS_SHELL_ANSI_CYAN_CODE, MINIOS_SHELL_ANSI_RESET_CODE);
    fs::output::print("minifs-v%u   %6u   %9lu  %9lu  %9lu  %10lu  %8lu  %8lu\n", st.version, st.num_groups, tot_mib,
                      free_mib, st.total_inodes, st.free_inodes, st.ext_coalesces, st.ext_tree_splits);
}

void cmd_bpf() {
    u64 b[4] = {bpf::map_get(0), bpf::map_get(1), bpf::map_get(2), bpf::map_get(3)};
    fs::output::print("Mini-eBPF Map buckets: b0=%lu b1=%lu b2=%lu b3=%lu\n", b[0], b[1], b[2], b[3]);
    for (u32 i = 0; i < 4; ++i) {
        fs::output::print("  bucket[%u] (%3lu): ", i, b[i]);
        u64 bars = b[i] > 40 ? 40 : b[i];
        fs::output::print("%s", MINIOS_SHELL_ANSI_GREEN_CODE);
        for (u64 k = 0; k < bars; ++k) {
            fs::output::print("#");
        }
        fs::output::print("%s\n", MINIOS_SHELL_ANSI_RESET_CODE);
    }
}

// Execute a single parsed command (returns false to exit / poweroff)
// 输入命令行与工作区由当前 Shell 独占，参数拼接完成后才允许打开文件。
void write_arguments(const ParsedCmd& pc, int32_t first, bool newline, const char* name) {
    static char text[MINIOS_SHELL_INPUT_LINE_BYTES];
    uint64_t bytes = 0;
    if (!command::join_arguments(pc, first, newline, text, bytes)) {
        command_error("command text too long\n");
        return;
    }
    if (!name) {
        fs::output::print("%s", text);
        return;
    }
    static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
    if (!resolve_path(name, path, sizeof(path))) {
        return;
    }
    const auto mode = fs::MINIOS_FS_OPEN_TRUNCATE_MASK;
    const auto flags = fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK | mode;
    auto file = fs::open(path, flags);
    if (!file) {
        command_error("%s: cannot open '%s'\n", pc.argv[0], path);
        return;
    }
    const auto written =
        command::write_all(text, bytes, [&](const char* data, uint64_t count) { return fs::write(file, data, count); });
    const auto synced = fs::fsync(file);
    fs::close(file);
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

    static void run_pwd(const ParsedCmd&) { fs::output::print("%s\n", g_cwd); }

    static void run_cat(const ParsedCmd& pc) {
        for (i32 i = 1; i < pc.argc; ++i) {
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
        static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
        const auto resolved = resolve_path(pc.argv[1], path, sizeof(path));
        if (!resolved) {
            return;
        }
        auto* const file = fs::open(path, fs::MINIOS_FS_OPEN_RDONLY_MODE);
        if (!file) {
            command_error("fsync: cannot open '%s'\n", path);
            return;
        }
        const auto synced = fs::fsync(file);
        fs::close(file);
        if (!synced) {
            command_error("fsync: sync failed for '%s'\n", path);
        }
    }

    static void run_touch(const ParsedCmd& pc) {
        static char dst[MINIOS_SHELL_INPUT_PATH_BYTES];
        if (!resolve_path(pc.argv[1], dst, sizeof(dst))) {
            return;
        }
        fs::File* f = fs::open(dst, fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK);
        if (!f) {
            command_error("%stouch: cannot create '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, dst,
                          MINIOS_SHELL_ANSI_RESET_CODE);
        } else {
            const auto synced = fs::fsync(f);
            fs::close(f);
            if (!synced) {
                command_error("touch: sync failed for '%s'\n", dst);
            }
        }
    }

    static void run_mkdir(const ParsedCmd& pc) {
        static char dst[MINIOS_SHELL_INPUT_PATH_BYTES];
        if (!resolve_path(pc.argv[1], dst, sizeof(dst))) {
            return;
        }
        const auto created = fs::mkdir(dst);
        if (!created) {
            command_error("%smkdir: cannot create directory '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, dst,
                          MINIOS_SHELL_ANSI_RESET_CODE);
        }
    }

    static void run_rm(const ParsedCmd& pc) {
        for (i32 i = 1; i < pc.argc; ++i) {
            static char dst[MINIOS_SHELL_INPUT_PATH_BYTES];
            const auto resolved = resolve_path(pc.argv[i], dst, sizeof(dst));
            if (!resolved) {
                return;
            }
            const auto removed = fs::unlink(dst);
            if (!removed) {
                command_error("%srm: cannot remove '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, dst,
                              MINIOS_SHELL_ANSI_RESET_CODE);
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

    static void run_ps(const ParsedCmd&) { sched::dump_ps(); }

    static void run_free(const ParsedCmd&) { cmd_cat("/proc/meminfo"); }

    static void run_vmstat(const ParsedCmd&) { cmd_cat("/proc/vmstat"); }

    static void run_df(const ParsedCmd&) { cmd_df(); }

    static void run_mounts(const ParsedCmd&) { cmd_cat("/proc/mounts"); }

    static void run_uname(const ParsedCmd& pc) {
        if (pc.argc >= 2 && strcmp(pc.argv[1], "-a") == 0) {
            fs::output::print(
                "minios 0.9.3-ext4 riscv64 rv64gc Sv39 SMP (%u CPUs) "
                "Freestanding C++20\n",
                arch::smp::online_cpus());
        } else {
            fs::output::print("minios\n");
        }
    }

    static void run_uptime(const ParsedCmd&) {
        u64 t = arch::timer::ticks();
        u64 secs = t / 100ULL;
        u64 mins = secs / 60ULL;
        u64 rem_s = secs % 60ULL;
        fs::output::print(
            " up %lu min %lu sec (%lu ticks @ 100 Hz), %u CPUs online, %lu "
            "tasks\n",
            mins, rem_s, t, arch::smp::online_cpus(), sched::total_tasks());
    }

    static void run_history(const ParsedCmd&) {
        for (usize i = 0; i < g_hist_len; ++i) {
            usize rev = g_hist_len - 1 - i;
            fs::output::print("  %3lu  %s\n", g_hist_count - g_hist_len + i + 1, history_get(rev));
        }
    }

    static void run_clear(const ParsedCmd&) { fs::output::print("\033[2J\033[H"); }

    static void run_ping(const ParsedCmd& pc) {
        command::Ping ping{};
        if (!command::ping_options(pc, ping)) {
            command_error("ping: invalid host (use lo, gw, or IPv4)\n");
            return;
        }
        const auto [label, target, count] = ping;
        fs::output::print("PING %s: 64 data bytes\n", label);
        i32 ok = 0;
        for (i32 seq = 1; seq <= count; ++seq) {
            i64 rtt = net::ping(target, static_cast<u16>(seq), command::MINIOS_ABI_SHELL_PING_TIMEOUT_TICKS);
            if (rtt >= 0) {
                fs::output::print("  64 bytes from %s: icmp_seq=%d rtt=%s%ld ticks%s\n", label, seq,
                                  MINIOS_SHELL_ANSI_GREEN_CODE, rtt, MINIOS_SHELL_ANSI_RESET_CODE);
                ++ok;
            } else {
                fs::output::print("  %sRequest timeout for icmp_seq=%d%s\n", MINIOS_SHELL_ANSI_RED_CODE, seq,
                                  MINIOS_SHELL_ANSI_RESET_CODE);
            }
        }
        fs::output::print("--- %s ping statistics: %d transmitted, %d received ---\n", label, count, ok);
    }

    static void run_ifconfig(const ParsedCmd&) { net::dump_ifconfig(); }

    static void run_arp(const ParsedCmd&) { net::dump_arp(); }

    static void run_netstat(const ParsedCmd&) { net::dump_netstat(); }

    static void run_dns(const ParsedCmd& pc) {
        const auto* cmd = pc.argv[0];

        u32 ip = 0;
        if (net::dns_resolve(pc.argv[1], ip, 300)) {
            char ip_str[20];
            net::format_ipv4(ip, ip_str, sizeof(ip_str));
            fs::output::print("Name:    %s\nAddress: %s%s%s\n", pc.argv[1], MINIOS_SHELL_ANSI_GREEN_CODE, ip_str,
                              MINIOS_SHELL_ANSI_RESET_CODE);
        } else {
            command_error("%s%s: failed to resolve '%s'%s\n", MINIOS_SHELL_ANSI_RED_CODE, cmd, pc.argv[1],
                          MINIOS_SHELL_ANSI_RESET_CODE);
        }
    }

    static void run_curl(const ParsedCmd& pc) {
        const auto options = command::download_options(pc);
        if (!options.url) {
            command_error("usage: curl [-i|-I] [-o <file>] <url>\n");
            return;
        }
        static char path[MINIOS_SHELL_INPUT_PATH_BYTES];
        const char* save = nullptr;
        if (options.output) {
            if (!resolve_path(options.output, path, sizeof(path))) {
                return;
            }
            save = path;
        }
        const auto fetched = net::http_get(options.url, options.show_headers, options.head_only, save);
        if (!fetched) {
            command_error("curl: request failed\n");
        }
    }

    static void run_httpd(const ParsedCmd& pc) {
        const auto port = pc.argc >= 2 ? numbers::parse_uint(pc.argv[1], 0) : command::MINIOS_ABI_HTTP_SERVER_PORT;
        if (port <= 0 || port > UINT16_MAX) {
            command_error("httpd: invalid port\n");
            return;
        }
        const auto started = net::start_httpd(static_cast<u16>(port));
        if (!started) {
            command_error("httpd: cannot start server\n");
        }
    }

    static void run_bpf(const ParsedCmd&) { cmd_bpf(); }

    static void run_container(const ParsedCmd& pc) {
        const auto* name = pc.argc >= 2 ? pc.argv[1] : "box0";
        const auto pages = pc.argc >= 3 ? numbers::parse_uint(pc.argv[2], command::MINIOS_ABI_SHELL_CONTAINER_PAGES)
                                        : command::MINIOS_ABI_SHELL_CONTAINER_PAGES;
        const auto passed =
            proc::container::run_container_demo(name, pages, command::MINIOS_ABI_SHELL_CONTAINER_WEIGHT, true);
        if (!passed) {
            command_error("run_container: failed\n");
        }
    }

    static void run_reboot(const ParsedCmd&) {
        fs::output::print("%s[minios] Rebooting via OpenSBI SRST...%s\n", MINIOS_SHELL_ANSI_YELLOW_CODE,
                          MINIOS_SHELL_ANSI_RESET_CODE);
        sbi::reboot();
    }
};
using Builtins = command::Registry<ShellActions>;
static_assert(Builtins::unique_names());

void cmd_help() {
    fs::output::print("%sminios Interactive Shell (Linux-style CLI)%s\n", MINIOS_SHELL_ANSI_CYAN_CODE,
                      MINIOS_SHELL_ANSI_RESET_CODE);
    fs::output::print(
        "%sShortcuts:%s Tab=补全(命令/路径)  ↑/↓=历史  ←/→=光标  "
        "Ctrl-A/E=行首/尾  Ctrl-U/K/W=删词  Ctrl-L=清屏  Ctrl-C=取消\n\n",
        MINIOS_SHELL_ANSI_YELLOW_CODE, MINIOS_SHELL_ANSI_RESET_CODE);
    for (usize i = 0; i < Builtins::MINIOS_ABI_SHELL_BUILTIN_COUNT; ++i) {
        fs::output::print("  %s%-26s%s  %s\n", MINIOS_SHELL_ANSI_GREEN_CODE,
                          Builtins::MINIOS_ABI_SHELL_BUILTIN_TABLE[i].usage, MINIOS_SHELL_ANSI_RESET_CODE,
                          Builtins::MINIOS_ABI_SHELL_BUILTIN_TABLE[i].desc);
    }
}

void handle_tab_complete(bool show_all_on_tie) {
    // Identify the token immediately before g_cursor
    usize tok_start = g_cursor;
    while (tok_start > 0) {
        const auto previous = g_line[tok_start - 1];
        if (command::is_space(previous) || previous == ';') {
            break;
        }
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
        for (usize i = 0; i < Builtins::MINIOS_ABI_SHELL_BUILTIN_COUNT && matches < MINIOS_SHELL_INPUT_COMPLETION_LIMIT;
             ++i) {
            if (starts_with(Builtins::MINIOS_ABI_SHELL_BUILTIN_TABLE[i].name, token)) {
                strncpy(g_comp_items[matches].name, Builtins::MINIOS_ABI_SHELL_BUILTIN_TABLE[i].name,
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
        if (!resolve_path(dir_part, resolved_dir, sizeof(resolved_dir))) {
            return;
        }

        auto* ents = new fs::DirEntryInfo[64];
        if (!ents) {
            lib::kprintf("ls: out of memory\n");
            return;
        }
        const auto count = fs::readdir(resolved_dir, ents, 64);
        const auto n = count > 0 ? static_cast<usize>(count) : 0;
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

bool exec_single(ParsedCmd& pc) {
    if (!pc.argc) {
        return true;
    }
    const auto* cmd = pc.argv[0];
    const auto* entry = Builtins::find(cmd);
    if (!entry) {
        lib::kprintf("%sminios: %s: command not found%s (type 'help' or press Tab)\n", MINIOS_SHELL_ANSI_RED_CODE, cmd,
                     MINIOS_SHELL_ANSI_RESET_CODE);
        return true;
    }
    if (entry->ends_session()) {
        return false;
    }
    if (pc.argc - 1 < entry->min_arguments) {
        lib::kprintf("usage: %s\n", entry->usage);
        return true;
    }
    if (!pc.redir_path) {
        entry->run(pc);
        return true;
    }
    static char target[MINIOS_SHELL_INPUT_PATH_BYTES];
    const auto resolved = resolve_path(pc.redir_path, target, sizeof(target));
    if (!resolved) {
        return true;
    }
    const auto safe = Builtins::check_redirect(pc, entry->run, [&](const char* name) {
        static char operand[MINIOS_SHELL_INPUT_PATH_BYTES];
        const auto resolved_operand = resolve_path(name, operand, sizeof(operand));
        if (!resolved_operand) {
            return false;
        }
        return fs::distinct_targets(operand, target);
    });
    if (!safe) {
        command_error("shell: conflicting or invalid redirection for %s\n", target);
        return true;
    }
    const auto started = fs::output::begin();
    if (!started) {
        lib::kprintf("shell: cannot prepare redirection\n");
        return true;
    }
    entry->run(pc);
    const auto append = pc.redirect == command::Redirect::MINIOS_ABI_COMMAND_REDIRECT_APPEND;
    const auto saved = fs::output::finish(target, append);
    if (saved == abi::PublishResult::MINIOS_ABI_FILE_SYNC_PENDING) {
        lib::kprintf("%s", command::MINIOS_ABI_SHELL_REDIRECT_PENDING_MESSAGE);
    } else if (saved != abi::PublishResult::MINIOS_ABI_FILE_PUBLISH_COMPLETE) {
        lib::kprintf("shell: redirection failed for %s\n", target);
    }
    return true;
}

}  // namespace

// Supports `;` separated commands on a single line (e.g. `cd /mnt; ls -l; df`)
bool exec_line(const char* raw_line) {
    static char buf[MINIOS_SHELL_INPUT_LINE_BYTES];
    const auto bytes = strlen(raw_line);
    if (bytes >= sizeof(buf)) {
        lib::kprintf("shell: line too long\n");
        return true;
    }
    // 复制完整行及末尾零字节，分词时保留原行供历史记录使用。
    memcpy(buf, raw_line, bytes + 1);
    command::Reader reader(buf);
    ParsedCmd pc;
    for (;;) {
        const auto status = reader.next(pc);
        if (status == command::ReadStatus::MINIOS_ABI_COMMAND_INPUT_END) {
            return true;
        }
        if (status == command::ReadStatus::MINIOS_ABI_COMMAND_INPUT_INVALID) {
            lib::kprintf("shell: invalid command\n");
            return true;
        }
        const auto keep_running = exec_single(pc);
        if (!keep_running) {
            return false;
        }
    }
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
            if (command::is_printable(ch) && g_len + 1 < MINIOS_SHELL_INPUT_LINE_BYTES) {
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
