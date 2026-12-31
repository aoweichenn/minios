#include <abi/limits.hpp>
#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/timer.hpp>
#include <fs/page_cache.hpp>
#include <fs/pipe.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <net/unix_socket.hpp>
#include <proc/container.hpp>
#include <proc/coredump.hpp>
#include <proc/detail/elf_image.hpp>
#include <proc/elf.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace proc::coredump {
namespace {

constexpr i64 MINIOS_PROC_COREDUMP_EINVAL_CODE = -22;
constexpr usize MINIOS_PROC_COREDUMP_PAGE_BYTES = mm::MINIOS_MM_PAGE_SIZE_BYTES;
constexpr usize MINIOS_PROC_COREDUMP_SEGMENT_LIMIT = 128;
constexpr usize MINIOS_PROC_COREDUMP_FILE_LIMIT_BYTES = 16ULL * 1024ULL * 1024ULL;
constexpr usize MINIOS_PROC_COREDUMP_NOTE_LIMIT_BYTES = 4096;
constexpr usize MINIOS_PROC_COREDUMP_PATTERN_EXPANDED_BYTES = abi::MINIOS_ABI_FILE_PATH_BYTES;
constexpr usize MINIOS_PROC_COREDUMP_SOCKET_PATH_BYTES = net::unix_socket::MINIOS_NET_UNIX_SOCKET_PATH_BYTES;
constexpr usize MINIOS_PROC_COREDUMP_SOCKET_REQUEST_BYTES = 32;
constexpr usize MINIOS_PROC_COREDUMP_SOCKET_ACK_V0_BYTES = 16;
constexpr usize MINIOS_PROC_COREDUMP_SOCKET_ACK_V1_BYTES = 24;
constexpr u64 MINIOS_PROC_COREDUMP_SOCKET_MASK_KERNEL = 1ULL << 0;
constexpr u64 MINIOS_PROC_COREDUMP_SOCKET_MASK_USERSPACE = 1ULL << 1;
constexpr u64 MINIOS_PROC_COREDUMP_SOCKET_MASK_REJECT = 1ULL << 2;
constexpr u64 MINIOS_PROC_COREDUMP_SOCKET_MASK_WAIT = 1ULL << 3;
constexpr u64 MINIOS_PROC_COREDUMP_SOCKET_MASK_RECORDS = 1ULL << 4;
constexpr u64 MINIOS_PROC_COREDUMP_SOCKET_MASK_SPARSE = 1ULL << 5;
constexpr u64 MINIOS_PROC_COREDUMP_SOCKET_MASK_MEMORY_TYPES = 1ULL << 6;
constexpr u64 MINIOS_PROC_COREDUMP_SOCKET_MASK_SUPPORTED =
    MINIOS_PROC_COREDUMP_SOCKET_MASK_KERNEL | MINIOS_PROC_COREDUMP_SOCKET_MASK_USERSPACE |
    MINIOS_PROC_COREDUMP_SOCKET_MASK_REJECT | MINIOS_PROC_COREDUMP_SOCKET_MASK_WAIT |
    MINIOS_PROC_COREDUMP_SOCKET_MASK_MEMORY_TYPES;
constexpr u32 MINIOS_PROC_COREDUMP_SOCKET_MARK_REQACK = 0;
constexpr u32 MINIOS_PROC_COREDUMP_SOCKET_MARK_MINSIZE = 1;
constexpr u32 MINIOS_PROC_COREDUMP_SOCKET_MARK_MAXSIZE = 2;
constexpr u32 MINIOS_PROC_COREDUMP_SOCKET_MARK_UNSUPPORTED = 3;
constexpr u32 MINIOS_PROC_COREDUMP_SOCKET_MARK_CONFLICTING = 4;
constexpr u64 MINIOS_PROC_COREDUMP_SOCKET_WAIT_TICKS = 500;
constexpr u8 MINIOS_PROC_COREDUMP_ELF_CLASS_64 = 2;
constexpr u8 MINIOS_PROC_COREDUMP_ELF_DATA_LSB = 1;
constexpr u8 MINIOS_PROC_COREDUMP_ELF_VERSION = 1;
constexpr u16 MINIOS_PROC_COREDUMP_ET_CORE = 4;
constexpr u16 MINIOS_PROC_COREDUMP_EM_RISCV = 243;
constexpr u16 MINIOS_PROC_COREDUMP_PT_LOAD = 1;
constexpr u16 MINIOS_PROC_COREDUMP_PT_NOTE = 4;
constexpr u32 MINIOS_PROC_COREDUMP_PF_X = 1;
constexpr u32 MINIOS_PROC_COREDUMP_PF_W = 2;
constexpr u32 MINIOS_PROC_COREDUMP_PF_R = 4;
constexpr u16 MINIOS_PROC_COREDUMP_ELF_VERSION_CURRENT = 1;
constexpr u16 MINIOS_PROC_COREDUMP_ELF_HEADER_BYTES = 64;
constexpr u16 MINIOS_PROC_COREDUMP_ELF_PHDR_BYTES = 56;
constexpr u32 MINIOS_PROC_COREDUMP_NOTE_PRSTATUS = 1;
constexpr u32 MINIOS_PROC_COREDUMP_NOTE_FPREGSET = 2;
constexpr u32 MINIOS_PROC_COREDUMP_NOTE_PRPSINFO = 3;
constexpr u32 MINIOS_PROC_COREDUMP_NOTE_AUXV = 6;
constexpr u32 MINIOS_PROC_COREDUMP_NOTE_SIGINFO = 0x53494749U;
constexpr u32 MINIOS_PROC_COREDUMP_NOTE_NT_FILE = 0x46494C45U;
constexpr usize MINIOS_PROC_COREDUMP_FILE_NOTE_LIMIT_BYTES = 2048;
constexpr usize MINIOS_PROC_COREDUMP_FILE_ENTRY_LIMIT = 32;
constexpr usize MINIOS_PROC_COREDUMP_FILE_NOTE_HEADER_BYTES = 16;
constexpr usize MINIOS_PROC_COREDUMP_FILE_NOTE_ENTRY_BYTES = 24;
constexpr usize MINIOS_PROC_COREDUMP_SIGINFO_BYTES = 128;
constexpr usize MINIOS_PROC_COREDUMP_FPSTATE_BYTES = 264;
constexpr i32 MINIOS_PROC_COREDUMP_SIGINFO_SEGV_MAPERR = 1;
constexpr usize MINIOS_PROC_COREDUMP_AUXV_BYTES = abi::MINIOS_ABI_EXEC_AUXV_WORDS * sizeof(u64);
constexpr usize MINIOS_PROC_COREDUMP_FNAME_BYTES = 16;
constexpr usize MINIOS_PROC_COREDUMP_PSARGS_BYTES = 80;
constexpr usize MINIOS_PROC_COREDUMP_HELPER_IMAGE_BYTES = 2ULL * 1024ULL * 1024ULL;
constexpr usize MINIOS_PROC_COREDUMP_HELPER_ARG_LIMIT = 32;
constexpr u64 MINIOS_PROC_COREDUMP_HELPER_TIMEOUT_TICKS = 500;
constexpr u32 MINIOS_PROC_COREDUMP_SIGNAL_KILL = 9;
constexpr usize MINIOS_PROC_COREDUMP_HELPER_ARG_NONE = 0;
constexpr u32 MINIOS_PROC_COREDUMP_SIGNAL_QUIT = 3;
constexpr u32 MINIOS_PROC_COREDUMP_SIGNAL_ILL = 4;
constexpr u32 MINIOS_PROC_COREDUMP_SIGNAL_TRAP = 5;
constexpr u32 MINIOS_PROC_COREDUMP_SIGNAL_ABRT = 6;
constexpr u32 MINIOS_PROC_COREDUMP_SIGNAL_BUS = 7;
constexpr u32 MINIOS_PROC_COREDUMP_SIGNAL_FPE = 8;
constexpr u32 MINIOS_PROC_COREDUMP_SIGNAL_SEGV = 11;
constexpr u32 MINIOS_PROC_COREDUMP_SIGNAL_XCPU = 24;
constexpr u32 MINIOS_PROC_COREDUMP_SIGNAL_XFSZ = 25;
constexpr u32 MINIOS_PROC_COREDUMP_SIGNAL_SYS = 31;
constexpr u64 MINIOS_PROC_COREDUMP_SECONDS_NS = 1'000'000'000ULL;
constexpr u8 MINIOS_PROC_COREDUMP_BIT_ANON_PRIVATE = 0;
constexpr u8 MINIOS_PROC_COREDUMP_BIT_ANON_SHARED = 1;
constexpr u8 MINIOS_PROC_COREDUMP_BIT_FILE_PRIVATE = 2;
constexpr u8 MINIOS_PROC_COREDUMP_BIT_FILE_SHARED = 3;
constexpr u8 MINIOS_PROC_COREDUMP_BIT_ELF_HEADER = 4;
constexpr usize MINIOS_PROC_COREDUMP_FILE_MODE = 0600;

sync::IrqSpinLock g_coredump_config_lock;
char g_core_pattern[MINIOS_PROC_COREDUMP_PATTERN_BYTES] = "core";
bool g_core_uses_pid = false;

template<typename T>
void destroy_array(T* value) {
    delete[] value;
}

struct HeapBytes {
    u8* data = nullptr;
    usize size = 0;

    explicit HeapBytes(usize bytes) : data(new u8[bytes]{}), size(bytes) {}
    ~HeapBytes() { delete[] this->data; }
    HeapBytes(const HeapBytes&) = delete;
    HeapBytes& operator=(const HeapBytes&) = delete;
    explicit operator bool() const { return this->data != nullptr; }
};

struct CoreElfHeader {
    u8 ident[16];
    u16 type;
    u16 machine;
    u32 version;
    u64 entry;
    u64 phoff;
    u64 shoff;
    u32 flags;
    u16 ehsize;
    u16 phentsize;
    u16 phnum;
    u16 shentsize;
    u16 shnum;
    u16 shstrndx;
};
static_assert(sizeof(CoreElfHeader) == MINIOS_PROC_COREDUMP_ELF_HEADER_BYTES);

struct CorePhdr {
    u32 type;
    u32 flags;
    u64 offset;
    u64 vaddr;
    u64 paddr;
    u64 filesz;
    u64 memsz;
    u64 align;
};
static_assert(sizeof(CorePhdr) == MINIOS_PROC_COREDUMP_ELF_PHDR_BYTES);

struct CoreNoteHeader {
    u32 namesz;
    u32 descsz;
    u32 type;
};
static_assert(sizeof(CoreNoteHeader) == 12);

struct CoreSiginfo {
    i32 signo;
    i32 code;
    i32 error;
};
static_assert(sizeof(CoreSiginfo) == 12);

struct CoreRegs {
    u64 pc;
    u64 ra;
    u64 sp;
    u64 gp;
    u64 tp;
    u64 t0;
    u64 t1;
    u64 t2;
    u64 s0;
    u64 s1;
    u64 a0;
    u64 a1;
    u64 a2;
    u64 a3;
    u64 a4;
    u64 a5;
    u64 a6;
    u64 a7;
    u64 s2;
    u64 s3;
    u64 s4;
    u64 s5;
    u64 s6;
    u64 s7;
    u64 s8;
    u64 s9;
    u64 s10;
    u64 s11;
    u64 t3;
    u64 t4;
    u64 t5;
    u64 t6;
};
static_assert(sizeof(CoreRegs) == 32 * sizeof(u64));

struct CorePrstatus {
    CoreSiginfo info;
    i16 cursig;
    u16 padding;
    u64 sigpend;
    u64 sighold;
    i32 pid;
    i32 ppid;
    i32 pgrp;
    i32 sid;
    i64 utime_sec;
    i64 utime_usec;
    i64 stime_sec;
    i64 stime_usec;
    i64 cutime_sec;
    i64 cutime_usec;
    i64 cstime_sec;
    i64 cstime_usec;
    CoreRegs regs;
    i32 fpvalid;
    i32 padding_end;
};
static_assert(sizeof(CorePrstatus) == 376);
static_assert(offsetof(CorePrstatus, regs) == 112);

struct CorePrpsinfo {
    char state;
    char sname;
    char zomb;
    char nice;
    u32 padding;
    u64 flag;
    u32 uid;
    u32 gid;
    i32 pid;
    i32 ppid;
    i32 pgrp;
    i32 sid;
    char fname[MINIOS_PROC_COREDUMP_FNAME_BYTES];
    char psargs[MINIOS_PROC_COREDUMP_PSARGS_BYTES];
};
static_assert(sizeof(CorePrpsinfo) == 136);

struct CoreFpstate {
    u64 f[32];
    u32 fcsr;
    u32 padding;
};
static_assert(sizeof(CoreFpstate) == MINIOS_PROC_COREDUMP_FPSTATE_BYTES);

struct CoreSiginfoNote {
    i32 signo;
    i32 error;
    i32 code;
    u8 padding[MINIOS_PROC_COREDUMP_SIGINFO_BYTES - 3 * sizeof(i32)];
};
static_assert(sizeof(CoreSiginfoNote) == MINIOS_PROC_COREDUMP_SIGINFO_BYTES);

struct CoreFileEntry {
    u64 start;
    u64 end;
    u64 page_offset;
    const char* path;
    usize name_bytes;
};

struct CoreDumpSocketRequest {
    u32 size;
    u32 size_ack;
    u64 mask;
    u64 memory_types;
    u64 memory_types_mask;
};
static_assert(sizeof(CoreDumpSocketRequest) == MINIOS_PROC_COREDUMP_SOCKET_REQUEST_BYTES);

struct CoreDumpSocketAck {
    u32 size;
    u32 spare;
    u64 mask;
    u64 memory_types;
};
static_assert(sizeof(CoreDumpSocketAck) == MINIOS_PROC_COREDUMP_SOCKET_ACK_V1_BYTES);

struct CoreSegment {
    vaddr_t start = 0;
    vaddr_t end = 0;
    vaddr_t dump_end = 0;
    u32 flags = 0;
    u64 file_offset = 0;
    fs::Inode* inode = nullptr;
    u64 page_offset = 0;
};

bool signal_has_core_dump(u32 number) {
    switch (number) {
        case MINIOS_PROC_COREDUMP_SIGNAL_QUIT:
        case MINIOS_PROC_COREDUMP_SIGNAL_ILL:
        case MINIOS_PROC_COREDUMP_SIGNAL_TRAP:
        case MINIOS_PROC_COREDUMP_SIGNAL_ABRT:
        case MINIOS_PROC_COREDUMP_SIGNAL_BUS:
        case MINIOS_PROC_COREDUMP_SIGNAL_FPE:
        case MINIOS_PROC_COREDUMP_SIGNAL_SEGV:
        case MINIOS_PROC_COREDUMP_SIGNAL_XCPU:
        case MINIOS_PROC_COREDUMP_SIGNAL_XFSZ:
        case MINIOS_PROC_COREDUMP_SIGNAL_SYS: {
            return true;
        }
        default: {
            return false;
        }
    }
}

bool socket_pattern_info(const char* text, usize length, usize& path_offset) {
    if (!text || !length) {
        return false;
    }
    if (text[0] != '@') {
        return false;
    }
    usize offset = 1;
    if (offset < length && text[offset] == '@') {
        ++offset;
    }
    if (offset >= length || text[offset] != '/') {
        return false;
    }
    const auto path_length = length - offset;
    if (path_length >= MINIOS_PROC_COREDUMP_SOCKET_PATH_BYTES) {
        return false;
    }
    for (usize i = 0; i < path_length; ++i) {
        const auto value = text[offset + i];
        if (value == '\0' || value == '\n') {
            return false;
        }
        if (value == '\r' || value == ' ') {
            return false;
        }
        if (value == '\t') {
            return false;
        }
        if (value != '.') {
            continue;
        }
        if (i + 1 >= path_length) {
            continue;
        }
        if (text[offset + i + 1] != '.') {
            continue;
        }
        const auto left = i == 0 || text[offset + i - 1] == '/';
        const auto right = i + 2 == path_length || text[offset + i + 2] == '/';
        if (left && right) {
            return false;
        }
    }
    path_offset = offset;
    return true;
}

bool valid_pattern(const char* text, usize length) {
    if (!text) {
        return false;
    }
    if (!length || length >= MINIOS_PROC_COREDUMP_PATTERN_BYTES) {
        return false;
    }
    if (text[0] == '@') {
        usize offset = 0;
        return socket_pattern_info(text, length, offset);
    }
    if (text[0] == '|') {
        if (length <= 1) {
            return false;
        }
        bool has_command = false;
        for (usize i = 1; i < length; ++i) {
            if (text[i] != ' ' && text[i] != '\t') {
                has_command = true;
                break;
            }
        }
        if (!has_command) {
            return false;
        }
    }
    for (usize i = 0; i < length; ++i) {
        if (text[i] == '\0' || text[i] == '\n') {
            return false;
        }
        if (text[i] == '\r') {
            return false;
        }
        if (text[i] != '%') {
            continue;
        }
        if (i + 1 == length) {
            return false;
        }
        ++i;
        switch (text[i]) {
            case '%':
            case 'p':
            case 'P':
            case 'i':
            case 'I':
            case 'u':
            case 'g':
            case 's':
            case 't':
            case 'h':
            case 'e': {
                break;
            }
            default: {
                return false;
            }
        }
    }
    return true;
}

bool append_bytes(char* out, usize capacity, usize& used, const char* value, usize length) {
    if (used >= capacity || length > capacity - used - 1) {
        return false;
    }
    memcpy(out + used, value, length);
    used += length;
    out[used] = '\0';
    return true;
}

bool append_text(char* out, usize capacity, usize& used, const char* value) {
    return append_bytes(out, capacity, used, value, strlen(value));
}

bool append_number(char* out, usize capacity, usize& used, u64 value) {
    char digits[24]{};
    usize count = 0;
    do {
        digits[count++] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value);
    if (used >= capacity || count > capacity - used - 1) {
        return false;
    }
    for (usize i = 0; i < count; ++i) {
        out[used++] = digits[count - 1 - i];
    }
    out[used] = '\0';
    return true;
}

bool append_core_placeholder(sched::Task& task, char code, u32 signal, char* out, usize capacity, usize& used,
                             bool& pid_seen) {
    const auto* const process = task.process;
    switch (code) {
        case '%': {
            return append_text(out, capacity, used, "%");
        }
        case 'p': {
            pid_seen = true;
            return append_number(out, capacity, used, task.visible_pid());
        }
        case 'P': {
            pid_seen = true;
            return append_number(out, capacity, used, task.pid);
        }
        case 'i': {
            return append_number(out, capacity, used, task.visible_pid());
        }
        case 'I': {
            return append_number(out, capacity, used, task.pid);
        }
        case 'u': {
            return append_number(out, capacity, used, process ? process->uid : 0);
        }
        case 'g': {
            return append_number(out, capacity, used, process ? process->gid : 0);
        }
        case 's': {
            return append_number(out, capacity, used, signal);
        }
        case 't': {
            return append_number(out, capacity, used, fs::current_time_ns() / MINIOS_PROC_COREDUMP_SECONDS_NS);
        }
        case 'h': {
            auto* const ns = task.uts_ns ? task.uts_ns : proc::container::root_uts_namespace();
            char hostname[proc::MINIOS_PROC_CONTAINER_UTS_NAME_BYTES]{};
            {
                sync::IrqLockGuard guard(ns->lock);
                memcpy(hostname, ns->hostname, sizeof(hostname));
            }
            hostname[proc::MINIOS_PROC_CONTAINER_UTS_NAME_CHARS] = '\0';
            return append_text(out, capacity, used, hostname);
        }
        case 'e': {
            char name[32]{};
            memcpy(name, task.name, sizeof(task.name));
            name[sizeof(task.name) - 1] = '\0';
            for (usize j = 0; name[j] != '\0'; ++j) {
                if (name[j] == '/') {
                    name[j] = '!';
                }
            }
            return append_text(out, capacity, used, name);
        }
        default: {
            return false;
        }
    }
}

bool append_core_char(char* out, usize capacity, usize& used, char value) {
    if (used + 1 >= capacity) {
        return false;
    }
    out[used++] = value;
    out[used] = '\0';
    return true;
}

bool build_core_path(sched::Task& task, u32 signal, char* out, usize capacity) {
    char pattern[MINIOS_PROC_COREDUMP_PATTERN_BYTES]{};
    bool uses_pid = false;
    {
        sync::IrqLockGuard guard(g_coredump_config_lock);
        memcpy(pattern, g_core_pattern, sizeof(pattern));
        uses_pid = g_core_uses_pid;
    }
    if (!pattern[0]) {
        return false;
    }
    if (pattern[0] == '|' || pattern[0] == '@') {
        return false;
    }
    usize used = 0;
    out[0] = '\0';
    bool pid_in_pattern = false;
    const bool absolute = pattern[0] == '/';
    if (!absolute) {
        auto* const process = task.process;
        if (!process || !process->fs) {
            return false;
        }
        if (!process->fs->cwd[0]) {
            return false;
        }
        if (!append_text(out, capacity, used, process->fs->cwd)) {
            return false;
        }
        if (out[used - 1] != '/' && !append_text(out, capacity, used, "/")) {
            return false;
        }
    }
    for (usize i = 0; pattern[i] != '\0'; ++i) {
        if (pattern[i] != '%') {
            if (!append_core_char(out, capacity, used, pattern[i])) {
                return false;
            }
            continue;
        }
        ++i;
        if (!append_core_placeholder(task, pattern[i], signal, out, capacity, used, pid_in_pattern)) {
            return false;
        }
    }
    if (uses_pid && !pid_in_pattern) {
        if (!append_text(out, capacity, used, ".") || !append_number(out, capacity, used, task.visible_pid())) {
            return false;
        }
    }
    return used != 0;
}

bool build_pipe_command(sched::Task& task, u32 signal, char* out, usize capacity, usize& argc) {
    char pattern[MINIOS_PROC_COREDUMP_PATTERN_BYTES]{};
    {
        sync::IrqLockGuard guard(g_coredump_config_lock);
        memcpy(pattern, g_core_pattern, sizeof(pattern));
    }
    if (pattern[0] != '|') {
        return false;
    }
    usize used = 0;
    argc = 0;
    bool in_token = false;
    bool pid_seen = false;
    out[0] = '\0';
    for (usize i = 1; pattern[i] != '\0'; ++i) {
        const auto value = pattern[i];
        if (value == ' ' || value == '\t') {
            if (in_token) {
                if (used + 1 >= capacity) {
                    return false;
                }
                out[used++] = '\0';
                in_token = false;
            }
            continue;
        }
        if (!in_token) {
            if (argc >= MINIOS_PROC_COREDUMP_HELPER_ARG_LIMIT) {
                return false;
            }
            ++argc;
            in_token = true;
        }
        if (value != '%') {
            if (!append_core_char(out, capacity, used, value)) {
                return false;
            }
            continue;
        }
        ++i;
        if (!append_core_placeholder(task, pattern[i], signal, out, capacity, used, pid_seen)) {
            return false;
        }
    }
    if (in_token) {
        if (used + 1 >= capacity) {
            return false;
        }
        out[used++] = '\0';
    }
    return argc != 0;
}

bool build_socket_path(char* out, usize capacity, bool& request) {
    char pattern[MINIOS_PROC_COREDUMP_PATTERN_BYTES]{};
    {
        sync::IrqLockGuard guard(g_coredump_config_lock);
        memcpy(pattern, g_core_pattern, sizeof(pattern));
    }
    usize offset = 0;
    const auto length = strlen(pattern);
    if (!socket_pattern_info(pattern, length, offset)) {
        return false;
    }
    request = pattern[1] == '@';
    const auto path_length = length - offset;
    if (!capacity || path_length + 1 > capacity) {
        return false;
    }
    memcpy(out, pattern + offset, path_length);
    out[path_length] = '\0';
    return true;
}

bool append_note(u8* out, usize capacity, usize& used, u32 type, const void* desc, usize desc_size) {
    constexpr usize MINIOS_PROC_COREDUMP_NOTE_NAME_BYTES = 5;
    constexpr usize MINIOS_PROC_COREDUMP_NOTE_NAME_STORAGE = 8;
    const auto total = sizeof(CoreNoteHeader) + MINIOS_PROC_COREDUMP_NOTE_NAME_STORAGE + ((desc_size + 3) & ~3ULL);
    if (used > capacity || total > capacity - used) {
        return false;
    }
    CoreNoteHeader header{};
    header.namesz = MINIOS_PROC_COREDUMP_NOTE_NAME_BYTES;
    header.descsz = static_cast<u32>(desc_size);
    header.type = type;
    memcpy(out + used, &header, sizeof(header));
    used += sizeof(header);
    const char note_name[MINIOS_PROC_COREDUMP_NOTE_NAME_STORAGE] = {'C', 'O', 'R', 'E', '\0', '\0', '\0', '\0'};
    memcpy(out + used, note_name, sizeof(note_name));
    used += sizeof(note_name);
    if (desc_size) {
        memcpy(out + used, desc, desc_size);
        used += desc_size;
    }
    const auto padded = (desc_size + 3) & ~3ULL;
    if (padded > desc_size) {
        memset(out + used, 0, padded - desc_size);
        used += padded - desc_size;
    }
    return true;
}

void capture_registers(CoreRegs& regs, const arch::trap::TrapFrame* frame) {
    if (!frame) {
        return;
    }
    regs.pc = frame->sepc;
    regs.ra = frame->regs[1];
    regs.sp = frame->regs[2];
    regs.gp = frame->regs[3];
    regs.tp = frame->regs[4];
    regs.t0 = frame->regs[5];
    regs.t1 = frame->regs[6];
    regs.t2 = frame->regs[7];
    regs.s0 = frame->regs[8];
    regs.s1 = frame->regs[9];
    regs.a0 = frame->regs[10];
    regs.a1 = frame->regs[11];
    regs.a2 = frame->regs[12];
    regs.a3 = frame->regs[13];
    regs.a4 = frame->regs[14];
    regs.a5 = frame->regs[15];
    regs.a6 = frame->regs[16];
    regs.a7 = frame->regs[17];
    regs.s2 = frame->regs[18];
    regs.s3 = frame->regs[19];
    regs.s4 = frame->regs[20];
    regs.s5 = frame->regs[21];
    regs.s6 = frame->regs[22];
    regs.s7 = frame->regs[23];
    regs.s8 = frame->regs[24];
    regs.s9 = frame->regs[25];
    regs.s10 = frame->regs[26];
    regs.s11 = frame->regs[27];
    regs.t3 = frame->regs[28];
    regs.t4 = frame->regs[29];
    regs.t5 = frame->regs[30];
    regs.t6 = frame->regs[31];
}

bool build_file_note(mm::MmStruct& mm, u8* out, usize capacity, usize& used) {
    CoreFileEntry entries[MINIOS_PROC_COREDUMP_FILE_ENTRY_LIMIT]{};
    usize count = 0;
    usize name_total = 0;
    {
        sync::IrqLockGuard guard(mm.lock);
        for (auto* node = mm.vmas.next; node != &mm.vmas && count < MINIOS_PROC_COREDUMP_FILE_ENTRY_LIMIT;
             node = node->next) {
            const auto* const area = lib::container_of(node, &mm::VmArea::link);
            if (!area->vm_inode.get()) {
                continue;
            }
            const auto* path = area->vm_inode.path();
            if (!path) {
                path = "";
            }
            const auto name_bytes = strlen(path) + 1;
            entries[count].start = area->start;
            entries[count].end = area->end;
            entries[count].page_offset = area->vm_pgoff;
            entries[count].path = path;
            entries[count].name_bytes = name_bytes;
            name_total += name_bytes;
            ++count;
        }
        while (count > 0) {
            const auto total = MINIOS_PROC_COREDUMP_FILE_NOTE_HEADER_BYTES +
                               count * MINIOS_PROC_COREDUMP_FILE_NOTE_ENTRY_BYTES + name_total;
            if (total <= capacity) {
                break;
            }
            --count;
            name_total -= entries[count].name_bytes;
        }
        if (count == 0) {
            return false;
        }
        const auto total = MINIOS_PROC_COREDUMP_FILE_NOTE_HEADER_BYTES +
                           count * MINIOS_PROC_COREDUMP_FILE_NOTE_ENTRY_BYTES + name_total;
        u64 header[2] = {count, MINIOS_PROC_COREDUMP_PAGE_BYTES};
        memcpy(out, header, sizeof(header));
        usize position = MINIOS_PROC_COREDUMP_FILE_NOTE_HEADER_BYTES;
        for (usize i = 0; i < count; ++i) {
            u64 entry[3] = {entries[i].start, entries[i].end, entries[i].page_offset};
            memcpy(out + position, entry, sizeof(entry));
            position += sizeof(entry);
        }
        for (usize i = 0; i < count; ++i) {
            memcpy(out + position, entries[i].path, entries[i].name_bytes);
            position += entries[i].name_bytes;
        }
        used = total;
    }
    return true;
}

bool build_notes(sched::Task& task, u32 signal, const arch::trap::TrapFrame* frame, u8* out, usize capacity,
                 usize& used) {
    auto* const process = task.process;
    if (!process) {
        return false;
    }
    CorePrstatus status{};
    status.info.signo = static_cast<i32>(signal);
    status.info.code = 0;
    status.info.error = 0;
    status.cursig = static_cast<i16>(signal);
    status.sigpend = process->pending.load();
    if (task.signals) {
        status.sighold = task.signals->signal_mask.load();
    }
    status.pid = static_cast<i32>(task.visible_pid());
    status.ppid = static_cast<i32>(task.visible_ppid());
    status.pgrp = static_cast<i32>(process->pgid);
    status.sid = static_cast<i32>(process->sid);
    capture_registers(status.regs, frame);
    CorePrpsinfo info{};
    const auto state_char = [](sched::TaskState state) -> char {
        if (state == sched::TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE) {
            return 'S';
        }
        if (state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE) {
            return 'Z';
        }
        return 'R';
    };
    info.state = state_char(task.state);
    info.sname = info.state;
    info.nice = 0;
    info.flag = 0;
    info.uid = process->uid;
    info.gid = process->gid;
    info.pid = status.pid;
    info.ppid = status.ppid;
    info.pgrp = status.pgrp;
    info.sid = status.sid;
    const auto name_copy = strlen(task.name) < MINIOS_PROC_COREDUMP_FNAME_BYTES - 1
                               ? strlen(task.name)
                               : MINIOS_PROC_COREDUMP_FNAME_BYTES - 1;
    memcpy(info.fname, task.name, name_copy);
    usize args_used = 0;
    for (u32 i = 0; i < process->cmdline_len && args_used < MINIOS_PROC_COREDUMP_PSARGS_BYTES - 1; ++i) {
        const auto byte = process->cmdline[i];
        info.psargs[args_used++] = byte ? byte : ' ';
    }
    used = 0;
    if (!append_note(out, capacity, used, MINIOS_PROC_COREDUMP_NOTE_PRSTATUS, &status, sizeof(status))) {
        return false;
    }
    if (!append_note(out, capacity, used, MINIOS_PROC_COREDUMP_NOTE_PRPSINFO, &info, sizeof(info))) {
        return false;
    }
    CoreFpstate fpstate{};
    if (frame) {
        memcpy(fpstate.f, frame->fp, sizeof(fpstate.f));
        fpstate.fcsr = static_cast<u32>(frame->fcsr);
    }
    if (!append_note(out, capacity, used, MINIOS_PROC_COREDUMP_NOTE_FPREGSET, &fpstate, sizeof(fpstate))) {
        return false;
    }
    CoreSiginfoNote signote{};
    signote.signo = static_cast<i32>(signal);
    signote.code = signal == MINIOS_PROC_COREDUMP_SIGNAL_SEGV ? MINIOS_PROC_COREDUMP_SIGINFO_SEGV_MAPERR : 0;
    if (!append_note(out, capacity, used, MINIOS_PROC_COREDUMP_NOTE_SIGINFO, &signote, sizeof(signote))) {
        return false;
    }
    if (task.mm) {
        HeapBytes file_note(MINIOS_PROC_COREDUMP_FILE_NOTE_LIMIT_BYTES);
        if (!file_note) {
            return false;
        }
        usize file_note_len = 0;
        const auto has_file_note = build_file_note(*task.mm, file_note.data, file_note.size, file_note_len);
        if (has_file_note &&
            !append_note(out, capacity, used, MINIOS_PROC_COREDUMP_NOTE_NT_FILE, file_note.data, file_note_len)) {
            return false;
        }
    }
    return append_note(out, capacity, used, MINIOS_PROC_COREDUMP_NOTE_AUXV, process->saved_auxv,
                       MINIOS_PROC_COREDUMP_AUXV_BYTES);
}

bool vma_matches_filter(const mm::MmStruct& mm, const mm::VmArea& area, u64 filter) {
    const bool shared = (area.flags & mm::MINIOS_MM_VMA_SHARED_MASK) != 0;
    if (area.flags & mm::MINIOS_MM_VMA_ANON_MASK) {
        const auto bit = shared ? MINIOS_PROC_COREDUMP_BIT_ANON_SHARED : MINIOS_PROC_COREDUMP_BIT_ANON_PRIVATE;
        return (filter & (1ULL << bit)) != 0;
    }
    if ((area.flags & mm::MINIOS_MM_VMA_FILE_MASK) == 0) {
        return false;
    }
    const auto bit = shared ? MINIOS_PROC_COREDUMP_BIT_FILE_SHARED : MINIOS_PROC_COREDUMP_BIT_FILE_PRIVATE;
    if (filter & (1ULL << bit)) {
        return true;
    }
    if (shared || (filter & (1ULL << MINIOS_PROC_COREDUMP_BIT_ELF_HEADER)) == 0) {
        return false;
    }
    paddr_t pa = 0;
    if (!mm::sv39::translate(mm.page_table, area.start, pa)) {
        return false;
    }
    const auto* const bytes = arch::direct_ptr<const u8>(pa);
    return bytes[0] == 0x7f && bytes[1] == 'E' && bytes[2] == 'L' && bytes[3] == 'F';
}

vaddr_t last_present_page_end(const mm::MmStruct& mm, const mm::VmArea& area) {
    const auto pages = (area.end - area.start) / MINIOS_PROC_COREDUMP_PAGE_BYTES;
    for (usize i = pages; i > 0; --i) {
        const auto page = area.start + (i - 1) * MINIOS_PROC_COREDUMP_PAGE_BYTES;
        paddr_t pa = 0;
        if (mm::sv39::translate(mm.page_table, page, pa)) {
            return page + MINIOS_PROC_COREDUMP_PAGE_BYTES;
        }
    }
    return area.start;
}

usize collect_segments(mm::MmStruct& mm, u64 filter, CoreSegment* segments, usize capacity) {
    usize count = 0;
    sync::IrqLockGuard guard(mm.lock);
    for (auto* node = mm.vmas.next; node != &mm.vmas && count < capacity; node = node->next) {
        const auto* const area = lib::container_of(node, &mm::VmArea::link);
        if (!vma_matches_filter(mm, *area, filter)) {
            continue;
        }
        auto* const inode = (area->flags & mm::MINIOS_MM_VMA_FILE_MASK) ? area->vm_inode.get() : nullptr;
        const auto dump_end = inode ? area->end : last_present_page_end(mm, *area);
        if (dump_end <= area->start) {
            continue;
        }
        segments[count].start = area->start;
        segments[count].end = area->end;
        segments[count].dump_end = dump_end;
        segments[count].flags = area->flags;
        segments[count].file_offset = 0;
        segments[count].inode = inode;
        segments[count].page_offset = inode ? area->vm_pgoff : 0;
        ++count;
    }
    return count;
}

u64 align_up(u64 value, u64 alignment) {
    return (value + alignment - 1) & ~(alignment - 1);
}

bool write_exact(fs::File* file, const u8* data, usize bytes) {
    usize written = 0;
    while (written < bytes) {
        const auto result = fs::write(file, data + written, bytes - written);
        if (result <= 0) {
            return false;
        }
        written += static_cast<usize>(result);
    }
    return true;
}

bool write_zeros(fs::File* file, usize bytes, const u8* zero_page) {
    while (bytes) {
        const auto chunk = bytes < MINIOS_PROC_COREDUMP_PAGE_BYTES ? bytes : MINIOS_PROC_COREDUMP_PAGE_BYTES;
        if (!write_exact(file, zero_page, chunk)) {
            return false;
        }
        bytes -= chunk;
    }
    return true;
}

bool layout_segments(CoreSegment* segments, usize initial_count, usize note_len, usize& out_count,
                     u64& out_note_offset) {
    usize phnum = 1 + initial_count;
    for (;;) {
        const auto note_offset = MINIOS_PROC_COREDUMP_ELF_HEADER_BYTES + phnum * MINIOS_PROC_COREDUMP_ELF_PHDR_BYTES;
        auto cursor = align_up(note_offset + note_len, MINIOS_PROC_COREDUMP_PAGE_BYTES);
        usize kept = 0;
        for (usize i = 0; i < initial_count; ++i) {
            if (cursor >= MINIOS_PROC_COREDUMP_FILE_LIMIT_BYTES) {
                break;
            }
            auto file_bytes = segments[i].dump_end - segments[i].start;
            const auto room = MINIOS_PROC_COREDUMP_FILE_LIMIT_BYTES - cursor;
            const auto max_bytes = room & ~(MINIOS_PROC_COREDUMP_PAGE_BYTES - 1);
            if (file_bytes > max_bytes) {
                file_bytes = max_bytes;
            }
            if (!file_bytes) {
                continue;
            }
            segments[kept] = segments[i];
            segments[kept].dump_end = segments[kept].start + file_bytes;
            segments[kept].file_offset = cursor;
            ++kept;
            cursor += file_bytes;
        }
        if (kept + 1 == phnum || kept == 0) {
            out_count = kept;
            out_note_offset = note_offset;
            return true;
        }
        phnum = 1 + kept;
        initial_count = kept;
    }
}

void build_elf_headers(u8* buffer, usize note_offset, usize note_len, const CoreSegment* segments, usize count) {
    CoreElfHeader header{};
    header.ident[0] = 0x7f;
    header.ident[1] = 'E';
    header.ident[2] = 'L';
    header.ident[3] = 'F';
    header.ident[4] = MINIOS_PROC_COREDUMP_ELF_CLASS_64;
    header.ident[5] = MINIOS_PROC_COREDUMP_ELF_DATA_LSB;
    header.ident[6] = MINIOS_PROC_COREDUMP_ELF_VERSION;
    header.type = MINIOS_PROC_COREDUMP_ET_CORE;
    header.machine = MINIOS_PROC_COREDUMP_EM_RISCV;
    header.version = MINIOS_PROC_COREDUMP_ELF_VERSION_CURRENT;
    header.ehsize = MINIOS_PROC_COREDUMP_ELF_HEADER_BYTES;
    header.phentsize = MINIOS_PROC_COREDUMP_ELF_PHDR_BYTES;
    header.phoff = MINIOS_PROC_COREDUMP_ELF_HEADER_BYTES;
    header.phnum = static_cast<u16>(1 + count);
    memcpy(buffer, &header, sizeof(header));
    CorePhdr note{};
    note.type = MINIOS_PROC_COREDUMP_PT_NOTE;
    note.flags = MINIOS_PROC_COREDUMP_PF_R;
    note.offset = note_offset;
    note.filesz = note_len;
    note.align = 4;
    memcpy(buffer + sizeof(header), &note, sizeof(note));
    for (usize i = 0; i < count; ++i) {
        CorePhdr load{};
        load.type = MINIOS_PROC_COREDUMP_PT_LOAD;
        if (segments[i].flags & mm::MINIOS_MM_VMA_READ_MASK) {
            load.flags |= MINIOS_PROC_COREDUMP_PF_R;
        }
        if (segments[i].flags & mm::MINIOS_MM_VMA_WRITE_MASK) {
            load.flags |= MINIOS_PROC_COREDUMP_PF_W;
        }
        if (segments[i].flags & mm::MINIOS_MM_VMA_EXEC_MASK) {
            load.flags |= MINIOS_PROC_COREDUMP_PF_X;
        }
        load.offset = segments[i].file_offset;
        load.vaddr = segments[i].start;
        load.filesz = segments[i].dump_end - segments[i].start;
        load.memsz = segments[i].end - segments[i].start;
        load.align = MINIOS_PROC_COREDUMP_PAGE_BYTES;
        memcpy(buffer + sizeof(header) + (i + 1) * sizeof(CorePhdr), &load, sizeof(load));
    }
}

bool read_file_page(const CoreSegment& segment, vaddr_t va, u8* page_buffer) {
    if (!segment.inode || !segment.inode->size) {
        return false;
    }
    const auto page_delta = (va - segment.start) / MINIOS_PROC_COREDUMP_PAGE_BYTES;
    if (segment.page_offset > ~0ULL - page_delta) {
        return false;
    }
    const auto page_index = segment.page_offset + page_delta;
    const auto last_page = (segment.inode->size - 1) / MINIOS_PROC_COREDUMP_PAGE_BYTES;
    if (page_index > last_page) {
        return false;
    }
    sync::IrqLockGuard io(segment.inode->io_lock);
    auto* const page = fs::page_cache::get_page(segment.inode, page_index);
    if (!page) {
        return false;
    }
    memcpy(page_buffer, arch::direct_ptr<const u8>(page->data_pa), MINIOS_PROC_COREDUMP_PAGE_BYTES);
    fs::page_cache::release_page(page);
    return true;
}

bool write_segment(fs::File* file, mm::MmStruct& mm, const CoreSegment& segment, u8* page_buffer) {
    for (auto va = segment.start; va < segment.dump_end; va += MINIOS_PROC_COREDUMP_PAGE_BYTES) {
        bool present = false;
        {
            paddr_t pa = 0;
            sync::IrqLockGuard guard(mm.lock);
            if (mm::sv39::translate(mm.page_table, va, pa)) {
                memcpy(page_buffer, arch::direct_ptr<const u8>(pa), MINIOS_PROC_COREDUMP_PAGE_BYTES);
                present = true;
            }
        }
        if (!present) {
            if (!read_file_page(segment, va, page_buffer)) {
                memset(page_buffer, 0, MINIOS_PROC_COREDUMP_PAGE_BYTES);
            }
        }
        if (!write_exact(file, page_buffer, MINIOS_PROC_COREDUMP_PAGE_BYTES)) {
            return false;
        }
    }
    return true;
}

bool write_core_stream(fs::File* file, const u8* headers, usize header_bytes, const u8* notes, usize note_len,
                       u64 note_offset, const CoreSegment* segments, usize segment_count, mm::MmStruct& mm,
                       const u8* zero_page, u8* page_buffer) {
    if (!write_exact(file, headers, header_bytes) || !write_exact(file, notes, note_len)) {
        return false;
    }
    u64 cursor = note_offset + note_len;
    for (usize i = 0; i < segment_count; ++i) {
        if (segments[i].file_offset < cursor) {
            return false;
        }
        const auto padding = segments[i].file_offset - cursor;
        if (!write_zeros(file, static_cast<usize>(padding), zero_page)) {
            return false;
        }
        if (!write_segment(file, mm, segments[i], page_buffer)) {
            return false;
        }
        cursor = segments[i].file_offset + (segments[i].dump_end - segments[i].start);
    }
    return true;
}

class [[nodiscard("keep IRQ enabled during core dump")]] DumpIrqGuard {
public:
    DumpIrqGuard() : was_enabled_(arch::irq_enabled()) {
        if (!this->was_enabled_) {
            arch::enable_irq();
        }
    }
    ~DumpIrqGuard() {
        if (!this->was_enabled_) {
            arch::disable_irq();
        }
    }
    DumpIrqGuard(const DumpIrqGuard&) = delete;
    DumpIrqGuard& operator=(const DumpIrqGuard&) = delete;

private:
    bool was_enabled_;
};

struct CoreHelperImage {
    u8* data = nullptr;
    usize size = 0;

    ~CoreHelperImage() { delete[] this->data; }
    CoreHelperImage(const CoreHelperImage&) = delete;
    CoreHelperImage& operator=(const CoreHelperImage&) = delete;
    CoreHelperImage() = default;

    [[nodiscard]] bool read(const char* path) {
        delete[] this->data;
        this->data = nullptr;
        this->size = 0;
        fs::FileError open_error{};
        lib::ScopedOwner<fs::File, fs::close> file(fs::open_checked(path, fs::MINIOS_FS_OPEN_RDONLY_MODE, open_error,
                                                                    fs::OpenPolicy::MINIOS_FS_OPEN_LINUX_POLICY));
        if (!file) {
            return false;
        }
        if (!file->inode || file->inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
            return false;
        }
        const auto bytes = file->inode->size;
        if (!bytes || bytes > MINIOS_PROC_COREDUMP_HELPER_IMAGE_BYTES) {
            return false;
        }
        auto* const data = new u8[bytes];
        if (!data) {
            return false;
        }
        usize offset = 0;
        file->offset = 0;
        while (offset < bytes) {
            const auto count = fs::read(file.get(), data + offset, bytes - offset);
            if (count <= 0) {
                delete[] data;
                return false;
            }
            offset += static_cast<usize>(count);
        }
        this->data = data;
        this->size = bytes;
        return true;
    }
};

bool load_core_helper(mm::MmStruct& space, const CoreHelperImage& main, proc::elf::LoadResult& loaded) {
    using namespace proc::elf::detail;
    if (!main.data || main.size < sizeof(Elf64Ehdr)) {
        return false;
    }
    Elf64Ehdr header{};
    memcpy(&header, main.data, sizeof(header));
    if (!valid_header(header, main.size)) {
        return false;
    }
    HeapBytes interpreter(abi::MINIOS_ABI_FILE_PATH_BYTES);
    if (!interpreter) {
        return false;
    }
    auto* const interpreter_path = reinterpret_cast<char*>(interpreter.data);
    bool dynamic = false;
    for (u16 i = 0; i < header.e_phnum; ++i) {
        Elf64Phdr segment{};
        memcpy(&segment, main.data + header.e_phoff + i * sizeof(segment), sizeof(segment));
        if (segment.p_type != MINIOS_PROC_ELF_INTERP_TYPE) {
            continue;
        }
        if (!segment.p_filesz || segment.p_filesz >= interpreter.size) {
            return false;
        }
        if (segment.p_offset > main.size || segment.p_filesz > main.size - segment.p_offset) {
            return false;
        }
        memcpy(interpreter_path, main.data + segment.p_offset, static_cast<usize>(segment.p_filesz));
        interpreter_path[segment.p_filesz] = '\0';
        if (interpreter_path[0] != '/') {
            return false;
        }
        dynamic = true;
        break;
    }
    const auto main_bias = header.e_type == MINIOS_PROC_ELF_SHARED_TYPE ? elf::MINIOS_PROC_ELF_PIE_LOAD_BASE : 0;
    if (!dynamic) {
        loaded = proc::elf::load_binary(&space, main.data, main.size, main_bias, true);
        return loaded.ok;
    }
    CoreHelperImage loader;
    if (!loader.read(interpreter_path) || loader.size < sizeof(Elf64Ehdr)) {
        return false;
    }
    Elf64Ehdr loader_header{};
    memcpy(&loader_header, loader.data, sizeof(loader_header));
    if (!valid_header(loader_header, loader.size)) {
        return false;
    }
    const auto loader_bias =
        loader_header.e_type == MINIOS_PROC_ELF_SHARED_TYPE ? elf::MINIOS_PROC_ELF_INTERP_LOAD_BASE : 0;
    const auto loader_image = proc::elf::load_binary(&space, loader.data, loader.size, loader_bias, true);
    if (!loader_image.ok) {
        return false;
    }
    const auto main_image = proc::elf::load_binary(&space, main.data, main.size, main_bias, false);
    if (!main_image.ok) {
        return false;
    }
    loaded = main_image;
    loaded.entry_pc = loader_image.entry_pc;
    loaded.aux_entry = main_image.aux_entry;
    loaded.interp_base = loader_bias;
    return true;
}

bool spawn_core_helper(char* command, usize argc, fs::File*& write_end, u32& helper_pid) {
    if (!command) {
        return false;
    }
    if (argc == 0) {
        return false;
    }
    if (argc > MINIOS_PROC_COREDUMP_HELPER_ARG_LIMIT) {
        return false;
    }
    const char* argv[MINIOS_PROC_COREDUMP_HELPER_ARG_LIMIT]{};
    const char* cursor = command;
    for (usize i = 0; i < argc; ++i) {
        if (!cursor || !cursor[0]) {
            return false;
        }
        argv[i] = cursor;
        cursor += strlen(cursor) + 1;
    }
    if (argv[0][0] != '/') {
        return false;
    }
    CoreHelperImage image;
    if (!image.read(argv[0])) {
        return false;
    }
    lib::ScopedOwner<mm::MmStruct, mm::mm_destroy> space(mm::mm_create());
    if (!space) {
        return false;
    }
    proc::elf::LoadResult loaded{};
    if (!load_core_helper(*space, image, loaded)) {
        return false;
    }
    space->linux_abi = true;
    u64 auxv[abi::MINIOS_ABI_EXEC_AUXV_WORDS]{};
    const auto sp =
        proc::elf::linux_stack(*space, loaded, argv[0], argv, argc, argc, auxv, abi::MINIOS_ABI_EXEC_AUXV_WORDS);
    if (!sp) {
        return false;
    }
    fs::File* read_end = nullptr;
    fs::File* pipe_write = nullptr;
    if (!fs::create_pipe(read_end, pipe_write, false)) {
        return false;
    }
    lib::ScopedOwner<fs::File, fs::file_put> read_owner(read_end);
    lib::ScopedOwner<fs::File, fs::file_put> write_owner(pipe_write);
    auto* const helper = sched::spawn_user_task("corehelper", space.get(), loaded.entry_pc, sp, argv, argc, auxv,
                                                abi::MINIOS_ABI_EXEC_AUXV_WORDS, read_owner.get());
    if (!helper) {
        return false;
    }
    (void)space.release();
    helper_pid = helper->pid;
    write_end = write_owner.release();
    return true;
}

void finish_core_helper(u32 helper_pid) {
    i32 status = 0;
    const auto deadline = arch::timer::ticks() + MINIOS_PROC_COREDUMP_HELPER_TIMEOUT_TICKS;
    for (;;) {
        const auto waited = sched::wait_spawned_task(helper_pid, true, status);
        if (waited != 0) {
            return;
        }
        if (arch::timer::ticks() >= deadline) {
            break;
        }
        sched::yield();
    }
    (void)sched::send_signal(static_cast<i32>(helper_pid), MINIOS_PROC_COREDUMP_SIGNAL_KILL);
    (void)sched::wait_spawned_task(helper_pid, false, status);
}

u32 popcount64(u64 value) {
    u32 count = 0;
    while (value) {
        value &= value - 1;
        ++count;
    }
    return count;
}

bool send_socket_mark(fs::File& socket, u32 mark) {
    return net::unix_socket::write_all(socket, &mark, sizeof(mark));
}

enum class SocketAction : u8 {
    MINIOS_PROC_COREDUMP_SOCKET_ACTION_INVALID,
    MINIOS_PROC_COREDUMP_SOCKET_ACTION_REJECT,
    MINIOS_PROC_COREDUMP_SOCKET_ACTION_USERSPACE,
    MINIOS_PROC_COREDUMP_SOCKET_ACTION_KERNEL,
};

struct SocketNegotiation {
    SocketAction action = SocketAction::MINIOS_PROC_COREDUMP_SOCKET_ACTION_INVALID;
    u64 filter = 0;
    bool wait = false;
};

SocketNegotiation negotiate_coredump_socket(fs::File& socket, u64 task_filter) {
    SocketNegotiation result{};
    CoreDumpSocketRequest request{};
    request.size = sizeof(CoreDumpSocketRequest);
    request.size_ack = sizeof(CoreDumpSocketAck);
    request.mask = MINIOS_PROC_COREDUMP_SOCKET_MASK_SUPPORTED;
    request.memory_types = task_filter & sched::MINIOS_PROC_COREDUMP_FILTER_MASK;
    request.memory_types_mask = sched::MINIOS_PROC_COREDUMP_FILTER_MASK;
    if (!net::unix_socket::write_all(socket, &request, sizeof(request))) {
        return result;
    }
    u32 ack_size = 0;
    if (!net::unix_socket::read_exact(socket, &ack_size, sizeof(ack_size))) {
        return result;
    }
    if (ack_size < MINIOS_PROC_COREDUMP_SOCKET_ACK_V0_BYTES) {
        (void)send_socket_mark(socket, MINIOS_PROC_COREDUMP_SOCKET_MARK_MINSIZE);
        return result;
    }
    if (ack_size > sizeof(CoreDumpSocketAck)) {
        (void)send_socket_mark(socket, MINIOS_PROC_COREDUMP_SOCKET_MARK_MAXSIZE);
        return result;
    }
    CoreDumpSocketAck ack{};
    memcpy(&ack, &ack_size, sizeof(ack_size));
    if (ack_size > sizeof(ack_size)) {
        if (!net::unix_socket::read_exact(socket, reinterpret_cast<u8*>(&ack) + sizeof(ack_size),
                                          ack_size - sizeof(ack_size))) {
            return result;
        }
    }
    if (ack.mask & ~request.mask) {
        (void)send_socket_mark(socket, MINIOS_PROC_COREDUMP_SOCKET_MARK_UNSUPPORTED);
        return result;
    }
    const auto exclusive =
        ack.mask & (MINIOS_PROC_COREDUMP_SOCKET_MASK_USERSPACE | MINIOS_PROC_COREDUMP_SOCKET_MASK_KERNEL |
                    MINIOS_PROC_COREDUMP_SOCKET_MASK_REJECT);
    if (popcount64(exclusive) != 1) {
        (void)send_socket_mark(socket, MINIOS_PROC_COREDUMP_SOCKET_MARK_CONFLICTING);
        return result;
    }
    if (ack.spare != 0) {
        (void)send_socket_mark(socket, MINIOS_PROC_COREDUMP_SOCKET_MARK_UNSUPPORTED);
        return result;
    }
    if ((ack.mask & MINIOS_PROC_COREDUMP_SOCKET_MASK_RECORDS) &&
        !(ack.mask & MINIOS_PROC_COREDUMP_SOCKET_MASK_KERNEL)) {
        (void)send_socket_mark(socket, MINIOS_PROC_COREDUMP_SOCKET_MARK_CONFLICTING);
        return result;
    }
    if ((ack.mask & MINIOS_PROC_COREDUMP_SOCKET_MASK_SPARSE) &&
        !(ack.mask & MINIOS_PROC_COREDUMP_SOCKET_MASK_RECORDS)) {
        (void)send_socket_mark(socket, MINIOS_PROC_COREDUMP_SOCKET_MARK_CONFLICTING);
        return result;
    }
    if (ack.mask & MINIOS_PROC_COREDUMP_SOCKET_MASK_MEMORY_TYPES) {
        if (ack_size < MINIOS_PROC_COREDUMP_SOCKET_ACK_V1_BYTES) {
            (void)send_socket_mark(socket, MINIOS_PROC_COREDUMP_SOCKET_MARK_MINSIZE);
            return result;
        }
        if (!(ack.mask & MINIOS_PROC_COREDUMP_SOCKET_MASK_KERNEL)) {
            (void)send_socket_mark(socket, MINIOS_PROC_COREDUMP_SOCKET_MARK_CONFLICTING);
            return result;
        }
        if (ack.memory_types & ~request.memory_types_mask) {
            (void)send_socket_mark(socket, MINIOS_PROC_COREDUMP_SOCKET_MARK_UNSUPPORTED);
            return result;
        }
    } else if (ack.memory_types) {
        (void)send_socket_mark(socket, MINIOS_PROC_COREDUMP_SOCKET_MARK_UNSUPPORTED);
        return result;
    }
    if (!send_socket_mark(socket, MINIOS_PROC_COREDUMP_SOCKET_MARK_REQACK)) {
        return result;
    }
    result.wait = (ack.mask & MINIOS_PROC_COREDUMP_SOCKET_MASK_WAIT) != 0;
    if (ack.mask & MINIOS_PROC_COREDUMP_SOCKET_MASK_REJECT) {
        result.action = SocketAction::MINIOS_PROC_COREDUMP_SOCKET_ACTION_REJECT;
        return result;
    }
    if (ack.mask & MINIOS_PROC_COREDUMP_SOCKET_MASK_USERSPACE) {
        result.action = SocketAction::MINIOS_PROC_COREDUMP_SOCKET_ACTION_USERSPACE;
        return result;
    }
    result.action = SocketAction::MINIOS_PROC_COREDUMP_SOCKET_ACTION_KERNEL;
    result.filter = (ack.mask & MINIOS_PROC_COREDUMP_SOCKET_MASK_MEMORY_TYPES) ? ack.memory_types : task_filter;
    return result;
}

}  // namespace

bool signal_dumps_core(u32 number) {
    return signal_has_core_dump(number);
}

void dump(sched::Task& task, u32 signal, const arch::trap::TrapFrame* frame) {
    if (!task.process || !task.mm) {
        return;
    }
    if (!task.process->dumpable || !signal_has_core_dump(signal)) {
        return;
    }
    DumpIrqGuard irq_guard;
    sched::stop_other_threads_for_coredump(task, -static_cast<i32>(signal));
    bool pipe_mode = false;
    bool socket_mode = false;
    {
        sync::IrqLockGuard guard(g_coredump_config_lock);
        pipe_mode = g_core_pattern[0] == '|';
        socket_mode = g_core_pattern[0] == '@';
    }
    HeapBytes path(MINIOS_PROC_COREDUMP_PATTERN_EXPANDED_BYTES);
    if (!path) {
        return;
    }
    auto* const path_text = reinterpret_cast<char*>(path.data);
    usize helper_argc = MINIOS_PROC_COREDUMP_HELPER_ARG_NONE;
    bool socket_request = false;
    if (pipe_mode) {
        if (!build_pipe_command(task, signal, path_text, path.size, helper_argc)) {
            return;
        }
    } else if (socket_mode) {
        if (!build_socket_path(path_text, path.size, socket_request)) {
            return;
        }
    } else if (!build_core_path(task, signal, path_text, path.size)) {
        return;
    }
    lib::ScopedOwner<fs::File, fs::close> socket_owner(nullptr);
    u64 effective_filter = task.process->coredump_filter;
    bool socket_wait = false;
    if (socket_mode) {
        auto* const socket_file = net::unix_socket::create_stream();
        if (!socket_file) {
            return;
        }
        socket_owner.reset(socket_file);
        const auto connected = net::unix_socket::connect(*socket_owner, path_text, strlen(path_text));
        if (connected != net::unix_socket::Error::MINIOS_NET_UNIX_ERROR_NONE) {
            return;
        }
        if (socket_request) {
            const auto negotiation = negotiate_coredump_socket(*socket_owner, effective_filter);
            if (negotiation.action == SocketAction::MINIOS_PROC_COREDUMP_SOCKET_ACTION_INVALID) {
                return;
            }
            if (negotiation.action == SocketAction::MINIOS_PROC_COREDUMP_SOCKET_ACTION_REJECT) {
                return;
            }
            if (negotiation.action == SocketAction::MINIOS_PROC_COREDUMP_SOCKET_ACTION_USERSPACE) {
                (void)net::unix_socket::shutdown(*socket_owner, false, true);
                if (negotiation.wait) {
                    (void)net::unix_socket::wait_peer_close(*socket_owner, MINIOS_PROC_COREDUMP_SOCKET_WAIT_TICKS);
                }
                return;
            }
            effective_filter = negotiation.filter;
            socket_wait = negotiation.wait;
        }
    }
    HeapBytes notes(MINIOS_PROC_COREDUMP_NOTE_LIMIT_BYTES);
    if (!notes) {
        return;
    }
    usize note_len = 0;
    if (!build_notes(task, signal, frame, notes.data, notes.size, note_len)) {
        return;
    }
    lib::ScopedOwner<CoreSegment, destroy_array<CoreSegment>> segments(
        new CoreSegment[MINIOS_PROC_COREDUMP_SEGMENT_LIMIT]);
    if (!segments) {
        return;
    }
    usize segment_count =
        collect_segments(*task.mm, effective_filter, segments.get(), MINIOS_PROC_COREDUMP_SEGMENT_LIMIT);
    usize note_offset = 0;
    if (!layout_segments(segments.get(), segment_count, note_len, segment_count, note_offset)) {
        return;
    }
    const auto header_bytes = note_offset;
    HeapBytes headers(header_bytes);
    if (!headers) {
        return;
    }
    build_elf_headers(headers.data, note_offset, note_len, segments.get(), segment_count);
    HeapBytes zero_page(MINIOS_PROC_COREDUMP_PAGE_BYTES);
    HeapBytes page_buffer(MINIOS_PROC_COREDUMP_PAGE_BYTES);
    if (!zero_page || !page_buffer) {
        return;
    }
    if (socket_mode) {
        const auto ok =
            write_core_stream(socket_owner.get(), headers.data, header_bytes, notes.data, note_len, note_offset,
                              segments.get(), segment_count, *task.mm, zero_page.data, page_buffer.data);
        if (!ok) {
            return;
        }
        (void)net::unix_socket::shutdown(*socket_owner, false, true);
        if (socket_wait) {
            (void)net::unix_socket::wait_peer_close(*socket_owner, MINIOS_PROC_COREDUMP_SOCKET_WAIT_TICKS);
        }
        return;
    }
    if (pipe_mode) {
        fs::File* pipe_write = nullptr;
        u32 helper_pid = 0;
        if (!spawn_core_helper(path_text, helper_argc, pipe_write, helper_pid)) {
            return;
        }
        bool ok = false;
        {
            lib::ScopedOwner<fs::File, fs::file_put> write_owner(pipe_write);
            ok = write_core_stream(write_owner.get(), headers.data, header_bytes, notes.data, note_len, note_offset,
                                   segments.get(), segment_count, *task.mm, zero_page.data, page_buffer.data);
        }
        finish_core_helper(helper_pid);
        (void)ok;
        return;
    }
    fs::FileError lookup_error{};
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> existing(fs::lookup_inode(path_text, &lookup_error, false));
    if (existing) {
        if (existing->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE || existing->nlink != 1) {
            return;
        }
    } else if (lookup_error != fs::FileError::MINIOS_FS_ERROR_MISSING_CODE) {
        return;
    }
    fs::FileError open_error{};
    const auto flags =
        fs::MINIOS_FS_OPEN_WRONLY_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_TRUNCATE_MASK;
    bool ok = false;
    {
        lib::ScopedOwner<fs::File, fs::close> file(fs::open_checked(
            path_text, flags, open_error, fs::OpenPolicy::MINIOS_FS_OPEN_LINUX_POLICY, MINIOS_PROC_COREDUMP_FILE_MODE));
        if (!file) {
            return;
        }
        ok = write_core_stream(file.get(), headers.data, header_bytes, notes.data, note_len, note_offset,
                               segments.get(), segment_count, *task.mm, zero_page.data, page_buffer.data);
    }
    if (!ok) {
        (void)fs::unlink(path_text);
    }
}
i64 set_core_pattern(const char* text, usize length) {
    if (!text) {
        return MINIOS_PROC_COREDUMP_EINVAL_CODE;
    }
    if (length && text[length - 1] == '\n') {
        --length;
    }
    if (!valid_pattern(text, length)) {
        return MINIOS_PROC_COREDUMP_EINVAL_CODE;
    }
    sync::IrqLockGuard guard(g_coredump_config_lock);
    memset(g_core_pattern, 0, sizeof(g_core_pattern));
    memcpy(g_core_pattern, text, length);
    g_core_pattern[length] = '\0';
    return 0;
}

usize format_core_pattern(char* out, usize capacity) {
    if (!out || !capacity) {
        return 0;
    }
    char pattern[MINIOS_PROC_COREDUMP_PATTERN_BYTES]{};
    {
        sync::IrqLockGuard guard(g_coredump_config_lock);
        memcpy(pattern, g_core_pattern, sizeof(pattern));
    }
    return lib::ksnprintf(out, capacity, "%s\n", pattern);
}

i64 set_core_uses_pid(const char* text, usize length) {
    if (!text) {
        return MINIOS_PROC_COREDUMP_EINVAL_CODE;
    }
    if (length && text[length - 1] == '\n') {
        --length;
    }
    if (length != 1) {
        return MINIOS_PROC_COREDUMP_EINVAL_CODE;
    }
    if (text[0] != '0' && text[0] != '1') {
        return MINIOS_PROC_COREDUMP_EINVAL_CODE;
    }
    sync::IrqLockGuard guard(g_coredump_config_lock);
    g_core_uses_pid = text[0] == '1';
    return 0;
}

usize format_core_uses_pid(char* out, usize capacity) {
    if (!out || !capacity) {
        return 0;
    }
    bool enabled = false;
    {
        sync::IrqLockGuard guard(g_coredump_config_lock);
        enabled = g_core_uses_pid;
    }
    return lib::ksnprintf(out, capacity, "%u\n", enabled ? 1U : 0U);
}

}  // namespace proc::coredump
