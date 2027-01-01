#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/ecall.hpp>
#include <arch/percpu.hpp>
#include <drivers/random.hpp>
#include <fs/vfs.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/sv39.hpp>
#include <proc/detail/calls.hpp>
#include <proc/detail/elf_image.hpp>
#include <proc/detail/linux_lock.hpp>
#include <proc/detail/user_path.hpp>
#include <proc/elf.hpp>
#include <proc/linux_abi.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace proc::elf {
namespace {
constexpr u64 MINIOS_PROC_AUXV_END_KEY = 0;
constexpr u64 MINIOS_PROC_AUXV_PHDR_KEY = 3;
constexpr u64 MINIOS_PROC_AUXV_PHENT_KEY = 4;
constexpr u64 MINIOS_PROC_AUXV_PHNUM_KEY = 5;
constexpr u64 MINIOS_PROC_AUXV_PAGESZ_KEY = 6;
constexpr u64 MINIOS_PROC_AUXV_BASE_KEY = 7;
constexpr u64 MINIOS_PROC_AUXV_ENTRY_KEY = 9;
constexpr u64 MINIOS_PROC_AUXV_UID_KEY = 11;
constexpr u64 MINIOS_PROC_AUXV_EUID_KEY = 12;
constexpr u64 MINIOS_PROC_AUXV_GID_KEY = 13;
constexpr u64 MINIOS_PROC_AUXV_EGID_KEY = 14;
constexpr u64 MINIOS_PROC_AUXV_RANDOM_KEY = 25;
constexpr usize MINIOS_PROC_AUXV_RANDOM_BYTES = 16;
constexpr u64 MINIOS_PROC_AUXV_EXECFN_KEY = 31;

struct AuxEntry {
    u64 key;
    u64 value;
};
static_assert(sizeof(AuxEntry) == 2 * sizeof(u64));
// 只访问未发布的页表，不打开 SUM。即使用户栈跨页，物理页也不必相邻。
bool write_stack(const mm::MmStruct& space, vaddr_t dst, const void* data, usize bytes) {
    const auto* src = static_cast<const u8*>(data);
    while (bytes > 0) {
        paddr_t pa = 0;
        u64 flags = 0;
        const auto mapped = mm::sv39::translate(space.page_table, dst, pa, &flags);
        if (!mapped) {
            return false;
        }
        constexpr u64 MINIOS_PROC_EXEC_STACK_REQUIRED =
            mm::sv39::MINIOS_MM_PTE_USER_MASK | mm::sv39::MINIOS_MM_PTE_WRITE_MASK;
        if ((flags & MINIOS_PROC_EXEC_STACK_REQUIRED) != MINIOS_PROC_EXEC_STACK_REQUIRED) {
            return false;
        }
        const auto remaining = mm::MINIOS_MM_PAGE_SIZE_BYTES - (dst & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1));
        const auto chunk = remaining < bytes ? remaining : bytes;
        memcpy(arch::direct_ptr<u8>(pa), src, chunk);
        src += chunk;
        dst += chunk;
        bytes -= chunk;
    }
    return true;
}

bool push_string(const mm::MmStruct& space, vaddr_t& sp, const char* text) {
    // 新栈上仍是 C 字符串，保留结尾的零。
    const auto bytes = strlen(text) + 1;
    if (bytes > sp - (mm::MINIOS_MM_USER_STACK_TOP - mm::MINIOS_MM_USER_STACK_BYTES)) {
        return false;
    }
    sp -= bytes;
    return write_stack(space, sp, text, bytes);
}
}  // namespace

vaddr_t linux_stack(mm::MmStruct& space, const LoadResult& image, const char* path, const char* const* values,
                    usize argc, usize total) {
    if (!image.phdr || !argc) {
        return 0;
    }
    if (argc > total || total > abi::MINIOS_ABI_EXEC_ARG_LIMIT) {
        return 0;
    }
    const auto installed = install_sigreturn(space);
    if (!installed) {
        return 0;
    }
    auto sp = image.user_sp;
    const auto pushed = push_string(space, sp, path);
    if (!pushed) {
        return 0;
    }
    const auto filename = sp;
    u8 random[MINIOS_PROC_AUXV_RANDOM_BYTES]{};
    const auto seeded = drivers::random::fill(random, sizeof(random));
    if (seeded) {
        sp -= sizeof(random);
        const auto copied = write_stack(space, sp, random, sizeof(random));
        lib::erase_bytes(random, sizeof(random));
        if (!copied) {
            return 0;
        }
    }
    // Without a trusted source terminate the vector before AT_RANDOM, as
    // before. A null AT_RANDOM pointer is not a usable stack canary source.
    const AuxEntry aux[] = {{MINIOS_PROC_AUXV_PHDR_KEY, image.phdr},
                            {MINIOS_PROC_AUXV_PHENT_KEY, image.phent},
                            {MINIOS_PROC_AUXV_PHNUM_KEY, image.phnum},
                            {MINIOS_PROC_AUXV_PAGESZ_KEY, mm::MINIOS_MM_PAGE_SIZE_BYTES},
                            {MINIOS_PROC_AUXV_BASE_KEY, image.interp_base},
                            {MINIOS_PROC_AUXV_ENTRY_KEY, image.aux_entry ? image.aux_entry : image.entry_pc},
                            {MINIOS_PROC_AUXV_UID_KEY, 0},
                            {MINIOS_PROC_AUXV_EUID_KEY, 0},
                            {MINIOS_PROC_AUXV_GID_KEY, 0},
                            {MINIOS_PROC_AUXV_EGID_KEY, 0},
                            {MINIOS_PROC_AUXV_EXECFN_KEY, filename},
                            {seeded ? MINIOS_PROC_AUXV_RANDOM_KEY : MINIOS_PROC_AUXV_END_KEY, seeded ? sp : 0},
                            {MINIOS_PROC_AUXV_END_KEY, 0}};

    // argc、两个向量的空指针、各字符串的地址和 AT_NULL 结尾的辅助向量。
    constexpr usize MINIOS_PROC_EXEC_TABLE_FIXED_WORDS = 3;
    constexpr usize MINIOS_PROC_EXEC_TABLE_AUX_WORDS =
        sizeof(aux) / sizeof(AuxEntry) * (sizeof(AuxEntry) / sizeof(u64));
    constexpr usize MINIOS_PROC_EXEC_TABLE_WORDS =
        abi::MINIOS_ABI_EXEC_ARG_LIMIT + MINIOS_PROC_EXEC_TABLE_FIXED_WORDS + MINIOS_PROC_EXEC_TABLE_AUX_WORDS;
    u64 words[MINIOS_PROC_EXEC_TABLE_WORDS]{};
    // Push in reverse so that the strings themselves have the same order
    // as their pointers and the environment immediately follows argv.
    const auto n = total + MINIOS_PROC_EXEC_TABLE_FIXED_WORDS;
    words[0] = argc;
    auto& layout = space.layout;
    layout.env_end = sp;
    for (auto i = total; i; --i) {
        if (i == argc) {
            layout.arg_end = sp;
            layout.env_start = sp;
        }
        const auto copied = push_string(space, sp, values[i - 1]);
        if (!copied) {
            return 0;
        }
        words[i > argc ? i + 1 : i] = sp;
    }
    layout.arg_start = sp;
    memcpy(words + n, aux, sizeof(aux));
    const auto bytes = n * sizeof(u64) + sizeof(aux);
    constexpr usize MINIOS_PROC_EXEC_ABI_ALIGNMENT = 16;
    sp = (sp - bytes) & ~(MINIOS_PROC_EXEC_ABI_ALIGNMENT - 1);
    const auto stored = write_stack(space, sp, words, bytes);
    if (!stored) {
        return 0;
    }
    space.auxv.reset(new mm::AuxiliaryVector());
    if (!space.auxv || !space.auxv->replace(aux, sizeof(aux))) {
        return 0;
    }
    layout.start_stack = sp;
    return sp;
}
}  // namespace proc::elf

namespace proc::syscall::detail {
using elf::write_stack;
namespace {
constexpr usize MINIOS_PROC_EXEC_IMAGE_BYTES = 2 * 1024 * 1024;
constexpr i64 MINIOS_PROC_EXEC_TOO_BIG_ERROR = -7;
constexpr i64 MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR = -8;
constexpr i64 MINIOS_PROC_EXEC_MEMORY_ERROR = -12;
constexpr i64 MINIOS_PROC_EXEC_FAULT_ERROR = -14;
constexpr i64 MINIOS_PROC_EXEC_BUSY_ERROR = -16;
constexpr i64 MINIOS_PROC_EXEC_IO_ERROR = -5;
constexpr i64 MINIOS_PROC_EXEC_ACCESS_ERROR = -13;
constexpr usize MINIOS_PROC_EXEC_STACK_ALIGNMENT = 16;
constexpr usize MINIOS_PROC_EXEC_STACK_MASK = MINIOS_PROC_EXEC_STACK_ALIGNMENT - 1;

// 文本与视图一起生存。指针表存入堆上的参数包，避免在内核栈上暂存 128 个地址。
struct ExecArgs {
    char text[abi::MINIOS_ABI_EXEC_ARGUMENT_BYTES]{};
    const char* values[abi::MINIOS_ABI_EXEC_ARG_LIMIT]{};
    vaddr_t addresses[abi::MINIOS_ABI_EXEC_ARG_LIMIT + 1]{};
    usize count = 0;
    usize used = 0;
    usize argc = 0;
};

bool copy_args(ExecArgs& args, vaddr_t argv, usize count) {
    usize used = 0;
    for (usize i = 0; i < count; ++i) {
        vaddr_t source = 0;
        const auto loaded = copy_from_user(&source, argv + i * sizeof(source), sizeof(source));
        if (!loaded) {
            return false;
        }
        auto* const value = args.text + used;
        const auto copied = copy_str_from_user(value, source, sizeof(args.text) - used);
        if (!copied) {
            return false;
        }
        args.values[i] = value;
        used += strlen(value) + 1;
    }
    args.count = count;
    return true;
}

i64 append_vector(ExecArgs& args, vaddr_t list) {
    if (!list) {
        return 0;
    }
    for (usize index = 0;; ++index) {
        vaddr_t source = 0;
        const auto loaded = copy_from_user(&source, list + index * sizeof(source), sizeof(source));
        if (!loaded) {
            return MINIOS_PROC_EXEC_FAULT_ERROR;
        }
        if (!source) {
            return 0;
        }
        if (args.count == abi::MINIOS_ABI_EXEC_ARG_LIMIT || args.used == sizeof(args.text)) {
            return MINIOS_PROC_EXEC_TOO_BIG_ERROR;
        }
        auto* const value = args.text + args.used;
        const auto copied = copy_str_from_user(value, source, sizeof(args.text) - args.used);
        if (!copied) {
            return MINIOS_PROC_EXEC_FAULT_ERROR;
        }
        args.values[args.count++] = value;
        args.used += strlen(value) + 1;
    }
}

const char* path_basename(const char* path) {
    const auto* base = path;
    for (auto* p = path; *p != '\0'; ++p) {
        if (*p == '/' && p[1] != '\0') {
            base = p + 1;
        }
    }
    return base;
}

bool prepare_stack(const mm::MmStruct& space, ExecArgs& args, vaddr_t& sp) {
    for (usize i = 0; i < args.count; ++i) {
        // 用户态 argv[i] 仍为 C 字符串，复制范围包含终止符。
        const auto bytes = strlen(args.values[i]) + 1;
        sp -= bytes;
        const auto copied = write_stack(space, sp, args.values[i], bytes);
        if (!copied) {
            return false;
        }
        args.addresses[i] = sp;
    }
    // 零初始化的最后一个地址是 argv[argc]。两次对齐保留原有的栈布局。
    const auto table_bytes = (args.count + 1) * sizeof(vaddr_t);
    sp = ((sp & ~MINIOS_PROC_EXEC_STACK_MASK) - table_bytes) & ~MINIOS_PROC_EXEC_STACK_MASK;
    return write_stack(space, sp, args.addresses, table_bytes);
}

struct FileBytes {
    lib::ScopedOwner<fs::File, fs::file_put> source{nullptr};
    u8* data = nullptr;
    usize size = 0;
    ~FileBytes() { delete[] this->data; }
    FileBytes() = default;
    FileBytes(const FileBytes&) = delete;
    FileBytes& operator=(const FileBytes&) = delete;
};

struct ExecFileIdentity {
    u32 uid = 0;
    u32 gid = 0;
    u32 mode = 0;
    bool nosuid = false;
    bool file_caps_allowed = false;
};

i64 read_file_bytes(const char* path, FileBytes& out, fs::detail::FileCapabilities* capabilities = nullptr,
                    ExecFileIdentity* identity = nullptr) {
    fs::FileError error{};
    lib::ScopedOwner<fs::File, fs::close> file(fs::open_checked(path, fs::MINIOS_FS_OPEN_RDONLY_MODE, error));
    if (!file) {
        return static_cast<i64>(error);
    }
    if (!file->inode) {
        return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
    }
    if (!fs::permission_allowed(*file->inode, fs::MINIOS_FS_PERMISSION_EXECUTE_MASK)) {
        return MINIOS_PROC_EXEC_ACCESS_ERROR;
    }
    if (fs::mount_noexec(*file->inode)) {
        return MINIOS_PROC_EXEC_ACCESS_ERROR;
    }
    if (capabilities) {
        (void)fs::read_file_capabilities(*file->inode, *capabilities);
    }
    if (identity) {
        identity->uid = file->inode->uid;
        identity->gid = file->inode->gid;
        identity->mode = file->inode->mode;
        identity->nosuid = fs::mount_nosuid(*file->inode);
        if (capabilities) {
            const auto* const fs_ns = file->inode->sb ? file->inode->sb->user_ns : nullptr;
            const auto* const current_task = sched::current();
            const auto* const process = current_task ? current_task->process : nullptr;
            const auto* const current_ns = process ? current_task->credentials.user_ns : nullptr;
            bool allowed = proc::userns::in_userns(fs_ns, current_ns);
            if (allowed) {
                const auto raw_root =
                    capabilities->revision == fs::detail::MINIOS_FS_FILECAP_REVISION_3 ? capabilities->root_id : 0;
                u32 root_global = 0;
                u32 current_root = 0;
                allowed = proc::userns::to_kernel(
                              fs_ns, raw_root, proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND, root_global) &&
                          proc::userns::to_kernel(current_ns, 0, proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND,
                                                  current_root) &&
                          root_global == current_root;
            }
            identity->file_caps_allowed = allowed;
        }
    }
    const auto size = fs::file_size(*file->inode);
    if (!size || size > MINIOS_PROC_EXEC_IMAGE_BYTES) {
        return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
    }
    auto* const bytes = new u8[size];
    if (!bytes) {
        return MINIOS_PROC_EXEC_MEMORY_ERROR;
    }
    usize used = 0;
    while (used < size) {
        const auto count = fs::read(file.get(), bytes + used, size - used);
        if (count <= 0) {
            break;
        }
        used += static_cast<usize>(count);
    }
    if (used != size) {
        delete[] bytes;
        return MINIOS_PROC_EXEC_IO_ERROR;
    }
    out.data = bytes;
    out.size = size;
    out.source.reset(file.release());
    return 0;
}

bool apply_exec_capabilities(sched::Task& task, const ExecFileIdentity& identity,
                             const fs::detail::FileCapabilities& capabilities, bool no_new_privs) {
    sync::IrqLockGuard guard(task.credential_lock);
    auto& cred = task.credentials;
    const auto old_uid = cred.uid;
    const auto old_euid = cred.euid;
    const auto old_gid = cred.gid;
    const auto old_egid = cred.egid;
    const auto old_fsuid = cred.fsuid;
    const auto old_fsgid = cred.fsgid;
    const auto old_permitted = cred.cap_permitted;
    const bool setuid =
        !no_new_privs && !identity.nosuid && (identity.mode & fs::MINIOS_FS_PERMISSION_SETUID_MASK) != 0;
    constexpr u32 MINIOS_PROC_EXEC_GROUP_EXECUTE_MASK = fs::MINIOS_FS_PERMISSION_EXECUTE_MASK
                                                        << fs::MINIOS_FS_PERMISSION_GROUP_SHIFT;
    const bool setgid =
        !no_new_privs && !identity.nosuid &&
        (identity.mode & (fs::MINIOS_FS_PERMISSION_SETGID_MASK | MINIOS_PROC_EXEC_GROUP_EXECUTE_MASK)) ==
            (fs::MINIOS_FS_PERMISSION_SETGID_MASK | MINIOS_PROC_EXEC_GROUP_EXECUTE_MASK);
    if (setuid) {
        cred.euid = identity.uid;
    }
    if (setgid) {
        cred.egid = identity.gid;
    }
    const bool has_fcap = capabilities.present && !identity.nosuid && identity.file_caps_allowed;
    auto effective = has_fcap && capabilities.effective;
    auto permitted = 0ULL;
    if (has_fcap) {
        const auto file_permitted = capabilities.permitted & cred.cap_bounding;
        const auto inherited = cred.cap_inheritable & capabilities.inheritable;
        permitted = file_permitted | inherited;
    }
    if ((cred.securebits & sched::MINIOS_SCHED_SECUREBITS_NOROOT_MASK) == 0) {
        u32 root_uid = 0;
        const auto has_root =
            proc::userns::to_kernel(cred.user_ns, 0, proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND, root_uid);
        const auto new_effective_root = has_root && cred.euid == root_uid;
        const auto new_real_root = has_root && cred.uid == root_uid;
        const auto setuid_root = has_fcap && (!has_root || old_uid != root_uid) && new_effective_root;
        if (!setuid_root) {
            if (new_effective_root || new_real_root) {
                permitted = cred.cap_bounding | cred.cap_inheritable;
            }
            if (new_effective_root) {
                effective = true;
            }
        }
    }
    // Linux 在 no_new_privs 下保留旧 permitted 的交集，阻止文件 capability 提权。
    if (no_new_privs && (permitted & ~old_permitted) != 0) {
        permitted &= old_permitted;
    }
    const auto id_changed = cred.euid != old_euid || cred.egid != old_egid;
    if (has_fcap || id_changed) {
        cred.cap_ambient = 0;
    }
    permitted |= cred.cap_ambient;
    cred.cap_permitted = permitted & sched::MINIOS_SCHED_CAPABILITY_FULL_MASK;
    cred.cap_effective = (effective ? permitted : cred.cap_ambient) & sched::MINIOS_SCHED_CAPABILITY_FULL_MASK;
    u32 exec_root_uid = 0;
    const auto exec_has_root =
        proc::userns::to_kernel(cred.user_ns, 0, proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND, exec_root_uid);
    const bool gained_or_effective = effective || (cred.cap_permitted & ~cred.cap_ambient) != 0;
    const bool secureexec = id_changed || cred.euid != old_uid || cred.egid != old_gid ||
                            ((!exec_has_root || cred.uid != exec_root_uid) && gained_or_effective);
    const bool credentials_changed =
        cred.euid != old_euid || cred.egid != old_egid || cred.fsuid != old_fsuid || cred.fsgid != old_fsgid;
    const bool caps_gained = (cred.cap_permitted & ~old_permitted) != 0;
    // A native RV64 exec selects PER_LINUX. Privileged transitions also
    // discard layout and implicit execution flags before entering user mode.
    auto clear = sched::MINIOS_SCHED_PERSONALITY_DOMAIN_MASK;
    const auto set_id = setuid || setgid;
    if (set_id || caps_gained) {
        clear |= sched::MINIOS_SCHED_PERSONALITY_CLEAR_ON_SETID_MASK;
    }
    task.personality.fetch_and(~clear);
    const bool real_ids_match = cred.euid == cred.uid && cred.egid == cred.gid;
    cred.suid = cred.euid;
    cred.sgid = cred.egid;
    cred.fsuid = cred.euid;
    cred.fsgid = cred.egid;
    task.process->dumpable.store(!credentials_changed && !caps_gained && real_ids_match);
    cred.securebits &= ~sched::MINIOS_SCHED_SECUREBITS_KEEP_CAPS_MASK;
    return secureexec;
}

// 此对象在提交前独占新地址空间。任一步失败均释放候选页表，保留原进程的执行现场。
class PendingImage {
public:
    ~PendingImage() {
        if (this->unshared_handlers_) {
            sched::put_signal_handlers(this->unshared_handlers_);
            this->unshared_handlers_ = nullptr;
        }
        if (this->unshared_files_) {
            fs::fd_table_put(this->unshared_files_);
            this->unshared_files_ = nullptr;
        }
    }
    i64 prepare(const char* path, ExecArgs& args, bool linux_abi, fs::FdTable* files = nullptr,
                sched::SignalHandlers* handlers = nullptr) {
        if (!this->space_) {
            return MINIOS_PROC_EXEC_MEMORY_ERROR;
        }
        FileBytes main_file;
        const auto read = read_file_bytes(path, main_file, linux_abi ? &this->capabilities_ : nullptr,
                                          linux_abi ? &this->identity_ : nullptr);
        if (read) {
            return read;
        }
        if (!linux_abi) {
            this->image_ = elf::load(this->space_.get(), main_file.data, main_file.size);
            if (!this->image_.ok) {
                return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
            }
        } else {
            if (main_file.size < sizeof(elf::detail::Elf64Ehdr)) {
                return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
            }
            elf::detail::Elf64Ehdr header{};
            memcpy(&header, main_file.data, sizeof(header));
            if (!elf::detail::valid_header(header, main_file.size)) {
                return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
            }
            lib::ScopedOwner<char> interpreter(new char[abi::MINIOS_ABI_FILE_PATH_BYTES]);
            if (!interpreter) {
                return MINIOS_PROC_EXEC_MEMORY_ERROR;
            }
            memset(interpreter.get(), 0, abi::MINIOS_ABI_FILE_PATH_BYTES);
            bool dynamic = false;
            for (u16 i = 0; i < header.e_phnum; ++i) {
                elf::detail::Elf64Phdr segment{};
                memcpy(&segment, main_file.data + header.e_phoff + i * sizeof(segment), sizeof(segment));
                if (segment.p_type != elf::detail::MINIOS_PROC_ELF_INTERP_TYPE) {
                    continue;
                }
                if (!segment.p_filesz || segment.p_filesz >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
                    return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
                }
                if (segment.p_offset > main_file.size || segment.p_filesz > main_file.size - segment.p_offset) {
                    return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
                }
                memcpy(interpreter.get(), main_file.data + segment.p_offset, static_cast<usize>(segment.p_filesz));
                interpreter.get()[segment.p_filesz] = '\0';
                if (!interpreter.get()[0] || interpreter.get()[0] != '/') {
                    return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
                }
                dynamic = true;
                break;
            }
            const auto main_bias =
                header.e_type == elf::detail::MINIOS_PROC_ELF_SHARED_TYPE ? elf::MINIOS_PROC_ELF_PIE_LOAD_BASE : 0;
            if (dynamic) {
                FileBytes loader_file;
                const auto loader_read = read_file_bytes(interpreter.get(), loader_file);
                if (loader_read) {
                    return loader_read;
                }
                if (loader_file.size < sizeof(elf::detail::Elf64Ehdr)) {
                    return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
                }
                elf::detail::Elf64Ehdr loader_header{};
                memcpy(&loader_header, loader_file.data, sizeof(loader_header));
                if (!elf::detail::valid_header(loader_header, loader_file.size)) {
                    return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
                }
                const auto loader_bias = loader_header.e_type == elf::detail::MINIOS_PROC_ELF_SHARED_TYPE
                                             ? elf::MINIOS_PROC_ELF_INTERP_LOAD_BASE
                                             : 0;
                const auto loader_image =
                    elf::load_binary(this->space_.get(), loader_file.data, loader_file.size, loader_bias, true);
                if (!loader_image.ok) {
                    return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
                }
                const auto main_image = elf::load_binary(this->space_.get(), main_file.data, main_file.size, main_bias,
                                                         false, main_file.source.get());
                if (!main_image.ok) {
                    return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
                }
                this->image_ = main_image;
                this->image_.entry_pc = loader_image.entry_pc;
                this->image_.aux_entry = main_image.aux_entry;
                this->image_.interp_base = loader_bias;
            } else {
                this->image_ = elf::load_binary(this->space_.get(), main_file.data, main_file.size, main_bias, true,
                                                main_file.source.get());
                if (!this->image_.ok) {
                    return MINIOS_PROC_EXEC_INVALID_IMAGE_ERROR;
                }
            }
        }
        this->space_->linux_abi = linux_abi;
        if (linux_abi) {
            this->image_.user_sp =
                elf::linux_stack(*this->space_, this->image_, path, args.values, args.argc, args.count);
            if (!this->image_.user_sp) {
                return MINIOS_PROC_EXEC_TOO_BIG_ERROR;
            }
        } else {
            const auto prepared = prepare_stack(*this->space_, args, this->image_.user_sp);
            if (!prepared) {
                return MINIOS_PROC_EXEC_TOO_BIG_ERROR;
            }
        }
        const auto charged = mm::bind_memory_group(this->space_.get(), sched::current()->allocation_group);
        if (!charged) {
            return MINIOS_PROC_EXEC_MEMORY_ERROR;
        }
        if (files && files->shared()) {
            this->unshared_files_ = files->clone();
            if (!this->unshared_files_) {
                return MINIOS_PROC_EXEC_MEMORY_ERROR;
            }
        }
        if (handlers && handlers->refs.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) > 1) {
            this->unshared_handlers_ = sched::clone_signal_handlers(handlers);
            if (!this->unshared_handlers_) {
                return MINIOS_PROC_EXEC_MEMORY_ERROR;
            }
        }
        return 0;
    }

    // 从这里开始没有可失败的操作。切换页表后才能释放旧地址空间。
    void commit(sched::Task& task, arch::trap::TrapFrame& frame, const char* path, usize count) {
        auto* const previous = task.mm;
        if (previous) {
            sync::IrqLockGuard policy(previous->lock);
            this->space_->mdwe_flags = previous->inherited_mdwe_locked();
            this->space_->thp_disable_flags = previous->thp_disable_flags;
        }
        {
            // Procfs pins the published address space under the same lock.
            sync::IrqLockGuard guard(task.state_lock);
            const auto peak = previous ? previous->peak_rss_pages.load() : 0;
            if (peak > task.previous_peak_rss_pages) {
                task.previous_peak_rss_pages = peak;
            }
            this->space_->cpu_mask.add(arch::current_cpu().cpu_index);
            task.mm = this->space_.release();
            arch::write_satp(mm::sv39::make_satp(task.mm->page_table));
            arch::sfence_vma();
            // 任务名为定长 C 字符串，最后一字节保留为零。
            memset(task.name, 0, sizeof(task.name));
            const auto name_bytes = task.mm->linux_abi ? sched::MINIOS_SCHED_TASK_COMM_BYTES : sizeof(task.name);
            strncpy(task.name, path_basename(path), name_bytes - 1);
            memset(frame.regs, 0, sizeof(frame.regs));
            // A stop in the new image must not expose the old exec arguments.
            frame.original_a0 = 0;
            frame.scause = 0;
            frame.regs[arch::MINIOS_ARCH_ECALL_STACK_REGISTER] = this->image_.user_sp;
            frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT] = count;
            frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT] = this->image_.user_sp;
            frame.sepc = this->image_.entry_pc;
            frame.sstatus = arch::MINIOS_ARCH_SSTATUS_SPIE_MASK;
            if (task.mm->linux_abi) {
                memset(frame.fp, 0, sizeof(frame.fp));
                frame.fcsr = 0;
                frame.sstatus |= arch::MINIOS_ARCH_SSTATUS_FS_INITIAL;
                frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT] = 0;
                task.clear_child_tid = 0;
            }
        }
        if (this->unshared_files_) {
            auto* const replacement = this->unshared_files_;
            this->unshared_files_ = nullptr;
            fs::fd_table_put(task.exchange_fd_table(replacement));
        }
        if (this->unshared_handlers_) {
            auto* const replacement = this->unshared_handlers_;
            this->unshared_handlers_ = nullptr;
            sched::install_process_contexts(nullptr, replacement);
        }
        if (task.mm->linux_abi) {
            if (task.process) {
                const auto secureexec =
                    apply_exec_capabilities(task, this->identity_, this->capabilities_, task.no_new_privs);
                if (secureexec) {
                    task.pdeath_signal.store(0);
                }
                sync::IrqLockGuard metadata(task.state_lock);
                memset(task.process->exe_path, 0, sizeof(task.process->exe_path));
                strncpy(task.process->exe_path, path, sizeof(task.process->exe_path) - 1);
            }
            linux_abi::release_pipe_page();
            task.fd_table->close_on_exec(
                [](void* context, fs::File* file) {
                    auto* const process = static_cast<sched::Process*>(context);
                    linux_abi::detail::release_file_locks(process, file->inode);
                },
                task.process);
        }
        if (previous) {
            mm::mm_leave_process(*previous);
            mm::mm_put(previous);
        }
    }

private:
    lib::ScopedOwner<mm::MmStruct, mm::mm_put> space_{mm::mm_create()};
    fs::FdTable* unshared_files_ = nullptr;
    sched::SignalHandlers* unshared_handlers_ = nullptr;
    elf::LoadResult image_{};
    fs::detail::FileCapabilities capabilities_{};
    ExecFileIdentity identity_{};
};

}  // namespace

i64 exec_linux(sched::Task& task, arch::trap::TrapFrame& frame, vaddr_t name, vaddr_t argv, vaddr_t envp) {
    const auto old_tid = static_cast<u64>(task.visible_pid());
    UserPath path;
    lib::ScopedOwner<ExecArgs> args(new ExecArgs());
    if (!path.data() || !args) {
        return MINIOS_PROC_EXEC_MEMORY_ERROR;
    }
    const auto loaded = path.load(name);
    if (!loaded) {
        return MINIOS_PROC_EXEC_FAULT_ERROR;
    }
    const auto arguments = append_vector(*args, argv);
    if (arguments) {
        return arguments;
    }
    if (!args->count) {
        args->values[args->count++] = "";
    }
    args->argc = args->count;
    const auto environment = append_vector(*args, envp);
    if (environment) {
        return environment;
    }
    PendingImage next;
    auto* const handlers = task.process ? task.process->handlers : nullptr;
    const auto error = next.prepare(path.data(), *args, true, task.fd_table, handlers);
    if (error) {
        return error;
    }
    const auto elected = sched::begin_exec();
    if (!elected) {
        return MINIOS_PROC_EXEC_BUSY_ERROR;
    }
    next.commit(task, frame, path.data(), 0);
    sched::finish_exec();
    sched::complete_vfork(task);
    sched::ptrace_exec_event(task, frame, old_tid);
    return 0;
}

bool replace_image(sched::Task& task, arch::trap::TrapFrame& frame, vaddr_t name, vaddr_t argv, usize count) {
    if (count > abi::MINIOS_ABI_EXEC_ARG_LIMIT) {
        return false;
    }
    UserPath path;
    if (!path.load(name)) {
        return false;
    }
    lib::ScopedOwner<ExecArgs> args(new ExecArgs());
    if (!args) {
        return false;
    }
    const auto copied = copy_args(*args, argv, count);
    if (!copied) {
        return false;
    }
    PendingImage next;
    const auto error = next.prepare(path.data(), *args, false, task.fd_table);
    if (error) {
        return false;
    }
    next.commit(task, frame, path.data(), count);
    return true;
}
}  // namespace proc::syscall::detail
