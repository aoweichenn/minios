#include <abi/limits.hpp>
#include <arch/timer.hpp>
#include <fs/vfs.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/mm.hpp>
#include <proc/detail/elf_image.hpp>
#include <proc/elf.hpp>
#include <proc/usermode_helper.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace proc::usermode_helper {
namespace {

constexpr usize MINIOS_PROC_USERMODE_HELPER_IMAGE_BYTES = 2ULL * 1024ULL * 1024ULL;
constexpr usize MINIOS_PROC_USERMODE_HELPER_PATH_BYTES = abi::MINIOS_ABI_FILE_PATH_BYTES;

struct HelperPath {
    char* data = nullptr;

    explicit HelperPath(usize bytes) : data(new char[bytes]{}) {}
    ~HelperPath() { delete[] this->data; }
    HelperPath(const HelperPath&) = delete;
    HelperPath& operator=(const HelperPath&) = delete;
    explicit operator bool() const { return this->data != nullptr; }
};

struct HelperImage {
    u8* data = nullptr;
    usize size = 0;

    ~HelperImage() { delete[] this->data; }
    HelperImage(const HelperImage&) = delete;
    HelperImage& operator=(const HelperImage&) = delete;
    HelperImage() = default;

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
        if (!bytes || bytes > MINIOS_PROC_USERMODE_HELPER_IMAGE_BYTES) {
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

__attribute__((noinline)) bool load_helper(mm::MmStruct& space, const HelperImage& main,
                                           proc::elf::LoadResult& loaded) {
    using namespace proc::elf::detail;
    if (!main.data || main.size < sizeof(Elf64Ehdr)) {
        return false;
    }
    Elf64Ehdr header{};
    memcpy(&header, main.data, sizeof(header));
    if (!valid_header(header, main.size)) {
        return false;
    }
    HelperPath interpreter_path(MINIOS_PROC_USERMODE_HELPER_PATH_BYTES);
    if (!interpreter_path) {
        return false;
    }
    bool dynamic = false;
    for (u16 i = 0; i < header.e_phnum; ++i) {
        Elf64Phdr segment{};
        memcpy(&segment, main.data + header.e_phoff + i * sizeof(segment), sizeof(segment));
        if (segment.p_type != MINIOS_PROC_ELF_INTERP_TYPE) {
            continue;
        }
        if (!segment.p_filesz || segment.p_filesz >= MINIOS_PROC_USERMODE_HELPER_PATH_BYTES) {
            return false;
        }
        if (segment.p_offset > main.size || segment.p_filesz > main.size - segment.p_offset) {
            return false;
        }
        memcpy(interpreter_path.data, main.data + segment.p_offset, static_cast<usize>(segment.p_filesz));
        interpreter_path.data[segment.p_filesz] = '\0';
        if (interpreter_path.data[0] != '/') {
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
    HelperImage loader;
    if (!loader.read(interpreter_path.data) || loader.size < sizeof(Elf64Ehdr)) {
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

}  // namespace

bool spawn(const char* const* argv, usize argc, fs::File* stdin_file, u32 session_keyring_serial, u32& helper_pid) {
    if (!argv || argc == 0) {
        return false;
    }
    if (argc > MINIOS_PROC_USERMODE_HELPER_ARG_LIMIT) {
        return false;
    }
    for (usize i = 0; i < argc; ++i) {
        if (!argv[i] || !argv[i][0]) {
            return false;
        }
    }
    if (argv[0][0] != '/') {
        return false;
    }
    HelperImage image;
    if (!image.read(argv[0])) {
        return false;
    }
    lib::ScopedOwner<mm::MmStruct, mm::mm_destroy> space(mm::mm_create());
    if (!space) {
        return false;
    }
    proc::elf::LoadResult loaded{};
    if (!load_helper(*space, image, loaded)) {
        return false;
    }
    space->linux_abi = true;
    u64 auxv[abi::MINIOS_ABI_EXEC_AUXV_WORDS]{};
    const auto sp =
        proc::elf::linux_stack(*space, loaded, argv[0], argv, argc, argc, auxv, abi::MINIOS_ABI_EXEC_AUXV_WORDS);
    if (!sp) {
        return false;
    }
    auto* const task = sched::spawn_user_task("usermode-helper", space.get(), loaded.entry_pc, sp, argv, argc, auxv,
                                              abi::MINIOS_ABI_EXEC_AUXV_WORDS, stdin_file, session_keyring_serial);
    if (!task) {
        return false;
    }
    (void)space.release();
    helper_pid = task->pid;
    return true;
}

WaitState poll(u32 helper_pid, i32& status) {
    status = 0;
    const auto waited = sched::wait_spawned_task(helper_pid, true, status);
    return waited != 0 ? WaitState::MINIOS_PROC_USERMODE_HELPER_EXITED : WaitState::MINIOS_PROC_USERMODE_HELPER_RUNNING;
}

void terminate(u32 helper_pid) {
    i32 status = 0;
    (void)sched::send_signal(static_cast<i32>(helper_pid), MINIOS_PROC_USERMODE_HELPER_SIGNAL_KILL);
    (void)sched::wait_spawned_task(helper_pid, false, status);
}

void finish(u32 helper_pid) {
    const auto deadline = arch::timer::ticks() + MINIOS_PROC_USERMODE_HELPER_TIMEOUT_TICKS;
    for (;;) {
        i32 status = 0;
        if (poll(helper_pid, status) == WaitState::MINIOS_PROC_USERMODE_HELPER_EXITED) {
            return;
        }
        if (arch::timer::ticks() >= deadline) {
            break;
        }
        sched::yield();
    }
    terminate(helper_pid);
}

}  // namespace proc::usermode_helper
