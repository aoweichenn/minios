#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/ecall.hpp>
#include <arch/percpu.hpp>
#include <fs/vfs.hpp>
#include <lib/string.hpp>
#include <mm/sv39.hpp>
#include <proc/detail/calls.hpp>
#include <proc/detail/user_path.hpp>
#include <proc/elf.hpp>
#include <sched/sched.hpp>

namespace proc::syscall::detail {
namespace {
constexpr usize MINIOS_PROC_EXEC_IMAGE_BYTES = 512 * 1024;
constexpr usize MINIOS_PROC_EXEC_STACK_ALIGNMENT = 16;
constexpr usize MINIOS_PROC_EXEC_STACK_MASK = MINIOS_PROC_EXEC_STACK_ALIGNMENT - 1;

// 文本与视图一起生存。指针表存入堆上的参数包，避免在内核栈上暂存 128 个地址。
struct ExecArgs {
    char text[abi::MINIOS_ABI_EXEC_ARGUMENT_BYTES]{};
    const char* values[abi::MINIOS_ABI_EXEC_ARG_LIMIT]{};
    vaddr_t addresses[abi::MINIOS_ABI_EXEC_ARG_LIMIT + 1]{};
    usize count = 0;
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

const char* path_basename(const char* path) {
    const auto* base = path;
    for (auto* p = path; *p != '\0'; ++p) {
        if (*p == '/' && p[1] != '\0') {
            base = p + 1;
        }
    }
    return base;
}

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

bool prepare_stack(const mm::MmStruct& space, ExecArgs& args, vaddr_t& sp) {
    for (usize i = 0; i < args.count; ++i) {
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

elf::LoadResult read_image(mm::MmStruct& space, fs::File& file) {
    if (!file.inode) {
        return {};
    }
    const auto size = file.inode->size;
    if (size == 0 || size > MINIOS_PROC_EXEC_IMAGE_BYTES) {
        return {};
    }
    auto* const bytes = new u8[size];
    if (!bytes) {
        return {};
    }
    usize used = 0;
    while (used < size) {
        const auto count = fs::read(&file, bytes + used, size - used);
        if (count <= 0) {
            break;
        }
        used += static_cast<usize>(count);
    }
    elf::LoadResult image{};
    if (used == size) {
        image = elf::load(&space, bytes, size);
    }
    delete[] bytes;
    return image;
}

// 此对象在提交前独占新地址空间。任一步失败均释放候选页表，保留原进程的执行现场。
class PendingImage {
public:
    PendingImage() = default;
    PendingImage(const PendingImage&) = delete;
    PendingImage& operator=(const PendingImage&) = delete;
    ~PendingImage() {
        if (this->space_) {
            mm::mm_destroy(this->space_);
        }
    }

    bool prepare(const char* path, ExecArgs& args) {
        if (!this->space_) {
            return false;
        }
        auto* const file = fs::open(path, fs::MINIOS_FS_OPEN_RDONLY_MODE);
        if (!file) {
            return false;
        }
        this->image_ = read_image(*this->space_, *file);
        fs::close(file);
        if (!this->image_.ok) {
            return false;
        }
        return prepare_stack(*this->space_, args, this->image_.user_sp);
    }

    // 从这里开始没有可失败的操作。切换页表后才能释放旧地址空间。
    void commit(sched::Task& task, arch::trap::TrapFrame& frame, const char* path, usize count) {
        auto* const previous = task.mm;
        {
            arch::IrqGuard guard;
            this->space_->cpu_mask.add(arch::current_cpu().cpu_index);
            task.mm = this->space_;
            this->space_ = nullptr;
            arch::write_satp(mm::sv39::make_satp(task.mm->page_table));
            arch::sfence_vma();
            // 任务名为定长 C 字符串，最后一字节保留为零。
            memset(task.name, 0, sizeof(task.name));
            strncpy(task.name, path_basename(path), sizeof(task.name) - 1);
            memset(frame.regs, 0, sizeof(frame.regs));
            frame.regs[arch::MINIOS_ARCH_ECALL_STACK_REGISTER] = this->image_.user_sp;
            frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT] = count;
            frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT] = this->image_.user_sp;
            frame.sepc = this->image_.entry_pc;
            frame.sstatus = arch::MINIOS_ARCH_SSTATUS_SPIE_MASK;
        }
        if (previous) {
            mm::mm_destroy(previous);
        }
    }

private:
    mm::MmStruct* space_ = mm::mm_create();
    elf::LoadResult image_{};
};
}  // namespace

bool replace_image(sched::Task& task, arch::trap::TrapFrame& frame, vaddr_t name, vaddr_t argv, usize count) {
    if (count > abi::MINIOS_ABI_EXEC_ARG_LIMIT) {
        return false;
    }
    UserPath path;
    if (!path.load(name)) {
        return false;
    }
    auto* const args = new ExecArgs();
    if (!args) {
        return false;
    }
    const auto copied = copy_args(*args, argv, count);
    if (!copied) {
        delete args;
        return false;
    }
    PendingImage next;
    const auto prepared = next.prepare(path.data(), *args);
    delete args;
    if (!prepared) {
        return false;
    }
    next.commit(task, frame, path.data(), count);
    return true;
}
}  // namespace proc::syscall::detail
