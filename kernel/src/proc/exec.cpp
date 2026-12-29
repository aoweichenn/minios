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
struct ExecArgs {
    char text[abi::MINIOS_ABI_EXEC_ARGUMENT_BYTES];
    const char* values[abi::MINIOS_ABI_EXEC_ARG_LIMIT];
};

bool copy_args(ExecArgs& args, vaddr_t argv, usize count) {
    usize used = 0;
    for (usize i = 0; i < count; ++i) {
        u64 source = 0;
        if (!copy_from_user(&source, argv + i * sizeof(u64), sizeof(source))) {
            return false;
        }
        if (!copy_str_from_user(args.text + used, source, sizeof(args.text) - used)) {
            return false;
        }
        args.values[i] = args.text + used;
        used += strlen(args.values[i]) + 1;
    }
    return true;
}

const char* path_basename(const char* path) {
    const char* base = path;
    for (const char* p = path; *p != '\0'; ++p) {
        if (*p == '/' && p[1] != '\0') {
            base = p + 1;
        }
    }
    return base;
}

// Perform in-place Linux-style execve: replace current task's MmStruct with
// ELF64 from VFS
bool do_execve(sched::Task* cur, arch::trap::TrapFrame* tf, const char* kpath, const ExecArgs& args, usize kargc) {
    fs::File* ef = fs::open(kpath, fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!ef) {
        return false;
    }
    usize elf_sz = static_cast<usize>(ef->inode ? ef->inode->size : 0);
    if (elf_sz == 0 || elf_sz > 512ULL * 1024ULL) {
        fs::close(ef);
        return false;
    }

    auto* elf_buf = new u8[elf_sz];
    usize got = 0;
    while (got < elf_sz) {
        isize n = fs::read(ef, elf_buf + got, elf_sz - got);
        if (n <= 0) {
            break;
        }
        got += static_cast<usize>(n);
    }
    fs::close(ef);

    if (got != elf_sz) {
        delete[] elf_buf;
        return false;
    }

    mm::MmStruct* new_mm = mm::mm_create();
    if (!new_mm) {
        delete[] elf_buf;
        return false;
    }

    elf::LoadResult loaded = elf::load(new_mm, elf_buf, elf_sz);
    delete[] elf_buf;
    if (!loaded.ok) {
        mm::mm_destroy(new_mm);
        return false;
    }

    // Atomically swap address space and activate new user Sv39 page table
    mm::MmStruct* old_mm = cur->mm;
    cur->mm = new_mm;
    new_mm->cpu_mask.add(arch::current_cpu().cpu_index);
    arch::write_satp(mm::sv39::make_satp(new_mm->page_table));
    arch::sfence_vma();
    if (old_mm) {
        mm::mm_destroy(old_mm);
    }

    // Update task name to basename of executable (visible in `ps`!)
    const char* bname = path_basename(kpath);
    memset(cur->name, 0, sizeof(cur->name));
    strncpy(cur->name, bname, sizeof(cur->name) - 1);

    // Push argv strings + argv[] pointer array onto top of new user stack (16B
    // aligned)
    vaddr_t sp = loaded.user_sp;
    // 参数文本、指针、结尾和 16 字节对齐必须全部落在预映射的两页中。
    static_assert(abi::MINIOS_ABI_EXEC_ARGUMENT_BYTES + (abi::MINIOS_ABI_EXEC_ARG_LIMIT + 1) * sizeof(u64) + 48 <=
                  2 * mm::MINIOS_MM_PAGE_SIZE_BYTES);
    u64 arg_vas[abi::MINIOS_ABI_EXEC_ARG_LIMIT]{};
    for (usize i = 0; i < kargc; ++i) {
        usize slen = strlen(args.values[i]) + 1;
        sp -= slen;
        if (!copy_to_user(sp, args.values[i], slen)) {
            return false;
        }
        arg_vas[i] = sp;
    }
    sp &= ~0xFULL;  // 16-byte align
    usize ptr_bytes = (kargc + 1) * sizeof(u64);
    sp -= ptr_bytes;
    sp &= ~0xFULL;
    vaddr_t argv_va = sp;
    for (usize i = 0; i < kargc; ++i) {
        copy_to_user(argv_va + i * sizeof(u64), &arg_vas[i], sizeof(u64));
    }
    u64 null_ptr = 0;
    copy_to_user(argv_va + kargc * sizeof(u64), &null_ptr, sizeof(u64));

    // Reset TrapFrame to drop directly into new ELF64 _start(argc, argv) on
    // sret!
    memset(tf->regs, 0, sizeof(tf->regs));
    tf->regs[2] = sp;        // sp
    tf->regs[10] = kargc;    // a0 = argc
    tf->regs[11] = argv_va;  // a1 = argv
    tf->sepc = loaded.entry_pc;
    tf->sstatus = arch::MINIOS_ARCH_SSTATUS_SPIE_MASK;  // SPP=0 (U-Mode), SPIE=1 (IRQs enabled on sret)
    return true;
}

}  // namespace

bool replace_image(sched::Task& task, arch::trap::TrapFrame& frame, vaddr_t name, vaddr_t argv, usize count) {
    UserPath path;
    if (!path.load(name)) {
        return false;
    }
    if (count > abi::MINIOS_ABI_EXEC_ARG_LIMIT) {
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
    const auto loaded = do_execve(&task, &frame, path.data(), *args, count);
    delete args;
    return loaded;
}
}  // namespace proc::syscall::detail
