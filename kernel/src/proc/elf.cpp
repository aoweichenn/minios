#include <arch/address.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <proc/detail/elf_image.hpp>
#include <proc/elf.hpp>

namespace proc::elf {

namespace {

using namespace detail;

Elf64Phdr read_segment(const u8* data, const Elf64Ehdr& header, u16 index) {
    const auto offset = header.e_phoff + static_cast<u64>(index) * header.e_phentsize;
    Elf64Phdr result{};
    memcpy(&result, data + offset, sizeof(result));
    return result;
}

// 第一遍验证文件与用户地址边界，第二遍才建 VMA。无需为段表分配内核内存。
bool valid_load_plan(const u8* data, usize size, const Elf64Ehdr& header, vaddr_t load_bias) {
    constexpr vaddr_t MINIOS_PROC_ELF_IMAGE_END =
        mm::MINIOS_MM_USER_STACK_TOP - mm::MINIOS_MM_USER_STACK_BYTES - mm::MINIOS_MM_PAGE_SIZE_BYTES;
    bool entry_found = false;
    if (header.e_type == MINIOS_PROC_ELF_EXECUTABLE_TYPE) {
        if (load_bias) {
            return false;
        }
    } else if (header.e_type == MINIOS_PROC_ELF_SHARED_TYPE) {
        if (!load_bias) {
            return false;
        }
    } else {
        return false;
    }
    if (header.e_entry > ~0ULL - load_bias) {
        return false;
    }
    const auto entry = load_bias + header.e_entry;
    for (u16 i = 0; i < header.e_phnum; ++i) {
        const auto segment = read_segment(data, header, i);
        if (segment.p_type != MINIOS_PROC_ELF_LOAD_TYPE) {
            continue;
        }
        if (!valid_segment(segment, size)) {
            return false;
        }
        if (!segment.p_memsz) {
            continue;
        }
        if (segment.p_vaddr > ~0ULL - load_bias) {
            return false;
        }
        const auto start = segment.p_vaddr + load_bias;
        if (start < mm::MINIOS_MM_USER_SPACE_START) {
            return false;
        }
        if (start >= MINIOS_PROC_ELF_IMAGE_END || segment.p_memsz > MINIOS_PROC_ELF_IMAGE_END - start) {
            return false;
        }
        const auto end = start + segment.p_memsz;
        if (!(segment.p_flags & MINIOS_PROC_ELF_EXEC_MASK)) {
            continue;
        }
        if (entry >= start && entry < end) {
            entry_found = true;
        }
    }
    return entry_found;
}
inline u64 align_down_page(u64 v) {
    return v & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
}
inline u64 align_up_page(u64 v) {
    return (v + mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL) & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
}

// 成功后由页表拥有物理页。安装失败时只有本函数负责归还。
paddr_t install_zero_page(mm::MmStruct* mm, vaddr_t va, u64 flags) {
    const auto pa = mm::buddy::alloc_page(true);
    if (!pa) {
        return 0;
    }
    const auto installed = mm::map_fresh_page_locked(*mm, va, pa, flags);
    if (!installed) {
        mm::buddy::free_page(pa);
        return 0;
    }
    // Only newly installed pages count. Overlapping segment bytes can
    // reuse an existing page without publishing a second reverse mapping.
    mm->add_resident_pages(1);
    return pa;
}
bool map_segment_page(mm::MmStruct* mm, const u8* elf_data, const Elf64Phdr& segment, vaddr_t va, u64 pte_flags,
                      vaddr_t load_bias) {
    sync::IrqLockGuard guard(mm->lock);
    paddr_t pa = 0;
    u64* existing = mm::sv39::lookup_pte(mm->page_table, va);
    if (existing && (*existing & mm::sv39::MINIOS_MM_PTE_VALID_MASK)) {
        pa = mm::sv39::pte_to_pa(*existing);
        *existing |= pte_flags;
    } else {
        pa = install_zero_page(mm, va, pte_flags);
        if (!pa) {
            return false;
        }
    }

    // Copy overlapping portion of [p_vaddr, p_vaddr + p_filesz) into
    // this page
    vaddr_t file_start = load_bias + segment.p_vaddr;
    vaddr_t file_end = file_start + segment.p_filesz;
    vaddr_t copy_lo = va > file_start ? va : file_start;
    vaddr_t copy_hi = (va + mm::MINIOS_MM_PAGE_SIZE_BYTES) < file_end ? (va + mm::MINIOS_MM_PAGE_SIZE_BYTES) : file_end;
    if (copy_lo < copy_hi) {
        usize page_off = static_cast<usize>(copy_lo - va);
        usize file_off = static_cast<usize>(segment.p_offset + (copy_lo - file_start));
        usize nbytes = static_cast<usize>(copy_hi - copy_lo);
        memcpy(arch::direct_ptr<u8>(pa) + page_off, elf_data + file_off, nbytes);
    }
    return true;
}

bool map_initial_stack(mm::MmStruct* mm) {
    vaddr_t stack_bottom = mm::MINIOS_MM_USER_STACK_TOP - mm::MINIOS_MM_USER_STACK_BYTES;
    if (!mm::mm_add_vma(mm, stack_bottom, mm::MINIOS_MM_USER_STACK_TOP,
                        mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK | mm::MINIOS_MM_VMA_ANON_MASK |
                            mm::MINIOS_MM_VMA_STACK_MASK)) {
        return false;
    }
    for (usize i = 1; i <= MINIOS_PROC_ELF_STACK_INITIAL_PAGES; ++i) {
        vaddr_t va = mm::MINIOS_MM_USER_STACK_TOP - i * mm::MINIOS_MM_PAGE_SIZE_BYTES;
        constexpr u64 MINIOS_PROC_ELF_STACK_PTE_FLAGS =
            mm::sv39::MINIOS_MM_PTE_USER_MASK | mm::sv39::MINIOS_MM_PTE_READ_MASK | mm::sv39::MINIOS_MM_PTE_WRITE_MASK;
        sync::IrqLockGuard guard(mm->lock);
        const auto installed = install_zero_page(mm, va, MINIOS_PROC_ELF_STACK_PTE_FLAGS);
        if (!installed) {
            return false;
        }
    }

    return true;
}

}  // namespace

bool install_sigreturn(mm::MmStruct& space) {
    constexpr u32 MINIOS_PROC_ELF_RETURN_FLAGS =
        mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_EXEC_MASK | mm::MINIOS_MM_VMA_ANON_MASK;
    const auto added =
        mm::mm_add_vma(&space, MINIOS_PROC_ELF_SIGRETURN_PAGE,
                       MINIOS_PROC_ELF_SIGRETURN_PAGE + mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_PROC_ELF_RETURN_FLAGS);
    if (!added) {
        return false;
    }
    sync::IrqLockGuard guard(space.lock);
    constexpr u64 MINIOS_PROC_ELF_RETURN_PTE_FLAGS =
        mm::sv39::MINIOS_MM_PTE_USER_MASK | mm::sv39::MINIOS_MM_PTE_READ_MASK | mm::sv39::MINIOS_MM_PTE_EXEC_MASK;
    const auto page = install_zero_page(&space, MINIOS_PROC_ELF_SIGRETURN_PAGE, MINIOS_PROC_ELF_RETURN_PTE_FLAGS);
    if (!page) {
        return false;
    }
    // RV64 li a7, 139 (rt_sigreturn) 和 ecall。
    constexpr u32 MINIOS_PROC_ELF_RETURN_INSTRUCTIONS[] = {0x08b00893, 0x00000073};
    memcpy(arch::direct_ptr<u8>(page), MINIOS_PROC_ELF_RETURN_INSTRUCTIONS,
           sizeof(MINIOS_PROC_ELF_RETURN_INSTRUCTIONS));
    asm volatile("fence.i" ::: "memory");
    return true;
}

LoadResult load_binary(mm::MmStruct* mm, const u8* elf_data, usize elf_size, vaddr_t load_bias, bool map_stack,
                       fs::File* source) {
    LoadResult res{};
    if (!mm || !elf_data) {
        return res;
    }
    if (elf_size < sizeof(Elf64Ehdr)) {
        return res;
    }

    Elf64Ehdr header{};
    memcpy(&header, elf_data, sizeof(header));
    if (!valid_header(header, elf_size)) {
        lib::kprintf("[elf] Invalid ELF64 RISC-V header\n");
        return res;
    }

    res.phent = header.e_phentsize;
    res.phnum = header.e_phnum;
    if (!valid_load_plan(elf_data, elf_size, header, load_bias)) {
        return res;
    }
    vaddr_t max_end = mm::MINIOS_MM_USER_SPACE_START;
    mm::ImageLayout layout{};
    layout.start_code = UINT64_MAX;

    for (u16 i = 0; i < header.e_phnum; ++i) {
        const auto segment = read_segment(elf_data, header, i);
        if (segment.p_type != MINIOS_PROC_ELF_LOAD_TYPE || segment.p_memsz == 0) {
            continue;
        }

        const auto ph_end = header.e_phoff + res.phnum * sizeof(Elf64Phdr);
        if (header.e_phoff >= segment.p_offset && ph_end <= segment.p_offset + segment.p_filesz) {
            res.phdr = load_bias + segment.p_vaddr + (header.e_phoff - segment.p_offset);
        }
        vaddr_t seg_start = align_down_page(load_bias + segment.p_vaddr);
        vaddr_t seg_end = align_up_page(load_bias + segment.p_vaddr + segment.p_memsz);
        u32 vm_flags = source ? mm::MINIOS_MM_VMA_IMAGE_MASK : 0;
        u64 pte_flags = mm::sv39::MINIOS_MM_PTE_USER_MASK;
        if (segment.p_flags & MINIOS_PROC_ELF_READ_MASK) {
            vm_flags |= mm::MINIOS_MM_VMA_READ_MASK;
            pte_flags |= mm::sv39::MINIOS_MM_PTE_READ_MASK;
        }
        if (segment.p_flags & MINIOS_PROC_ELF_WRITE_MASK) {
            vm_flags |= mm::MINIOS_MM_VMA_WRITE_MASK;
            pte_flags |= mm::sv39::MINIOS_MM_PTE_WRITE_MASK;
        }
        if (segment.p_flags & MINIOS_PROC_ELF_EXEC_MASK) {
            vm_flags |= mm::MINIOS_MM_VMA_EXEC_MASK;
            pte_flags |= mm::sv39::MINIOS_MM_PTE_EXEC_MASK;
        }

        const auto begin = load_bias + segment.p_vaddr;
        const auto file_end = begin + segment.p_filesz;
        if (segment.p_flags & MINIOS_PROC_ELF_EXEC_MASK) {
            layout.start_code = begin < layout.start_code ? begin : layout.start_code;
            layout.end_code = file_end > layout.end_code ? file_end : layout.end_code;
        }
        layout.start_data = begin > layout.start_data ? begin : layout.start_data;
        layout.end_data = file_end > layout.end_data ? file_end : layout.end_data;

        const auto image_page = source ? segment.p_offset / mm::MINIOS_MM_PAGE_SIZE_BYTES : 0;
        if (!mm::mm_add_vma(mm, seg_start, seg_end, vm_flags, image_page)) {
            return res;
        }

        for (auto va = seg_start; va < seg_end; va += mm::MINIOS_MM_PAGE_SIZE_BYTES) {
            if (!map_segment_page(mm, elf_data, segment, va, pte_flags, load_bias)) {
                return res;
            }
        }

        if (seg_end > max_end) {
            max_end = seg_end;
        }
    }

    if (map_stack && !map_initial_stack(mm)) {
        return res;
    }

    layout.start_brk = max_end;
    layout.brk = max_end;
    mm->layout = layout;
    if (source) {
        fs::file_get(source);
        mm->executable.reset(source);
    }
    res.ok = true;
    res.entry_pc = load_bias + header.e_entry;
    res.aux_entry = res.entry_pc;
    res.user_sp = mm::MINIOS_MM_USER_STACK_TOP - MINIOS_PROC_ELF_STACK_ALIGNMENT;
    res.brk = max_end;
    return res;
}

LoadResult load(mm::MmStruct* mm, const u8* elf_data, usize elf_size) {
    return load_binary(mm, elf_data, elf_size, 0, true);
}

}  // namespace proc::elf
