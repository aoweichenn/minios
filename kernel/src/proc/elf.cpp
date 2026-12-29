#include <arch/address.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/sv39.hpp>
#include <proc/elf.hpp>

namespace proc::elf {

namespace {

constexpr u32 MINIOS_PROC_ELF_HEADER_MAGIC = 0x464C457FU;  // "\x7FELF"
constexpr u8 MINIOS_PROC_ELF_CLASS64_ID = 2;
constexpr u16 MINIOS_PROC_ELF_RISCV_MACHINE = 243;
constexpr u32 MINIOS_PROC_ELF_LOAD_TYPE = 1;
constexpr u32 MINIOS_PROC_ELF_EXEC_MASK = 1U << 0;
constexpr u32 MINIOS_PROC_ELF_WRITE_MASK = 1U << 1;
constexpr u32 MINIOS_PROC_ELF_READ_MASK = 1U << 2;

constexpr usize MINIOS_PROC_ELF_STACK_INITIAL_PAGES = 2;
constexpr usize MINIOS_PROC_ELF_STACK_ALIGNMENT = 16;
constexpr usize MINIOS_PROC_ELF_HEADER_BYTES = 64;
constexpr usize MINIOS_PROC_ELF_PROGRAM_BYTES = 56;

struct Elf64Ehdr {
    u32 e_ident_magic;
    u8 e_ident_class;
    u8 e_ident_data;
    u8 e_ident_version;
    u8 e_ident_osabi;
    u8 e_ident_pad[8];
    u16 e_type;
    u16 e_machine;
    u32 e_version;
    u64 e_entry;
    u64 e_phoff;
    u64 e_shoff;
    u32 e_flags;
    u16 e_ehsize;
    u16 e_phentsize;
    u16 e_phnum;
    u16 e_shentsize;
    u16 e_shnum;
    u16 e_shstrndx;
};

struct Elf64Phdr {
    u32 p_type;
    u32 p_flags;
    u64 p_offset;
    u64 p_vaddr;
    u64 p_paddr;
    u64 p_filesz;
    u64 p_memsz;
    u64 p_align;
};

static_assert(sizeof(Elf64Ehdr) == MINIOS_PROC_ELF_HEADER_BYTES);
static_assert(sizeof(Elf64Phdr) == MINIOS_PROC_ELF_PROGRAM_BYTES);

// 先验证表起点，再做减法和整除，避免外部的偏移、条数相乘相加发生回绕。
constexpr bool valid_header(const Elf64Ehdr& header, usize size) {
    if (header.e_ident_magic != MINIOS_PROC_ELF_HEADER_MAGIC) {
        return false;
    }
    if (header.e_ident_class != MINIOS_PROC_ELF_CLASS64_ID || header.e_machine != MINIOS_PROC_ELF_RISCV_MACHINE) {
        return false;
    }
    if (header.e_phentsize != sizeof(Elf64Phdr)) {
        return false;
    }
    if (header.e_phoff > size) {
        return false;
    }
    return header.e_phnum <= (size - header.e_phoff) / sizeof(Elf64Phdr);
}

constexpr bool valid_segment(const Elf64Phdr& segment, usize size) {
    if (segment.p_offset > size) {
        return false;
    }
    if (segment.p_filesz > size - segment.p_offset) {
        return false;
    }
    if (segment.p_filesz > segment.p_memsz) {
        return false;
    }
    if (segment.p_vaddr >= mm::MINIOS_MM_USER_SPACE_END) {
        return false;
    }
    return segment.p_memsz <= mm::MINIOS_MM_USER_SPACE_END - segment.p_vaddr;
}

inline u64 align_down_page(u64 v) {
    return v & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
}
inline u64 align_up_page(u64 v) {
    return (v + mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL) & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
}

bool map_segment_page(mm::MmStruct* mm, const u8* elf_data, const Elf64Phdr& segment, vaddr_t va, u64 pte_flags) {
    paddr_t pa = 0;
    u64* existing = mm::sv39::lookup_pte(mm->page_table, va);
    if (existing && (*existing & mm::sv39::MINIOS_MM_PTE_VALID_MASK)) {
        pa = mm::sv39::pte_to_pa(*existing);
        *existing |= pte_flags;
    } else {
        pa = mm::buddy::alloc_page(/*zeroed=*/true);
        if (pa == 0) {
            return false;
        }
        if (!mm::sv39::map_page(mm->page_table, va, pa, pte_flags)) {
            mm::buddy::free_page(pa);
            return false;
        }
    }

    // Copy overlapping portion of [p_vaddr, p_vaddr + p_filesz) into
    // this page
    vaddr_t file_start = segment.p_vaddr;
    vaddr_t file_end = segment.p_vaddr + segment.p_filesz;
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
                        mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK | mm::MINIOS_MM_VMA_ANON_MASK)) {
        return false;
    }
    for (usize i = 1; i <= MINIOS_PROC_ELF_STACK_INITIAL_PAGES; ++i) {
        vaddr_t va = mm::MINIOS_MM_USER_STACK_TOP - i * mm::MINIOS_MM_PAGE_SIZE_BYTES;
        paddr_t pa = mm::buddy::alloc_page(/*zeroed=*/true);
        if (pa == 0) {
            return false;
        }
        if (!mm::sv39::map_page(mm->page_table, va, pa,
                                mm::sv39::MINIOS_MM_PTE_USER_MASK | mm::sv39::MINIOS_MM_PTE_READ_MASK |
                                    mm::sv39::MINIOS_MM_PTE_WRITE_MASK)) {
            mm::buddy::free_page(pa);
            return false;
        }
    }

    return true;
}

}  // namespace

LoadResult load(mm::MmStruct* mm, const u8* elf_data, usize elf_size) {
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
    vaddr_t max_end = mm::MINIOS_MM_USER_SPACE_START;
    bool executable_entry = false;

    for (u16 i = 0; i < header.e_phnum; ++i) {
        u64 ph_off = header.e_phoff + static_cast<u64>(i) * header.e_phentsize;

        Elf64Phdr segment{};
        memcpy(&segment, elf_data + ph_off, sizeof(segment));
        if (segment.p_type != MINIOS_PROC_ELF_LOAD_TYPE || segment.p_memsz == 0) {
            continue;
        }
        if (!valid_segment(segment, elf_size)) {
            return res;
        }

        const auto ph_end = header.e_phoff + res.phnum * sizeof(Elf64Phdr);
        if (header.e_phoff >= segment.p_offset && ph_end <= segment.p_offset + segment.p_filesz) {
            res.phdr = segment.p_vaddr + (header.e_phoff - segment.p_offset);
        }
        vaddr_t seg_start = align_down_page(segment.p_vaddr);
        vaddr_t seg_end = align_up_page(segment.p_vaddr + segment.p_memsz);
        if (seg_start < mm::MINIOS_MM_USER_SPACE_START ||
            seg_end > mm::MINIOS_MM_USER_STACK_TOP - mm::MINIOS_MM_USER_STACK_BYTES - mm::MINIOS_MM_PAGE_SIZE_BYTES) {
            return res;
        }

        u32 vm_flags = 0;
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
            if (header.e_entry >= segment.p_vaddr && header.e_entry - segment.p_vaddr < segment.p_memsz) {
                executable_entry = true;
            }
            vm_flags |= mm::MINIOS_MM_VMA_EXEC_MASK;
            pte_flags |= mm::sv39::MINIOS_MM_PTE_EXEC_MASK;
        }

        if (!mm::mm_add_vma(mm, seg_start, seg_end, vm_flags)) {
            return res;
        }

        for (auto va = seg_start; va < seg_end; va += mm::MINIOS_MM_PAGE_SIZE_BYTES) {
            if (!map_segment_page(mm, elf_data, segment, va, pte_flags)) {
                return res;
            }
        }

        if (seg_end > max_end) {
            max_end = seg_end;
        }
    }

    if (!executable_entry) {
        return res;
    }
    if (!map_initial_stack(mm)) {
        return res;
    }

    mm->brk_start = max_end;
    mm->brk = max_end;
    res.ok = true;
    res.entry_pc = header.e_entry;
    res.user_sp = mm::MINIOS_MM_USER_STACK_TOP - MINIOS_PROC_ELF_STACK_ALIGNMENT;
    res.brk = max_end;
    return res;
}

}  // namespace proc::elf
