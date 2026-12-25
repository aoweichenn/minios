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

inline u64 align_down_page(u64 v) {
    return v & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
}
inline u64 align_up_page(u64 v) {
    return (v + mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL) & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
}

}  // namespace

LoadResult load(mm::MmStruct* mm, const u8* elf_data, usize elf_size) {
    LoadResult res{};
    if (!mm || !elf_data || elf_size < sizeof(Elf64Ehdr)) {
        return res;
    }

    const auto* ehdr = reinterpret_cast<const Elf64Ehdr*>(elf_data);
    if (ehdr->e_ident_magic != MINIOS_PROC_ELF_HEADER_MAGIC || ehdr->e_ident_class != MINIOS_PROC_ELF_CLASS64_ID ||
        ehdr->e_machine != MINIOS_PROC_ELF_RISCV_MACHINE) {
        lib::kprintf("[elf] Invalid ELF64 RISC-V header\n");
        return res;
    }

    if (ehdr->e_phentsize != sizeof(Elf64Phdr) || ehdr->e_phoff > elf_size ||
        ehdr->e_phnum > (elf_size - ehdr->e_phoff) / sizeof(Elf64Phdr)) {
        return res;
    }
    res.phent = ehdr->e_phentsize;
    res.phnum = ehdr->e_phnum;
    vaddr_t max_end = mm::MINIOS_MM_USER_SPACE_START;
    bool executable_entry = false;

    for (u16 i = 0; i < ehdr->e_phnum; ++i) {
        u64 ph_off = ehdr->e_phoff + static_cast<u64>(i) * ehdr->e_phentsize;
        if (ph_off < ehdr->e_phoff || ph_off > elf_size || sizeof(Elf64Phdr) > elf_size - ph_off) {
            return res;
        }
        const auto* ph = reinterpret_cast<const Elf64Phdr*>(elf_data + ph_off);
        if (ph->p_type != MINIOS_PROC_ELF_LOAD_TYPE || ph->p_memsz == 0) {
            continue;
        }
        if (ph->p_offset > elf_size || ph->p_filesz > elf_size - ph->p_offset || ph->p_filesz > ph->p_memsz ||
            ph->p_vaddr >= mm::MINIOS_MM_USER_SPACE_END || ph->p_memsz > mm::MINIOS_MM_USER_SPACE_END - ph->p_vaddr) {
            return res;
        }

        const auto ph_end = ehdr->e_phoff + res.phnum * sizeof(Elf64Phdr);
        if (ehdr->e_phoff >= ph->p_offset && ph_end <= ph->p_offset + ph->p_filesz) {
            res.phdr = ph->p_vaddr + (ehdr->e_phoff - ph->p_offset);
        }
        vaddr_t seg_start = align_down_page(ph->p_vaddr);
        vaddr_t seg_end = align_up_page(ph->p_vaddr + ph->p_memsz);
        if (seg_start < mm::MINIOS_MM_USER_SPACE_START ||
            seg_end > mm::MINIOS_MM_USER_STACK_TOP - mm::MINIOS_MM_USER_STACK_BYTES - mm::MINIOS_MM_PAGE_SIZE_BYTES) {
            return res;
        }

        u32 vm_flags = 0;
        u64 pte_flags = mm::sv39::MINIOS_MM_PTE_USER_MASK;
        if (ph->p_flags & MINIOS_PROC_ELF_READ_MASK) {
            vm_flags |= mm::MINIOS_MM_VMA_READ_MASK;
            pte_flags |= mm::sv39::MINIOS_MM_PTE_READ_MASK;
        }
        if (ph->p_flags & MINIOS_PROC_ELF_WRITE_MASK) {
            vm_flags |= mm::MINIOS_MM_VMA_WRITE_MASK;
            pte_flags |= mm::sv39::MINIOS_MM_PTE_WRITE_MASK;
        }
        if (ph->p_flags & MINIOS_PROC_ELF_EXEC_MASK) {
            if (ehdr->e_entry >= ph->p_vaddr && ehdr->e_entry - ph->p_vaddr < ph->p_memsz) {
                executable_entry = true;
            }
            vm_flags |= mm::MINIOS_MM_VMA_EXEC_MASK;
            pte_flags |= mm::sv39::MINIOS_MM_PTE_EXEC_MASK;
        }

        if (!mm::mm_add_vma(mm, seg_start, seg_end, vm_flags)) {
            return res;
        }

        // Map and populate each page covered by this PT_LOAD segment
        for (vaddr_t va = seg_start; va < seg_end; va += mm::MINIOS_MM_PAGE_SIZE_BYTES) {
            paddr_t pa = 0;
            u64* existing = mm::sv39::lookup_pte(mm->page_table, va);
            if (existing && (*existing & mm::sv39::MINIOS_MM_PTE_VALID_MASK)) {
                pa = mm::sv39::pte_to_pa(*existing);
                *existing |= pte_flags;
            } else {
                pa = mm::buddy::alloc_page(/*zeroed=*/true);
                if (pa == 0) {
                    return res;
                }
                if (!mm::sv39::map_page(mm->page_table, va, pa, pte_flags)) {
                    mm::buddy::free_page(pa);
                    return res;
                }
            }

            // Copy overlapping portion of [p_vaddr, p_vaddr + p_filesz) into
            // this page
            vaddr_t file_start = ph->p_vaddr;
            vaddr_t file_end = ph->p_vaddr + ph->p_filesz;
            vaddr_t copy_lo = va > file_start ? va : file_start;
            vaddr_t copy_hi =
                (va + mm::MINIOS_MM_PAGE_SIZE_BYTES) < file_end ? (va + mm::MINIOS_MM_PAGE_SIZE_BYTES) : file_end;
            if (copy_lo < copy_hi) {
                usize page_off = static_cast<usize>(copy_lo - va);
                usize file_off = static_cast<usize>(ph->p_offset + (copy_lo - file_start));
                usize nbytes = static_cast<usize>(copy_hi - copy_lo);
                memcpy(arch::direct_ptr<u8>(pa) + page_off, elf_data + file_off, nbytes);
            }
        }

        if (seg_end > max_end) {
            max_end = seg_end;
        }
    }

    // Register user stack VMA [USER_STACK_TOP - USER_STACK_SIZE,
    // USER_STACK_TOP) Pre-map the top 2 pages (8 KiB) and let deeper stack
    // growth fault on demand!
    if (!executable_entry) {
        return res;
    }
    vaddr_t stack_bottom = mm::MINIOS_MM_USER_STACK_TOP - mm::MINIOS_MM_USER_STACK_BYTES;
    if (!mm::mm_add_vma(mm, stack_bottom, mm::MINIOS_MM_USER_STACK_TOP,
                        mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK | mm::MINIOS_MM_VMA_ANON_MASK)) {
        return res;
    }
    for (usize i = 1; i <= 2; ++i) {
        vaddr_t va = mm::MINIOS_MM_USER_STACK_TOP - i * mm::MINIOS_MM_PAGE_SIZE_BYTES;
        paddr_t pa = mm::buddy::alloc_page(/*zeroed=*/true);
        if (pa == 0) {
            return res;
        }
        if (!mm::sv39::map_page(mm->page_table, va, pa,
                                mm::sv39::MINIOS_MM_PTE_USER_MASK | mm::sv39::MINIOS_MM_PTE_READ_MASK |
                                    mm::sv39::MINIOS_MM_PTE_WRITE_MASK)) {
            mm::buddy::free_page(pa);
            return res;
        }
    }

    mm->brk_start = max_end;
    mm->brk = max_end;
    res.ok = true;
    res.entry_pc = ehdr->e_entry;
    res.user_sp = mm::MINIOS_MM_USER_STACK_TOP - 16ULL;  // 16-byte aligned user stack pointer
    res.brk = max_end;
    return res;
}

}  // namespace proc::elf
