#pragma once

#include <lib/types.hpp>
#include <mm/vma.hpp>

namespace proc::elf {

struct LoadResult {
    bool ok = false;
    vaddr_t phdr = 0;
    u16 phent = 0;
    u16 phnum = 0;
    vaddr_t entry_pc = 0;
    vaddr_t user_sp = 0;
    vaddr_t brk = 0;
};

// Parse a 64-bit little-endian RISC-V ELF image in memory, map all PT_LOAD
// segments into `mm` (recording VMAs), and map/register the U-Mode stack.
LoadResult load(mm::MmStruct* mm, const u8* elf_data, usize elf_size);

}  // namespace proc::elf
