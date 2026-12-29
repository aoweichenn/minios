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

// 借用不可变的静态 RV64 小端 ELF 和独占的新地址空间。先验证，再分配并映射用户页。
// 仅成功时可使用返回字段。映射失败可能已提交部分 VMA，调用者必须丢弃整个新地址空间。
// 两遍扫描程序头，额外空间固定。映射成本随段占用的页数增长，不能在中断上下文调用。
[[nodiscard]] LoadResult load(mm::MmStruct* mm, const u8* elf_data, usize elf_size);

}  // namespace proc::elf
