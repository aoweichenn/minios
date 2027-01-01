#pragma once

#include <lib/types.hpp>
#include <mm/vma.hpp>

namespace proc::elf {

constexpr vaddr_t MINIOS_PROC_ELF_PIE_LOAD_BASE = 0x20000000ULL;
constexpr vaddr_t MINIOS_PROC_ELF_INTERP_LOAD_BASE = 4ULL << 30;

struct LoadResult {
    bool ok = false;
    vaddr_t phdr = 0;
    u16 phent = 0;
    u16 phnum = 0;
    vaddr_t entry_pc = 0;
    vaddr_t aux_entry = 0;
    vaddr_t interp_base = 0;
    vaddr_t user_sp = 0;
    vaddr_t brk = 0;
};

// 借用不可变的静态 RV64 小端 ELF 和独占的新地址空间。先验证，再分配并映射用户页。
// 仅成功时可使用返回字段。映射失败可能已提交部分 VMA，调用者必须丢弃整个新地址空间。
// 两遍扫描程序头，额外空间固定。映射成本随段占用的页数增长，不能在中断上下文调用。
[[nodiscard]] LoadResult load(mm::MmStruct* mm, const u8* elf_data, usize elf_size);
// 按给定 load_bias 装载 ET_EXEC/ET_DYN。map_stack 为假时由同一地址空间的另一个模块负责。
// Pass a borrowed source only for the file-backed main image. On success
// the new address space pins it and tracks the corresponding load segments.
[[nodiscard]] LoadResult load_binary(mm::MmStruct* mm, const u8* elf_data, usize elf_size, vaddr_t load_bias,
                                     bool map_stack, fs::File* source = nullptr);

// Linux 静态程序使用一页只读可执行的信号返回代码，和用户栈之间仍保留保护页。
constexpr vaddr_t MINIOS_PROC_ELF_SIGRETURN_PAGE =
    mm::MINIOS_MM_USER_STACK_TOP - mm::MINIOS_MM_USER_STACK_BYTES - 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES;
[[nodiscard]] bool install_sigreturn(mm::MmStruct& space);

// 向未发布的已装载地址空间写入 RV64 参数、环境及辅助向量。values 前 argc 项为参数，后续为环境。
// 输入为已验证的内核 C 字符串。线性复制，映射信号返回页。失败返回 0，调用者丢弃该候选空间。
// The new address space owns the saved auxiliary vector, including AT_NULL.
[[nodiscard]] vaddr_t linux_stack(mm::MmStruct& space, const LoadResult& image, const char* path,
                                  const char* const* values, usize argc, usize total);
}  // namespace proc::elf
