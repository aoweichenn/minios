#pragma once
#include <abi/limits.hpp>
#include <lib/types.hpp>
namespace proc::elf::detail {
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

constexpr u8 MINIOS_PROC_ELF_LITTLE_ENDIAN = 1;
constexpr u32 MINIOS_PROC_ELF_CURRENT_VERSION = 1;
constexpr u16 MINIOS_PROC_ELF_EXECUTABLE_TYPE = 2;
constexpr u16 MINIOS_PROC_ELF_SHARED_TYPE = 3;
constexpr u32 MINIOS_PROC_ELF_INTERP_TYPE = 3;
// 必须逐字段匹配磁盘结构，不能为组织字段而插入额外填充。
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
    if (header.e_ident_data != MINIOS_PROC_ELF_LITTLE_ENDIAN) {
        return false;
    }
    if (header.e_type != MINIOS_PROC_ELF_EXECUTABLE_TYPE && header.e_type != MINIOS_PROC_ELF_SHARED_TYPE) {
        return false;
    }
    if (header.e_ident_version != MINIOS_PROC_ELF_CURRENT_VERSION ||
        header.e_version != MINIOS_PROC_ELF_CURRENT_VERSION) {
        return false;
    }
    if (header.e_ehsize != sizeof(Elf64Ehdr) || header.e_phoff < sizeof(Elf64Ehdr)) {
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
    if (segment.p_vaddr >= abi::MINIOS_ABI_USER_SPACE_END) {
        return false;
    }
    return segment.p_memsz <= abi::MINIOS_ABI_USER_SPACE_END - segment.p_vaddr;
}

}  // namespace proc::elf::detail
