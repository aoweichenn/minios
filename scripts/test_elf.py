import unittest

from host_cpp import run_cpp


class ElfImageTests(unittest.TestCase):
    def test_header_and_segment_bounds(self):
        run_cpp(r"""
#include <assert.h>
#include <proc/detail/elf_image.hpp>
using namespace proc::elf::detail;
int main() {
    Elf64Ehdr header{};
    header.e_ident_magic = MINIOS_PROC_ELF_HEADER_MAGIC;
    header.e_ident_class = MINIOS_PROC_ELF_CLASS64_ID;
    header.e_machine = MINIOS_PROC_ELF_RISCV_MACHINE;
    header.e_ident_data = 1;
    header.e_ident_version = header.e_version = 1;
    header.e_type = 2;
    header.e_ehsize = sizeof(header);
    header.e_phoff = sizeof(header);
    header.e_phentsize = sizeof(Elf64Phdr);
    header.e_phnum = 1;
    const auto length = sizeof(header) + sizeof(Elf64Phdr);
    assert(valid_header(header, length));
    for (usize bytes = 0; bytes < length; ++bytes) {
        assert(!valid_header(header, bytes));
    }
    header.e_ident_data = 2;
    assert(!valid_header(header, length));
    header.e_ident_data = 1;
    header.e_phoff = UINT64_MAX;
    assert(!valid_header(header, length));
    Elf64Phdr segment{};
    segment.p_offset = 12;
    segment.p_filesz = 4;
    segment.p_memsz = 8;
    segment.p_vaddr = 4096;
    assert(valid_segment(segment, 16));
    assert(!valid_segment(segment, 15));
    segment.p_offset = UINT64_MAX;
    assert(!valid_segment(segment, 16));
    segment.p_offset = 0;
    segment.p_memsz = 3;
    assert(!valid_segment(segment, 16));
    segment.p_memsz = 8;
    segment.p_vaddr = UINT64_MAX - 4;
    assert(!valid_segment(segment, 16));
}
""")
