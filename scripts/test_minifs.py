import unittest

from host_cpp import run_cpp


class DiskLayoutTests(unittest.TestCase):
    def test_geometry(self):
        run_cpp(r"""
#include <fs/detail/minifs_layout.hpp>
using namespace fs::minifs;
int main() {
    static_assert(sizeof(DiskInode) == 128);
    static_assert(sizeof(DiskDirEntry) == 64);
    static_assert(MINIOS_FS_MINIFS_BLOCK_INODES == 32);
    static_assert(MINIOS_FS_MINIFS_BLOCK_DIRENTS == 64);
    static_assert(offsetof(DiskInode, size) == 16);
    static_assert(MINIOS_FS_MINIFS_JOURNAL_BLOCK > MINIOS_FS_MINIFS_SUPER_BLOCK);
}
""")
