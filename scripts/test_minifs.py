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

    def test_extent_boundaries(self):
        run_cpp(r"""
#include <fs/detail/extents.hpp>
#include <assert.h>
using namespace fs::minifs;
int main() {
    MiniExtent runs[2]{};
    u16 count = 0;
    u64 merges = 0;
    assert(insert_extent(runs, count, 10, 90, merges));
    assert(insert_extent(runs, count, 11, 91, merges));
    assert(insert_extent(runs, count, 9, 89, merges));
    assert(count == 1 && merges == 2);
    assert(extent_array_lookup(runs, count, 8) == 0);
    assert(extent_array_lookup(runs, count, 11) == 91);
    assert(insert_extent(runs, count, UINT32_MAX, 600, merges));
    assert(extent_array_lookup(runs, count, UINT32_MAX) == 600);
    assert(!insert_extent(runs, count, 14, 333, merges));
    assert(count == 2 && merges == 2);
    assert(extent_array_lookup(runs, 3, 9) == 0);
    assert(!valid_root(ExtentHeader{}));
}
""")
