import unittest

from host_cpp import run_cpp


class PageCodec(unittest.TestCase):
    def test_runs_capacity_trailing_bytes_and_zero_run(self):
        run_cpp(r"""
#include <assert.h>
#include <mm/detail/rle.hpp>
using namespace mm::vmscan::detail;
int main() {
    u8 page[4096]{};
    u8 output[sizeof(page)]{};
    u8 packed[64]{};
    for (usize i=0; i<sizeof(page); ++i) { page[i] = static_cast<u8>(i / 256); }
    const auto bytes = rle_compress(page, sizeof(page), packed, sizeof(packed));
    assert(bytes == sizeof(packed));
    assert(rle_decompress(packed, bytes, output, sizeof(output)));
    assert(!memcmp(page, output, sizeof(page)));
    assert(!rle_compress(page, sizeof(page), packed, sizeof(packed)-1));
    const u8 trailing[]{1, 8, 4};
    const u8 empty_run[]{0, 1, 1, 8};
    assert(!rle_decompress(trailing, sizeof(trailing), output, 1));
    assert(!rle_decompress(empty_run, sizeof(empty_run), output, 1));
    assert(!rle_decompress(packed, bytes, output, sizeof(output)-1));
}
""", "kernel/src/lib/string.cpp")
